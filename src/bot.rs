//! The bot runtime: botfather's own E2EE Matrix presence.
//!
//! Responsibilities:
//! - Build a matrix-sdk client (encrypted `SQLite` store) and restore botfather's
//!   bootstrapped session.
//! - Run a sync loop with an exponential-backoff watchdog, driving
//!   `metrics::SYNC_UP` for the `/health` readiness gate.
//! - Auto-join invites from allowlisted users.
//! - Dispatch commands (the conversational `/newbot` FSM + one-shot forms) into
//!   the MAS Admin API, the Synapse profile API, and the account-data store.
//! - Return minted tokens **only** into an encrypted room.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use matrix_sdk::authentication::SessionTokens;
use matrix_sdk::authentication::matrix::MatrixSession;
use matrix_sdk::config::SyncSettings;
use matrix_sdk::event_handler::Ctx;
use matrix_sdk::ruma::events::room::member::StrippedRoomMemberEvent;
use matrix_sdk::ruma::events::room::message::{
    MessageType, OriginalSyncRoomMessageEvent, RoomMessageEventContent,
};
use matrix_sdk::ruma::events::{AnyGlobalAccountDataEventContent, GlobalAccountDataEventType};
use matrix_sdk::ruma::serde::Raw;
use matrix_sdk::ruma::{OwnedDeviceId, UserId};
use matrix_sdk::store::RoomLoadSettings;
use matrix_sdk::{Client, Room, SessionMeta};
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::commands::{BotRef, Command, normalize_localpart};
use crate::config::Config;
use crate::mas_admin::{MasAdminClient, MintedToken};
use crate::metrics;
use crate::profile::ProfileClient;
use crate::store::{ManagedBot, ManagedBots};

/// Cap on a fetched `--avatar` image (8 MiB).
const AVATAR_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Shared runtime state handed to the event handlers via `Ctx`.
pub struct BotState {
    cfg: Config,
    mas: MasAdminClient,
    profile: ProfileClient,
    /// In-flight conversational flows, keyed by `room_id\0sender`.
    flows: Mutex<HashMap<String, Flow>>,
    /// Held while a command runs.
    running_command: Mutex<()>,
}

/// The `/newbot` conversational state machine.
#[derive(Debug, Clone)]
enum Flow {
    AwaitingName,
    AwaitingUsername { name: String },
}

pub struct Bot {
    client: Arc<Client>,
    state: Arc<BotState>,
}

impl Bot {
    /// Build the client, restore botfather's session, and register handlers.
    pub async fn build(cfg: Config) -> Result<Self> {
        let user_id = UserId::parse(&cfg.session.mxid)
            .with_context(|| format!("parse bot mxid {}", cfg.session.mxid))?;
        let device_id: OwnedDeviceId = cfg.session.device_id.as_str().into();

        let store_path = cfg.store.root.join(mxid_dir_name(&cfg.session.mxid));
        tokio::fs::create_dir_all(&store_path)
            .await
            .with_context(|| format!("create store dir {}", store_path.display()))?;
        let passphrase = derive_store_passphrase(&cfg.store.pepper, &cfg.session.mxid);

        info!(mxid = %cfg.session.mxid, store = %store_path.display(), "building botfather matrix client");
        let client = Client::builder()
            .homeserver_url(&cfg.homeserver_url)
            .sqlite_store(&store_path, Some(&passphrase))
            .build()
            .await
            .context("build matrix-sdk client")?;

        let session = MatrixSession {
            meta: SessionMeta {
                user_id: user_id.clone(),
                device_id,
            },
            tokens: SessionTokens {
                access_token: cfg.session.access_token.clone(),
                refresh_token: None,
            },
        };
        client
            .matrix_auth()
            .restore_session(session, RoomLoadSettings::default())
            .await
            .context("restore botfather matrix session")?;

        let mas = MasAdminClient::new(
            &cfg.mas_issuer,
            &cfg.admin.client_id,
            &cfg.admin.client_secret,
        )?;
        let profile = ProfileClient::new(&cfg.homeserver_url)?;
        let state = Arc::new(BotState {
            cfg,
            mas,
            profile,
            flows: Mutex::new(HashMap::new()),
            running_command: Mutex::new(()),
        });

        client.add_event_handler_context(state.clone());
        client.add_event_handler(on_stripped_member);
        client.add_event_handler(on_room_message);

        Ok(Self {
            client: Arc::new(client),
            state,
        })
    }

    /// Run the sync loop forever (with backoff). Reflects health into
    /// `metrics::SYNC_UP`. Returns only on a permanent auth failure or a clean
    /// server-side stream close.
    pub async fn run(&self) -> Result<()> {
        info!(
            mxid = %self.state.cfg.session.mxid,
            allowlisted = self.state.cfg.allowlist.len(),
            "botfather online; entering sync loop"
        );
        // Prime the managed-bot gauge from account-data.
        match self.state.load_bots(&self.client).await {
            Ok(bots) => metrics::MANAGED_BOTS.set(i64::try_from(bots.len()).unwrap_or(i64::MAX)),
            Err(e) => warn!(error = format!("{e:#}"), "managed-bot gauge not set"),
        }

        let mut backoff = Duration::from_secs(1);
        loop {
            // Confirm connectivity with one bounded sync before reporting ready:
            // `client.sync()` below blocks for the lifetime of a healthy stream
            // and never returns to flip the gauge, so readiness must be set here.
            match self.client.sync_once(SyncSettings::default()).await {
                Ok(_) => {
                    metrics::SYNC_UP.set(1);
                    backoff = Duration::from_secs(1);
                }
                Err(e) => {
                    metrics::SYNC_UP.set(0);
                    if is_permanent_auth_failure(&e.to_string()) {
                        error!(error = %e, "botfather token rejected; sync loop exiting");
                        anyhow::bail!("botfather access token is no longer valid: {e}");
                    }
                    warn!(error = %e, backoff_secs = backoff.as_secs(), "initial sync failed; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_mins(1));
                    continue;
                }
            }

            // Run the continuous sync stream. It only returns on a clean
            // server-side close (rare) or an error.
            match self.client.sync(SyncSettings::default()).await {
                Ok(()) => {
                    metrics::SYNC_UP.set(0);
                    info!("matrix sync loop closed normally");
                    return Ok(());
                }
                Err(e) => {
                    metrics::SYNC_UP.set(0);
                    if is_permanent_auth_failure(&e.to_string()) {
                        error!(error = %e, "botfather token rejected; sync loop exiting");
                        anyhow::bail!("botfather access token is no longer valid: {e}");
                    }
                    warn!(error = %e, backoff_secs = backoff.as_secs(), "sync error; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_mins(1));
                }
            }
        }
    }

    /// Wait for the running command, if any. Commands run inside [`Self::run`], so
    /// keep polling that too.
    pub async fn finish_command(&self) {
        drop(self.state.running_command.lock().await);
    }
}

impl BotState {
    /// Only a missing event is an empty list. A failed read must stay an error,
    /// or the next save would overwrite every tracked bot.
    async fn load_bots(&self, client: &Client) -> Result<ManagedBots> {
        let ev_type = GlobalAccountDataEventType::from(self.cfg.account_data_type.as_str());
        client
            .account()
            .fetch_account_data(ev_type)
            .await
            .context("read managed-bot account-data")?
            .map_or_else(
                || Ok(ManagedBots::default()),
                |raw| {
                    raw.deserialize_as_unchecked()
                        .context("parse managed-bot account-data")
                },
            )
    }

    async fn save_bots(&self, client: &Client, bots: &ManagedBots) -> Result<()> {
        let raw = Raw::new(bots)
            .context("serialize managed-bot account-data")?
            .cast_unchecked::<AnyGlobalAccountDataEventContent>();
        client
            .account()
            .set_account_data_raw(
                GlobalAccountDataEventType::from(self.cfg.account_data_type.as_str()),
                raw,
            )
            .await
            .context("write managed-bot account-data")?;
        metrics::MANAGED_BOTS.set(i64::try_from(bots.len()).unwrap_or(i64::MAX));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Event handlers
// ---------------------------------------------------------------------------

/// Auto-join invites — but only from allowlisted users, so botfather never
/// joins rooms set up by strangers.
async fn on_stripped_member(
    ev: StrippedRoomMemberEvent,
    room: Room,
    client: Client,
    ctx: Ctx<Arc<BotState>>,
) {
    let Some(me) = client.user_id() else { return };
    // Only act on the invite addressed to us.
    if ev.state_key != me {
        return;
    }
    if ev.content.membership != matrix_sdk::ruma::events::room::member::MembershipState::Invite {
        return;
    }
    let inviter = ev.sender.to_string();
    if !ctx.cfg.is_allowed(&inviter) {
        info!(inviter, room = %room.room_id(), "ignoring invite from non-allowlisted user");
        return;
    }
    info!(inviter, room = %room.room_id(), "accepting invite from allowlisted user");
    if let Err(e) = room.join().await {
        warn!(error = %e, room = %room.room_id(), "failed to join invited room");
    }
}

/// Handle an inbound (decrypted) room message.
async fn on_room_message(
    ev: OriginalSyncRoomMessageEvent,
    room: Room,
    client: Client,
    ctx: Ctx<Arc<BotState>>,
) {
    // Never react to our own messages.
    if Some(ev.sender.as_ref()) == client.user_id() {
        return;
    }
    // Only handle plain text bodies.
    let body = match &ev.content.msgtype {
        MessageType::Text(t) => t.body.clone(),
        _ => return,
    };
    let sender = ev.sender.to_string();
    let state = ctx.0.clone();

    // Allowlist gate — authorize on the exact MXID, never a display name.
    // Non-allowlisted senders are ignored silently (no info leak) but logged.
    if !state.cfg.is_allowed(&sender) {
        debug!(sender, "ignoring command from non-allowlisted sender");
        return;
    }

    let _running = state.running_command.lock().await;
    if let Err(e) = dispatch(&state, &client, &room, &sender, &body).await {
        let e = format!("{e:#}");
        error!(error = e, sender, "command handler errored");
        let _ = reply(&room, &format!("Something went wrong: {e}")).await;
    }
}

// ---------------------------------------------------------------------------
// Command dispatch
// ---------------------------------------------------------------------------

async fn dispatch(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    body: &str,
) -> Result<()> {
    let flow_key = format!("{}\0{sender}", room.room_id());

    let cmd = Command::parse(body);
    let active_flow = state.flows.lock().await.get(&flow_key).cloned();

    // While a conversational flow is in progress, only an explicit `cancel`
    // interrupts it; every other message is the answer to the current step —
    // even if it happens to look like a command (e.g. naming a bot "token").
    // This keeps the bare-word command parsing from hijacking a flow.
    if let Some(flow) = active_flow {
        if matches!(cmd, Command::Cancel) {
            state.flows.lock().await.remove(&flow_key);
            metrics::COMMANDS_TOTAL
                .with_label_values(&["cancel", "ok"])
                .inc();
            return reply(room, "Cancelled. Send `newbot` to start again.").await;
        }
        return advance_flow(state, client, room, sender, &flow_key, flow, body.trim()).await;
    }

    match cmd {
        Command::Start => {
            metrics::COMMANDS_TOTAL
                .with_label_values(&["start", "ok"])
                .inc();
            reply(room, START_TEXT).await
        }
        Command::Help => {
            metrics::COMMANDS_TOTAL
                .with_label_values(&["help", "ok"])
                .inc();
            reply(room, HELP_TEXT).await
        }
        Command::Cancel => reply(room, "Nothing to cancel.").await,
        Command::MyBots => cmd_mybots(state, client, room).await,
        Command::NewBot {
            name,
            username,
            avatar,
        } => {
            if !can_deliver_token(room, sender).await? {
                return Ok(());
            }
            if let Some(name) = name {
                // One-shot form.
                cmd_create(state, client, room, sender, &name, username, avatar)
                    .await
                    .map(drop)
            } else {
                // Begin the conversational flow.
                state
                    .flows
                    .lock()
                    .await
                    .insert(flow_key, Flow::AwaitingName);
                reply(
                    room,
                    "Alright, a new bot. How are we going to call it? Please choose a name for your bot.",
                )
                .await
            }
        }
        Command::Token(r) => cmd_token(state, client, room, sender, &r).await,
        Command::Revoke(r) => cmd_revoke(state, client, room, sender, &r).await,
        Command::DeleteBot(r) => cmd_delete(state, client, room, sender, &r).await,
        Command::SetName(r, name) => cmd_setname(state, client, room, sender, &r, &name).await,
        Command::SetUserpic(r, url) => cmd_setuserpic(state, client, room, sender, &r, &url).await,
        Command::Usage(hint) => {
            metrics::COMMANDS_TOTAL
                .with_label_values(&["usage", "usage"])
                .inc();
            reply(room, &hint).await
        }
        Command::Plain(_) => {
            // Not in a flow and not a command — ignore quietly.
            Ok(())
        }
    }
}

async fn advance_flow(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    flow_key: &str,
    flow: Flow,
    text: &str,
) -> Result<()> {
    match flow {
        Flow::AwaitingName => {
            let name = text.trim().to_owned();
            if name.is_empty() {
                return reply(room, "Please send a non-empty name.").await;
            }
            state
                .flows
                .lock()
                .await
                .insert(flow_key.to_owned(), Flow::AwaitingUsername { name });
            reply(
                room,
                "Good. Now let's choose a username for your bot. It must end in `bot`. \
                 Like this, for example: `tetris_bot` or `TetrisBot`.",
            )
            .await
        }
        Flow::AwaitingUsername { name } => {
            // Most likely a command line such as `newbot Foo @foo_bot`.
            if text.trim().contains(char::is_whitespace) {
                return reply(
                    room,
                    "A username can't contain spaces. Send another username, or `cancel` to stop.",
                )
                .await;
            }
            state.flows.lock().await.remove(flow_key);
            if !can_deliver_token(room, sender).await? {
                return Ok(());
            }
            let username = Some(text.trim().to_owned());
            if !cmd_create(state, client, room, sender, &name, username, None).await? {
                state
                    .flows
                    .lock()
                    .await
                    .insert(flow_key.to_owned(), Flow::AwaitingUsername { name });
                reply(room, "Send another username, or `cancel` to stop.").await?;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Individual commands
// ---------------------------------------------------------------------------

/// Returns false when the username cannot be used and the reply asks for another one.
async fn cmd_create(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    name: &str,
    username: Option<String>,
    avatar: Option<String>,
) -> Result<bool> {
    let Some(localpart) = normalize_localpart(username.as_deref().unwrap_or(name)) else {
        metrics::COMMANDS_TOTAL
            .with_label_values(&["newbot", "usage"])
            .inc();
        reply(
            room,
            "That username isn't usable. Try letters and digits, e.g. `tetris_bot`.",
        )
        .await?;
        return Ok(false);
    };
    let mxid = format!("@{localpart}:{}", state.cfg.server_name);

    // Collision check via the verified by-username lookup.
    if state.mas.find_user_by_username(&localpart).await?.is_some() {
        metrics::COMMANDS_TOTAL
            .with_label_values(&["newbot", "denied"])
            .inc();
        reply(
            room,
            &format!("Sorry, `{localpart}` is already taken. Try another name."),
        )
        .await?;
        return Ok(false);
    }

    // Before anything is created, so a failed read changes nothing.
    let mut bots = state.load_bots(client).await?;

    // Create the MAS user.
    let user = match state.mas.create_user(&localpart).await {
        Ok(u) => u,
        Err(e) => {
            metrics::PROVISION_TOTAL
                .with_label_values(&["create", "error"])
                .inc();
            return Err(e);
        }
    };
    metrics::PROVISION_TOTAL
        .with_label_values(&["create", "ok"])
        .inc();

    let username_used_up =
        format!("the bot was not set up, and the username `{localpart}` is now used up");

    // Mint the long-lived token (client api scope + a fresh device scope).
    let device = random_device_id();
    let scope = format!(
        "{} urn:matrix:org.matrix.msc2967.client:device:{device}",
        state.cfg.bot_token_scope
    );
    let minted = match state.mas.mint_token(&user.id, name, &scope).await {
        Ok(m) => m,
        Err(e) => {
            metrics::PROVISION_TOTAL
                .with_label_values(&["token", "error"])
                .inc();
            deactivate_or_warn(state, &user.id).await;
            return Err(e.context(username_used_up));
        }
    };
    metrics::PROVISION_TOTAL
        .with_label_values(&["token", "ok"])
        .inc();

    let problems =
        set_new_bot_profile(state, &minted.access_token, &mxid, name, avatar.as_deref()).await;

    // Persist to account-data.
    bots.upsert(ManagedBot {
        localpart: localpart.clone(),
        mxid: mxid.clone(),
        display_name: name.to_owned(),
        user_id: user.id.clone(),
        session_id: minted.session_id.clone(),
        created_by: sender.to_owned(),
        created_at_unix: now_unix(),
    });
    if let Err(e) = state.save_bots(client, &bots).await {
        revoke_or_warn(state, &minted.session_id).await;
        deactivate_or_warn(state, &user.id).await;
        return Err(e.context(username_used_up));
    }

    metrics::COMMANDS_TOTAL
        .with_label_values(&["newbot", "ok"])
        .inc();
    info!(mxid, created_by = sender, "provisioned new bot");

    // Return the token — but only into an encrypted room.
    let msg = format!(
        "Done! Congratulations on your new bot. You will find it at {mxid}.\n\n\
         Use this token to authenticate the bot:\n\n`{}`\n\n\
         Keep it secure and store it safely — anyone with this token can control the bot.{problems}",
        minted.access_token
    );
    send_sensitive(room, sender, &msg).await?;
    Ok(true)
}

/// Set the display name (+ avatar) as the new bot, using its own token. The bot works
/// without them, so failures are only returned as text for the reply.
async fn set_new_bot_profile(
    state: &BotState,
    token: &str,
    mxid: &str,
    name: &str,
    avatar: Option<&str>,
) -> String {
    let mut problems = String::new();
    if let Err(e) = state.profile.set_display_name(token, mxid, name).await {
        warn!(
            error = format!("{e:#}"),
            mxid, "failed to set new bot display name"
        );
        let _ = write!(problems, "\n\nI could not set the display name: {e:#}");
    }
    if let Some(url) = avatar {
        let result = match state.profile.fetch_image(url, AVATAR_MAX_BYTES).await {
            Ok((bytes, ct)) => {
                state
                    .profile
                    .upload_and_set_avatar(token, mxid, bytes, &ct)
                    .await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            warn!(
                error = format!("{e:#}"),
                mxid, "failed to set new bot avatar"
            );
            let _ = write!(problems, "\n\nI could not set the avatar: {e:#}");
        }
    }
    problems
}

async fn cmd_mybots(state: &BotState, client: &Client, room: &Room) -> Result<()> {
    let bots = state.load_bots(client).await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["mybots", "ok"])
        .inc();
    if bots.is_empty() {
        return reply(
            room,
            "I don't manage any bots yet. Send `newbot` to create one.",
        )
        .await;
    }
    let mut lines = String::from("Here are the bots I manage:\n");
    for b in &bots.bots {
        let _ = write!(
            lines,
            "\n• **{}** — {} (`{}`)",
            b.display_name, b.mxid, b.localpart
        );
    }
    lines.push_str(
        "\n\nManage a bot with `setname`, `setuserpic`, `token`, `revoke` or `deletebot`.",
    );
    reply(room, &lines).await
}

async fn cmd_token(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    r: &BotRef,
) -> Result<()> {
    if !can_deliver_token(room, sender).await? {
        return Ok(());
    }
    let bots = state.load_bots(client).await?;
    let Some(bot) = resolve_or_reply(room, sender, "token", &bots, r).await? else {
        return Ok(());
    };
    // Telegram /token re-displays; MAS only returns a token once, so we mint a
    // fresh one (= rotate). Update the stored session id.
    let new_token = state.mas.regenerate_token(&bot.session_id).await?;
    metrics::PROVISION_TOTAL
        .with_label_values(&["token", "ok"])
        .inc();
    metrics::COMMANDS_TOTAL
        .with_label_values(&["token", "ok"])
        .inc();
    let msg = format!(
        "Here is a fresh token for {} (the previous one is now invalid):\n\n`{new_token}`\n\n\
         Keep it secure.",
        bot.mxid
    );
    send_sensitive(room, sender, &msg).await
}

async fn cmd_revoke(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    r: &BotRef,
) -> Result<()> {
    if !can_deliver_token(room, sender).await? {
        return Ok(());
    }
    let bots = state.load_bots(client).await?;
    let Some(bot) = resolve_or_reply(room, sender, "revoke", &bots, r).await? else {
        return Ok(());
    };
    let new_token = state.mas.regenerate_token(&bot.session_id).await?;
    metrics::PROVISION_TOTAL
        .with_label_values(&["revoke", "ok"])
        .inc();
    metrics::COMMANDS_TOTAL
        .with_label_values(&["revoke", "ok"])
        .inc();
    let msg = format!(
        "Revoked the old token for {} and issued a new one:\n\n`{new_token}`\n\nKeep it secure.",
        bot.mxid
    );
    send_sensitive(room, sender, &msg).await
}

async fn cmd_delete(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    r: &BotRef,
) -> Result<()> {
    let mut bots = state.load_bots(client).await?;
    let Some(bot) = resolve_or_reply(room, sender, "deletebot", &bots, r)
        .await?
        .cloned()
    else {
        return Ok(());
    };
    // Revoke the token then deactivate the account.
    revoke_or_warn(state, &bot.session_id).await;
    state.mas.deactivate_user(&bot.user_id).await?;
    bots.remove(&bot.localpart);
    state.save_bots(client, &bots).await?;
    metrics::PROVISION_TOTAL
        .with_label_values(&["delete", "ok"])
        .inc();
    metrics::COMMANDS_TOTAL
        .with_label_values(&["deletebot", "ok"])
        .inc();
    reply(
        room,
        &format!(
            "Done. {} has been deactivated and its token revoked.",
            bot.mxid
        ),
    )
    .await
}

async fn cmd_setname(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    r: &BotRef,
    name: &str,
) -> Result<()> {
    let mut bots = state.load_bots(client).await?;
    let Some(bot) = resolve_or_reply(room, sender, "setname", &bots, r)
        .await?
        .cloned()
    else {
        return Ok(());
    };
    let temp = mint_temporary_token(state, &bot).await?;
    let result = state
        .profile
        .set_display_name(&temp.access_token, &bot.mxid, name)
        .await;
    revoke_or_warn(state, &temp.session_id).await;
    result?;
    if let Some(b) = bots.get_mut(&bot.localpart) {
        name.clone_into(&mut b.display_name);
    }
    state.save_bots(client, &bots).await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["setname", "ok"])
        .inc();
    reply(
        room,
        &format!("Done. {} is now known as **{name}**.", bot.mxid),
    )
    .await
}

async fn cmd_setuserpic(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    r: &BotRef,
    url: &str,
) -> Result<()> {
    let bots = state.load_bots(client).await?;
    let Some(bot) = resolve_or_reply(room, sender, "setuserpic", &bots, r)
        .await?
        .cloned()
    else {
        return Ok(());
    };
    let (bytes, ct) = state.profile.fetch_image(url, AVATAR_MAX_BYTES).await?;
    let temp = mint_temporary_token(state, &bot).await?;
    let result = state
        .profile
        .upload_and_set_avatar(&temp.access_token, &bot.mxid, bytes, &ct)
        .await;
    revoke_or_warn(state, &temp.session_id).await;
    result?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["setuserpic", "ok"])
        .inc();
    reply(
        room,
        &format!("Done. Updated the profile photo for {}.", bot.mxid),
    )
    .await
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A token to change the bot's profile with; the caller revokes it. The bot's own
/// session is left alone, because regenerating it would log the running bot out.
async fn mint_temporary_token(state: &BotState, bot: &ManagedBot) -> Result<MintedToken> {
    state
        .mas
        .mint_token(
            &bot.user_id,
            "botfather profile change",
            &state.cfg.bot_token_scope,
        )
        .await
}

async fn revoke_or_warn(state: &BotState, session_id: &str) {
    if let Err(e) = state.mas.revoke_session(session_id).await {
        warn!(
            error = format!("{e:#}"),
            session_id, "failed to revoke session (continuing)"
        );
    }
}

async fn deactivate_or_warn(state: &BotState, user_id: &str) {
    if let Err(e) = state.mas.deactivate_user(user_id).await {
        warn!(
            error = format!("{e:#}"),
            user_id, "failed to deactivate user"
        );
    }
}

/// Resolve a bot reference, replying with a helpful message on a miss.
/// Logs who asked for what.
async fn resolve_or_reply<'a>(
    room: &Room,
    sender: &str,
    command: &str,
    bots: &'a ManagedBots,
    r: &BotRef,
) -> Result<Option<&'a ManagedBot>> {
    let bot = bots.resolve(&r.0);
    if let Some(b) = bot {
        info!(sender, bot = %b.mxid, command, "bot command");
    } else {
        reply(
            room,
            &format!(
                "I don't manage a bot called `{}`. Send `mybots` to see the list.",
                r.0
            ),
        )
        .await?;
    }
    Ok(bot)
}

/// Send a plain reply.
async fn reply(room: &Room, text: &str) -> Result<()> {
    room.send(RoomMessageEventContent::text_markdown(text))
        .await
        .context("send reply")?;
    Ok(())
}

/// Whether a token may be sent here; if not, tell the requester why.
///
/// The room must be end-to-end encrypted AND private to the requester (just
/// botfather + this sender): a token posted in a shared encrypted room is
/// readable by every member. Fails closed. Every command that ends in a token
/// calls this BEFORE it changes anything, so a refusal never leaves an account
/// without its token or a running bot with a revoked one.
async fn can_deliver_token(room: &Room, requester: &str) -> Result<bool> {
    // latest_encryption_state() forces a state fetch rather than trusting the
    // cached value, so a not-yet-synced encrypted room isn't misjudged.
    let encrypted = matches!(room.latest_encryption_state().await, Ok(s) if s.is_encrypted());
    let private = room_is_private_to(room, requester).await;
    if encrypted && private {
        return Ok(true);
    }
    warn!(
        room = %room.room_id(), encrypted, private,
        "refusing a token command: room is not an encrypted 1:1 with the requester"
    );
    room.send(RoomMessageEventContent::text_plain(
        "⚠️ I'll only hand over a token in an encrypted, just-the-two-of-us direct chat. \
         Start an encrypted DM with me (no other members) and try again.",
    ))
    .await
    .context("send e2ee refusal")?;
    Ok(false)
}

/// Send a token-bearing reply. Checks the room again: it may have gained a
/// member since the command started.
async fn send_sensitive(room: &Room, requester: &str, text: &str) -> Result<()> {
    if can_deliver_token(room, requester).await? {
        room.send(RoomMessageEventContent::text_markdown(text))
            .await
            .context("send sensitive reply")?;
    }
    Ok(())
}

/// True iff the room's active members are exactly botfather + the requester
/// (and the requester is present). Fails closed on any lookup error.
async fn room_is_private_to(room: &Room, requester: &str) -> bool {
    let me = room.client().user_id().map(ToString::to_string);
    match room.members(matrix_sdk::RoomMemberships::ACTIVE).await {
        Ok(members) => {
            let only_us_and_them = members.iter().all(|m| {
                let id = m.user_id().as_str();
                Some(id) == me.as_deref() || id == requester
            });
            let requester_present = members.iter().any(|m| m.user_id().as_str() == requester);
            only_us_and_them && requester_present
        }
        Err(e) => {
            warn!(error = %e, room = %room.room_id(), "member lookup failed; treating room as not-private");
            false
        }
    }
}

/// True if a sync error means botfather's own token is permanently rejected
/// (revoked / deactivated). Transient/network errors don't match → we retry.
fn is_permanent_auth_failure(msg: &str) -> bool {
    msg.contains("M_UNKNOWN_TOKEN") || msg.contains("Token is not active")
}

/// SHA-256(mxid)[..16] hex — a filesystem-safe store-dir name (no `@`/`:`).
fn mxid_dir_name(mxid: &str) -> String {
    let mut h = Sha256::new();
    h.update(mxid.as_bytes());
    hex::encode(&h.finalize()[..16])
}

/// Derive the store-cipher passphrase via HKDF-SHA256 (salt = mxid, ikm =
/// pepper).
fn derive_store_passphrase(pepper: &str, mxid: &str) -> String {
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(mxid.as_bytes()), pepper.as_bytes());
    let mut okm = [0u8; 32];
    // HKDF expand of 32 bytes is infallible.
    let _ = hkdf.expand(b"matrix-botfather-store-cipher v1", &mut okm);
    hex::encode(okm)
}

/// A random uppercase device id (10 chars), for the minted token's device scope.
fn random_device_id() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = rand::thread_rng();
    (0..10)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const START_TEXT: &str = "👋 I'm BotFather for Matrix. I create and manage bot accounts on this homeserver.\n\nSend `newbot` to create a bot, or `help` for everything I can do.\n\n(Tip: type commands without a leading slash — Matrix clients like Element treat `/` as their own command prefix.)";

const HELP_TEXT: &str = "I can help you create and manage Matrix bots. Commands (type them without a leading slash):\n\n\
`newbot` — create a new bot\n\
`mybots` — list the bots I manage\n\
`token <bot>` — get a fresh access token for a bot\n\
`revoke <bot>` — revoke a bot's token and issue a new one\n\
`deletebot <bot>` — deactivate a bot\n\
`setname <bot> <name>` — change a bot's display name\n\
`setuserpic <bot> <https-url>` — set a bot's profile photo\n\
`cancel` — cancel the current operation";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::{AdminCredentials, BotSession, DEFAULT_BOT_TOKEN_SCOPE, StoreConfig};

    use serde_json::{Value, json};
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ALICE: &str = "@alice:example.org";
    const ACCOUNT_DATA: &str =
        "/_matrix/client/v3/user/@botfather:example.org/account_data/org.example.managed_bots";

    fn config(homeserver_url: String, mas_issuer: String, store: &tempfile::TempDir) -> Config {
        Config {
            homeserver_url,
            server_name: "example.org".to_owned(),
            mas_issuer,
            session: BotSession {
                mxid: "@botfather:example.org".to_owned(),
                device_id: "BOTFATHER1".to_owned(),
                access_token: "test-token".to_owned(),
            },
            admin: AdminCredentials {
                client_id: "client-id".to_owned(),
                client_secret: "client-secret".to_owned(),
            },
            store: StoreConfig {
                root: store.path().to_owned(),
                pepper: "test-pepper-0123456789abcdef0123456789".to_owned(),
            },
            allowlist: vec![ALICE.to_owned()],
            bot_token_scope: DEFAULT_BOT_TOKEN_SCOPE.to_owned(),
            account_data_type: "org.example.managed_bots".to_owned(),
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            metrics_bind_addr: "127.0.0.1:0".parse().unwrap(),
        }
    }

    async fn mount(server: &MockServer, verb: &str, at: &str, status: u16, body: Value) {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }

    /// A bot that has joined one room, on a server that is both homeserver and MAS.
    /// Anything not mounted is a 404.
    async fn bot_in_a_room(server: &MockServer, store: &tempfile::TempDir) -> (Bot, Room) {
        mount(
            server,
            "GET",
            "/_matrix/client/versions",
            200,
            json!({ "versions": ["v1.11"] }),
        )
        .await;
        mount(
            server,
            "GET",
            "/_matrix/client/v3/sync",
            200,
            json!({ "next_batch": "s1", "rooms": { "join": { "!room:example.org": {} } } }),
        )
        .await;
        mount(
            server,
            "POST",
            "/oauth2/token",
            200,
            json!({ "access_token": "admin", "expires_in": 300 }),
        )
        .await;
        mount(
            server,
            "POST",
            "/api/admin/v1/users",
            201,
            json!({ "data": { "id": "U1", "attributes": { "username": "digestbot" } } }),
        )
        .await;

        let bot = Bot::build(config(server.uri(), server.uri(), store))
            .await
            .expect("bot builds");
        bot.client
            .sync_once(SyncSettings::default())
            .await
            .expect("first sync");
        let room = bot.client.rooms().pop().expect("joined room");
        (bot, room)
    }

    /// `METHOD /path` of every request that changes an account, a session or the registry.
    async fn changes(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method != "GET")
            .map(|r| format!("{} {}", r.method, r.url.path()))
            .filter(|r| r.contains("/api/admin/") || r.contains("account_data"))
            .collect()
    }

    #[tokio::test]
    async fn newbot_changes_nothing_when_the_registry_cannot_be_read() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, room) = bot_in_a_room(&server, &store).await;
        for (status, body, error) in [
            (
                403,
                json!({ "errcode": "M_FORBIDDEN", "error": "no" }),
                "read",
            ),
            (
                200,
                json!({ "bots": [{ "localpart": "digestbot" }] }),
                "parse",
            ),
        ] {
            let _registry = Mock::given(method("GET"))
                .and(path(ACCOUNT_DATA))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .mount_as_scoped(&server)
                .await;

            let result = cmd_create(&bot.state, &bot.client, &room, ALICE, "Foo", None, None).await;

            assert_eq!(
                result.unwrap_err().to_string(),
                format!("{error} managed-bot account-data")
            );
            assert_eq!(changes(&server).await, Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn setname_uses_a_temporary_session_and_always_revokes_it() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, room) = bot_in_a_room(&server, &store).await;
        let digest = json!({
            "localpart": "digestbot", "mxid": "@digestbot:example.org", "display_name": "Digest",
            "user_id": "U1", "session_id": "S1", "created_by": ALICE, "created_at_unix": 0
        });
        mount(
            &server,
            "GET",
            ACCOUNT_DATA,
            200,
            json!({ "bots": [digest] }),
        )
        .await;
        mount(
            &server,
            "POST",
            "/api/admin/v1/personal-sessions",
            201,
            json!({ "data": { "id": "TEMP", "attributes": { "access_token": "mpt_temp" } } }),
        )
        .await;

        // The homeserver answers the profile change with 404.
        let result = dispatch(
            &bot.state,
            &bot.client,
            &room,
            ALICE,
            "setname digestbot Fancy",
        )
        .await;

        assert!(
            result
                .unwrap_err()
                .to_string()
                .starts_with("set displayname failed")
        );
        assert_eq!(
            changes(&server).await,
            [
                "POST /api/admin/v1/personal-sessions",
                "POST /api/admin/v1/personal-sessions/TEMP/revoke"
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_newbot_leaves_no_account_or_token_behind() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, room) = bot_in_a_room(&server, &store).await;
        mount(&server, "GET", ACCOUNT_DATA, 200, json!({ "bots": [] })).await;
        mount(
            &server,
            "PUT",
            ACCOUNT_DATA,
            403,
            json!({ "errcode": "M_FORBIDDEN", "error": "no" }),
        )
        .await;

        // Nothing answers the mint yet.
        let mint_fails = cmd_create(&bot.state, &bot.client, &room, ALICE, "Foo", None, None).await;
        mount(
            &server,
            "POST",
            "/api/admin/v1/personal-sessions",
            201,
            json!({ "data": { "id": "S1", "attributes": { "access_token": "mpt_new" } } }),
        )
        .await;
        let save_fails = cmd_create(&bot.state, &bot.client, &room, ALICE, "Foo", None, None).await;

        for result in [mint_fails, save_fails] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("`foobot` is now used up")
            );
        }
        assert_eq!(
            changes(&server).await,
            [
                "POST /api/admin/v1/users",
                "POST /api/admin/v1/personal-sessions",
                "POST /api/admin/v1/users/U1/deactivate",
                "POST /api/admin/v1/users",
                "POST /api/admin/v1/personal-sessions",
                &format!("PUT {ACCOUNT_DATA}"),
                "POST /api/admin/v1/personal-sessions/S1/revoke",
                "POST /api/admin/v1/users/U1/deactivate",
            ]
        );
    }

    #[tokio::test]
    async fn a_taken_username_can_be_answered_with_another_one() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, room) = bot_in_a_room(&server, &store).await;
        let room_path = "/_matrix/client/v3/rooms/!room:example.org";
        let member = |id: &str| {
            json!({
                "type": "m.room.member", "state_key": id, "sender": id, "event_id": format!("$m{id}"),
                "origin_server_ts": 0, "room_id": "!room:example.org", "content": { "membership": "join" }
            })
        };
        for (verb, at, body) in [
            (
                "GET",
                format!("{room_path}/state/m.room.encryption/"),
                json!({ "algorithm": "m.megolm.v1.aes-sha2" }),
            ),
            (
                "GET",
                format!("{room_path}/members"),
                json!({ "chunk": [member(ALICE), member("@botfather:example.org")] }),
            ),
            (
                "POST",
                "/_matrix/client/v3/keys/query".to_owned(),
                json!({ "device_keys": {} }),
            ),
            (
                "GET",
                "/api/admin/v1/users/by-username/foobot".to_owned(),
                json!({ "data": { "id": "U0", "attributes": { "username": "foobot" } } }),
            ),
        ] {
            mount(&server, verb, &at, 200, body).await;
        }
        Mock::given(method("PUT"))
            .and(path_regex("/send/m.room.encrypted/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$1" })))
            .mount(&server)
            .await;

        for text in ["newbot", "Foo", "foobot", "???", "newbot Foo @foo3_bot"] {
            dispatch(&bot.state, &bot.client, &room, ALICE, text)
                .await
                .unwrap();
        }
        // The free name gets as far as the registry, which nothing answers for.
        let result = dispatch(&bot.state, &bot.client, &room, ALICE, "foo2_bot").await;

        let requests = server.received_requests().await.unwrap();
        let looked_up: Vec<_> = requests
            .iter()
            .filter_map(|r| r.url.path().split_once("/by-username/"))
            .map(|(_, username)| username)
            .collect();
        assert_eq!(looked_up, ["foobot", "foo2_bot"], "{result:?}");
    }

    #[tokio::test]
    async fn newbot_reports_a_name_and_avatar_it_could_not_set() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, _room) = bot_in_a_room(&server, &store).await;

        let mxid = "@foobot:example.org";
        let avatar = Some("http://example.org/a.png");
        let problems = set_new_bot_profile(&bot.state, "mpt_new", mxid, "Foo", avatar).await;

        assert!(problems.contains("I could not set the display name: set displayname failed"));
        assert!(problems.contains("I could not set the avatar: avatar URL must be https://"));
    }

    #[tokio::test]
    async fn shutdown_waits_for_the_running_command() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, _room) = bot_in_a_room(&server, &store).await;
        let message = json!({
            "type": "m.room.message", "sender": ALICE, "event_id": "$1", "origin_server_ts": 0,
            "content": { "msgtype": "m.text", "body": "mybots" }
        });
        Mock::given(path("/_matrix/client/v3/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "next_batch": "s2",
                "rooms": { "join": { "!room:example.org": { "timeline": { "events": [message] } } } }
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(path(ACCOUNT_DATA))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "bots": [] }))
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&server)
            .await;

        mount(
            &server,
            "GET",
            "/_matrix/client/v3/rooms/!room:example.org/state/m.room.encryption/",
            404,
            json!({ "errcode": "M_NOT_FOUND", "error": "not encrypted" }),
        )
        .await;

        let shutdown = async {
            while bot.state.running_command.try_lock().is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            bot.finish_command().await;
        };
        tokio::select! {
            result = bot.run() => result.unwrap(),
            result = tokio::time::timeout(Duration::from_mins(1), shutdown) => result.unwrap(),
        }

        let requests = server.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .any(|r| r.url.path().contains("/send/m.room.message/")),
            "the command was cut off before its reply"
        );
    }

    /// The whole startup path against an `https` homeserver. Needs no network: it
    /// fails only if the client cannot be built, as it could not when matrix-sdk had
    /// no rustls crypto provider and reqwest panicked on the first client.
    #[tokio::test]
    async fn the_bot_builds_against_an_https_homeserver() {
        let store = tempfile::tempdir().unwrap();
        let cfg = config(
            "https://matrix.example.org".to_owned(),
            "https://auth.example.org".to_owned(),
            &store,
        );
        Bot::build(cfg).await.expect("bot builds");
    }
}
