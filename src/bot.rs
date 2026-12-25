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
use matrix_sdk::store::{RoomLoadSettings, StateStoreDataKey};
use matrix_sdk::{Client, Room, RoomState, SessionMeta};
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

/// A `newbot` conversation without an answer for this long is over. Otherwise a
/// command sent days later would be taken as the name or username.
const FLOW_TTL_SECS: u64 = 10 * 60;

/// Split the `mybots` list at this size. An event may have 65,536 bytes, and each
/// message holds the text twice (plain and HTML), encrypted and base64-encoded.
const MYBOTS_MAX_BYTES: usize = 10_000;

/// Tries to join a room, with a wait that starts here and grows fourfold.
const JOIN_ATTEMPTS: u32 = 5;
const JOIN_RETRY_WAIT: Duration = Duration::from_secs(5);

/// The sync loop waits for this, so it must not hang on a failing homeserver.
const CROSS_SIGNING_TIMEOUT: Duration = Duration::from_mins(1);

/// Shared runtime state handed to the event handlers via `Ctx`.
pub struct BotState {
    cfg: Config,
    mas: MasAdminClient,
    profile: ProfileClient,
    /// In-flight conversational flows with the time of the last step (unix
    /// seconds), keyed by `room_id\0sender`.
    flows: Mutex<HashMap<String, (u64, Flow)>>,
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

        // Without a sync token the first sync returns old messages. They must not
        // run as commands, so the message handler then waits until after it.
        let mut handles_messages = self
            .client
            .state_store()
            .get_kv_data(StateStoreDataKey::SyncToken)
            .await
            .context("read the sync token from the store")?
            .is_some();
        if handles_messages {
            self.client.add_event_handler(on_room_message);
        }
        // Invites a previous run could not accept; sync does not repeat them.
        let mut pending_invites = self.client.invited_rooms();

        let mut backoff = Duration::from_secs(1);
        loop {
            // Confirm connectivity with one bounded sync before reporting ready:
            // `client.sync()` below blocks for the lifetime of a healthy stream
            // and never returns to flip the gauge, so readiness must be set here.
            // Timeout zero: otherwise the homeserver holds the request for up to 30
            // seconds when there is nothing new.
            let probe = SyncSettings::default().timeout(Duration::ZERO);
            match self.client.sync_once(probe).await {
                Ok(_) => {
                    metrics::SYNC_UP.set(1);
                    backoff = Duration::from_secs(1);
                    if !handles_messages {
                        self.client.add_event_handler(on_room_message);
                        handles_messages = true;
                    }
                    for room in std::mem::take(&mut pending_invites) {
                        accept_pending_invite(&self.state, room).await;
                    }
                    let signed = tokio::time::timeout(
                        CROSS_SIGNING_TIMEOUT,
                        cross_sign_device(&self.client),
                    )
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")));
                    if let Err(e) = signed {
                        error!(
                            error = format!("{e:#}"),
                            "botfather's device is not cross-signed; some clients will not share keys with it"
                        );
                    }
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

    async fn set_flow(&self, key: String, flow: Flow) {
        self.flows.lock().await.insert(key, (now_unix(), flow));
    }
}

/// Create botfather's cross-signing identity if it has none, and sign this device
/// with it. Clients may refuse to share room keys with an unsigned device.
async fn cross_sign_device(client: &Client) -> Result<()> {
    let encryption = client.encryption();
    let me = client.user_id().context("not signed in")?;
    let identity = encryption
        .request_user_identity(me)
        .await
        .context("query own keys")?;
    if own_device_is_signed(client).await? {
        return Ok(());
    }
    let has_private_keys = encryption
        .cross_signing_status()
        .await
        .is_some_and(|s| s.is_complete());
    // Replacing an identity needs the account owner's approval, so never do that here.
    anyhow::ensure!(
        identity.is_none() || has_private_keys,
        "the account already has a cross-signing identity whose keys are not in this store"
    );
    // The first upload needs no further authentication.
    encryption
        .bootstrap_cross_signing(None)
        .await
        .context("upload cross-signing keys")?;
    anyhow::ensure!(
        own_device_is_signed(client).await?,
        "the homeserver did not keep the signature"
    );
    info!("cross-signed botfather's device");
    Ok(())
}

async fn own_device_is_signed(client: &Client) -> Result<bool> {
    let device = client
        .encryption()
        .get_own_device()
        .await
        .context("read own device")?;
    Ok(device.is_some_and(|d| d.is_cross_signed_by_owner()))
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
    // In a task of its own, so a slow join does not hold up the sync.
    tokio::spawn(join_with_retries(room, JOIN_RETRY_WAIT));
}

/// Accept an invite left over from a previous run, under the same allow-list rule.
async fn accept_pending_invite(state: &BotState, room: Room) {
    match room.invite_details().await {
        Ok(invite) if state.cfg.is_allowed(invite.inviter_id.as_str()) => {
            info!(inviter = %invite.inviter_id, room = %room.room_id(), "accepting pending invite");
            tokio::spawn(join_with_retries(room, JOIN_RETRY_WAIT));
        }
        Ok(_) => {}
        Err(e) => debug!(error = %e, room = %room.room_id(), "no pending invite"),
    }
}

/// Sync delivers an invite only once, so a failed join must be repeated here.
async fn join_with_retries(room: Room, mut wait: Duration) {
    for attempt in 1..=JOIN_ATTEMPTS {
        // Withdrawn, or joined some other way.
        if room.state() != RoomState::Invited {
            return;
        }
        let Err(e) = room.join().await else { return };
        warn!(error = %e, room = %room.room_id(), attempt, "failed to join invited room");
        if attempt < JOIN_ATTEMPTS {
            tokio::time::sleep(wait).await;
            wait *= 4;
        }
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
        // Plain text: the error may quote an HTML page from a server.
        let text = RoomMessageEventContent::text_plain(format!("Something went wrong: {e}"));
        let _ = room.send(text).await;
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
    let flow = state.flows.lock().await.get(&flow_key).cloned();
    let in_flow = flow
        .as_ref()
        .is_some_and(|(since, _)| now_unix().saturating_sub(*since) < FLOW_TTL_SECS);

    // While a conversational flow is in progress, only an explicit `cancel`
    // interrupts it; every other message is the answer to the current step,
    // even if it happens to look like a command (e.g. naming a bot "token").
    // This keeps the bare-word command parsing from hijacking a flow.
    let (name, result) = match flow {
        Some((_, flow)) if in_flow && !matches!(cmd, Command::Cancel) => (
            "newbot",
            advance_flow(state, client, room, sender, &flow_key, flow, body.trim()).await,
        ),
        flow => {
            if flow.is_some() {
                state.flows.lock().await.remove(&flow_key);
            }
            let name = cmd.name();
            let result = match cmd {
                Command::Cancel if in_flow => {
                    reply(room, "Cancelled. Send `newbot` to start again.").await
                }
                Command::Plain(_) if flow.is_some() => {
                    reply(
                        room,
                        "That `newbot` conversation has expired. Send `newbot` to start again.",
                    )
                    .await
                }
                cmd => run_command(state, client, room, sender, flow_key, cmd).await,
            };
            if in_flow && result.is_ok() {
                metrics::COMMANDS_TOTAL
                    .with_label_values(&["cancel", "ok"])
                    .inc();
            }
            (name, result)
        }
    };
    if result.is_err() {
        metrics::COMMANDS_TOTAL
            .with_label_values(&[name, "error"])
            .inc();
    }
    result
}

async fn run_command(
    state: &BotState,
    client: &Client,
    room: &Room,
    sender: &str,
    flow_key: String,
    cmd: Command,
) -> Result<()> {
    match cmd {
        Command::Start => {
            reply(room, START_TEXT).await?;
            metrics::COMMANDS_TOTAL
                .with_label_values(&["start", "ok"])
                .inc();
            Ok(())
        }
        Command::Help => {
            reply(room, HELP_TEXT).await?;
            metrics::COMMANDS_TOTAL
                .with_label_values(&["help", "ok"])
                .inc();
            Ok(())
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
                state.set_flow(flow_key, Flow::AwaitingName).await;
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
            reply(room, &hint).await?;
            metrics::COMMANDS_TOTAL
                .with_label_values(&["usage", "usage"])
                .inc();
            Ok(())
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
                .set_flow(flow_key.to_owned(), Flow::AwaitingUsername { name })
                .await;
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
            // A used username cannot be freed, so do not spend one on `help`.
            if !matches!(Command::parse(text), Command::Plain(_)) {
                return reply(
                    room,
                    "That looks like a command. Send a username for the bot, or `cancel` to stop.",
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
                    .set_flow(flow_key.to_owned(), Flow::AwaitingUsername { name })
                    .await;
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
        reply(
            room,
            "That username isn't usable. Try letters and digits, e.g. `tetris_bot`.",
        )
        .await?;
        metrics::COMMANDS_TOTAL
            .with_label_values(&["newbot", "usage"])
            .inc();
        return Ok(false);
    };
    let mxid = format!("@{localpart}:{}", state.cfg.server_name);

    // Collision check via the verified by-username lookup.
    if state.mas.find_user_by_username(&localpart).await?.is_some() {
        reply(
            room,
            &format!("Sorry, `{localpart}` is already taken. Try another name."),
        )
        .await?;
        metrics::COMMANDS_TOTAL
            .with_label_values(&["newbot", "denied"])
            .inc();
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

    info!(mxid, created_by = sender, "provisioned new bot");

    // Return the token — but only into an encrypted room.
    let msg = format!(
        "Done! Congratulations on your new bot. You will find it at {mxid}.\n\n\
         Use this token to authenticate the bot:\n\n`{}`\n\n\
         Keep it secure and store it safely — anyone with this token can control the bot.{problems}",
        minted.access_token
    );
    send_sensitive(room, sender, &msg).await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["newbot", "ok"])
        .inc();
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
        let _ = write!(
            problems,
            "\n\nI could not set the display name: {}",
            code(&format!("{e:#}"))
        );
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
            let _ = write!(
                problems,
                "\n\nI could not set the avatar: {}",
                code(&format!("{e:#}"))
            );
        }
    }
    problems
}

async fn cmd_mybots(state: &BotState, client: &Client, room: &Room) -> Result<()> {
    let bots = state.load_bots(client).await?;
    if bots.is_empty() {
        reply(
            room,
            "I don't manage any bots yet. Send `newbot` to create one.",
        )
        .await?;
    } else {
        for text in mybots_messages(&bots) {
            reply(room, &text).await?;
        }
    }
    metrics::COMMANDS_TOTAL
        .with_label_values(&["mybots", "ok"])
        .inc();
    Ok(())
}

/// The list as one or more messages, each small enough for one event.
fn mybots_messages(bots: &ManagedBots) -> Vec<String> {
    let mut messages = Vec::new();
    let mut text = String::from("Here are the bots I manage:\n");
    for b in &bots.bots {
        let line = format!(
            "\n• **{}** — {} (`{}`)",
            b.display_name, b.mxid, b.localpart
        );
        if text.len() + line.len() > MYBOTS_MAX_BYTES {
            messages.push(std::mem::take(&mut text));
        }
        text.push_str(&line);
    }
    text.push_str(
        "\n\nManage a bot with `setname`, `setuserpic`, `token`, `revoke` or `deletebot`.",
    );
    messages.push(text);
    messages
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
    let new_token = count_provision("token", state.mas.regenerate_token(&bot.session_id).await)?;
    let msg = format!(
        "Here is a fresh token for {} (the previous one is now invalid):\n\n`{new_token}`\n\n\
         Keep it secure.",
        bot.mxid
    );
    send_sensitive(room, sender, &msg).await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["token", "ok"])
        .inc();
    Ok(())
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
    let new_token = count_provision("revoke", state.mas.regenerate_token(&bot.session_id).await)?;
    let msg = format!(
        "Revoked the old token for {} and issued a new one:\n\n`{new_token}`\n\nKeep it secure.",
        bot.mxid
    );
    send_sensitive(room, sender, &msg).await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["revoke", "ok"])
        .inc();
    Ok(())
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
    count_provision("delete", state.mas.deactivate_user(&bot.user_id).await)?;
    bots.remove(&bot.localpart);
    state.save_bots(client, &bots).await?;
    reply(
        room,
        &format!(
            "Done. {} has been deactivated and its token revoked.",
            bot.mxid
        ),
    )
    .await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["deletebot", "ok"])
        .inc();
    Ok(())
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
    reply(
        room,
        &format!("Done. {} is now known as **{name}**.", bot.mxid),
    )
    .await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["setname", "ok"])
        .inc();
    Ok(())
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
    reply(
        room,
        &format!("Done. Updated the profile photo for {}.", bot.mxid),
    )
    .await?;
    metrics::COMMANDS_TOTAL
        .with_label_values(&["setuserpic", "ok"])
        .inc();
    Ok(())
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

/// Count a MAS operation as ok or error, and pass its result on.
fn count_provision<T>(op: &str, result: Result<T>) -> Result<T> {
    let outcome = if result.is_ok() { "ok" } else { "error" };
    metrics::PROVISION_TOTAL
        .with_label_values(&[op, outcome])
        .inc();
    result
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

/// Upstream text as Markdown code, so clients show it instead of rendering it.
fn code(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("`{}`", line.replace('`', "'"))
}

/// Send a Markdown reply. HTML in `text` is passed on as markup.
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::{AdminCredentials, BotSession, DEFAULT_BOT_TOKEN_SCOPE, StoreConfig};

    use serde_json::{Value, json};
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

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

    fn digestbot() -> Value {
        json!({
            "localpart": "digestbot", "mxid": "@digestbot:example.org", "display_name": "Digest",
            "user_id": "U1", "session_id": "S1", "created_by": ALICE, "created_at_unix": 0
        })
    }

    /// Accept replies in `bot_in_a_room`'s room, without encryption.
    async fn mount_unencrypted_replies(server: &MockServer) {
        mount(
            server,
            "GET",
            "/_matrix/client/v3/rooms/!room:example.org/state/m.room.encryption/",
            404,
            json!({ "errcode": "M_NOT_FOUND", "error": "not encrypted" }),
        )
        .await;
        Mock::given(method("PUT"))
            .and(path_regex("/send/m.room.message/"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$1" })))
            .mount(server)
            .await;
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
        mount(
            &server,
            "GET",
            ACCOUNT_DATA,
            200,
            json!({ "bots": [digestbot()] }),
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

        assert!(problems.contains("I could not set the display name: `set displayname failed"));
        assert!(problems.contains("I could not set the avatar: `avatar URL must be https://"));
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

    #[test]
    fn a_long_bot_list_is_split_into_events_that_fit() {
        let mut bots = ManagedBots::default();
        for i in 0..1000 {
            bots.upsert(ManagedBot {
                localpart: format!("weeklydigest{i}bot"),
                mxid: format!("@weeklydigest{i}bot:matrix.example.org"),
                display_name: format!("Weekly Digest {i}"),
                user_id: String::new(),
                session_id: String::new(),
                created_by: String::new(),
                created_at_unix: 0,
            });
        }

        let messages = mybots_messages(&bots);

        assert_eq!(messages.concat().matches('•').count(), 1000);
        for text in messages {
            let event = json!(RoomMessageEventContent::text_markdown(text)).to_string();
            // Base64 adds a third, and the event needs room for its other fields.
            assert!(event.len() < 45_000, "{} bytes", event.len());
        }
    }

    #[test]
    fn upstream_errors_and_usage_hints_are_shown_as_text() {
        let Command::Usage(token) = Command::parse("token") else {
            panic!("expected a usage hint");
        };
        let Command::Usage(setname) = Command::parse("setname") else {
            panic!("expected a usage hint");
        };
        let page = code("<html>\n\n<b>`502`</b>");
        for text in [token, setname, page] {
            let html = json!(RoomMessageEventContent::text_markdown(text))["formatted_body"]
                .as_str()
                .unwrap()
                .to_owned();
            for tag in ["<bot>", "<new name>", "<html>", "<b>"] {
                assert!(!html.contains(tag), "{html}");
            }
            assert!(html.contains("&lt;"), "{html}");
        }
    }

    #[tokio::test]
    async fn a_failed_command_is_counted() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, room) = bot_in_a_room(&server, &store).await;
        mount(
            &server,
            "GET",
            ACCOUNT_DATA,
            200,
            json!({ "bots": [digestbot()] }),
        )
        .await;

        // MAS answers the deactivation with 404. No other test runs `deletebot`.
        dispatch(&bot.state, &bot.client, &room, ALICE, "deletebot digestbot")
            .await
            .unwrap_err();

        let commands = metrics::COMMANDS_TOTAL.with_label_values(&["deletebot", "error"]);
        let provisions = metrics::PROVISION_TOTAL.with_label_values(&["delete", "error"]);
        assert_eq!((commands.get(), provisions.get()), (1, 1));
    }

    #[tokio::test]
    async fn an_expired_or_mistaken_newbot_answer_creates_nothing() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, room) = bot_in_a_room(&server, &store).await;
        mount_unencrypted_replies(&server).await;
        let key = format!("{}\0{ALICE}", room.room_id());
        let flow = || Flow::AwaitingUsername {
            name: "Foo".to_owned(),
        };

        // A command word is not a username, and the conversation goes on.
        bot.state.set_flow(key.clone(), flow()).await;
        dispatch(&bot.state, &bot.client, &room, ALICE, "help")
            .await
            .unwrap();
        assert!(bot.state.flows.lock().await.contains_key(&key));

        // Long after the last answer, neither text nor a command continues it.
        for text in ["foo", "help"] {
            bot.state
                .flows
                .lock()
                .await
                .insert(key.clone(), (0, flow()));
            dispatch(&bot.state, &bot.client, &room, ALICE, text)
                .await
                .unwrap();
            assert!(!bot.state.flows.lock().await.contains_key(&key));
        }
        assert_eq!(changes(&server).await, Vec::<String>::new());
    }

    /// Run the bot until `done` holds for the requests the server received.
    async fn run_until(bot: &Bot, server: &MockServer, done: fn(&[Request]) -> bool) {
        let wait = async {
            while !done(&server.received_requests().await.unwrap()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = bot.run() => result.unwrap(),
            result = tokio::time::timeout(Duration::from_mins(1), wait) => result.unwrap(),
        }
    }

    fn syncs(requests: &[Request]) -> Vec<String> {
        requests
            .iter()
            .filter(|r| r.url.path() == "/_matrix/client/v3/sync")
            .map(|r| {
                let timeout = r.url.query_pairs().find(|(k, _)| k == "timeout");
                timeout.map_or_else(String::new, |(_, v)| v.into_owned())
            })
            .collect()
    }

    #[tokio::test]
    async fn an_empty_store_does_not_replay_old_commands() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        mount(
            &server,
            "GET",
            "/_matrix/client/versions",
            200,
            json!({ "versions": ["v1.11"] }),
        )
        .await;
        mount(&server, "GET", ACCOUNT_DATA, 200, json!({ "bots": [] })).await;
        mount_unencrypted_replies(&server).await;
        let sync = |id: &str| {
            json!({
                "next_batch": id,
                "rooms": { "join": { "!room:example.org": { "timeline": { "events": [{
                    "type": "m.room.message", "sender": ALICE, "event_id": format!("${id}"),
                    "origin_server_ts": 0, "content": { "msgtype": "m.text", "body": "help" }
                }] } } } }
            })
        };
        Mock::given(path("/_matrix/client/v3/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync("old")))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(path("/_matrix/client/v3/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync("new")))
            .up_to_n_times(1)
            .with_priority(2)
            .mount(&server)
            .await;
        mount(
            &server,
            "GET",
            "/_matrix/client/v3/sync",
            200,
            json!({ "next_batch": "s3" }),
        )
        .await;

        let bot = Bot::build(config(server.uri(), server.uri(), &store))
            .await
            .unwrap();
        run_until(&bot, &server, |requests| syncs(requests).len() > 2).await;

        let requests = server.received_requests().await.unwrap();
        let replies = requests
            .iter()
            .filter(|r| r.url.path().contains("/send/m.room.message/"))
            .count();
        assert_eq!(replies, 1, "only the new message is answered");
        // The readiness probe does not long-poll; the sync loop does.
        assert_eq!(syncs(&requests)[..2], ["0", "30000"]);
    }

    fn joins(requests: &[Request]) -> Vec<String> {
        requests
            .iter()
            .map(|r| r.url.path().to_owned())
            .filter(|p| p.contains("/join"))
            .collect()
    }

    #[tokio::test]
    async fn a_failed_join_is_retried_also_after_a_restart() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let (bot, _room) = bot_in_a_room(&server, &store).await;
        let invite = |inviter: &str| {
            json!({ "invite_state": { "events": [{
                "type": "m.room.member", "state_key": "@botfather:example.org",
                "sender": inviter, "content": { "membership": "invite" }
            }] } })
        };
        Mock::given(path("/_matrix/client/v3/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "next_batch": "s2",
                "rooms": { "invite": {
                    "!dm:example.org": invite(ALICE),
                    "!other:example.org": invite("@mallory:example.org")
                } }
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;

        // Nothing answers the join, so every try fails.
        bot.client.sync_once(SyncSettings::default()).await.unwrap();
        let room = bot
            .client
            .invited_rooms()
            .into_iter()
            .find(|r| r.room_id() == "!dm:example.org")
            .unwrap();
        join_with_retries(room, Duration::from_millis(1)).await;
        let tried = joins(&server.received_requests().await.unwrap());
        assert!(tried.len() >= JOIN_ATTEMPTS as usize, "{tried:?}");

        // The next start tries again, without a new invite from sync.
        server.reset().await;
        mount(
            &server,
            "GET",
            "/_matrix/client/versions",
            200,
            json!({ "versions": ["v1.11"] }),
        )
        .await;
        mount(
            &server,
            "GET",
            "/_matrix/client/v3/sync",
            200,
            json!({ "next_batch": "s3" }),
        )
        .await;
        drop(bot);
        let bot = Bot::build(config(server.uri(), server.uri(), &store))
            .await
            .unwrap();
        run_until(&bot, &server, |requests| !joins(requests).is_empty()).await;
        let joined = joins(&server.received_requests().await.unwrap());
        assert!(
            joined
                .iter()
                .all(|p| p.contains("dm:example.org") || p.contains("dm%3Aexample.org")),
            "{joined:?}"
        );
    }

    /// The key endpoints of a homeserver: keeps what is uploaded and returns it.
    #[derive(Clone, Default)]
    struct KeyServer(Arc<std::sync::Mutex<Value>>);

    impl wiremock::Respond for KeyServer {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            const ME: &str = "@botfather:example.org";
            let body: Value = request.body_json().unwrap();
            let mut keys = self.0.lock().unwrap();
            let endpoint = request.url.path().rsplit("/keys/").next().unwrap();
            let response = match endpoint {
                "upload" => {
                    if body["device_keys"].is_object() {
                        keys["device_keys"][ME]["BOTFATHER1"] = body["device_keys"].clone();
                    }
                    json!({ "one_time_key_counts": { "signed_curve25519": 50 } })
                }
                "device_signing/upload" => {
                    for part in ["master", "self_signing", "user_signing"] {
                        keys[format!("{part}_keys")][ME] = body[format!("{part}_key")].clone();
                    }
                    json!({})
                }
                "signatures/upload" => {
                    let signed = &body[ME]["BOTFATHER1"]["signatures"][ME];
                    for (key, signature) in signed.as_object().unwrap() {
                        keys["device_keys"][ME]["BOTFATHER1"]["signatures"][ME][key] =
                            signature.clone();
                    }
                    json!({ "failures": {} })
                }
                "query" if keys.is_null() => json!({ "device_keys": {} }),
                "query" => keys.clone(),
                other => panic!("unexpected key request {other}"),
            };
            drop(keys);
            ResponseTemplate::new(200).set_body_json(response)
        }
    }

    #[tokio::test]
    async fn the_device_is_cross_signed_but_a_foreign_identity_is_never_replaced() {
        let (server, store) = (MockServer::start().await, tempfile::tempdir().unwrap());
        let key_server = KeyServer::default();
        Mock::given(method("POST"))
            .and(path_regex("^/_matrix/client/v3/keys/"))
            .respond_with(key_server.clone())
            .mount(&server)
            .await;
        let (bot, _room) = bot_in_a_room(&server, &store).await;
        assert!(!own_device_is_signed(&bot.client).await.unwrap());

        cross_sign_device(&bot.client).await.unwrap();
        assert!(own_device_is_signed(&bot.client).await.unwrap());
        let master = key_server.0.lock().unwrap()["master_keys"].clone();
        assert!(master.is_object());

        // A signature the homeserver lost is uploaded again, with the same identity.
        key_server.0.lock().unwrap()["device_keys"]["@botfather:example.org"]["BOTFATHER1"]["signatures"]
            ["@botfather:example.org"]
            .as_object_mut()
            .unwrap()
            .retain(|key, _| key == "ed25519:BOTFATHER1");
        cross_sign_device(&bot.client).await.unwrap();
        assert!(own_device_is_signed(&bot.client).await.unwrap());

        // An empty store does not hold the identity's private keys.
        let other_store = tempfile::tempdir().unwrap();
        let (other, _room) = bot_in_a_room(&server, &other_store).await;
        let error = cross_sign_device(&other.client).await.unwrap_err();
        assert!(error.to_string().contains("already has"), "{error:#}");
        assert_eq!(key_server.0.lock().unwrap()["master_keys"], master);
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
