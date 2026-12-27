//! Process-level configuration.
//!
//! Split into a pure constructor ([`Config::new`]) and an env-var wrapper
//! ([`Config::from_env`]). Tests build `Config` directly and never touch
//! process-global env state — Rust 2024 makes `set_var` unsafe (it's racy
//! under the multi-threaded test harness) and we `forbid(unsafe_code)`, so
//! this split keeps both invariants.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::store::DEFAULT_ACCOUNT_DATA_TYPE;

// --- Identity / endpoints ---------------------------------------------------

/// Matrix homeserver base URL, e.g. `https://matrix.example.org`. Used for
/// the bot's own sync client and for the Synapse C-S profile/avatar calls.
const ENV_HOMESERVER_URL: &str = "BOTFATHER_HOMESERVER_URL";
/// Matrix server name — right-hand side of every MXID, e.g. `example.org`.
/// Distinct from the homeserver URL; used to build `@localpart:server_name`.
const ENV_SERVER_NAME: &str = "BOTFATHER_SERVER_NAME";
/// MAS issuer base URL, e.g. `https://auth.example.org`. The
/// admin token endpoint and Admin API live under here.
const ENV_MAS_ISSUER: &str = "BOTFATHER_MAS_ISSUER";

// --- The bot's own identity (bootstrapped once) -----------------------------

/// botfather's own MXID, e.g. `@botfather:example.org`.
const ENV_BOT_MXID: &str = "BOTFATHER_MXID";
/// botfather's own Matrix device id (from the bootstrap compatibility token).
const ENV_BOT_DEVICE_ID: &str = "BOTFATHER_DEVICE_ID";
/// botfather's own long-lived access token (bootstrap secret).
const ENV_BOT_ACCESS_TOKEN: &str = "BOTFATHER_ACCESS_TOKEN";

// --- MAS admin OAuth client (client_credentials) ----------------------------

/// `OAuth2` client id of botfather's dedicated MAS admin client.
const ENV_MAS_ADMIN_CLIENT_ID: &str = "BOTFATHER_MAS_ADMIN_CLIENT_ID";
/// `OAuth2` client secret paired with the id above (from your secret store).
/// Highly privileged: grants `urn:mas:admin`. Never logged.
const ENV_MAS_ADMIN_CLIENT_SECRET: &str = "BOTFATHER_MAS_ADMIN_CLIENT_SECRET";

// --- E2EE store -------------------------------------------------------------

/// Directory holding botfather's own encrypted matrix-sdk store (state +
/// crypto). A PVC mount in production.
const ENV_STORE_DIR: &str = "BOTFATHER_STORE_DIR";
/// Pepper used to derive the store-cipher passphrase via
/// `HKDF-SHA256(salt = bot mxid, ikm = pepper)`. From your secret store.
const ENV_STORE_PEPPER: &str = "BOTFATHER_STORE_PEPPER";

// --- Authorization / behaviour ---------------------------------------------

/// Comma-separated allowlist of full MXIDs permitted to command botfather.
/// e.g. `@alice:example.org`. Empty/unset → no one is authorized.
const ENV_ALLOWLIST: &str = "BOTFATHER_ALLOWLIST";
/// OAuth scope string requested when minting a bot's personal-session token.
/// Defaults to the Matrix C-S API scope; the device scope is appended at mint
/// time with the generated device id.
const ENV_BOT_TOKEN_SCOPE: &str = "BOTFATHER_BOT_TOKEN_SCOPE";
/// Global account-data event type that holds the managed-bot registry.
/// Default [`DEFAULT_ACCOUNT_DATA_TYPE`]. A deployment that already has a
/// registry under another type must keep setting that type, or botfather
/// starts from an empty list.
const ENV_ACCOUNT_DATA_TYPE: &str = "BOTFATHER_ACCOUNT_DATA_TYPE";

// --- Listeners --------------------------------------------------------------

/// Bind address for the public `/health` listener. Default `0.0.0.0:8080`.
const ENV_BIND_ADDR: &str = "BOTFATHER_BIND_ADDR";
/// Bind for the cluster-internal `/metrics` endpoint. Resolution order:
/// 1. `BOTFATHER_METRICS_BIND_ADDR` verbatim if set.
/// 2. Port 9090 on `POD_IP` if `POD_IP` is set (K8s downward API).
/// 3. `127.0.0.1:9090` otherwise (local dev).
const ENV_METRICS_BIND_ADDR: &str = "BOTFATHER_METRICS_BIND_ADDR";
const ENV_POD_IP: &str = "POD_IP";

/// Default Matrix client API scope for minted bot tokens. The per-bot device
/// scope (`…client:device:<id>`) is appended at mint time.
pub const DEFAULT_BOT_TOKEN_SCOPE: &str = "urn:matrix:org.matrix.msc2967.client:api:*";

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

/// Persistent E2EE store config for botfather's single Matrix client.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Root directory (PVC mount in prod). The actual store lives in a
    /// `sha256(mxid)[..32]` subdirectory so the raw MXID never hits the fs.
    pub root: PathBuf,
    /// Pepper for HKDF passphrase derivation.
    pub pepper: String,
}

/// botfather's own Matrix session, restored onto the sync client at startup.
#[derive(Clone)]
pub struct BotSession {
    pub mxid: String,
    pub device_id: String,
    pub access_token: String,
}

impl std::fmt::Debug for BotSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotSession")
            .field("mxid", &self.mxid)
            .field("device_id", &self.device_id)
            .field("access_token", &"<redacted>")
            .finish()
    }
}

/// MAS admin OAuth client credentials (`client_credentials` grant).
#[derive(Clone)]
pub struct AdminCredentials {
    pub client_id: String,
    pub client_secret: String,
}

impl std::fmt::Debug for AdminCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminCredentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub homeserver_url: String,
    pub server_name: String,
    pub mas_issuer: String,
    pub session: BotSession,
    pub admin: AdminCredentials,
    pub store: StoreConfig,
    /// Full MXIDs permitted to issue commands. Authorization is on the exact
    /// MXID, never a display name.
    pub allowlist: Vec<String>,
    /// Scope requested for minted bot tokens (device scope appended at mint).
    pub bot_token_scope: String,
    /// Global account-data event type holding the managed-bot registry.
    pub account_data_type: String,
    pub bind_addr: SocketAddr,
    pub metrics_bind_addr: SocketAddr,
}

impl Config {
    /// Pure constructor — no env access. Trims trailing slashes off URLs
    /// (RFC 8707 resource indicators compare as strings; trailing-slash
    /// mismatches are a real footgun).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        homeserver_url: impl Into<String>,
        server_name: impl Into<String>,
        mas_issuer: impl Into<String>,
        session: BotSession,
        admin: AdminCredentials,
        store: StoreConfig,
        allowlist: Vec<String>,
        bot_token_scope: impl Into<String>,
        bind_addr: SocketAddr,
        metrics_bind_addr: SocketAddr,
    ) -> Self {
        Self {
            homeserver_url: trim_url(homeserver_url.into()),
            server_name: server_name.into(),
            mas_issuer: trim_url(mas_issuer.into()),
            session,
            admin,
            store,
            allowlist,
            bot_token_scope: bot_token_scope.into(),
            account_data_type: DEFAULT_ACCOUNT_DATA_TYPE.to_owned(),
            bind_addr,
            metrics_bind_addr,
        }
    }

    /// Build from process environment. Fails fast and loud if any required
    /// secret/endpoint is missing — botfather is privileged, so a half-config
    /// should never silently start.
    pub fn from_env() -> Result<Self> {
        let homeserver_url = req(ENV_HOMESERVER_URL)?;
        let server_name = req(ENV_SERVER_NAME)?;
        let mas_issuer = req(ENV_MAS_ISSUER)?;

        let session = BotSession {
            mxid: req(ENV_BOT_MXID)?,
            device_id: req(ENV_BOT_DEVICE_ID)?,
            access_token: req(ENV_BOT_ACCESS_TOKEN)?,
        };
        let admin = AdminCredentials {
            client_id: req(ENV_MAS_ADMIN_CLIENT_ID)?,
            client_secret: req(ENV_MAS_ADMIN_CLIENT_SECRET)?,
        };
        let store = StoreConfig {
            root: PathBuf::from(req(ENV_STORE_DIR)?),
            pepper: req(ENV_STORE_PEPPER)?,
        };

        let allowlist = std::env::var(ENV_ALLOWLIST)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();

        let bot_token_scope = std::env::var(ENV_BOT_TOKEN_SCOPE)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BOT_TOKEN_SCOPE.to_owned());

        let bind_addr: SocketAddr = std::env::var(ENV_BIND_ADDR)
            .unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned())
            .parse()
            .context("parse BOTFATHER_BIND_ADDR")?;

        let metrics_bind_addr = resolve_metrics_bind_addr()?;

        let mut cfg = Self::new(
            homeserver_url,
            server_name,
            mas_issuer,
            session,
            admin,
            store,
            allowlist,
            bot_token_scope,
            bind_addr,
            metrics_bind_addr,
        );
        if let Some(t) = std::env::var(ENV_ACCOUNT_DATA_TYPE)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            validate_account_data_type(&t)?;
            cfg.account_data_type = t;
        }
        Ok(cfg)
    }

    /// Is this MXID permitted to command botfather?
    pub fn is_allowed(&self, mxid: &str) -> bool {
        self.allowlist.iter().any(|a| a == mxid)
    }
}

fn req(key: &str) -> Result<String> {
    let v = std::env::var(key).with_context(|| format!("missing required env var {key}"))?;
    if v.trim().is_empty() {
        anyhow::bail!("env var {key} is set but empty");
    }
    Ok(v)
}

/// An account-data event type is a namespaced identifier: printable ASCII,
/// no whitespace, and (by convention) at least one `.`.
fn validate_account_data_type(t: &str) -> Result<()> {
    let ok = t.len() <= 255 && t.contains('.') && t.bytes().all(|b| b.is_ascii_graphic());
    if ok {
        Ok(())
    } else {
        anyhow::bail!(
            "{ENV_ACCOUNT_DATA_TYPE} must be a namespaced identifier such as org.example.botfather.managed_bots"
        )
    }
}

fn trim_url(mut s: String) -> String {
    while s.ends_with('/') {
        s.pop();
    }
    s
}

fn resolve_metrics_bind_addr() -> Result<SocketAddr> {
    if let Ok(explicit) = std::env::var(ENV_METRICS_BIND_ADDR) {
        return explicit
            .parse()
            .context("parse BOTFATHER_METRICS_BIND_ADDR");
    }
    if let Ok(pod_ip) = std::env::var(ENV_POD_IP) {
        let ip: IpAddr = pod_ip.parse().context("parse POD_IP")?;
        return Ok(SocketAddr::new(ip, 9090));
    }
    "127.0.0.1:9090"
        .parse()
        .context("parse fallback metrics bind")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config::new(
            "https://matrix.example.org/",
            "example.org",
            "https://auth.example.org/",
            BotSession {
                mxid: "@botfather:example.org".into(),
                device_id: "BOTFATHERDEV".into(),
                access_token: "mct_secret".into(),
            },
            AdminCredentials {
                client_id: "0000BOTFATHER".into(),
                client_secret: "admin_secret".into(),
            },
            StoreConfig {
                root: PathBuf::from("/tmp/bf"),
                pepper: "p".repeat(64),
            },
            vec!["@alice:example.org".into()],
            DEFAULT_BOT_TOKEN_SCOPE,
            "0.0.0.0:8080".parse().unwrap(),
            "127.0.0.1:9090".parse().unwrap(),
        )
    }

    #[test]
    fn trims_trailing_slashes() {
        let c = sample();
        assert_eq!(c.homeserver_url, "https://matrix.example.org");
        assert_eq!(c.mas_issuer, "https://auth.example.org");
    }

    #[test]
    fn allowlist_matches_exact_mxid_only() {
        let c = sample();
        assert!(c.is_allowed("@alice:example.org"));
        assert!(!c.is_allowed("@mallory:example.org"));
        // Never authorize on a substring / prefix.
        assert!(!c.is_allowed("@alice:example.org.evil.com"));
        assert!(!c.is_allowed("alice:example.org"));
    }

    #[test]
    fn account_data_type_defaults_and_validates() {
        assert_eq!(sample().account_data_type, DEFAULT_ACCOUNT_DATA_TYPE);
        assert!(validate_account_data_type("org.example.botfather.managed_bots").is_ok());
        assert!(validate_account_data_type("nodots").is_err());
        assert!(validate_account_data_type("has space.x").is_err());
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let c = sample();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("mct_secret"), "bot token leaked: {dbg}");
        assert!(!dbg.contains("admin_secret"), "admin secret leaked: {dbg}");
        assert!(dbg.contains("<redacted>"));
    }

    /// Every setting the code reads is in the README's table.
    #[test]
    fn every_setting_is_documented() {
        let readme = include_str!("../README.md");
        for source in [
            include_str!("config.rs"),
            include_str!("main.rs"),
            include_str!("telemetry.rs"),
        ] {
            for name in source
                .split('"')
                .filter(|text| text.starts_with("BOTFATHER_") || text.starts_with("OTEL_"))
                .filter(|text| {
                    text.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                })
                .filter(|text| !text.ends_with('_'))
            {
                assert!(readme.contains(&format!("| `{name}` |")), "{name}");
            }
        }
    }
}
