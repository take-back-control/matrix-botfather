//! MAS Admin API client — the provisioning core.
//!
//! Needs MAS 1.17 or later for `personal-sessions`. The flow:
//!
//! 1. `admin_token` — `client_credentials` grant → short-lived `urn:mas:admin`
//!    bearer (cached, re-minted on demand).
//! 2. `create_user` — `POST /api/admin/v1/users`.
//! 3. `mint_token` — `POST /api/admin/v1/personal-sessions` → the bot's
//!    long-lived `mpt_…` access token (returned **once**, on creation).
//! 4. `regenerate_token` / `revoke_session` / `deactivate_user` — lifecycle.
//!
//! Responses are JSON:API: `{ "data": { "id": …, "attributes": { … } } }`.
//! The `access_token` lives in `attributes` and is non-null only on
//! create/regenerate.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::{debug, info};

/// Re-mint the admin token this long before its stated expiry, to avoid
/// racing a 401 on a token that expires mid-request.
const TOKEN_REFRESH_SKEW: Duration = Duration::from_secs(30);

/// MAS admin scope granted to botfather's client.
const ADMIN_SCOPE: &str = "urn:mas:admin";

#[derive(Clone)]
pub struct MasAdminClient {
    http: reqwest::Client,
    /// MAS issuer base URL, no trailing slash (e.g.
    /// `https://auth.example.org`).
    issuer: String,
    client_id: String,
    client_secret: String,
    /// Cached admin bearer + the instant it should be considered stale.
    cached: std::sync::Arc<Mutex<Option<CachedToken>>>,
}

struct CachedToken {
    bearer: String,
    refresh_after: Instant,
}

/// A MAS user as returned by create / lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasUser {
    /// MAS user id (ULID) — the handle for sessions/deactivate/lookup.
    pub id: String,
    pub username: String,
}

/// A freshly minted personal session.
#[derive(Clone)]
pub struct MintedToken {
    /// Personal-session id (ULID) — the handle for regenerate/revoke.
    pub session_id: String,
    /// The `mpt_…` access token. Returned only at create/regenerate.
    pub access_token: String,
}

impl std::fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedToken")
            .field("session_id", &self.session_id)
            .field("access_token", &"<redacted>")
            .finish()
    }
}

// --- JSON:API envelopes -----------------------------------------------------

#[derive(Deserialize)]
struct Single<T> {
    data: Resource<T>,
}

#[derive(Deserialize)]
struct Resource<T> {
    id: String,
    attributes: T,
}

#[derive(Deserialize)]
struct UserAttrs {
    username: String,
}

#[derive(Deserialize)]
struct SessionAttrs {
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

impl MasAdminClient {
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("matrix-botfather/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()
            .context("build MAS admin reqwest client")?;
        Ok(Self {
            http,
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            cached: std::sync::Arc::new(Mutex::new(None)),
        })
    }

    /// A valid `urn:mas:admin` bearer, minted via `client_credentials` and
    /// cached until shortly before expiry.
    // The cache lock is intentionally held across the token mint so concurrent
    // callers single-flight a refresh instead of stampeding the MAS token
    // endpoint; the early-drop the lint suggests would defeat that.
    #[allow(clippy::significant_drop_tightening)]
    pub async fn admin_token(&self) -> Result<String> {
        let mut guard = self.cached.lock().await;
        if let Some(c) = guard.as_ref()
            && Instant::now() < c.refresh_after
        {
            return Ok(c.bearer.clone());
        }

        let url = format!("{}/oauth2/token", self.issuer);
        let resp = self
            .http
            .post(&url)
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[("grant_type", "client_credentials"), ("scope", ADMIN_SCOPE)])
            .send()
            .await
            .context("request MAS admin token")?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            // Never echo the request creds (they're request-side only). Summarize
            // the response body so an unexpected upstream/proxy page can't dump
            // arbitrary internal detail into a chat reply.
            bail!("MAS token endpoint returned {status}: {}", summarize(&body));
        }
        let parsed: OAuthTokenResponse =
            serde_json::from_str(&body).context("parse MAS token response")?;

        // Default to a conservative 5-minute cache if MAS omits expires_in.
        let ttl = parsed
            .expires_in
            .map_or(Duration::from_mins(5), Duration::from_secs);
        let refresh_after = Instant::now() + ttl.saturating_sub(TOKEN_REFRESH_SKEW);
        *guard = Some(CachedToken {
            bearer: parsed.access_token.clone(),
            refresh_after,
        });
        debug!(ttl_secs = ttl.as_secs(), "minted fresh MAS admin token");
        Ok(parsed.access_token)
    }

    fn admin_url(&self, path: &str) -> String {
        format!("{}/api/admin/v1/{path}", self.issuer)
    }

    /// `POST /api/admin/v1/users` — create a MAS-local user without a password.
    /// Returns its ULID.
    pub async fn create_user(&self, username: &str) -> Result<MasUser> {
        let token = self.admin_token().await?;
        let resp = self
            .http
            .post(self.admin_url("users"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "username": username }))
            .send()
            .await
            .context("create user request")?;
        let user = self.parse_single::<UserAttrs>(resp, "create user").await?;
        info!(user_id = %user.id, username, "created MAS user");
        Ok(MasUser {
            id: user.id,
            username: user.attributes.username,
        })
    }

    /// `GET /api/admin/v1/users/by-username/{username}` — `None` if absent.
    /// Used for collision checks and for resolving a name to its ULID.
    pub async fn find_user_by_username(&self, username: &str) -> Result<Option<MasUser>> {
        let token = self.admin_token().await?;
        let resp = self
            .http
            .get(self.admin_url(&format!("users/by-username/{username}")))
            .bearer_auth(&token)
            .send()
            .await
            .context("lookup user by username")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let user = self
            .parse_single::<UserAttrs>(resp, "lookup user by username")
            .await?;
        Ok(Some(MasUser {
            id: user.id,
            username: user.attributes.username,
        }))
    }

    /// `POST /api/admin/v1/personal-sessions` — mint the bot's access token.
    /// `expires_in: None` → no expiry (long-lived).
    pub async fn mint_token(
        &self,
        actor_user_id: &str,
        human_name: &str,
        scope: &str,
    ) -> Result<MintedToken> {
        let token = self.admin_token().await?;
        let resp = self
            .http
            .post(self.admin_url("personal-sessions"))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "actor_user_id": actor_user_id,
                "human_name": human_name,
                "scope": scope,
                "expires_in": serde_json::Value::Null,
            }))
            .send()
            .await
            .context("mint personal-session request")?;
        let session = self
            .parse_single::<SessionAttrs>(resp, "mint personal-session")
            .await?;
        let access_token = session
            .attributes
            .access_token
            .context("MAS returned a personal-session without an access_token")?;
        info!(session_id = %session.id, human_name, "minted personal-session token");
        Ok(MintedToken {
            session_id: session.id,
            access_token,
        })
    }

    /// `POST /api/admin/v1/personal-sessions/{id}/regenerate` — rotate: revoke
    /// the old token and return a new one for the same session.
    pub async fn regenerate_token(&self, session_id: &str) -> Result<String> {
        let token = self.admin_token().await?;
        let resp = self
            .http
            .post(self.admin_url(&format!("personal-sessions/{session_id}/regenerate")))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "expires_in": serde_json::Value::Null }))
            .send()
            .await
            .context("regenerate personal-session request")?;
        let session = self
            .parse_single::<SessionAttrs>(resp, "regenerate personal-session")
            .await?;
        let access_token = session
            .attributes
            .access_token
            .context("MAS returned a regenerated session without an access_token")?;
        info!(session_id, "regenerated personal-session token");
        Ok(access_token)
    }

    /// `POST /api/admin/v1/personal-sessions/{id}/revoke` — invalidate the token.
    pub async fn revoke_session(&self, session_id: &str) -> Result<()> {
        let token = self.admin_token().await?;
        let resp = self
            .http
            .post(self.admin_url(&format!("personal-sessions/{session_id}/revoke")))
            .bearer_auth(&token)
            .send()
            .await
            .context("revoke personal-session request")?;
        self.ensure_success(resp, "revoke personal-session").await?;
        info!(session_id, "revoked personal-session");
        Ok(())
    }

    /// `POST /api/admin/v1/users/{id}/deactivate` — deactivate the account.
    pub async fn deactivate_user(&self, user_id: &str) -> Result<()> {
        let token = self.admin_token().await?;
        let resp = self
            .http
            .post(self.admin_url(&format!("users/{user_id}/deactivate")))
            .bearer_auth(&token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .context("deactivate user request")?;
        self.ensure_success(resp, "deactivate user").await?;
        info!(user_id, "deactivated MAS user");
        Ok(())
    }

    async fn parse_single<T: serde::de::DeserializeOwned>(
        &self,
        resp: reqwest::Response,
        ctx: &str,
    ) -> Result<Resource<T>> {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("{ctx} failed: MAS returned {status}: {}", summarize(&body));
        }
        let single: Single<T> =
            serde_json::from_str(&body).with_context(|| format!("{ctx}: parse JSON:API body"))?;
        Ok(single.data)
    }

    async fn ensure_success(&self, resp: reqwest::Response, ctx: &str) -> Result<()> {
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        bail!("{ctx} failed: MAS returned {status}: {}", summarize(&body));
    }
}

/// Pull a human-readable message out of a JSON:API `{ "errors": [...] }` body,
/// falling back to the raw (truncated) text.
fn summarize(body: &str) -> String {
    #[derive(Deserialize)]
    struct Errors {
        errors: Vec<ErrorItem>,
    }
    #[derive(Deserialize)]
    struct ErrorItem {
        title: Option<String>,
        detail: Option<String>,
    }
    if let Ok(e) = serde_json::from_str::<Errors>(body) {
        let msgs: Vec<String> = e
            .errors
            .into_iter()
            .filter_map(|i| i.detail.or(i.title))
            .collect();
        if !msgs.is_empty() {
            return msgs.join("; ");
        }
    }
    truncate(body)
}

/// Cut an upstream error body to at most 300 characters.
pub fn truncate(s: &str) -> String {
    let t = s.trim();
    t.char_indices()
        .nth(300)
        .map_or_else(|| t.to_owned(), |(i, _)| format!("{}…", &t[..i]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::unused_async)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn client(server: &MockServer) -> MasAdminClient {
        MasAdminClient::new(server.uri(), "client-id", "client-secret").unwrap()
    }

    fn token_resp() -> serde_json::Value {
        serde_json::json!({
            "access_token": "admin-bearer-xyz",
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "urn:mas:admin"
        })
    }

    async fn mount_token(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_resp()))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn admin_token_is_cached() {
        let server = MockServer::start().await;
        // expect_at_most_once would fail the second call if not cached.
        Mock::given(method("POST"))
            .and(path("/oauth2/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_resp()))
            .expect(1)
            .mount(&server)
            .await;
        let c = client(&server).await;
        let a = c.admin_token().await.unwrap();
        let b = c.admin_token().await.unwrap();
        assert_eq!(a, "admin-bearer-xyz");
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn create_user_parses_ulid() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/admin/v1/users"))
            .and(header("authorization", "Bearer admin-bearer-xyz"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "data": {
                    "type": "user",
                    "id": "01USER000000000000000000",
                    "attributes": { "username": "weeklydigestbot" }
                },
                "links": { "self": "/api/admin/v1/users/01USER000000000000000000" }
            })))
            .mount(&server)
            .await;
        let c = client(&server).await;
        let user = c.create_user("weeklydigestbot").await.unwrap();
        assert_eq!(user.id, "01USER000000000000000000");
        assert_eq!(user.username, "weeklydigestbot");
    }

    #[tokio::test]
    async fn mint_token_extracts_access_token() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/admin/v1/personal-sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "data": {
                    "type": "personal-session",
                    "id": "01SESSION0000000000000000",
                    "attributes": {
                        "human_name": "Weekly Digest",
                        "scope": "urn:matrix:org.matrix.msc2967.client:api:*",
                        "expires_at": null,
                        "access_token": "mpt_thebottoken"
                    }
                },
                "links": { "self": "x" }
            })))
            .mount(&server)
            .await;
        let c = client(&server).await;
        let minted = c
            .mint_token("01USER000000000000000000", "Weekly Digest", "scope")
            .await
            .unwrap();
        assert_eq!(minted.session_id, "01SESSION0000000000000000");
        assert_eq!(minted.access_token, "mpt_thebottoken");
    }

    #[tokio::test]
    async fn find_user_returns_none_on_404() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        Mock::given(method("GET"))
            .and(path("/api/admin/v1/users/by-username/ghostbot"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "errors": [{ "title": "Not found" }]
            })))
            .mount(&server)
            .await;
        let c = client(&server).await;
        assert_eq!(c.find_user_by_username("ghostbot").await.unwrap(), None);
    }

    #[test]
    fn long_error_body_is_cut_between_characters() {
        let body = format!("<b>{}", "ü".repeat(400));
        assert_eq!(summarize(&body), format!("<b>{}…", "ü".repeat(297)));
    }

    #[tokio::test]
    async fn error_body_is_summarized() {
        let server = MockServer::start().await;
        mount_token(&server).await;
        Mock::given(method("POST"))
            .and(path("/api/admin/v1/users"))
            .respond_with(ResponseTemplate::new(409).set_body_json(serde_json::json!({
                "errors": [{ "title": "Conflict", "detail": "username already taken" }]
            })))
            .mount(&server)
            .await;
        let c = client(&server).await;
        let err = c.create_user("dupbot").await.unwrap_err().to_string();
        assert!(err.contains("username already taken"), "got: {err}");
        assert!(err.contains("409"), "got: {err}");
    }
}
