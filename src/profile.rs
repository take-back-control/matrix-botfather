//! Synapse client-server profile calls made **as the freshly created bot**:
//! MAS owns identity, the homeserver owns the profile.
//!
//! These use the new bot's own minted token, so they're plain reqwest calls
//! rather than going through botfather's own matrix-sdk client (which is logged
//! in as botfather). No matrix-sdk dependency → unit-testable with wiremock.

use std::fmt::Write as _;
use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::mas_admin::truncate;

#[derive(Clone)]
pub struct ProfileClient {
    http: reqwest::Client,
    /// Homeserver base URL, no trailing slash (e.g. `https://matrix.example.org`).
    homeserver_url: String,
}

#[derive(Deserialize)]
struct UploadResponse {
    content_uri: String,
}

impl ProfileClient {
    pub fn new(homeserver_url: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("matrix-botfather/", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_mins(1))
            // SSRF hardening: never follow redirects, so a user-supplied avatar
            // URL can't 302 to an internal host after our pre-flight IP check.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build profile reqwest client")?;
        Ok(Self {
            http,
            homeserver_url: homeserver_url.into(),
        })
    }

    /// `PUT /_matrix/client/v3/profile/{user_id}/displayname` as the bot.
    pub async fn set_display_name(
        &self,
        bot_token: &str,
        user_id: &str,
        display_name: &str,
    ) -> Result<()> {
        let url = format!(
            "{}/_matrix/client/v3/profile/{}/displayname",
            self.homeserver_url,
            urlencode(user_id)
        );
        let resp = self
            .http
            .put(&url)
            .bearer_auth(bot_token)
            .json(&serde_json::json!({ "displayname": display_name }))
            .send()
            .await
            .context("set displayname request")?;
        ensure_ok(resp, "set displayname").await
    }

    /// Upload avatar bytes (`POST /_matrix/media/v3/upload`) then set the bot's
    /// `avatar_url` to the returned `mxc://`.
    pub async fn upload_and_set_avatar(
        &self,
        bot_token: &str,
        user_id: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<()> {
        let upload_url = format!("{}/_matrix/media/v3/upload", self.homeserver_url);
        let resp = self
            .http
            .post(&upload_url)
            .bearer_auth(bot_token)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(bytes)
            .send()
            .await
            .context("upload avatar media")?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("avatar upload failed: {status}: {}", truncate(&body));
        }
        let mxc = serde_json::from_str::<UploadResponse>(&body)
            .context("parse media upload response")?
            .content_uri;

        let avatar_url = format!(
            "{}/_matrix/client/v3/profile/{}/avatar_url",
            self.homeserver_url,
            urlencode(user_id)
        );
        let resp = self
            .http
            .put(&avatar_url)
            .bearer_auth(bot_token)
            .json(&serde_json::json!({ "avatar_url": mxc }))
            .send()
            .await
            .context("set avatar_url request")?;
        ensure_ok(resp, "set avatar_url").await
    }

    /// Fetch image bytes + content-type from an `https://` URL for `--avatar`.
    /// Caps the download at `max_bytes` to avoid a hostile-URL memory blow-up.
    pub async fn fetch_image(&self, url: &str, max_bytes: usize) -> Result<(Vec<u8>, String)> {
        if !url.starts_with("https://") {
            bail!("avatar URL must be https://");
        }
        // SSRF pre-flight: resolve the host and reject if ANY resolved address
        // is private/loopback/link-local. Redirects are disabled (see `new`),
        // so the host we vet here is the only one contacted.
        let parsed = reqwest::Url::parse(url).context("parse avatar URL")?;
        let host = parsed.host_str().context("avatar URL has no host")?;
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addrs = tokio::net::lookup_host((host, port))
            .await
            .context("resolve avatar host")?;
        let mut saw_one = false;
        for addr in addrs {
            saw_one = true;
            if ip_is_disallowed(addr.ip()) {
                bail!("avatar URL resolves to a disallowed (internal) address");
            }
        }
        if !saw_one {
            bail!("avatar host did not resolve");
        }

        let resp = self
            .http
            .get(url)
            .send()
            .await
            .context("fetch avatar image")?;
        // Authoritative post-connect check: reject if we actually connected to
        // an internal address (guards the DNS-rebinding TOCTOU window).
        if let Some(peer) = resp.remote_addr()
            && ip_is_disallowed(peer.ip())
        {
            bail!("avatar URL connected to a disallowed (internal) address");
        }
        let status = resp.status();
        if !status.is_success() {
            bail!("avatar URL returned {status}");
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map_or_else(
                || "application/octet-stream".to_owned(),
                |s| s.split(';').next().unwrap_or(s).trim().to_owned(),
            );
        if !content_type.starts_with("image/") {
            bail!("avatar URL is not an image (content-type: {content_type})");
        }
        Ok((read_capped(resp, max_bytes).await?, content_type))
    }
}

async fn read_capped(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("read avatar bytes")? {
        if bytes.len() + chunk.len() > max_bytes {
            bail!("avatar image exceeds cap of {max_bytes} bytes");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn ensure_ok(resp: reqwest::Response, ctx: &str) -> Result<()> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = resp.text().await.unwrap_or_default();
    bail!("{ctx} failed: {status}: {}", truncate(&body));
}

/// True if an IP is in a range botfather must never fetch from: loopback,
/// link-local, private/unique-local, or unspecified. botfather sits next to the
/// MAS Admin API and Synapse, so an SSRF to an internal address is high-value.
const fn ip_is_disallowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_disallowed(v4),
        IpAddr::V6(v6) => {
            // IPv4-mapped (::ffff:a.b.c.d) — judge the embedded v4.
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return v4_disallowed(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                // Unique-local fc00::/7.
                || (v6.segments()[0] & 0xFE00) == 0xFC00
                // Link-local fe80::/10.
                || (v6.segments()[0] & 0xFFC0) == 0xFE80
        }
    }
}

const fn v4_disallowed(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_documentation()
        // CGNAT 100.64.0.0/10 (often used for cluster / overlay networks).
        || (o[0] == 100 && (o[1] & 0xC0) == 0x40)
}

/// Minimal path-segment encoding for an MXID (`@`, `:` must be escaped).
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn urlencodes_mxid() {
        assert_eq!(
            urlencode("@digestbot:example.org"),
            "%40digestbot%3Aexample.org"
        );
    }

    #[tokio::test]
    async fn set_display_name_puts_to_profile() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(
                "/_matrix/client/v3/profile/%40digestbot%3Aexample.org/displayname",
            ))
            .and(header("authorization", "Bearer mpt_bot"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let c = ProfileClient::new(server.uri()).unwrap();
        c.set_display_name("mpt_bot", "@digestbot:example.org", "Weekly Digest")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn upload_and_set_avatar_puts_the_uploaded_mxc() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/_matrix/media/v3/upload"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content_uri": "mxc://example.org/abc123"
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path(
                "/_matrix/client/v3/profile/%40digestbot%3Aexample.org/avatar_url",
            ))
            .and(body_json(
                serde_json::json!({ "avatar_url": "mxc://example.org/abc123" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        let c = ProfileClient::new(server.uri()).unwrap();
        c.upload_and_set_avatar(
            "mpt_bot",
            "@digestbot:example.org",
            vec![1, 2, 3],
            "image/png",
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fetch_image_rejects_non_https() {
        let c = ProfileClient::new("https://matrix.example.org").unwrap();
        assert!(c.fetch_image("http://x/y.png", 1024).await.is_err());
    }

    #[tokio::test]
    async fn avatar_read_stops_at_the_cap() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let request = tokio::spawn(reqwest::get(url));
        let (mut conn, _) = listener.accept().await.unwrap();
        // The body never ends: only a reader that stops early returns.
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n")
            .await
            .unwrap();
        conn.write_all(&[0; 2048]).await.unwrap();
        let resp = request.await.unwrap().unwrap();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), read_capped(resp, 1024));
        let err = read.await.unwrap().unwrap_err().to_string();
        assert!(err.contains("exceeds cap"), "got: {err}");
    }

    #[test]
    fn ip_guard_blocks_internal_ranges() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
        ] {
            assert!(
                ip_is_disallowed(ip.parse::<Ipv4Addr>().unwrap().into()),
                "{ip} should be blocked"
            );
        }
        // Public addresses pass.
        for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34"] {
            assert!(
                !ip_is_disallowed(ip.parse::<Ipv4Addr>().unwrap().into()),
                "{ip} ok"
            );
        }
        // IPv6 loopback, ULA, link-local, and v4-mapped-internal blocked.
        assert!(ip_is_disallowed(Ipv6Addr::LOCALHOST.into()));
        assert!(ip_is_disallowed(
            "fc00::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(ip_is_disallowed(
            "fe80::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(ip_is_disallowed(
            "::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(!ip_is_disallowed(
            "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().into()
        ));
    }
}
