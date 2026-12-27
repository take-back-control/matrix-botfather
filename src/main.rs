// matrix-sdk's `Client::sync()` produces a deeply-generic Future whose `Send`
// auto-trait recursion overflows the default limit (128). Bump it — this is the
// documented matrix-sdk workaround.
#![recursion_limit = "512"]

//! `matrix-botfather` — a `BotFather` for self-hosted Matrix.
//!
//! An ordinary Matrix bot you chat with; on allowlisted commands it provisions
//! and manages bot accounts via the MAS Admin API.

mod bot;
mod commands;
mod config;
mod mas_admin;
mod metrics;
mod profile;
mod store;
mod telemetry;

use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::config::Config;

/// Below the 10 seconds `docker stop` waits before it kills the process.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(8);

#[tokio::main]
async fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("--check-config") => return check_config(),
        Some(other) => anyhow::bail!("unknown option {other}; the only one is --check-config"),
    }
    init_tracing();
    metrics::init();

    let cfg = Config::from_env().context("load configuration from environment")?;
    info!(
        mxid = %cfg.session.mxid,
        homeserver = %cfg.homeserver_url,
        mas_issuer = %cfg.mas_issuer,
        allowlisted = cfg.allowlist.len(),
        "matrix-botfather starting"
    );

    // Build the bot runtime (restores botfather's session, registers handlers).
    // metrics::SYNC_UP gates /health readiness.
    let bot = bot::Bot::build(cfg.clone())
        .await
        .context("build bot runtime")?;
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .with_context(|| format!("bind health listener on {}", cfg.bind_addr))?;
    info!(addr = %cfg.bind_addr, "health listener up (public)");

    let metrics_listener = TcpListener::bind(cfg.metrics_bind_addr)
        .await
        .with_context(|| format!("bind metrics listener on {}", cfg.metrics_bind_addr))?;
    info!(addr = %cfg.metrics_bind_addr, "metrics listener up (internal)");

    let health_app = Router::new().route("/health", get(health));
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));

    tokio::select! {
        // No graceful shutdown on these two: idle, they would end the select at once.
        r = axum::serve(listener, health_app) => r?,
        r = axum::serve(metrics_listener, metrics_app) => r?,
        r = bot.run() => r?,
        () = async {
            shutdown_signal().await;
            if tokio::time::timeout(SHUTDOWN_DRAIN, bot.finish_command()).await.is_err() {
                warn!("a command was still running at shutdown");
            }
        } => {}
    }

    // The OTLP batch exporter flushes best-effort on drop; opentelemetry 0.32
    // has no global shutdown hook (the provider handle owns shutdown).
    Ok(())
}

/// Reads all settings, prints what they lead to and exits. Contacts nobody.
#[allow(clippy::print_stdout)]
fn check_config() -> Result<()> {
    let cfg = Config::from_env()?;
    for id in &cfg.allowlist {
        anyhow::ensure!(
            id.starts_with('@') && id.contains(':'),
            "BOTFATHER_ALLOWLIST: {id} is not a full Matrix ID such as @alice:example.org"
        );
    }
    matrix_sdk::ruma::UserId::parse(&cfg.session.mxid)
        .with_context(|| format!("BOTFATHER_MXID: {} is not a Matrix ID", cfg.session.mxid))?;
    for (key, url) in [
        ("BOTFATHER_HOMESERVER_URL", &cfg.homeserver_url),
        ("BOTFATHER_MAS_ISSUER", &cfg.mas_issuer),
    ] {
        let parsed = reqwest::Url::parse(url).with_context(|| format!("{key} is not a URL"))?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some(),
            "{key} must be an http(s) URL"
        );
    }
    println!("Settings are valid.");
    println!("Bot:         {}", cfg.session.mxid);
    println!("Homeserver:  {}", cfg.homeserver_url);
    println!("Accounts:    {}", cfg.mas_issuer);
    println!("Store:       {}", cfg.store.root.display());
    if cfg.allowlist.is_empty() {
        println!("Commands:    nobody, BOTFATHER_ALLOWLIST is empty");
    } else {
        println!("Commands:    {}", cfg.allowlist.join(", "));
    }
    Ok(())
}

/// `GET /health` — version + sync-loop readiness.
/// Returns 503 until the Matrix sync loop reports up, so K8s readiness gates
/// traffic on a bot that can actually receive commands.
async fn health() -> impl IntoResponse {
    let sync_up = metrics::SYNC_UP.get() == 1;
    let status = if sync_up { "healthy" } else { "starting" };
    let code = if sync_up {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    let body = serde_json::json!({
        "status": status,
        "version": env!("CARGO_PKG_VERSION"),
        "checks": { "matrix_sync": if sync_up { "ok" } else { "down" } },
    });
    (code, axum::Json(body))
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let otel_layer = telemetry::try_build_otel_layer();
    let json = std::env::var("BOTFATHER_LOG_FORMAT").as_deref() == Ok("json");
    let registry = tracing_subscriber::registry()
        .with(env_filter)
        .with(otel_layer);
    if json {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer().compact()).init();
    }
}

// Signal-handler install is fatal-or-nothing. Allowing expect here keeps prod
// lints strict elsewhere.
#[allow(clippy::expect_used)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM"),
        _ = sigint.recv() => info!("received SIGINT"),
    }
}
