// `.expect` in metric registration is intentional: registration failure is a
// startup-only programming bug (duplicate name), not a runtime input. Loud
// crash at boot beats silent degradation later.
#![allow(clippy::expect_used)]

//! Prometheus metrics — exposed on a separate cluster-internal listener
//! (port 9090) so the public service never surfaces metrics.
//!
//! Label discipline: every label is low-cardinality (command name, op, outcome
//! class). NEVER label by mxid, room id, or token — per-user fan-out is the
//! audit log's job, not metrics'.

use axum::http::header;
use axum::response::IntoResponse;
use prometheus::{
    Encoder, IntCounterVec, IntGauge, TextEncoder, register_int_counter_vec_with_registry,
    register_int_gauge_with_registry,
};
use std::sync::LazyLock;

/// Commands received, by command name + outcome (`ok|denied|error|usage`).
pub static COMMANDS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec_with_registry!(
        "botfather_commands_total",
        "Total commands processed. Labels: command, outcome.",
        &["command", "outcome"],
        prometheus::default_registry()
    )
    .expect("register botfather_commands_total once")
});

/// MAS provisioning operations, by op (`create|token|revoke|delete`) + outcome.
pub static PROVISION_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec_with_registry!(
        "botfather_provision_total",
        "MAS provisioning operations. Labels: op, outcome.",
        &["op", "outcome"],
        prometheus::default_registry()
    )
    .expect("register botfather_provision_total once")
});

/// 1 when the Matrix sync loop is healthy, 0 when it has exited / is failing.
/// Drives the readiness check on `/health`.
pub static SYNC_UP: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge_with_registry!(
        "botfather_sync_up",
        "1 if the Matrix sync loop is running, 0 otherwise.",
        prometheus::default_registry()
    )
    .expect("register botfather_sync_up once")
});

/// Number of managed bots botfather currently tracks.
pub static MANAGED_BOTS: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge_with_registry!(
        "botfather_managed_bots",
        "Number of bots currently tracked in botfather's account-data store.",
        prometheus::default_registry()
    )
    .expect("register botfather_managed_bots once")
});

/// Force lazy registration at startup so the metrics appear even before the
/// first command (Prometheus scrapers prefer a stable series set).
pub fn init() {
    LazyLock::force(&COMMANDS_TOTAL);
    LazyLock::force(&PROVISION_TOTAL);
    LazyLock::force(&SYNC_UP);
    LazyLock::force(&MANAGED_BOTS);
}

#[allow(clippy::unused_async)] // axum route handlers must be async.
pub async fn metrics_handler() -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let mut buf = Vec::new();
    let families = prometheus::gather();
    if let Err(e) = encoder.encode(&families, &mut buf) {
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            format!("metrics encode error: {e}\n"),
        )
            .into_response();
    }
    ([(header::CONTENT_TYPE, encoder.format_type())], buf).into_response()
}
