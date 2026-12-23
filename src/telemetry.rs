//! OpenTelemetry trace export over OTLP/gRPC. The spans come from the libraries,
//! mainly matrix-sdk; this crate creates none.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::{Resource, trace::SdkTracerProvider};
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::Layer;

/// Build an OTLP tracing layer iff `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
/// Errors are printed to stderr and swallowed — instrumentation must never
/// block startup.
pub fn try_build_otel_layer<S>() -> Option<impl Layer<S>>
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok()?;

    let resource = Resource::builder()
        .with_service_name("matrix-botfather")
        .with_attribute(opentelemetry::KeyValue::new(
            "service.version",
            env!("CARGO_PKG_VERSION"),
        ))
        .build();

    let exporter = match opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()
    {
        Ok(e) => e,
        Err(err) => {
            eprintln!("matrix-botfather: OTLP exporter init failed: {err}; disabling OTel tracing");
            return None;
        }
    };

    let provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build();
    opentelemetry::global::set_tracer_provider(provider.clone());

    let tracer = provider.tracer("matrix-botfather");
    Some(OpenTelemetryLayer::new(tracer))
}
