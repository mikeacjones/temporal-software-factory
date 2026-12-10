//! Host-side opt-in OTLP telemetry initialization for `tsf worker` (`TSF_OTLP_ENDPOINT`
//! and `host.toml` `[observability].otlp_endpoint`, ADR-0007, Spec §1.4, `#53`).

use std::sync::Arc;

use tsf_adapters::telemetry::{OtlpExporter, TSF_OTLP_ENDPOINT_ENV, resolve_otlp_endpoint};
use tsf_policy::config::HostConfig;

/// Initialize the opt-in host-side [`OtlpExporter`] from an explicit `TSF_OTLP_ENDPOINT` value
/// (first priority) or `host.toml` `[observability].otlp_endpoint` (fallback).
///
/// Returns `None` with zero background tasks and zero network sockets when neither is configured.
pub fn init_host_otlp_exporter_with_env(
    env_otlp_endpoint: Option<&str>,
    host_cfg: Option<&HostConfig>,
    build_id: &str,
) -> Option<Arc<OtlpExporter>> {
    let cfg_endpoint = host_cfg.and_then(|hc| hc.observability.otlp_endpoint.as_deref());
    let resolved = resolve_otlp_endpoint(env_otlp_endpoint, cfg_endpoint)?;
    let exporter =
        OtlpExporter::from_resolved_endpoint(Some(resolved), Some(build_id.to_string()))?;
    tracing::info!(
        otlp_traces_url = %exporter.traces_url(),
        "opt-in host-side OTLP trace export enabled"
    );
    Some(exporter)
}

/// Inspect process `TSF_OTLP_ENDPOINT` and `host.toml` `[observability].otlp_endpoint`,
/// starting the host-side [`OtlpExporter`] strictly when opted in.
pub fn init_host_otlp_exporter(
    host_cfg: Option<&HostConfig>,
    build_id: &str,
) -> Option<Arc<OtlpExporter>> {
    let env_val = std::env::var(TSF_OTLP_ENDPOINT_ENV).ok();
    init_host_otlp_exporter_with_env(env_val.as_deref(), host_cfg, build_id)
}
