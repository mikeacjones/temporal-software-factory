//! Opt-in host-side OpenTelemetry OTLP/HTTP JSON span exporter (`TSF_OTLP_ENDPOINT` /
//! `host.toml` `[observability].otlp_endpoint`), W3C `traceparent` parser/formatter
//! (`"_tracer-data"`), and `gen_ai.*` Run span builder (ADR-0007, Spec §1.1, §1.3, §1.4, `#53`).
//!
//! Invariants:
//! - **100% host-side**: Zero OTLP ports, sockets, or `OTEL_*` / `TSF_OTLP_ENDPOINT` environment
//!   variables are ever exposed inside disposable Docker or Tart Runners.
//! - **Zero overhead when disabled**: When `TSF_OTLP_ENDPOINT` is unset/empty and
//!   `[observability].otlp_endpoint` is `None`, zero background tasks, channels, or HTTP clients
//!   are started (`OtlpExporter::active_background_tasks() == 0`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::rand::fill as random_fill;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tsf_policy::fault::FaultCode;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

/// Host environment variable enabling OTLP trace export on `tsf worker` (takes precedence over `host.toml`).
pub const TSF_OTLP_ENDPOINT_ENV: &str = "TSF_OTLP_ENDPOINT";

/// Canonical cross-SDK Temporal payload header key carrying W3C `traceparent` JSON.
pub const TRACE_HEADER_KEY: &str = "_tracer-data";

/// Default bounded channel capacity for non-blocking host span queueing.
pub const DEFAULT_OTLP_QUEUE_CAPACITY: usize = 1024;

/// Default batch size per `/v1/traces` HTTP POST.
pub const DEFAULT_OTLP_BATCH_SIZE: usize = 32;

/// Default periodic flush interval for buffered spans.
pub const DEFAULT_OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

static ACTIVE_OTLP_BACKGROUND_TASKS: AtomicUsize = AtomicUsize::new(0);

struct ActiveTaskCounterGuard;

impl ActiveTaskCounterGuard {
    fn acquire() -> Self {
        ACTIVE_OTLP_BACKGROUND_TASKS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for ActiveTaskCounterGuard {
    fn drop(&mut self) {
        ACTIVE_OTLP_BACKGROUND_TASKS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Resolve the active OTLP collector endpoint from `TSF_OTLP_ENDPOINT` (first priority)
/// or `host.toml` `[observability].otlp_endpoint` (fallback), returning `None` when unset/blank.
pub fn resolve_otlp_endpoint(
    env_value: Option<&str>,
    host_config_value: Option<&str>,
) -> Option<String> {
    if let Some(env_ep) = env_value.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(env_ep.to_string());
    }
    host_config_value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Normalize an OTLP base URL (`http://127.0.0.1:6006`, `http://127.0.0.1:4318/`) into its
/// OTLP/HTTP traces ingestion endpoint (`.../v1/traces`).
pub fn normalize_otlp_traces_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

/// Parsed W3C Trace Context (`traceparent` `00-<32hex>-<16hex>-<2hex>` + optional `tracestate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct W3cTraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub trace_flags: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracestate: Option<String>,
}

impl W3cTraceContext {
    /// Parse and validate a W3C `traceparent` header value.
    pub fn parse_traceparent(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() < 4 {
            return None;
        }
        let version_str = parts[0];
        if version_str.len() != 2 {
            return None;
        }
        let version = decode_hex_byte(version_str.as_bytes()[0], version_str.as_bytes()[1])?;
        if version == 0xff {
            return None;
        }
        if version == 0x00 && parts.len() != 4 {
            return None;
        }

        let trace_id_vec = decode_hex_exact(parts[1], 16)?;
        let mut trace_id = [0u8; 16];
        trace_id.copy_from_slice(&trace_id_vec);
        if trace_id == [0u8; 16] {
            return None;
        }

        let span_id_vec = decode_hex_exact(parts[2], 8)?;
        let mut span_id = [0u8; 8];
        span_id.copy_from_slice(&span_id_vec);
        if span_id == [0u8; 8] {
            return None;
        }

        let flags_str = parts[3];
        if flags_str.len() != 2 {
            return None;
        }
        let trace_flags = decode_hex_byte(flags_str.as_bytes()[0], flags_str.as_bytes()[1])?;

        Some(Self {
            trace_id,
            span_id,
            trace_flags,
            tracestate: None,
        })
    }

    /// Construct from integer IDs (e.g., deterministic replay-safe `WorkflowRandomStream`),
    /// returning `None` if either `trace_id == 0` or `span_id == 0`.
    pub fn from_parts(trace_id: u128, span_id: u64, trace_flags: u8) -> Option<Self> {
        if trace_id == 0 || span_id == 0 {
            return None;
        }
        Some(Self {
            trace_id: trace_id.to_be_bytes(),
            span_id: span_id.to_be_bytes(),
            trace_flags,
            tracestate: None,
        })
    }

    /// Mint a fresh sampled root W3C Trace Context using host CSPRNG (`aws-lc-rs`).
    pub fn new_root_csprng() -> Self {
        Self {
            trace_id: csprng_nonzero_16(),
            span_id: csprng_nonzero_8(),
            trace_flags: 0x01,
            tracestate: None,
        }
    }

    /// Mint a child W3C Trace Context sharing `self.trace_id` with a fresh CSPRNG `span_id`.
    pub fn new_child_csprng(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: csprng_nonzero_8(),
            trace_flags: self.trace_flags,
            tracestate: self.tracestate.clone(),
        }
    }

    /// Format as canonical W3C `traceparent` (`00-<trace_id>-<span_id>-<flags>`).
    pub fn format_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id_hex(),
            self.span_id_hex(),
            self.trace_flags
        )
    }

    pub fn trace_id_hex(&self) -> String {
        hex_encode(&self.trace_id)
    }

    pub fn span_id_hex(&self) -> String {
        hex_encode(&self.span_id)
    }
}

/// OpenTelemetry `SpanKind` numeric wire codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtlpSpanKind {
    Internal = 1,
    Server = 2,
    Client = 3,
}

/// OpenTelemetry `Status` wire representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtlpSpanStatus {
    Unset,
    Ok,
    Error { message: String },
}

/// Typed OpenTelemetry `AnyValue` attribute variants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum OtlpAttributeValue {
    String(String),
    Int(i64),
    Double(f64),
    Bool(bool),
}

impl OtlpAttributeValue {
    fn to_otlp_json(&self) -> Value {
        match self {
            Self::String(s) => json!({ "stringValue": s }),
            // ProtoJSON mandates encoding int64 fields as decimal strings.
            Self::Int(v) => json!({ "intValue": v.to_string() }),
            Self::Double(v) => json!({ "doubleValue": v }),
            Self::Bool(b) => json!({ "boolValue": b }),
        }
    }
}

/// Host-constructed OpenTelemetry span ready for OTLP/HTTP JSON export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OtlpSpan {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub name: String,
    pub kind: OtlpSpanKind,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: u64,
    pub attributes: BTreeMap<String, OtlpAttributeValue>,
    pub status: OtlpSpanStatus,
}

impl OtlpSpan {
    fn to_otlp_json(&self) -> Value {
        let attrs: Vec<Value> = self
            .attributes
            .iter()
            .map(|(k, v)| {
                json!({
                    "key": k,
                    "value": v.to_otlp_json(),
                })
            })
            .collect();

        let status = match &self.status {
            OtlpSpanStatus::Unset => json!({ "code": 0 }),
            OtlpSpanStatus::Ok => json!({ "code": 1 }),
            OtlpSpanStatus::Error { message } => json!({ "code": 2, "message": message }),
        };

        let mut obj = json!({
            "traceId": hex_encode(&self.trace_id),
            "spanId": hex_encode(&self.span_id),
            "name": self.name,
            "kind": self.kind as i32,
            "startTimeUnixNano": self.start_time_unix_nano.to_string(),
            "endTimeUnixNano": self.end_time_unix_nano.max(self.start_time_unix_nano).to_string(),
            "attributes": attrs,
            "status": status,
        });
        if let Some(parent_id) = &self.parent_span_id {
            obj["parentSpanId"] = Value::String(hex_encode(parent_id));
        }
        obj
    }
}

/// Inputs for building a W3C-correlated `gen_ai.*` Run span from a completed host `ExecuteAgentRun`.
#[derive(Debug, Clone)]
pub struct GenAiRunSpanInput {
    pub parent_context: Option<W3cTraceContext>,
    pub run_id: RunId,
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub role: AgentTaskRole,
    pub harness: Option<HarnessKind>,
    pub model: Option<String>,
    pub usage: UsageStats,
    pub tool_calls_count: u64,
    pub num_turns: u32,
    pub discoveries_recorded: u32,
    pub succeeded: bool,
    pub fault_code: Option<FaultCode>,
    pub error_detail: Option<String>,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
}

/// Build an OpenTelemetry `gen_ai.*` Run span correlated to `parent_context` (`"_tracer-data"`).
pub fn build_gen_ai_run_span(input: &GenAiRunSpanInput) -> OtlpSpan {
    let (span_ctx, parent_span_id) = match &input.parent_context {
        Some(parent) => (parent.new_child_csprng(), Some(parent.span_id)),
        None => (W3cTraceContext::new_root_csprng(), None),
    };

    let mut attrs = BTreeMap::new();
    attrs.insert(
        "openinference.span.kind".into(),
        OtlpAttributeValue::String("AGENT".into()),
    );
    attrs.insert(
        "gen_ai.operation.name".into(),
        OtlpAttributeValue::String("execute_agent_run".into()),
    );
    attrs.insert(
        "gen_ai.agent.name".into(),
        OtlpAttributeValue::String(input.role.as_str().into()),
    );

    if let Some(harness) = input.harness {
        let provider = match harness {
            HarnessKind::Agy => "google",
            HarnessKind::Claude => "anthropic",
            HarnessKind::Codex => "openai",
        };
        attrs.insert(
            "gen_ai.system".into(),
            OtlpAttributeValue::String(provider.into()),
        );
        attrs.insert(
            "gen_ai.provider.name".into(),
            OtlpAttributeValue::String(provider.into()),
        );
        attrs.insert(
            "tsf.harness".into(),
            OtlpAttributeValue::String(harness.as_str().into()),
        );
    }

    if let Some(model) = input.model.as_deref().filter(|m| !m.trim().is_empty()) {
        attrs.insert(
            "gen_ai.request.model".into(),
            OtlpAttributeValue::String(model.to_string()),
        );
        attrs.insert(
            "gen_ai.response.model".into(),
            OtlpAttributeValue::String(model.to_string()),
        );
    }

    attrs.insert(
        "gen_ai.usage.input_tokens".into(),
        OtlpAttributeValue::Int(input.usage.input_tokens as i64),
    );
    attrs.insert(
        "gen_ai.usage.output_tokens".into(),
        OtlpAttributeValue::Int(input.usage.output_tokens as i64),
    );
    attrs.insert(
        "gen_ai.usage.total_tokens".into(),
        OtlpAttributeValue::Int(input.usage.total_tokens as i64),
    );
    attrs.insert(
        "gen_ai.usage.cache_read_input_tokens".into(),
        OtlpAttributeValue::Int(input.usage.cache_read_tokens as i64),
    );
    attrs.insert(
        "gen_ai.usage.cache_creation_input_tokens".into(),
        OtlpAttributeValue::Int(input.usage.cache_creation_tokens as i64),
    );
    attrs.insert(
        "gen_ai.usage.reasoning_tokens".into(),
        OtlpAttributeValue::Int(input.usage.thinking_tokens as i64),
    );
    attrs.insert(
        "gen_ai.tool.call_count".into(),
        OtlpAttributeValue::Int(input.tool_calls_count as i64),
    );
    attrs.insert(
        "gen_ai.turn.count".into(),
        OtlpAttributeValue::Int(i64::from(input.num_turns)),
    );

    let run_ulid = input.run_id.to_string();
    attrs.insert(
        "run_ulid".into(),
        OtlpAttributeValue::String(run_ulid.clone()),
    );
    attrs.insert("tsf.run_ulid".into(), OtlpAttributeValue::String(run_ulid));
    attrs.insert(
        "project_id".into(),
        OtlpAttributeValue::String(input.project_id.clone()),
    );
    attrs.insert(
        "tsf.owner".into(),
        OtlpAttributeValue::String(input.owner.clone()),
    );
    attrs.insert(
        "tsf.repo".into(),
        OtlpAttributeValue::String(input.repo.clone()),
    );
    attrs.insert(
        "tsf.task_role".into(),
        OtlpAttributeValue::String(input.role.as_str().into()),
    );
    attrs.insert(
        "tsf.discoveries_recorded".into(),
        OtlpAttributeValue::Int(i64::from(input.discoveries_recorded)),
    );
    attrs.insert(
        "tsf.succeeded".into(),
        OtlpAttributeValue::Bool(input.succeeded),
    );

    if let Some(workitem_id) = input
        .workitem_id
        .as_deref()
        .filter(|w| !w.trim().is_empty())
    {
        attrs.insert(
            "workitem_id".into(),
            OtlpAttributeValue::String(workitem_id.to_string()),
        );
        attrs.insert(
            "tsf.workitem_id".into(),
            OtlpAttributeValue::String(workitem_id.to_string()),
        );
        attrs.insert(
            "gen_ai.conversation.id".into(),
            OtlpAttributeValue::String(workitem_id.to_string()),
        );
    }

    if let Some(fault) = input.fault_code {
        let code_str = fault.as_str().to_string();
        attrs.insert(
            "fault_code".into(),
            OtlpAttributeValue::String(code_str.clone()),
        );
        attrs.insert("tsf.fault_code".into(), OtlpAttributeValue::String(code_str));
    }

    let start_ns = ms_to_unix_nanos(input.started_at_ms);
    let end_ns = ms_to_unix_nanos(input.finished_at_ms).max(start_ns);
    let status = if input.succeeded {
        OtlpSpanStatus::Ok
    } else {
        let msg = input
            .error_detail
            .clone()
            .or_else(|| input.fault_code.map(|f| f.as_str().to_string()))
            .unwrap_or_else(|| "agent run failed".into());
        OtlpSpanStatus::Error { message: msg }
    };

    let span_name = match &input.model {
        Some(m) if !m.trim().is_empty() => format!("gen_ai.run {} ({m})", input.role.as_str()),
        _ => format!("gen_ai.run {}", input.role.as_str()),
    };

    OtlpSpan {
        trace_id: span_ctx.trace_id,
        span_id: span_ctx.span_id,
        parent_span_id,
        name: span_name,
        kind: OtlpSpanKind::Client,
        start_time_unix_nano: start_ns,
        end_time_unix_nano: end_ns,
        attributes: attrs,
        status,
    }
}

/// Configuration for [`OtlpExporter`].
#[derive(Debug, Clone)]
pub struct OtlpExporterConfig {
    pub endpoint: String,
    pub service_name: String,
    pub service_version: Option<String>,
    pub batch_size: usize,
    pub flush_interval: Duration,
}

impl OtlpExporterConfig {
    pub fn for_endpoint(endpoint: impl Into<String>, service_version: Option<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            service_name: "tsf".into(),
            service_version,
            batch_size: DEFAULT_OTLP_BATCH_SIZE,
            flush_interval: DEFAULT_OTLP_FLUSH_INTERVAL,
        }
    }
}

enum ExporterCommand {
    Span(Box<OtlpSpan>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

/// Asynchronous host-only OTLP/HTTP JSON span exporter (`POST <endpoint>/v1/traces`).
pub struct OtlpExporter {
    traces_url: String,
    tx: mpsc::Sender<ExporterCommand>,
}

impl OtlpExporter {
    /// Count of currently running `OtlpExporter` background tasks in this process (`0` when unset).
    pub fn active_background_tasks() -> usize {
        ACTIVE_OTLP_BACKGROUND_TASKS.load(Ordering::SeqCst)
    }

    /// Construct an [`OtlpExporter`] only when `endpoint` is `Some` and non-empty.
    /// When `None`, returns `None` immediately with zero background tasks and zero network sockets.
    pub fn from_resolved_endpoint(
        endpoint: Option<String>,
        service_version: Option<String>,
    ) -> Option<Arc<Self>> {
        let ep = endpoint?;
        let trimmed = ep.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(Self::start(OtlpExporterConfig::for_endpoint(
            trimmed.to_string(),
            service_version,
        )))
    }

    /// Inspect `TSF_OTLP_ENDPOINT` (first priority) and `host_otlp_endpoint` (`host.toml` fallback),
    /// starting an [`OtlpExporter`] strictly when opted in.
    pub fn from_host_env_and_config(
        host_otlp_endpoint: Option<&str>,
        service_version: Option<String>,
    ) -> Option<Arc<Self>> {
        let env_val = std::env::var(TSF_OTLP_ENDPOINT_ENV).ok();
        let resolved = resolve_otlp_endpoint(env_val.as_deref(), host_otlp_endpoint);
        Self::from_resolved_endpoint(resolved, service_version)
    }

    /// Start a bounded host-side background OTLP batch exporter task.
    pub fn start(cfg: OtlpExporterConfig) -> Arc<Self> {
        let traces_url = normalize_otlp_traces_url(&cfg.endpoint);
        let batch_size = cfg.batch_size.max(1);
        let flush_interval = cfg.flush_interval.max(Duration::from_millis(10));
        let service_name = cfg.service_name;
        let service_version = cfg.service_version;

        let http = reqwest::Client::builder()
            .user_agent("tsf-otlp-exporter/0.1")
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let (tx, mut rx) = mpsc::channel::<ExporterCommand>(DEFAULT_OTLP_QUEUE_CAPACITY);
        let post_url = traces_url.clone();
        let guard = ActiveTaskCounterGuard::acquire();

        tokio::spawn(async move {
            let _task_guard = guard;
            let mut buffer: Vec<OtlpSpan> = Vec::with_capacity(batch_size);
            let mut ticker = tokio::time::interval(flush_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    cmd_opt = rx.recv() => {
                        match cmd_opt {
                            Some(ExporterCommand::Span(span)) => {
                                buffer.push(*span);
                                if buffer.len() >= batch_size {
                                    send_otlp_batch(&http, &post_url, &service_name, service_version.as_deref(), &mut buffer).await;
                                }
                            }
                            Some(ExporterCommand::Flush(ack)) => {
                                drain_pending_spans(&mut rx, &mut buffer);
                                if !buffer.is_empty() {
                                    send_otlp_batch(&http, &post_url, &service_name, service_version.as_deref(), &mut buffer).await;
                                }
                                let _ = ack.send(());
                            }
                            Some(ExporterCommand::Shutdown(ack)) => {
                                drain_pending_spans(&mut rx, &mut buffer);
                                if !buffer.is_empty() {
                                    send_otlp_batch(&http, &post_url, &service_name, service_version.as_deref(), &mut buffer).await;
                                }
                                let _ = ack.send(());
                                break;
                            }
                            None => {
                                if !buffer.is_empty() {
                                    send_otlp_batch(&http, &post_url, &service_name, service_version.as_deref(), &mut buffer).await;
                                }
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buffer.is_empty() {
                            send_otlp_batch(&http, &post_url, &service_name, service_version.as_deref(), &mut buffer).await;
                        }
                    }
                }
            }
        });

        Arc::new(Self { traces_url, tx })
    }

    pub fn traces_url(&self) -> &str {
        &self.traces_url
    }

    /// Enqueue a span for asynchronous OTLP/HTTP export without blocking the caller.
    pub fn export_span(&self, span: OtlpSpan) {
        let _ = self.tx.try_send(ExporterCommand::Span(Box::new(span)));
    }

    /// Flush all currently buffered spans to the OTLP collector.
    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(ExporterCommand::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Flush remaining spans and stop the background exporter task cleanly.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(ExporterCommand::Shutdown(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn drain_pending_spans(rx: &mut mpsc::Receiver<ExporterCommand>, buffer: &mut Vec<OtlpSpan>) {
    while let Ok(ExporterCommand::Span(span)) = rx.try_recv() {
        buffer.push(*span);
    }
}

async fn send_otlp_batch(
    http: &reqwest::Client,
    url: &str,
    service_name: &str,
    service_version: Option<&str>,
    buffer: &mut Vec<OtlpSpan>,
) {
    if buffer.is_empty() {
        return;
    }
    let spans_json: Vec<Value> = buffer.drain(..).map(|s| s.to_otlp_json()).collect();

    let mut resource_attrs = vec![json!({
        "key": "service.name",
        "value": { "stringValue": service_name },
    })];
    if let Some(ver) = service_version.filter(|v| !v.is_empty()) {
        resource_attrs.push(json!({
            "key": "service.version",
            "value": { "stringValue": ver },
        }));
    }

    let mut scope_obj = json!({ "name": "tsf" });
    if let Some(ver) = service_version.filter(|v| !v.is_empty()) {
        scope_obj["version"] = Value::String(ver.to_string());
    }

    let body = json!({
        "resourceSpans": [
            {
                "resource": { "attributes": resource_attrs },
                "scopeSpans": [
                    {
                        "scope": scope_obj,
                        "spans": spans_json,
                    }
                ]
            }
        ]
    });

    if let Err(err) = http.post(url).json(&body).send().await {
        tracing::debug!(url = %url, error = %err, "OTLP span batch export failed (best-effort)");
    }
}

fn ms_to_unix_nanos(ms: i64) -> u64 {
    if ms > 0 {
        (ms as u64).saturating_mul(1_000_000)
    } else {
        crate::time::current_unix_ms().max(0) as u64 * 1_000_000
    }
}

fn csprng_nonzero_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    loop {
        if random_fill(&mut buf).is_err() {
            buf[15] = 1;
        }
        if buf != [0u8; 16] {
            return buf;
        }
    }
}

fn csprng_nonzero_8() -> [u8; 8] {
    let mut buf = [0u8; 8];
    loop {
        if random_fill(&mut buf).is_err() {
            buf[7] = 1;
        }
        if buf != [0u8; 8] {
            return buf;
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_exact(s: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    if s.len() != expected_bytes * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(expected_bytes);
    let mut idx = 0;
    while idx < bytes.len() {
        out.push(decode_hex_byte(bytes[idx], bytes[idx + 1])?);
        idx += 2;
    }
    Some(out)
}

fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
