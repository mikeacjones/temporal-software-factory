//! Host-side Temporal `"_tracer-data"` W3C `traceparent` propagation and `gen_ai.*` span
//! instrumentation using strictly GA `temporalio-sdk 1.4.0` (`ActivityContext::headers()`,
//! `ActivityInboundInterceptor`, and `WorkflowInterceptor` — zero `experimental` features,
//! zero Runner telemetry sockets/ports, ADR-0007, Spec §1.3, `#53`).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use temporalio_common::data_converters::{
    GenericPayloadConverter, PayloadConverter, SerializationContext, SerializationContextData,
    WorkflowSerializationContext,
};
use temporalio_common::protos::temporal::api::common::v1::Payload;
use temporalio_sdk::WorkflowContextView;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::interceptors::{
    ActivityInboundInterceptor, ExecuteActivityInput, ExecuteActivityOutput, Next as ActivityNext,
};
use temporalio_sdk::workflow_interceptors::{
    CancellableWorkflowOutboundFuture, ContinueAsNewInput, ContinueAsNewResult,
    ExecuteWorkflowInput, ExecuteWorkflowResult, InitializeWorkflowInput, InitializeWorkflowOutput,
    ScheduleActivityInput, ScheduleActivityResult, ScheduleLocalActivityInput,
    StartChildWorkflowInput, StartChildWorkflowResult, SyncWorkflowInterceptorContext,
    WorkflowInterceptor, WorkflowInterceptorConstructor, WorkflowInterceptorContext,
    WorkflowInterceptorFuture, WorkflowNext,
};
use tsf_adapters::telemetry::{
    GenAiRunSpanInput, OtlpAttributeValue, OtlpExporter, OtlpSpan, OtlpSpanKind, OtlpSpanStatus,
    TRACE_HEADER_KEY, W3cTraceContext, build_gen_ai_run_span,
};
use tsf_adapters::time::current_unix_ms;
use tsf_policy::fault::FaultCode;
use tsf_policy::harness::UsageStats;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
};

const WORKFLOW_TRACE_RANDOM_STREAM: &str = "tsf/opentelemetry";

/// Per-task tracker capturing the exact NDJSON/hooks tool-call count parsed inside
/// `RunnerAgentRunExecutor` without altering `tsf-workflows` wire DTOs.
#[derive(Default)]
pub struct RunToolCallTracker {
    recorded: AtomicBool,
    count: AtomicU64,
}

impl RunToolCallTracker {
    pub fn record(&self, count: u64) {
        self.count.store(count, Ordering::SeqCst);
        self.recorded.store(true, Ordering::SeqCst);
    }

    pub fn get(&self) -> Option<u64> {
        self.recorded
            .load(Ordering::SeqCst)
            .then(|| self.count.load(Ordering::SeqCst))
    }
}

tokio::task_local! {
    static CURRENT_RUN_TOOL_CALLS: Arc<RunToolCallTracker>;
}

/// Record the observed tool-call count for the currently executing `ExecuteAgentRun` activity.
pub fn record_current_run_tool_calls(count: u64) {
    let _ = CURRENT_RUN_TOOL_CALLS.try_with(|tracker| {
        tracker.record(count);
    });
}

/// Execute `fut` inside a fresh [`RunToolCallTracker`] task-local scope and return `(output, recorded_tool_calls)`.
pub async fn with_run_tool_call_tracker<F, T>(fut: F) -> (T, Option<u64>)
where
    F: Future<Output = T>,
{
    let tracker = Arc::new(RunToolCallTracker::default());
    let tracked = Arc::clone(&tracker);
    let out = CURRENT_RUN_TOOL_CALLS.scope(tracked, fut).await;
    (out, tracker.get())
}

/// Serialize a [`W3cTraceContext`] into Temporal's canonical cross-SDK `"_tracer-data"` JSON [`Payload`].
pub fn build_tracer_data_payload(ctx: &W3cTraceContext) -> Payload {
    let mut carrier = HashMap::with_capacity(2);
    carrier.insert("traceparent".to_string(), ctx.format_traceparent());
    if let Some(ts) = &ctx.tracestate
        && !ts.trim().is_empty()
    {
        carrier.insert("tracestate".to_string(), ts.clone());
    }
    let converter = PayloadConverter::default();
    let ctx_data = SerializationContextData::Workflow(WorkflowSerializationContext::new());
    converter
        .to_payload(&SerializationContext::new(&ctx_data, &converter), &carrier)
        .expect("string carrier map must serialize to Temporal JSON Payload")
}

/// Inject `ctx` under `"_tracer-data"` into a Temporal header map.
pub fn inject_trace_context_into_headers(
    ctx: &W3cTraceContext,
    headers: &mut HashMap<String, Payload>,
) {
    headers.insert(TRACE_HEADER_KEY.to_string(), build_tracer_data_payload(ctx));
}

/// Extract a [`W3cTraceContext`] from a Temporal header map (`"_tracer-data"`).
pub fn extract_trace_context_from_headers(
    headers: &HashMap<String, Payload>,
) -> Option<W3cTraceContext> {
    let payload = headers.get(TRACE_HEADER_KEY)?;
    let converter = PayloadConverter::default();
    let ctx_data = SerializationContextData::Workflow(WorkflowSerializationContext::new());
    if let Ok(carrier) = converter.from_payload::<HashMap<String, String>>(
        &SerializationContext::new(&ctx_data, &converter),
        payload.clone(),
    ) {
        let traceparent = carrier
            .get("traceparent")
            .or_else(|| carrier.get("Traceparent"))?;
        let mut parsed = W3cTraceContext::parse_traceparent(traceparent)?;
        if let Some(ts) = carrier.get("tracestate").filter(|s| !s.trim().is_empty()) {
            parsed.tracestate = Some(ts.clone());
        }
        return Some(parsed);
    }

    // Tolerant fallback: direct JSON object or bare UTF-8 traceparent string in `payload.data`.
    if let Ok(json_map) = serde_json::from_slice::<BTreeMap<String, String>>(&payload.data)
        && let Some(tp) = json_map.get("traceparent")
    {
        let mut parsed = W3cTraceContext::parse_traceparent(tp)?;
        parsed.tracestate = json_map.get("tracestate").cloned();
        return Some(parsed);
    }
    let raw_str = std::str::from_utf8(&payload.data).ok()?;
    W3cTraceContext::parse_traceparent(raw_str.trim_matches('"'))
}

/// Export a host-side W3C `"_tracer-data"`-parented `gen_ai.*` span for `ExecuteAgentRun`.
pub fn export_agent_run_span(
    exporter: &OtlpExporter,
    headers: &HashMap<String, Payload>,
    input: &ExecuteAgentRunInput,
    result: &Result<ExecuteAgentRunOutput, ActivityError>,
    recorded_tool_calls: Option<u64>,
    fallback_started_ms: i64,
    fallback_finished_ms: i64,
) {
    let parent_context = extract_trace_context_from_headers(headers);
    match result {
        Ok(out) => {
            let tool_calls_count = recorded_tool_calls.unwrap_or_else(|| {
                u64::from(out.discoveries_recorded)
                    + (out.staged_artifact_ids.len() as u64)
                    + u64::from(out.proposal.is_some())
            });
            let started_at_ms = if out.started_at_ms > 0 {
                out.started_at_ms
            } else {
                fallback_started_ms
            };
            let finished_at_ms = if out.finished_at_ms > 0 {
                out.finished_at_ms
            } else {
                fallback_finished_ms
            };
            let span = build_gen_ai_run_span(&GenAiRunSpanInput {
                parent_context,
                run_id: input.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                role: input.role,
                harness: out.harness,
                model: out.model.clone(),
                usage: out.usage.clone(),
                tool_calls_count,
                num_turns: out.num_turns,
                discoveries_recorded: out.discoveries_recorded,
                succeeded: out.succeeded,
                fault_code: out.fault_code,
                error_detail: out.error_detail.clone(),
                started_at_ms,
                finished_at_ms,
            });
            exporter.export_span(span);
        }
        Err(err) => {
            let fault_code = extract_fault_code_from_activity_error(err);
            let span = build_gen_ai_run_span(&GenAiRunSpanInput {
                parent_context,
                run_id: input.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                role: input.role,
                harness: None,
                model: None,
                usage: UsageStats::default(),
                tool_calls_count: recorded_tool_calls.unwrap_or(0),
                num_turns: 0,
                discoveries_recorded: 0,
                succeeded: false,
                fault_code,
                error_detail: Some(format!("{err:?}")),
                started_at_ms: fallback_started_ms,
                finished_at_ms: fallback_finished_ms,
            });
            exporter.export_span(span);
        }
    }
}

/// Export a host-side W3C `"_tracer-data"`-parented `tsf.check.run` span for `ExecuteCheckRun`.
pub fn export_check_run_span(
    exporter: &OtlpExporter,
    headers: &HashMap<String, Payload>,
    input: &ExecuteCheckRunInput,
    result: &Result<ExecuteCheckRunOutput, ActivityError>,
    fallback_started_ms: i64,
    fallback_finished_ms: i64,
) {
    let parent_context = extract_trace_context_from_headers(headers);
    let (span_ctx, parent_span_id) = match &parent_context {
        Some(parent) => (parent.new_child_csprng(), Some(parent.span_id)),
        None => (W3cTraceContext::new_root_csprng(), None),
    };

    let mut attrs = BTreeMap::new();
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
        "tsf.head_sha".into(),
        OtlpAttributeValue::String(input.head_sha.clone()),
    );
    if let Some(wi) = input
        .workitem_id
        .as_deref()
        .filter(|w| !w.trim().is_empty())
    {
        attrs.insert(
            "workitem_id".into(),
            OtlpAttributeValue::String(wi.to_string()),
        );
        attrs.insert(
            "tsf.workitem_id".into(),
            OtlpAttributeValue::String(wi.to_string()),
        );
    }

    let (started_ms, finished_ms, status) = match result {
        Ok(out) => {
            attrs.insert("tsf.passed".into(), OtlpAttributeValue::Bool(out.passed));
            let inferred_fault = if out.disk_floor_refused.is_some() {
                Some(FaultCode::DiskFloorRefused)
            } else if out.preflight_failure.is_some() {
                Some(FaultCode::CiRefused)
            } else if out.runner_failure.is_some() {
                Some(FaultCode::StartFailed)
            } else if !out.passed {
                Some(FaultCode::CheckFailed)
            } else {
                None
            };
            if let Some(fc) = inferred_fault {
                attrs.insert(
                    "fault_code".into(),
                    OtlpAttributeValue::String(fc.as_str().into()),
                );
            }
            let st = if out.passed {
                OtlpSpanStatus::Ok
            } else {
                OtlpSpanStatus::Error {
                    message: out
                        .failing_step
                        .clone()
                        .unwrap_or_else(|| "check failed".into()),
                }
            };
            (
                if out.started_at_ms > 0 {
                    out.started_at_ms
                } else {
                    fallback_started_ms
                },
                if out.finished_at_ms > 0 {
                    out.finished_at_ms
                } else {
                    fallback_finished_ms
                },
                st,
            )
        }
        Err(err) => {
            if let Some(fc) = extract_fault_code_from_activity_error(err) {
                attrs.insert(
                    "fault_code".into(),
                    OtlpAttributeValue::String(fc.as_str().into()),
                );
            }
            (
                fallback_started_ms,
                fallback_finished_ms,
                OtlpSpanStatus::Error {
                    message: format!("{err:?}"),
                },
            )
        }
    };

    let start_ns = (started_ms.max(0) as u64).saturating_mul(1_000_000);
    let end_ns = (finished_ms.max(0) as u64)
        .saturating_mul(1_000_000)
        .max(start_ns);
    exporter.export_span(OtlpSpan {
        trace_id: span_ctx.trace_id,
        span_id: span_ctx.span_id,
        parent_span_id,
        name: "tsf.check.run".into(),
        kind: OtlpSpanKind::Internal,
        start_time_unix_nano: start_ns,
        end_time_unix_nano: end_ns,
        attributes: attrs,
        status,
    });
}

fn extract_fault_code_from_activity_error(err: &ActivityError) -> Option<FaultCode> {
    match err {
        ActivityError::Application(app) => app.type_name()?.parse::<FaultCode>().ok(),
        _ => None,
    }
}

/// GA `ActivityInboundInterceptor` exporting `RunActivity:<type>` spans correlated to
/// `"_tracer-data"` and forwarding this activity's span ID into `input.headers_mut()` so inner
/// `gen_ai.*` Run spans nest cleanly as children of `RunActivity:execute_agent_run`.
pub struct TsfActivityTracingInterceptor {
    exporter: Arc<OtlpExporter>,
}

impl TsfActivityTracingInterceptor {
    pub fn new(exporter: Arc<OtlpExporter>) -> Self {
        Self { exporter }
    }
}

impl ActivityInboundInterceptor for TsfActivityTracingInterceptor {
    fn execute_activity<'a>(
        &'a self,
        mut input: ExecuteActivityInput,
        next: ActivityNext<'a, ExecuteActivityInput, ExecuteActivityOutput<'a>>,
    ) -> ExecuteActivityOutput<'a> {
        let parent_ctx = extract_trace_context_from_headers(input.headers());
        let (act_ctx, parent_span_id) = match &parent_ctx {
            Some(parent) => (parent.new_child_csprng(), Some(parent.span_id)),
            None => (W3cTraceContext::new_root_csprng(), None),
        };
        inject_trace_context_into_headers(&act_ctx, input.headers_mut());

        let info = input.activity_info();
        let activity_type = info.activity_type.clone();
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "temporalActivityID".into(),
            OtlpAttributeValue::String(info.activity_id.clone()),
        );
        attrs.insert(
            "temporalActivityType".into(),
            OtlpAttributeValue::String(activity_type.clone()),
        );
        attrs.insert(
            "temporalTaskQueue".into(),
            OtlpAttributeValue::String(info.task_queue.clone()),
        );
        if let Some(wf_id) = &info.workflow_id {
            attrs.insert(
                "temporalWorkflowID".into(),
                OtlpAttributeValue::String(wf_id.clone()),
            );
        }
        if let Some(wf_run_id) = &info.workflow_run_id {
            attrs.insert(
                "temporalRunID".into(),
                OtlpAttributeValue::String(wf_run_id.clone()),
            );
        }

        let start_ns = (current_unix_ms().max(0) as u64).saturating_mul(1_000_000);
        let exporter = Arc::clone(&self.exporter);

        Box::pin(async move {
            let res = next.run(input).await;
            let end_ns = (current_unix_ms().max(0) as u64)
                .saturating_mul(1_000_000)
                .max(start_ns);
            let status = match &res {
                Ok(_) => OtlpSpanStatus::Ok,
                Err(err) => OtlpSpanStatus::Error {
                    message: format!("{err:?}"),
                },
            };
            exporter.export_span(OtlpSpan {
                trace_id: act_ctx.trace_id,
                span_id: act_ctx.span_id,
                parent_span_id,
                name: format!("RunActivity:{activity_type}"),
                kind: OtlpSpanKind::Server,
                start_time_unix_nano: start_ns,
                end_time_unix_nano: end_ns,
                attributes: attrs,
                status,
            });
            res
        })
    }
}

/// GA `WorkflowInterceptor` propagating W3C `"_tracer-data"` across workflows, child workflows,
/// Continue-As-New, and scheduled activities using an isolated replay-safe
/// `ctx.random_stream("tsf/opentelemetry")` PRNG stream (zero impact on `ctx.random()`).
pub struct TsfWorkflowTracingInterceptor {
    exporter: Arc<OtlpExporter>,
    inbound_parent: RefCell<Option<W3cTraceContext>>,
    workflow_span: RefCell<Option<W3cTraceContext>>,
}

impl TsfWorkflowTracingInterceptor {
    pub fn new(exporter: Arc<OtlpExporter>) -> Self {
        Self {
            exporter,
            inbound_parent: RefCell::new(None),
            workflow_span: RefCell::new(None),
        }
    }

    pub fn constructor(exporter: Arc<OtlpExporter>) -> WorkflowInterceptorConstructor {
        WorkflowInterceptorConstructor::new(move |_| Self::new(Arc::clone(&exporter)))
    }

    fn mint_deterministic_span_ctx(
        &self,
        ctx: &WorkflowInterceptorContext,
        parent: Option<&W3cTraceContext>,
    ) -> (W3cTraceContext, Option<[u8; 8]>) {
        let rng = ctx.random_stream(WORKFLOW_TRACE_RANDOM_STREAM);
        let span_id = loop {
            let v = rng.random::<u64>();
            if v != 0 {
                break v.to_be_bytes();
            }
        };
        match parent {
            Some(p) => (
                W3cTraceContext {
                    trace_id: p.trace_id,
                    span_id,
                    trace_flags: p.trace_flags,
                    tracestate: p.tracestate.clone(),
                },
                Some(p.span_id),
            ),
            None => {
                let trace_id = loop {
                    let v = rng.random::<u128>();
                    if v != 0 {
                        break v.to_be_bytes();
                    }
                };
                (
                    W3cTraceContext {
                        trace_id,
                        span_id,
                        trace_flags: 0x01,
                        tracestate: None,
                    },
                    None,
                )
            }
        }
    }
}

impl WorkflowInterceptor for TsfWorkflowTracingInterceptor {
    fn initialize_workflow(
        &self,
        _ctx: WorkflowContextView,
        input: InitializeWorkflowInput,
        next: WorkflowNext<'_, InitializeWorkflowInput, InitializeWorkflowOutput>,
    ) -> InitializeWorkflowOutput {
        *self.inbound_parent.borrow_mut() = extract_trace_context_from_headers(input.headers());
        next.run(input)
    }

    fn execute<'a>(
        &'a self,
        ctx: WorkflowInterceptorContext,
        input: ExecuteWorkflowInput,
        next: WorkflowNext<
            'a,
            ExecuteWorkflowInput,
            WorkflowInterceptorFuture<'a, ExecuteWorkflowResult>,
        >,
    ) -> WorkflowInterceptorFuture<'a, ExecuteWorkflowResult> {
        let parent = extract_trace_context_from_headers(input.headers())
            .or_else(|| self.inbound_parent.borrow().clone());
        let (wf_ctx, parent_span_id) = self.mint_deterministic_span_ctx(&ctx, parent.as_ref());
        *self.workflow_span.borrow_mut() = Some(wf_ctx.clone());

        let recording = !ctx.is_replaying_history_events();
        let wf_type = ctx.workflow_type().to_string();
        let wf_id = ctx.workflow_id().to_string();
        let wf_run_id = ctx.run_id().to_string();
        let start_ns = if recording {
            (current_unix_ms().max(0) as u64).saturating_mul(1_000_000)
        } else {
            0
        };
        let exporter = Arc::clone(&self.exporter);

        WorkflowInterceptorFuture::new(async move {
            let res = next.run(input).await;
            if recording {
                let end_ns = (current_unix_ms().max(0) as u64)
                    .saturating_mul(1_000_000)
                    .max(start_ns);
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "temporalWorkflowID".into(),
                    OtlpAttributeValue::String(wf_id.clone()),
                );
                attrs.insert(
                    "workitem_id".into(),
                    OtlpAttributeValue::String(wf_id),
                );
                attrs.insert(
                    "temporalRunID".into(),
                    OtlpAttributeValue::String(wf_run_id),
                );
                let status = match &res {
                    Ok(_) => OtlpSpanStatus::Ok,
                    Err(err) => OtlpSpanStatus::Error {
                        message: format!("{err:?}"),
                    },
                };
                exporter.export_span(OtlpSpan {
                    trace_id: wf_ctx.trace_id,
                    span_id: wf_ctx.span_id,
                    parent_span_id,
                    name: format!("RunWorkflow:{wf_type}"),
                    kind: OtlpSpanKind::Server,
                    start_time_unix_nano: start_ns,
                    end_time_unix_nano: end_ns,
                    attributes: attrs,
                    status,
                });
            }
            res
        })
    }

    #[allow(clippy::result_large_err)]
    fn schedule_activity(
        &self,
        ctx: WorkflowInterceptorContext,
        mut input: ScheduleActivityInput,
        next: WorkflowNext<
            'static,
            ScheduleActivityInput,
            CancellableWorkflowOutboundFuture<ScheduleActivityResult>,
        >,
    ) -> CancellableWorkflowOutboundFuture<ScheduleActivityResult> {
        let parent = self.workflow_span.borrow().clone();
        let (out_ctx, parent_span_id) = self.mint_deterministic_span_ctx(&ctx, parent.as_ref());
        let recording = !ctx.is_replaying_history_events();
        if recording {
            inject_trace_context_into_headers(&out_ctx, input.headers_mut());
        }
        let act_type = input.activity_type().to_string();
        let wf_id = ctx.workflow_id().to_string();
        let wf_run_id = ctx.run_id().to_string();
        let start_ns = if recording {
            (current_unix_ms().max(0) as u64).saturating_mul(1_000_000)
        } else {
            0
        };
        let exporter = Arc::clone(&self.exporter);

        next.run(input).map(move |res| {
            if recording {
                let end_ns = (current_unix_ms().max(0) as u64)
                    .saturating_mul(1_000_000)
                    .max(start_ns);
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "temporalWorkflowID".into(),
                    OtlpAttributeValue::String(wf_id),
                );
                attrs.insert(
                    "temporalRunID".into(),
                    OtlpAttributeValue::String(wf_run_id),
                );
                let status = match &res {
                    Ok(_) => OtlpSpanStatus::Ok,
                    Err(err) => OtlpSpanStatus::Error {
                        message: format!("{err:?}"),
                    },
                };
                exporter.export_span(OtlpSpan {
                    trace_id: out_ctx.trace_id,
                    span_id: out_ctx.span_id,
                    parent_span_id,
                    name: format!("StartActivity:{act_type}"),
                    kind: OtlpSpanKind::Client,
                    start_time_unix_nano: start_ns,
                    end_time_unix_nano: end_ns,
                    attributes: attrs,
                    status,
                });
            }
            res
        })
    }

    #[allow(clippy::result_large_err)]
    fn schedule_local_activity(
        &self,
        ctx: WorkflowInterceptorContext,
        mut input: ScheduleLocalActivityInput,
        next: WorkflowNext<
            'static,
            ScheduleLocalActivityInput,
            CancellableWorkflowOutboundFuture<ScheduleActivityResult>,
        >,
    ) -> CancellableWorkflowOutboundFuture<ScheduleActivityResult> {
        let parent = self.workflow_span.borrow().clone();
        let (out_ctx, _) = self.mint_deterministic_span_ctx(&ctx, parent.as_ref());
        if !ctx.is_replaying_history_events() {
            inject_trace_context_into_headers(&out_ctx, input.headers_mut());
        }
        next.run(input)
    }

    fn start_child_workflow(
        &self,
        ctx: WorkflowInterceptorContext,
        mut input: StartChildWorkflowInput,
        next: WorkflowNext<
            'static,
            StartChildWorkflowInput,
            CancellableWorkflowOutboundFuture<StartChildWorkflowResult>,
        >,
    ) -> CancellableWorkflowOutboundFuture<StartChildWorkflowResult> {
        let parent = self.workflow_span.borrow().clone();
        let (out_ctx, parent_span_id) = self.mint_deterministic_span_ctx(&ctx, parent.as_ref());
        let recording = !ctx.is_replaying_history_events();
        if recording {
            inject_trace_context_into_headers(&out_ctx, input.headers_mut());
        }
        let child_type = input.workflow_type().to_string();
        let wf_id = ctx.workflow_id().to_string();
        let wf_run_id = ctx.run_id().to_string();
        let start_ns = if recording {
            (current_unix_ms().max(0) as u64).saturating_mul(1_000_000)
        } else {
            0
        };
        let exporter = Arc::clone(&self.exporter);

        next.run(input).map(move |res| {
            if recording {
                let end_ns = (current_unix_ms().max(0) as u64)
                    .saturating_mul(1_000_000)
                    .max(start_ns);
                let mut attrs = BTreeMap::new();
                attrs.insert(
                    "temporalWorkflowID".into(),
                    OtlpAttributeValue::String(wf_id),
                );
                attrs.insert(
                    "temporalRunID".into(),
                    OtlpAttributeValue::String(wf_run_id),
                );
                let status = match &res {
                    Ok(_) => OtlpSpanStatus::Ok,
                    Err(err) => OtlpSpanStatus::Error {
                        message: format!("{err:?}"),
                    },
                };
                exporter.export_span(OtlpSpan {
                    trace_id: out_ctx.trace_id,
                    span_id: out_ctx.span_id,
                    parent_span_id,
                    name: format!("StartChildWorkflow:{child_type}"),
                    kind: OtlpSpanKind::Client,
                    start_time_unix_nano: start_ns,
                    end_time_unix_nano: end_ns,
                    attributes: attrs,
                    status,
                });
            }
            res
        })
    }

    fn continue_as_new(
        &self,
        ctx: SyncWorkflowInterceptorContext,
        mut input: ContinueAsNewInput,
        next: WorkflowNext<'_, ContinueAsNewInput, ContinueAsNewResult>,
    ) -> ContinueAsNewResult {
        if !ctx.is_replaying_history_events()
            && let Some(wf_ctx) = self.workflow_span.borrow().as_ref()
        {
            inject_trace_context_into_headers(wf_ctx, input.headers_mut());
        }
        next.run(input)
    }
}
