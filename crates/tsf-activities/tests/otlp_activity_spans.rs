use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::ActivityEnvironment;
use tokio::net::TcpListener;
use tsf_activities::RunnerActivitiesImpl;
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::telemetry::{
    build_tracer_data_payload, extract_trace_context_from_headers, record_current_run_tool_calls,
};
use tsf_adapters::telemetry::{
    OtlpExporter, OtlpExporterConfig, TRACE_HEADER_KEY, W3cTraceContext,
};
use tsf_policy::config::RunnerPool;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{
    FORBIDDEN_RUNNER_ENV_VARS, HarnessKind, RoutingTier, UsageStats,
};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;
use tsf_workflows::activities::{BrokerContextSnapshot, ExecuteAgentRunInput, ExecuteAgentRunOutput};

struct FakeTelemetryAgentExecutor {
    fault: Option<FaultCode>,
}

impl AgentRunExecutor for FakeTelemetryAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        let fault = self.fault;
        Box::pin(async move {
            // Simulate ClaudeHarness / AgyHarness reporting 6 tool calls in NDJSON stream
            record_current_run_tool_calls(6);

            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: fault.is_none(),
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: None,
                failure_bucket: fault.map(|_| FailureBucket::TaskFailure),
                fault_code: fault,
                error_detail: fault.map(|f| format!("simulated {}", f.as_str())),
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 2,
                num_turns: 3,
                usage: UsageStats {
                    input_tokens: 9_800,
                    output_tokens: 2_100,
                    thinking_tokens: 450,
                    cache_read_tokens: 4_000,
                    cache_creation_tokens: 0,
                    total_tokens: 16_350,
                    cost_usd: None,
                },
                duration_ms: 3_200,
                started_at_ms: 1_765_400_100_000,
                finished_at_ms: 1_765_400_103_200,
            })
        })
    }
}

#[tokio::test]
async fn execute_agent_run_exports_tracer_data_parented_gen_ai_span_strictly_from_host() {
    let batches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/traces",
            post(
                |State(b): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    b.lock().unwrap().push(body);
                    (StatusCode::OK, Json(serde_json::json!({})))
                },
            ),
        )
        .with_state(Arc::clone(&batches));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let exporter = OtlpExporter::start(OtlpExporterConfig {
        endpoint,
        service_name: "tsf".into(),
        service_version: Some("0.1.0+test".into()),
        batch_size: 8,
        flush_interval: Duration::from_millis(25),
    });

    let parent_ctx = W3cTraceContext::parse_traceparent(
        "00-abcdef0123456789abcdef0123456789-1122334455667788-01",
    )
    .unwrap();
    let mut headers = HashMap::new();
    headers.insert(
        TRACE_HEADER_KEY.to_string(),
        build_tracer_data_payload(&parent_ctx),
    );
    assert_eq!(
        extract_trace_context_from_headers(&headers),
        Some(parent_ctx.clone())
    );

    let activities = RunnerActivitiesImpl::default()
        .with_agent_executor(Arc::new(FakeTelemetryAgentExecutor {
            fault: Some(FaultCode::TimeoutExceeded),
        }))
        .with_telemetry(Arc::clone(&exporter));

    let env = ActivityEnvironment::builder()
        .headers(headers)
        .register_activities(activities)
        .build();

    let run_id = RunId::from_parts(1_765_400_100_000, 0x9988_7766_5544);
    let out = env
        .run(
            RunnerActivitiesImpl::execute_agent_run,
            ExecuteAgentRunInput {
                run_id,
                workitem_id: Some("workitem/temporal-sa/temporal-fieldkit-platform/issue/77".into()),
                project_id: "temporal-fieldkit-platform".into(),
                owner: "temporal-sa".into(),
                repo: "temporal-fieldkit-platform".into(),
                git_host: None,
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha: "deadbeef".into(),
                head_sha: None,
                system_prompt: "sys".into(),
                prompt: "implement #77".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                immutable_globs: Vec::new(),
                max_screenshots: None,
                agy_in_flight: 0,
                claude_in_flight: 0,
                granted_cli_slot: None,
                codex_in_flight: 0,
                routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::LegacyDualCli,
                broker_context: BrokerContextSnapshot::default(),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
        )
        .await
        .expect("activity succeeds with structured fault output");
    assert!(!out.succeeded);

    exporter.shutdown().await;

    let recorded = batches.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    let span = &recorded[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["traceId"], "abcdef0123456789abcdef0123456789");
    assert_eq!(span["parentSpanId"], "1122334455667788");

    let attrs = span["attributes"].as_array().unwrap();
    let get_str = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .and_then(|a| a["value"]["stringValue"].as_str())
    };
    let get_int = |k: &str| {
        attrs
            .iter()
            .find(|a| a["key"] == k)
            .and_then(|a| a["value"]["intValue"].as_str())
            .and_then(|s| s.parse::<i64>().ok())
    };

    assert_eq!(get_str("gen_ai.request.model"), Some("gemini-4-neon-high"));
    assert_eq!(get_str("gen_ai.response.model"), Some("gemini-4-neon-high"));
    assert_eq!(get_int("gen_ai.usage.input_tokens"), Some(9_800));
    assert_eq!(get_int("gen_ai.usage.output_tokens"), Some(2_100));
    assert_eq!(get_int("gen_ai.usage.total_tokens"), Some(16_350));
    assert_eq!(get_int("gen_ai.tool.call_count"), Some(6));
    assert_eq!(get_str("run_ulid"), Some(run_id.to_string().as_str()));
    assert_eq!(
        get_str("workitem_id"),
        Some("workitem/temporal-sa/temporal-fieldkit-platform/issue/77")
    );
    assert_eq!(get_str("fault_code"), Some("TimeoutExceeded"));

    // Confirm Runner env ban list includes TSF_OTLP_ENDPOINT and all OTEL_* variables
    assert!(FORBIDDEN_RUNNER_ENV_VARS.contains(&"TSF_OTLP_ENDPOINT"));
    assert!(FORBIDDEN_RUNNER_ENV_VARS.contains(&"OTEL_EXPORTER_OTLP_ENDPOINT"));
}
