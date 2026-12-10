use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::Value;
use tokio::net::TcpListener;
use tsf_adapters::telemetry::{
    GenAiRunSpanInput, OtlpExporter, OtlpExporterConfig, W3cTraceContext, build_gen_ai_run_span,
    normalize_otlp_traces_url, resolve_otlp_endpoint,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;

#[test]
fn w3c_traceparent_parses_formats_and_rejects_invalid_headers() {
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = W3cTraceContext::parse_traceparent(valid).expect("valid W3C traceparent");
    assert_eq!(ctx.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.span_id_hex(), "00f067aa0ba902b7");
    assert_eq!(ctx.trace_flags, 0x01);
    assert_eq!(ctx.format_traceparent(), valid);

    // Child span preserves trace_id & flags while minting a distinct non-zero span_id
    let child = ctx.new_child_csprng();
    assert_eq!(child.trace_id, ctx.trace_id);
    assert_ne!(child.span_id, ctx.span_id);
    assert_ne!(child.span_id, [0u8; 8]);

    // Reject all-zero trace_id, all-zero span_id, version ff, and malformed lengths
    assert!(
        W3cTraceContext::parse_traceparent(
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
        )
        .is_none()
    );
    assert!(
        W3cTraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
        )
        .is_none()
    );
    assert!(
        W3cTraceContext::parse_traceparent(
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        )
        .is_none()
    );
    assert!(W3cTraceContext::parse_traceparent("not-a-traceparent").is_none());
}

#[tokio::test]
async fn unset_otlp_endpoint_spawns_zero_background_tasks_and_zero_connections() {
    assert_eq!(resolve_otlp_endpoint(None, None), None);
    assert_eq!(resolve_otlp_endpoint(Some("   "), Some("")), None);
    assert_eq!(
        resolve_otlp_endpoint(
            Some("http://127.0.0.1:6006"),
            Some("http://127.0.0.1:4318")
        ),
        Some("http://127.0.0.1:6006".to_string()),
        "TSF_OTLP_ENDPOINT env var must take precedence over host.toml otlp_endpoint"
    );
    assert_eq!(
        normalize_otlp_traces_url("http://127.0.0.1:6006/"),
        "http://127.0.0.1:6006/v1/traces"
    );
    assert_eq!(
        normalize_otlp_traces_url("http://127.0.0.1:4318/v1/traces"),
        "http://127.0.0.1:4318/v1/traces"
    );

    let baseline_tasks = OtlpExporter::active_background_tasks();
    let disabled = OtlpExporter::from_resolved_endpoint(None, Some("0.1.0+test".into()));
    assert!(disabled.is_none());
    assert_eq!(
        OtlpExporter::active_background_tasks(),
        baseline_tasks,
        "AC #4: unset TSF_OTLP_ENDPOINT must spawn zero OTLP background tasks"
    );
}

#[tokio::test]
async fn enabled_otlp_exporter_posts_w3c_parented_gen_ai_run_spans_to_collector() {
    let received_batches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/v1/traces",
            post(
                |State(batches): State<Arc<Mutex<Vec<Value>>>>, Json(body): Json<Value>| async move {
                    batches.lock().unwrap().push(body);
                    (StatusCode::OK, Json(serde_json::json!({"partialSuccess": {}})))
                },
            ),
        )
        .with_state(Arc::clone(&received_batches));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let exporter = OtlpExporter::start(OtlpExporterConfig {
        endpoint,
        service_name: "tsf".into(),
        service_version: Some("0.1.0+issue53".into()),
        batch_size: 16,
        flush_interval: Duration::from_millis(50),
    });

    let parent = W3cTraceContext::parse_traceparent(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    )
    .unwrap();
    let run_id = RunId::from_parts(1_765_400_000_000, 0x1234_5678_9abc);

    let span = build_gen_ai_run_span(&GenAiRunSpanInput {
        parent_context: Some(parent),
        run_id,
        workitem_id: Some("workitem/temporal-sa/temporal-fieldkit-platform/issue/41".into()),
        project_id: "temporal-fieldkit-platform".into(),
        owner: "temporal-sa".into(),
        repo: "temporal-fieldkit-platform".into(),
        role: AgentTaskRole::Implement,
        harness: Some(HarnessKind::Claude),
        model: Some("claude-opus-4-6".into()),
        usage: UsageStats {
            input_tokens: 12_400,
            output_tokens: 3_150,
            thinking_tokens: 900,
            cache_read_tokens: 8_000,
            cache_creation_tokens: 1_200,
            total_tokens: 25_650,
            cost_usd: None,
        },
        tool_calls_count: 7,
        num_turns: 4,
        discoveries_recorded: 1,
        succeeded: false,
        fault_code: Some(FaultCode::SchemaProposalInvalid),
        error_detail: Some("proposal missing required field".into()),
        started_at_ms: 1_765_400_000_000,
        finished_at_ms: 1_765_400_012_500,
    });

    exporter.export_span(span);
    exporter.shutdown().await;

    let batches = received_batches.lock().unwrap();
    assert_eq!(batches.len(), 1);
    let scope_spans = &batches[0]["resourceSpans"][0]["scopeSpans"][0]["spans"];
    let exported = &scope_spans[0];
    assert_eq!(exported["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(exported["parentSpanId"], "00f067aa0ba902b7");
    assert_eq!(exported["status"]["code"], 2); // STATUS_CODE_ERROR

    let attrs = exported["attributes"].as_array().expect("attributes array");
    let attr_str = |key: &str| -> Option<&str> {
        attrs
            .iter()
            .find(|a| a["key"] == key)
            .and_then(|a| a["value"]["stringValue"].as_str())
    };
    let attr_int = |key: &str| -> Option<i64> {
        attrs.iter().find(|a| a["key"] == key).and_then(|a| {
            a["value"]["intValue"]
                .as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .or_else(|| a["value"]["intValue"].as_i64())
        })
    };

    assert_eq!(attr_str("gen_ai.request.model"), Some("claude-opus-4-6"));
    assert_eq!(attr_str("gen_ai.response.model"), Some("claude-opus-4-6"));
    assert_eq!(attr_str("gen_ai.system"), Some("anthropic"));
    assert_eq!(attr_int("gen_ai.usage.input_tokens"), Some(12_400));
    assert_eq!(attr_int("gen_ai.usage.output_tokens"), Some(3_150));
    assert_eq!(attr_int("gen_ai.usage.total_tokens"), Some(25_650));
    assert_eq!(attr_int("gen_ai.usage.cache_read_input_tokens"), Some(8_000));
    assert_eq!(attr_int("gen_ai.usage.reasoning_tokens"), Some(900));
    assert_eq!(attr_int("gen_ai.tool.call_count"), Some(7));
    assert_eq!(attr_str("run_ulid"), Some(run_id.to_string().as_str()));
    assert_eq!(
        attr_str("workitem_id"),
        Some("workitem/temporal-sa/temporal-fieldkit-platform/issue/41")
    );
    assert_eq!(attr_str("fault_code"), Some("SchemaProposalInvalid"));
}
