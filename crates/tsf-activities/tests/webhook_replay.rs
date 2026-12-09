use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::json;
use tsf_activities::webhook::{
    GitHubWebhookReplayer, IncomingWebhookDelivery, StaticProjectsProvider, WEBHOOK_DELIVERY_TTL_MS,
    WebhookDispatcher, WebhookProcessOutcome, WebhookProcessor,
};
use tsf_activities::{OpsAlertSink, WebhookReplayExecutor};
use tsf_adapters::github::{
    GitHubError, HookDeliveryDetail, HookDeliveryRequest, HookDeliverySummary, OpsFaultClass,
    OpsFaultReport, WebhookDeliverySource,
};
use tsf_adapters::ledger::{RunsLedger, WebhookDeliveryRow};
use tsf_policy::config::ProjectsConfig;
use tsf_workflows::activities::ReplayMissedWebhooksInput;
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-repo"
role = "primary"
"#,
    )
    .unwrap()
}

#[derive(Default)]
struct RecordingDispatcher {
    calls: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
    fail_next: Mutex<bool>,
}

impl WebhookDispatcher for RecordingDispatcher {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let mut fail = self.fail_next.lock().unwrap();
            if *fail {
                *fail = false;
                return Err("temporal unavailable".into());
            }
            drop(fail);
            self.calls.lock().unwrap().push((input, signal));
            Ok(())
        })
    }
}

#[derive(Default)]
struct RecordingOpsSink {
    reports: Mutex<Vec<OpsFaultReport>>,
}

impl OpsAlertSink for RecordingOpsSink {
    fn report_ops_fault<'a>(
        &'a self,
        report: OpsFaultReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.reports.lock().unwrap().push(report);
            Ok(())
        })
    }
}

struct MockDeliverySource {
    owners: Vec<String>,
    summaries: Vec<HookDeliverySummary>,
    details: BTreeMap<u64, HookDeliveryDetail>,
    fetched_ids: Mutex<Vec<u64>>,
    fail_list: bool,
}

impl WebhookDeliverySource for MockDeliverySource {
    fn configured_owners(&self) -> Vec<String> {
        self.owners.clone()
    }

    fn list_hook_deliveries<'a>(
        &'a self,
        _owner: &'a str,
        _per_page: u32,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<HookDeliverySummary>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            if self.fail_list {
                return Err(GitHubError::Api {
                    status: 500,
                    message: "upstream boom".into(),
                });
            }
            Ok(self.summaries.clone())
        })
    }

    fn get_hook_delivery<'a>(
        &'a self,
        _owner: &'a str,
        delivery_id: u64,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<HookDeliveryDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.fetched_ids.lock().unwrap().push(delivery_id);
            self.details
                .get(&delivery_id)
                .cloned()
                .ok_or_else(|| GitHubError::Api {
                    status: 404,
                    message: format!("unknown delivery {delivery_id}"),
                })
        })
    }
}

#[tokio::test]
async fn processor_deduplicates_prunes_7d_ttl_and_rolls_back_on_dispatch_failure() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let now_ms = 1_796_840_000_000i64;

    // Seed an expired delivery older than 7d TTL
    ledger
        .lock()
        .unwrap()
        .record_webhook_delivery(&WebhookDeliveryRow {
            delivery_guid: "expired-guid".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            repo: "mikeacjones/demo-repo".into(),
            received_at_ms: now_ms - WEBHOOK_DELIVERY_TTL_MS - 1_000,
            dispatched_workflow_id: None,
        })
        .unwrap();

    let dispatcher = Arc::new(RecordingDispatcher::default());
    let processor = WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        dispatcher.clone(),
    );

    let payload = json!({
        "action": "labeled",
        "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 7 },
        "sender": { "login": "mikeacjones" }
    });

    // Simulate transient Temporal failure -> claim MUST be rolled back
    *dispatcher.fail_next.lock().unwrap() = true;
    let err = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-retryable".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: payload.clone(),
            received_at_ms: now_ms,
        })
        .await;
    assert!(err.is_err());
    assert!(
        !ledger
            .lock()
            .unwrap()
            .has_webhook_delivery("guid-retryable")
            .unwrap()
    );

    // Next attempt succeeds and prunes the >7d expired row
    let first = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-retryable".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: payload.clone(),
            received_at_ms: now_ms,
        })
        .await
        .unwrap();
    assert!(matches!(
        first,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "workitem/mikeacjones/demo-repo/issue/7"
    ));
    assert!(
        !ledger
            .lock()
            .unwrap()
            .has_webhook_delivery("expired-guid")
            .unwrap(),
        "deliveries older than 7d TTL must be pruned"
    );

    // Duplicate delivery returns Duplicate without signaling twice
    let dup = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-retryable".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload,
            received_at_ms: now_ms + 500,
        })
        .await
        .unwrap();
    assert_eq!(dup, WebhookProcessOutcome::Duplicate);
    assert_eq!(dispatcher.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn replayer_replays_unseen_recent_deliveries_skips_seen_and_old_and_reports_ops_fault_on_error() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let dispatcher = Arc::new(RecordingDispatcher::default());
    let processor = Arc::new(WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        dispatcher.clone(),
    ));

    // Seed guid-already-seen as already processed via live :7335
    ledger
        .lock()
        .unwrap()
        .record_webhook_delivery(&WebhookDeliveryRow {
            delivery_guid: "guid-already-seen".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            repo: "mikeacjones/demo-repo".into(),
            received_at_ms: 1_796_839_000_000,
            dispatched_workflow_id: Some("workitem/mikeacjones/demo-repo/issue/1".into()),
        })
        .unwrap();

    // Reference time: 2026-12-09T18:00:00Z = 1_796_839_200
    let now_secs = 1_796_839_200u64;
    let summaries = vec![
        // Already seen -> should be skipped without calling get_hook_delivery
        HookDeliverySummary {
            id: 100,
            guid: "guid-already-seen".into(),
            delivered_at: "2026-12-09T17:55:00Z".into(),
            redelivery: false,
            duration: 0.1,
            status: "OK".into(),
            status_code: 202,
            event: "issues".into(),
            action: Some("opened".into()),
            installation_id: None,
            repository_id: None,
        },
        // Missed recent delivery -> MUST be fetched & replayed
        HookDeliverySummary {
            id: 101,
            guid: "guid-missed-recent".into(),
            delivered_at: "2026-12-09T17:50:00Z".into(),
            redelivery: false,
            duration: 0.2,
            status: "failed".into(),
            status_code: 502,
            event: "issues".into(),
            action: Some("labeled".into()),
            installation_id: None,
            repository_id: None,
        },
        // Outside 2h lookback window -> ignored
        HookDeliverySummary {
            id: 99,
            guid: "guid-too-old".into(),
            delivered_at: "2026-12-09T14:00:00Z".into(),
            redelivery: false,
            duration: 0.2,
            status: "failed".into(),
            status_code: 502,
            event: "issues".into(),
            action: Some("opened".into()),
            installation_id: None,
            repository_id: None,
        },
    ];

    let mut details = BTreeMap::new();
    details.insert(
        101,
        HookDeliveryDetail {
            id: 101,
            guid: "guid-missed-recent".into(),
            delivered_at: "2026-12-09T17:50:00Z".into(),
            event: "issues".into(),
            action: Some("labeled".into()),
            status: "failed".into(),
            status_code: 502,
            request: HookDeliveryRequest {
                headers: BTreeMap::new(),
                payload: json!({
                    "action": "labeled",
                    "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                    "issue": { "number": 27 },
                    "sender": { "login": "mikeacjones" }
                }),
            },
        },
    );

    let source = Arc::new(MockDeliverySource {
        owners: vec!["mikeacjones".into()],
        summaries,
        details,
        fetched_ids: Mutex::new(Vec::new()),
        fail_list: false,
    });
    let replayer = GitHubWebhookReplayer::new(source.clone(), processor.clone());

    let out = replayer
        .replay_at(
            ReplayMissedWebhooksInput {
                owner_filter: None,
                lookback_minutes: 120,
            },
            now_secs,
        )
        .await
        .expect("replay should succeed");

    assert_eq!(out.scanned, 2);
    assert_eq!(out.replayed, 1);
    assert_eq!(out.deduplicated, 1);
    assert_eq!(*source.fetched_ids.lock().unwrap(), vec![101]);
    assert_eq!(dispatcher.calls.lock().unwrap().len(), 1);
    assert_eq!(
        dispatcher.calls.lock().unwrap()[0].0.workitem_id,
        "workitem/mikeacjones/demo-repo/issue/27"
    );

    // Re-running replay is 100% idempotent (0 new dispatches)
    let out2 = replayer
        .replay_at(
            ReplayMissedWebhooksInput {
                owner_filter: None,
                lookback_minutes: 120,
            },
            now_secs,
        )
        .await
        .unwrap();
    assert_eq!(out2.replayed, 0);
    assert_eq!(out2.deduplicated, 2);
    assert_eq!(dispatcher.calls.lock().unwrap().len(), 1);

    // Persistent API error reports OpsFaultClass::IngressReplayFailed via OpsAlertSink
    let ops_sink = Arc::new(RecordingOpsSink::default());
    let failing_source = Arc::new(MockDeliverySource {
        owners: vec!["mikeacjones".into()],
        summaries: vec![],
        details: BTreeMap::new(),
        fetched_ids: Mutex::new(Vec::new()),
        fail_list: true,
    });
    let failing_replayer =
        GitHubWebhookReplayer::new(failing_source, processor).with_ops_sink(ops_sink.clone());

    let err = failing_replayer
        .replay(ReplayMissedWebhooksInput {
            owner_filter: None,
            lookback_minutes: 120,
        })
        .await;
    assert!(err.is_err());
    let reports = ops_sink.reports.lock().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].class, OpsFaultClass::IngressReplayFailed);
}
