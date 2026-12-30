use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use tsf_activities::webhook::{
    GitHubWebhookReplayer, IncomingWebhookDelivery, StaticProjectsProvider, WEBHOOK_DELIVERY_TTL_MS,
    WebhookProcessOutcome, WebhookProcessor, WebhookTriggerClient,
    is_temporal_workflow_not_running_error,
};
use tsf_activities::{OpsAlertSink, WebhookReplayExecutor, github_error_to_activity_error};
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{
    GitHubError, HookDeliveryDetail, HookDeliveryRequest, HookDeliverySummary, HumanSurface,
    OpsFaultReport, OpsIssueSummary, WebhookDeliverySource,
};
use tsf_adapters::ledger::{ProjectQuarantineRow, RunsLedger, WebhookDeliveryRow};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::fault::FaultCode;
use tsf_policy::webhook::WebhookDropReason;
use tsf_workflows::activities::ReplayMissedWebhooksInput;
use tsf_workflows::release_staging::ReleaseStagingWorkflowInput;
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
struct RecordingTriggerClient {
    calls: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
    fail_next: Mutex<bool>,
}

impl WebhookTriggerClient for RecordingTriggerClient {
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
    rate_limit_list: Option<Duration>,
    rate_limit_detail: Option<Duration>,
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
            if let Some(retry_after) = self.rate_limit_list {
                return Err(GitHubError::RateLimited {
                    status: 429,
                    retry_after,
                    message: "secondary rate limit".into(),
                });
            }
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
            if let Some(retry_after) = self.rate_limit_detail {
                return Err(GitHubError::RateLimited {
                    status: 403,
                    retry_after,
                    message: "primary rate limit exhausted".into(),
                });
            }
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

    let trigger_client = Arc::new(RecordingTriggerClient::default());
    let processor = WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client.clone(),
    );

    let payload = json!({
        "action": "labeled",
        "label": { "name": "tsf:ready" },
        "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 7, "labels": [{ "name": "tsf:ready" }] },
        "sender": { "login": "mikeacjones" }
    });

    // Simulate transient Temporal failure -> claim MUST be rolled back
    *trigger_client.fail_next.lock().unwrap() = true;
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
    assert_eq!(trigger_client.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn replayer_replays_unseen_recent_deliveries_skips_seen_and_old_and_reports_ops_fault_on_error() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger_client = Arc::new(RecordingTriggerClient::default());
    let processor = Arc::new(WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client.clone(),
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
                    "label": { "name": "tsf:ready" },
                    "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                    "issue": { "number": 27, "labels": [{ "name": "tsf:ready" }] },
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
        rate_limit_list: None,
        rate_limit_detail: None,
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
    assert_eq!(trigger_client.calls.lock().unwrap().len(), 1);
    assert_eq!(
        trigger_client.calls.lock().unwrap()[0].0.workitem_id,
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
    assert_eq!(trigger_client.calls.lock().unwrap().len(), 1);

    // Persistent API error reports FaultCode::IngressReplayFailed via OpsAlertSink
    let ops_sink = Arc::new(RecordingOpsSink::default());
    let failing_source = Arc::new(MockDeliverySource {
        owners: vec!["mikeacjones".into()],
        summaries: vec![],
        details: BTreeMap::new(),
        fetched_ids: Mutex::new(Vec::new()),
        fail_list: true,
        rate_limit_list: None,
        rate_limit_detail: None,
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
    assert_eq!(reports[0].fault_code, FaultCode::IngressReplayFailed);
}

#[tokio::test]
async fn rate_limited_replay_maps_retry_after_to_application_failure_next_retry_delay() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger_client = Arc::new(RecordingTriggerClient::default());
    let processor = Arc::new(WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client,
    ));
    let ops_sink = Arc::new(RecordingOpsSink::default());

    // 1. Rate-limited list_hook_deliveries preserves next_retry_delay = 42s and stays retryable
    let list_limited = Arc::new(MockDeliverySource {
        owners: vec!["mikeacjones".into()],
        summaries: vec![],
        details: BTreeMap::new(),
        fetched_ids: Mutex::new(Vec::new()),
        fail_list: false,
        rate_limit_list: Some(Duration::from_secs(42)),
        rate_limit_detail: None,
    });
    let replayer = GitHubWebhookReplayer::new(list_limited, processor.clone())
        .with_ops_sink(ops_sink.clone());

    let err = replayer
        .replay_at(
            ReplayMissedWebhooksInput {
                owner_filter: None,
                lookback_minutes: 120,
            },
            1_796_839_200,
        )
        .await
        .expect_err("rate-limited replay must return retryable ApplicationFailure");

    match err {
        ActivityError::Application(app) => {
            assert!(!app.is_non_retryable(), "rate limit error must be retryable");
            assert_eq!(app.next_retry_delay(), Some(Duration::from_secs(42)));
            assert_eq!(app.type_name(), Some("UpstreamOverloaded"));
        }
        other => panic!("expected ActivityError::Application, got {other:?}"),
    }
    assert!(
        ops_sink.reports.lock().unwrap().is_empty(),
        "transient GitHub rate limit must not fire noisy tsf:ops alert"
    );

    // 2. Rate-limited get_hook_delivery preserves next_retry_delay = 75s
    let detail_limited = Arc::new(MockDeliverySource {
        owners: vec!["mikeacjones".into()],
        summaries: vec![HookDeliverySummary {
            id: 202,
            guid: "guid-rate-limited".into(),
            delivered_at: "2026-12-09T17:58:00Z".into(),
            redelivery: false,
            duration: 0.1,
            status: "failed".into(),
            status_code: 502,
            event: "issues".into(),
            action: Some("opened".into()),
            installation_id: None,
            repository_id: None,
        }],
        details: BTreeMap::new(),
        fetched_ids: Mutex::new(Vec::new()),
        fail_list: false,
        rate_limit_list: None,
        rate_limit_detail: Some(Duration::from_secs(75)),
    });
    let detail_replayer = GitHubWebhookReplayer::new(detail_limited, processor);
    let err2 = detail_replayer
        .replay_at(
            ReplayMissedWebhooksInput {
                owner_filter: None,
                lookback_minutes: 120,
            },
            1_796_839_200,
        )
        .await
        .expect_err("rate-limited detail fetch must return retryable ApplicationFailure");

    match err2 {
        ActivityError::Application(app) => {
            assert!(!app.is_non_retryable());
            assert_eq!(app.next_retry_delay(), Some(Duration::from_secs(75)));
            assert_eq!(app.type_name(), Some("UpstreamOverloaded"));
        }
        other => panic!("expected ActivityError::Application, got {other:?}"),
    }

    // 3. Direct helper github_error_to_activity_error preserves Retry-After
    let mapped = github_error_to_activity_error(
        "publish_check_run",
        GitHubError::RateLimited {
            status: 429,
            retry_after: Duration::from_secs(19),
            message: "slow down".into(),
        },
    );
    match mapped {
        ActivityError::Application(app) => {
            assert!(!app.is_non_retryable());
            assert_eq!(app.next_retry_delay(), Some(Duration::from_secs(19)));
            assert_eq!(app.type_name(), Some("UpstreamOverloaded"));
        }
        other => panic!("expected ActivityError::Application, got {other:?}"),
    }
}

#[tokio::test]
async fn processor_deduplicates_tsf_ui_write_through_echoes_and_consumes_one_shot_label_claims() {
    use tsf_policy::ui::{
        ui_echo_delivery_key_for_comment, ui_echo_delivery_key_for_issue_label,
        ui_echo_delivery_key_for_pr_review,
    };

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger_client = Arc::new(RecordingTriggerClient::default());
    let processor = WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger_client.clone(),
    );
    let now_ms = 1_800_000_000_000_i64;

    // Seed UI write-through echo claims in `webhook_deliveries` for:
    // - comment #551 (`/tsf retry`)
    // - PR review #882 (`changes_requested`)
    // - issue #7 label promotion (`tsf:ready`)
    {
        let g = ledger.lock().unwrap();
        for (key, ev_type) in [
            (
                ui_echo_delivery_key_for_comment("mikeacjones", "demo-repo", 551),
                "issue_comment",
            ),
            (
                ui_echo_delivery_key_for_pr_review("mikeacjones", "demo-repo", 882),
                "pull_request_review",
            ),
            (
                ui_echo_delivery_key_for_issue_label("mikeacjones", "demo-repo", 7, "tsf:ready"),
                "issues",
            ),
        ] {
            assert!(
                g.record_webhook_delivery(&WebhookDeliveryRow {
                    delivery_guid: key,
                    owner_app: "mikeacjones".into(),
                    event_type: ev_type.into(),
                    repo: "mikeacjones/demo-repo".into(),
                    received_at_ms: now_ms,
                    dispatched_workflow_id: Some(
                        "workitem/mikeacjones/demo-repo/issue/7".into()
                    ),
                })
                .unwrap()
            );
        }
    }

    // 1. Inbound GitHub webhook echo for comment #551 arrives with a fresh X-GitHub-Delivery UUID -> Duplicate!
    let comment_echo = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "gh-uuid-comment-551".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 7, "body": "Spec" },
                "comment": { "id": 551, "body": "/tsf retry" },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 300,
        })
        .await
        .unwrap();
    assert_eq!(comment_echo, WebhookProcessOutcome::Duplicate);
    assert!(processor.has_delivery("gh-uuid-comment-551").unwrap());

    // 2. Inbound GitHub webhook echo for PR review #882 -> Duplicate!
    let review_echo = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "gh-uuid-review-882".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request_review".into(),
            payload: json!({
                "action": "submitted",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "pull_request": {
                    "number": 19,
                    "body": "<!-- tsf-workitem: issue/7 -->\nCloses #7",
                    "head": { "ref": "tsf/issue-7-demo", "sha": "sha19" },
                    "base": { "ref": "main", "sha": "base1" }
                },
                "review": { "id": 882, "state": "changes_requested", "body": "Fix edge case" },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 400,
        })
        .await
        .unwrap();
    assert_eq!(review_echo, WebhookProcessOutcome::Duplicate);

    // 3. Inbound GitHub webhook echo for `tsf:ready` label on issue #7 -> Duplicate AND consumes one-shot label echo!
    let label_payload = json!({
        "action": "labeled",
        "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 7, "body": "Spec", "labels": [{ "name": "tsf:ready" }] },
        "label": { "name": "tsf:ready" },
        "sender": { "login": "mikeacjones" }
    });
    let label_echo = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "gh-uuid-label-1".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: label_payload.clone(),
            received_at_ms: now_ms + 500,
        })
        .await
        .unwrap();
    assert_eq!(label_echo, WebhookProcessOutcome::Duplicate);
    assert_eq!(trigger_client.calls.lock().unwrap().len(), 0);

    // 4. Subsequent re-application of `tsf:ready` on a later epoch (`gh-uuid-label-2`) dispatches normally!
    let later_relabel = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "gh-uuid-label-2".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: label_payload,
            received_at_ms: now_ms + 60_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        later_relabel,
        WebhookProcessOutcome::Dispatched { .. }
    ));
    assert_eq!(trigger_client.calls.lock().unwrap().len(), 1);
}

#[derive(Default)]
struct SplitModeTriggerClient {
    started: Mutex<Vec<(String, String, Option<String>)>>,
    signaled_existing: Mutex<Vec<(String, String, Option<String>)>>,
    running_workflows: Mutex<std::collections::BTreeSet<String>>,
}

impl WebhookTriggerClient for SplitModeTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.running_workflows
                .lock()
                .unwrap()
                .insert(input.workitem_id.clone());
            self.started
                .lock()
                .unwrap()
                .push((input.workitem_id, signal.event_type, signal.action));
            Ok(())
        })
    }

    fn signal_existing_workitem<'a>(
        &'a self,
        workflow_id: String,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            self.signaled_existing.lock().unwrap().push((
                workflow_id.clone(),
                signal.event_type,
                signal.action,
            ));
            Ok(self.running_workflows.lock().unwrap().contains(&workflow_id))
        })
    }
}

#[tokio::test]
async fn terminal_closed_webhooks_use_signal_only_and_never_respawn_completed_workitem() {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger = Arc::new(SplitModeTriggerClient::default());
    let processor = WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger.clone(),
    );
    let now_ms = 1_800_100_000_000i64;

    // 1. `issues.closed` on an issue with no running workflow -> signal-only, IgnoredNoRunningWorkflow (NEVER signal_with_start).
    let out_issue_closed = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-70-issue-closed".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 655, "state": "closed", "state_reason": "completed", "labels": [{ "name": "tsf:ready" }] },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms,
        })
        .await
        .unwrap();
    assert_eq!(
        out_issue_closed,
        WebhookProcessOutcome::IgnoredNoRunningWorkflow {
            workflow_id: "workitem/mikeacjones/demo-repo/issue/655".into(),
        }
    );

    // 2. `pull_request.closed` arriving milliseconds later for PR linked to #655 -> signal-only, NEVER respawns zombie!
    let out_pr_closed = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-70-pr-closed".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "pull_request": {
                    "number": 729,
                    "merged": true,
                    "body": "Closes #655\n\n<!-- tsf-workitem: issue/655 -->",
                    "head": { "ref": "tsf/issue-655-fix", "sha": "abc655" },
                    "base": { "ref": "main", "sha": "base000" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 50,
        })
        .await
        .unwrap();
    assert_eq!(
        out_pr_closed,
        WebhookProcessOutcome::IgnoredNoRunningWorkflow {
            workflow_id: "workitem/mikeacjones/demo-repo/issue/655".into(),
        }
    );
    assert!(
        trigger.started.lock().unwrap().is_empty(),
        "terminal closed webhooks must NEVER invoke signal_with_start_workitem"
    );
    assert_eq!(trigger.signaled_existing.lock().unwrap().len(), 2);

    // 3. When a workflow IS still running, `issues.closed` is delivered via signal_existing_workitem -> Dispatched!
    trigger
        .running_workflows
        .lock()
        .unwrap()
        .insert("workitem/mikeacjones/demo-repo/issue/656".into());
    let out_running_close = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-70-running-close".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 656, "state": "closed", "labels": [] },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 100,
        })
        .await
        .unwrap();
    assert!(matches!(
        out_running_close,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "workitem/mikeacjones/demo-repo/issue/656"
    ));
    assert!(trigger.started.lock().unwrap().is_empty());
}

#[tokio::test]
async fn non_enrolling_webhooks_on_unlabeled_issues_use_signal_only_while_ready_label_and_slash_commands_enroll()
 {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger = Arc::new(SplitModeTriggerClient::default());
    let processor = WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger.clone(),
    );
    let now_ms = 1_800_200_000_000i64;

    // 1. Plain human comment on unlabeled issue #398 -> signal-only, no workflow started!
    let plain_comment = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-73-plain-comment".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 398, "state": "open", "body": "Human discussion", "labels": [] },
                "comment": { "id": 9001, "body": "Looks good, let's discuss tomorrow.", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms,
        })
        .await
        .unwrap();
    assert_eq!(
        plain_comment,
        WebhookProcessOutcome::IgnoredNoRunningWorkflow {
            workflow_id: "workitem/mikeacjones/demo-repo/issue/398".into(),
        }
    );

    // 2. `issues.edited`, `issues.unlabeled`, unlabeled `issues.opened`, and non-tsf `issues.labeled` -> all signal-only!
    for (guid, payload) in [
        (
            "guid-73-edited",
            json!({
                "action": "edited",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 398, "state": "open", "body": "Edited body", "labels": [] },
                "sender": { "login": "mikeacjones" }
            }),
        ),
        (
            "guid-73-unlabeled",
            json!({
                "action": "unlabeled",
                "label": { "name": "bug" },
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 398, "state": "open", "body": "Edited body", "labels": [] },
                "sender": { "login": "mikeacjones" }
            }),
        ),
        (
            "guid-73-opened-unlabeled",
            json!({
                "action": "opened",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 399, "state": "open", "body": "Regular bug report", "labels": [{ "name": "bug" }] },
                "sender": { "login": "mikeacjones" }
            }),
        ),
        (
            "guid-73-labeled-bug",
            json!({
                "action": "labeled",
                "label": { "name": "bug" },
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 399, "state": "open", "body": "Regular bug report", "labels": [{ "name": "bug" }] },
                "sender": { "login": "mikeacjones" }
            }),
        ),
    ] {
        let out = processor
            .process_delivery(IncomingWebhookDelivery {
                delivery_guid: guid.into(),
                owner_app: "mikeacjones".into(),
                event_type: "issues".into(),
                payload,
                received_at_ms: now_ms + 10,
            })
            .await
            .unwrap();
        assert!(
            matches!(out, WebhookProcessOutcome::IgnoredNoRunningWorkflow { .. }),
            "non-enrolling event {guid} must not start workflow, got {out:?}"
        );
    }
    assert!(
        trigger.started.lock().unwrap().is_empty(),
        "zero workflows should have been started by non-enrolling events"
    );

    // 3. Adding `tsf:ready` label DOES enroll via `signal_with_start_workitem`!
    let ready_out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-73-ready-label".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "labeled",
                "label": { "name": "tsf:ready" },
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 398, "state": "open", "body": "Ready spec", "labels": [{ "name": "tsf:ready" }] },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 20,
        })
        .await
        .unwrap();
    assert!(matches!(
        ready_out,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "workitem/mikeacjones/demo-repo/issue/398"
    ));
    assert_eq!(trigger.started.lock().unwrap().len(), 1);

    // 4. Plain human comment on ALREADY-RUNNING workflow #398 (e.g. answering NeedsClarification) IS delivered via signal-only!
    let reply_out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-73-clarification-reply".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 398, "state": "open", "body": "Ready spec", "labels": [{ "name": "tsf:ready" }] },
                "comment": { "id": 9002, "body": "Use option 1 please.", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 30,
        })
        .await
        .unwrap();
    assert!(matches!(
        reply_out,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "workitem/mikeacjones/demo-repo/issue/398"
    ));
    assert_eq!(
        trigger.started.lock().unwrap().len(),
        1,
        "clarification reply must use signal_existing_workitem, not signal_with_start_workitem"
    );

    // 5. Explicit `/tsf retry` slash command on issue #400 DOES enroll via `signal_with_start_workitem`!
    let slash_out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-73-slash-cmd".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 400, "state": "open", "body": "Spec", "labels": [] },
                "comment": { "id": 9003, "body": "/tsf retry", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 40,
        })
        .await
        .unwrap();
    assert!(matches!(
        slash_out,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "workitem/mikeacjones/demo-repo/issue/400"
    ));
    assert_eq!(trigger.started.lock().unwrap().len(), 2);
}

#[derive(Default)]
struct RecordingStageReleaseTriggerClient {
    workitem_starts: Mutex<Vec<WorkItemWorkflowInput>>,
    workitem_signals: Mutex<Vec<String>>,
    release_staging_starts: Mutex<Vec<(String, ReleaseStagingWorkflowInput)>>,
}

impl WebhookTriggerClient for RecordingStageReleaseTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        _signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.workitem_starts.lock().unwrap().push(input);
        Box::pin(async { Ok(()) })
    }

    fn signal_existing_workitem<'a>(
        &'a self,
        workflow_id: String,
        _signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        self.workitem_signals.lock().unwrap().push(workflow_id);
        Box::pin(async { Ok(true) })
    }

    fn start_release_staging<'a>(
        &'a self,
        workflow_id: String,
        input: ReleaseStagingWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.release_staging_starts
            .lock()
            .unwrap()
            .push((workflow_id, input));
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct RecordingCommentSurface {
    comments: Mutex<Vec<(String, String, u64, String)>>,
}

impl HumanSurface for RecordingCommentSurface {
    fn list_open_ops_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn create_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _title: &'a str,
        _body: &'a str,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(1) })
    }

    fn create_issue_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.comments.lock().unwrap().push((
            owner.to_string(),
            repo.to_string(),
            issue_number,
            body.to_string(),
        ));
        Box::pin(async { Ok(()) })
    }
}

fn seed_primary_mirror_with_tag(
    state_dir: &std::path::Path,
    owner: &str,
    repo: &str,
    tag: &str,
) -> String {
    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    let mirror_path = mirrors.repo_mirror_path(owner, repo).unwrap();
    std::fs::create_dir_all(&mirror_path).unwrap();
    let run = |cwd: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "tag.forceSignAnnotated=false",
            ])
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run(&mirror_path, &["init", "--bare", "--initial-branch=main"]);

    let work = state_dir.join("seed-work");
    std::fs::create_dir_all(&work).unwrap();
    run(&work, &["init", "--initial-branch=main"]);
    std::fs::write(work.join("README.md"), "demo\n").unwrap();
    run(&work, &["add", "."]);
    run(&work, &["commit", "-m", "v1"]);
    run(&work, &["tag", tag]);
    std::fs::write(work.join("CHANGELOG.md"), "next\n").unwrap();
    run(&work, &["add", "."]);
    run(&work, &["commit", "-m", "fix: next patch"]);
    let head_sha = run(&work, &["rev-parse", "HEAD"]);
    run(&work, &["remote", "add", "origin", mirror_path.to_str().unwrap()]);
    run(&work, &["push", "origin", "main", "--tags"]);
    head_sha
}

fn stage_release_projects(testflight_enabled: bool) -> ProjectsConfig {
    ProjectsConfig::from_toml_str(&format!(
        r#"
version = 1

[[projects]]
project_id = "demo-ios"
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

[projects.testflight]
enabled = {testflight_enabled}
team_id = "TEAM123456"
asc_app_id = "6500000001"
bundle_id = "com.example.SpokenShelf"
scheme = "SpokenShelf"
internal_group_ids = ["group-internal-qa"]
build_number_floor = 10

[projects.testflight.profiles]
"com.example.SpokenShelf" = "SpokenShelf AppStore"
"#
    ))
    .unwrap()
}

#[tokio::test]
async fn stage_release_slash_command_dispatches_release_staging_and_skips_workitem() {
    let tmp = tempfile::tempdir().unwrap();
    let head_sha = seed_primary_mirror_with_tag(tmp.path(), "mikeacjones", "demo-repo", "v2.1.0");
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger = Arc::new(RecordingStageReleaseTriggerClient::default());
    let github = Arc::new(RecordingCommentSurface::default());
    let now_ms = 1_796_900_000_000i64;

    // 1. Fail closed when [projects.testflight].enabled = false and guide operator cleanly.
    let disabled_processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(stage_release_projects(false))),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_state_dir(tmp.path().to_path_buf())
    .with_github_surface(Arc::clone(&github) as Arc<dyn HumanSurface>);

    let refused = disabled_processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-stage-release-disabled".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 55, "state": "open", "body": "Release tracker", "labels": [] },
                "comment": { "id": 1001, "body": "/tsf stage-release patch", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms,
        })
        .await
        .unwrap();
    assert!(matches!(
        refused,
        WebhookProcessOutcome::Dropped {
            reason: WebhookDropReason::InvalidSlashCommand { .. }
        }
    ));
    assert!(trigger.release_staging_starts.lock().unwrap().is_empty());
    assert!(trigger.workitem_starts.lock().unwrap().is_empty());
    assert!(
        github
            .comments
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .3
            .contains("scripts/setup-ios-release-staging.sh")
    );

    // 2. Authorized operator with testflight.enabled = true dispatches ReleaseStagingWorkflow
    //    with resolved version, generation, and source_sha, and NEVER starts a WorkItemWorkflow.
    let enabled_processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(stage_release_projects(true))),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_state_dir(tmp.path().to_path_buf())
    .with_github_surface(Arc::clone(&github) as Arc<dyn HumanSurface>);

    let out = enabled_processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-stage-release-patch".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 55, "state": "open", "body": "Release tracker", "labels": [] },
                "comment": { "id": 1002, "body": "/tsf stage-release patch", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms + 1_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        out,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "release-stage/mikeacjones/demo-repo/2.1.1"
    ));

    let starts = trigger.release_staging_starts.lock().unwrap();
    assert_eq!(starts.len(), 1);
    let (wf_id, wf_input) = &starts[0];
    assert_eq!(wf_id, "release-stage/mikeacjones/demo-repo/2.1.1");
    assert_eq!(wf_input.project_id, "demo-ios");
    assert_eq!(wf_input.version, "2.1.1");
    assert_eq!(wf_input.generation, 1);
    assert_eq!(wf_input.source_sha, head_sha);
    assert_eq!(wf_input.operator_login, "mikeacjones");
    assert!(!wf_input.skip_testflight);
    assert!(wf_input.skip_public_pr);

    assert!(
        trigger.workitem_starts.lock().unwrap().is_empty(),
        "/tsf stage-release MUST NOT start a WorkItemWorkflow"
    );
    assert!(
        trigger.workitem_signals.lock().unwrap().is_empty(),
        "/tsf stage-release MUST NOT signal a WorkItemWorkflow"
    );
    assert!(
        github
            .comments
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .3
            .contains("release-stage/mikeacjones/demo-repo/2.1.1")
    );
}

#[tokio::test]
async fn stage_release_slash_command_drops_unauthorized_author() {
    let tmp = tempfile::tempdir().unwrap();
    let _head_sha = seed_primary_mirror_with_tag(tmp.path(), "mikeacjones", "demo-repo", "v2.1.0");
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger = Arc::new(RecordingStageReleaseTriggerClient::default());
    let processor = WebhookProcessor::new(
        ledger,
        Arc::new(StaticProjectsProvider::new(stage_release_projects(true))),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_state_dir(tmp.path().to_path_buf());

    let out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-stage-release-unauth".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 55, "state": "open", "body": "Release tracker", "labels": [] },
                "comment": { "id": 1003, "body": "/tsf stage-release patch", "user": { "login": "random-user" } },
                "sender": { "login": "random-user" }
            }),
            received_at_ms: 1_796_900_010_000,
        })
        .await
        .unwrap();
    assert_eq!(
        out,
        WebhookProcessOutcome::Dropped {
            reason: WebhookDropReason::UnauthorizedSlashCommand {
                author: "random-user".into()
            }
        }
    );
    assert!(
        trigger.release_staging_starts.lock().unwrap().is_empty(),
        "unauthorized user MUST NEVER dispatch start_release_staging"
    );
    assert!(trigger.workitem_starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn stage_release_syncs_stale_mirrors_fresh_and_fails_closed_on_tag_or_base_check_errors() {
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::git_mirror::{GitAuth, MirrorSyncRequest};
    use tsf_adapters::ledger::BaseCheckCacheRow;

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_dir = tmp.path().join("remotes");
    let primary_remote = remotes_dir.join("mikeacjones__demo-repo.git");
    let public_remote = remotes_dir.join("mikeacjones__demo-public.git");
    std::fs::create_dir_all(&primary_remote).unwrap();
    std::fs::create_dir_all(&public_remote).unwrap();

    let run = |dir: &std::path::Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgSign=false"])
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run(&primary_remote, &["init", "--bare", "--initial-branch=main"]);
    run(&public_remote, &["init", "--bare", "--initial-branch=main"]);

    let tsf_toml = "[git]\nbase_branch = \"main\"\n";
    let primary_work = tmp.path().join("primary_work");
    std::fs::create_dir_all(&primary_work).unwrap();
    run(&primary_work, &["init", "--initial-branch=main"]);
    std::fs::write(primary_work.join(".tsf.toml"), tsf_toml).unwrap();
    std::fs::write(primary_work.join("README.md"), "v2.0.0\n").unwrap();
    run(&primary_work, &["add", "."]);
    run(&primary_work, &["commit", "-m", "v2.0.0"]);
    run(&primary_work, &["tag", "v2.0.0"]);
    run(&primary_work, &["remote", "add", "origin", primary_remote.to_str().unwrap()]);
    run(&primary_work, &["push", "origin", "main", "--tags"]);

    let public_work = tmp.path().join("public_work");
    std::fs::create_dir_all(&public_work).unwrap();
    run(&public_work, &["init", "--initial-branch=main"]);
    std::fs::write(public_work.join("README.md"), "public v2.0.0\n").unwrap();
    run(&public_work, &["add", "."]);
    run(&public_work, &["commit", "-m", "public v2.0.0"]);
    run(&public_work, &["tag", "v2.0.0"]);
    run(&public_work, &["remote", "add", "origin", public_remote.to_str().unwrap()]);
    run(&public_work, &["push", "origin", "main", "--tags"]);

    // Seed mirrors at v2.0.0 so they have `remote.origin.url` pointing to the local remotes.
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo-repo".into(),
            remote_url: primary_remote.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/tags/*:refs/tags/*".into()],
            target_rev: None,
        })
        .unwrap();
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo-public".into(),
            remote_url: public_remote.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/tags/*:refs/tags/*".into()],
            target_rev: None,
        })
        .unwrap();

    // Advance primary remote with a brand-new commit AND tag v2.1.0 AFTER the mirrors were cached!
    std::fs::write(primary_work.join("README.md"), "v2.1.0\n").unwrap();
    run(&primary_work, &["add", "."]);
    run(&primary_work, &["commit", "-m", "v2.1.0"]);
    run(&primary_work, &["tag", "v2.1.0"]);
    std::fs::write(primary_work.join("README.md"), "v2.1.1-dev\n").unwrap();
    run(&primary_work, &["add", "."]);
    run(&primary_work, &["commit", "-m", "fresh main commit"]);
    let fresh_sha = run(&primary_work, &["rev-parse", "HEAD"]);
    run(&primary_work, &["push", "origin", "main", "--tags"]);

    // Also push tag v2.1.1 onto public_release remote so stale public mirror would miss it!
    run(&public_work, &["tag", "v2.1.1"]);
    run(&public_work, &["push", "origin", "--tags"]);

    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "demo-ios"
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

[[projects.repos]]
owner = "mikeacjones"
name = "demo-public"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**"]
public_owned_paths = ["LICENSE", "README.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = []
ingest_public_issues = false

[projects.testflight]
enabled = true
team_id = "TEAM123456"
asc_app_id = "6500000001"
bundle_id = "com.example.SpokenShelf"
scheme = "SpokenShelf"
internal_group_ids = ["group-internal-qa"]
build_number_floor = 10

[projects.testflight.profiles]
"com.example.SpokenShelf" = "SpokenShelf AppStore"
"#,
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger = Arc::new(RecordingStageReleaseTriggerClient::default());
    let github = Arc::new(RecordingCommentSurface::default());
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects)),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_state_dir(state_dir.clone())
    .with_github_surface(Arc::clone(&github) as Arc<dyn HumanSurface>);

    // 1. `/tsf stage-release patch` syncs BOTH mirrors fresh -> resolves v2.1.1 (from fresh v2.1.0),
    //    then REFUSES because freshly synced `public_release` already has tag `v2.1.1`!
    let refused_pub_tag = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-stage-fresh-pub-collision".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 60, "state": "open", "body": "Release", "labels": [] },
                "comment": { "id": 2001, "body": "/tsf stage-release patch", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_910_000_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        refused_pub_tag,
        WebhookProcessOutcome::Dropped {
            reason: WebhookDropReason::InvalidSlashCommand { ref message }
        } if message.contains("v2.1.1") && message.contains("public_release")
    ));
    assert!(trigger.release_staging_starts.lock().unwrap().is_empty());

    // 2. `/tsf stage-release minor` (v2.2.0) succeeds and pins `fresh_sha` (NOT stale v2.0.0 sha)!
    let dispatched = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-stage-fresh-minor".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 60, "state": "open", "body": "Release", "labels": [] },
                "comment": { "id": 2002, "body": "/tsf stage-release minor", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_910_005_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        dispatched,
        WebhookProcessOutcome::Dispatched { ref workflow_id, .. }
            if workflow_id == "release-stage/mikeacjones/demo-repo/2.2.0"
    ));
    {
        let starts = trigger.release_staging_starts.lock().unwrap();
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0].1.source_sha, fresh_sha);
        assert_eq!(starts[0].1.version, "2.2.0");
    }

    // 3. Failing cached base Check for `fresh_sha` MUST fail closed!
    ledger
        .lock()
        .unwrap()
        .put_base_check_cache(&BaseCheckCacheRow {
            repo: "mikeacjones/demo-repo".into(),
            base_sha: fresh_sha.clone(),
            check_config_sha: sha256_hex(tsf_toml.as_bytes()),
            passed: false,
            failing_step: Some("swift-test".into()),
            failure_sig_hash: Some("deadbeef".into()),
            run_ulid: "01TESTRUN".into(),
            recorded_at_ms: 1_796_910_006_000,
            platform_fingerprint: None,
        })
        .unwrap();

    let refused_red_base = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-stage-red-base".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 60, "state": "open", "body": "Release", "labels": [] },
                "comment": { "id": 2003, "body": "/tsf stage-release major", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_910_007_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        refused_red_base,
        WebhookProcessOutcome::Dropped {
            reason: WebhookDropReason::InvalidSlashCommand { ref message }
        } if message.contains("failing cached base Check") && message.contains("swift-test")
    ));
    assert_eq!(trigger.release_staging_starts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn separate_github_ticket_tracker_normalizes_authoritative_signals_to_primary_while_refusing_stage_release() {
    #[derive(Default)]
    struct CapturingTrackerTrigger {
        starts: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
        signals: Mutex<Vec<(String, WorkItemSignal)>>,
        release_staging: Mutex<Vec<String>>,
    }
    impl WebhookTriggerClient for CapturingTrackerTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.starts.lock().unwrap().push((input, signal));
            Box::pin(async { Ok(()) })
        }
        fn signal_existing_workitem<'a>(
            &'a self,
            workflow_id: String,
            signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            self.signals.lock().unwrap().push((workflow_id, signal));
            Box::pin(async { Ok(true) })
        }
        fn start_release_staging<'a>(
            &'a self,
            workflow_id: String,
            _input: ReleaseStagingWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.release_staging.lock().unwrap().push(workflow_id);
            Box::pin(async { Ok(()) })
        }
    }

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "sep-gh-tracker-wf"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
ticket_tracker_repository = "org/tickets"

[[projects.repos]]
owner = "org"
name = "code"
role = "primary"
"#,
    )
    .unwrap();
    let trigger = Arc::new(CapturingTrackerTrigger::default());
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects)),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_operator_login("mikeacjones");

    // 1. `issues` `labeled` (`tsf:ready`) on `org/tickets#7` MUST dispatch to `org/code` with
    //    normalized primary source (`org/code`) so `WorkItemWorkflow` mailbox processes readiness!
    let ready_out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-sep-ready-7".into(),
            owner_app: "org".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "labeled",
                "repository": { "name": "tickets", "owner": { "login": "org" } },
                "sender": { "login": "mikeacjones" },
                "label": { "name": "tsf:ready" },
                "issue": {
                    "number": 7,
                    "state": "open",
                    "title": "Separate tracker issue",
                    "body": "Authoritative issue",
                    "labels": [{ "name": "tsf:ready" }]
                }
            }),
            received_at_ms: 1_796_910_010_000,
        })
        .await
        .unwrap();
    assert!(matches!(ready_out, WebhookProcessOutcome::Dispatched { .. }));

    // 2. `issues` `closed` on `org/tickets#7` MUST ALSO normalize to primary `org/code`!
    let closed_out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-sep-closed-7".into(),
            owner_app: "org".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "tickets", "owner": { "login": "org" } },
                "sender": { "login": "mikeacjones" },
                "issue": {
                    "number": 7,
                    "state": "closed",
                    "state_reason": "completed",
                    "title": "Separate tracker issue",
                    "body": "Authoritative issue",
                    "labels": [{ "name": "tsf:ready" }]
                }
            }),
            received_at_ms: 1_796_910_011_000,
        })
        .await
        .unwrap();
    assert!(matches!(closed_out, WebhookProcessOutcome::Dispatched { .. }));

    {
        let starts = trigger.starts.lock().unwrap();
        assert_eq!(starts.len(), 1, "expected tsf:ready to start workitem");
        assert_eq!(starts[0].0.owner, "org");
        assert_eq!(starts[0].0.repo, "code");
        assert_eq!(starts[0].1.source_owner.as_deref(), Some("org"));
        assert_eq!(
            starts[0].1.source_repo.as_deref(),
            Some("code"),
            "tsf:ready signal must normalize source_repo to primary so WorkItemWorkflow mailbox processes readiness"
        );
        assert_eq!(starts[0].1.label.as_deref(), Some("tsf:ready"));

        let signals = trigger.signals.lock().unwrap();
        assert_eq!(signals.len(), 1, "expected closed event to signal existing workitem");
        assert_eq!(signals[0].1.source_owner.as_deref(), Some("org"));
        assert_eq!(
            signals[0].1.source_repo.as_deref(),
            Some("code"),
            "closed signal must normalize source_repo to primary so WorkItemWorkflow mailbox processes authoritative ticket closure"
        );
        assert_eq!(signals[0].1.action.as_deref(), Some("closed"));
    }

    // 3. `/tsf stage-release patch` on `org/tickets#7` MUST STILL be refused as non-primary!
    let stage_refused = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-sep-stage-release-7".into(),
            owner_app: "org".into(),
            event_type: "issue_comment".into(),
            payload: json!({
                "action": "created",
                "repository": { "name": "tickets", "owner": { "login": "org" } },
                "issue": { "number": 7, "state": "open", "body": "Release", "labels": [] },
                "comment": { "id": 3001, "body": "/tsf stage-release patch", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_910_012_000,
        })
        .await
        .unwrap();
    assert!(
        matches!(
            stage_refused,
            WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { ref message }
            } if message.contains("primary repository")
        ),
        "expected /tsf stage-release on separate tracker repo org/tickets to be refused, got {stage_refused:?}"
    );
    assert!(
        trigger.release_staging.lock().unwrap().is_empty(),
        "/tsf stage-release on org/tickets MUST NOT start ReleaseStagingWorkflow"
    );
}

#[tokio::test]
async fn p4h_r19_same_slug_companion_pr_and_canonical_base_push_preserve_incoming_git_host() {
    #[derive(Default)]
    struct RecordingP4hTrigger {
        starts: Mutex<Vec<(WorkItemWorkflowInput, WorkItemSignal)>>,
        signals: Mutex<Vec<(String, WorkItemSignal)>>,
        base_checks: Mutex<Vec<(String, tsf_workflows::scheduled::ScheduledTriggerInput)>>,
    }

    impl WebhookTriggerClient for RecordingP4hTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.starts.lock().unwrap().push((input, signal));
            Box::pin(async { Ok(()) })
        }

        fn signal_existing_workitem<'a>(
            &'a self,
            workflow_id: String,
            signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            self.signals.lock().unwrap().push((workflow_id, signal));
            Box::pin(async { Ok(true) })
        }

        fn start_post_merge_base_check<'a>(
            &'a self,
            workflow_id: String,
            input: tsf_workflows::scheduled::ScheduledTriggerInput,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.base_checks.lock().unwrap().push((workflow_id, input));
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    // Project with:
    // - Primary `github:org/app`
    // - Same-slug companion `forgejo_local:org/app` (Phase 4 canonical `repository = "org/app"`)
    // - Distinct canonical companion `forgejo_local:org/lib` (`repository = "org/lib"`, empty raw owner/name)
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "multi-host-canonical"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "org/app"
role = "primary"

[[projects.repos]]
git_host = "forgejo_local"
repository = "org/app"
role = "companion_working"

[[projects.repos]]
git_host = "forgejo_local"
repository = "org/lib"
role = "companion_working"
"#;
    let projects = ProjectsConfig::from_toml_str(projects_toml).unwrap();
    let trigger = Arc::new(RecordingP4hTrigger::default());
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects)),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_operator_login("mikeacjones");

    // 1. P1-3: Linked Forgejo PR webhook from same-slug companion `forgejo_local:org/app`
    //    MUST populate `source_git_host: Some("forgejo_local")` (NOT `None`!).
    let pr_out = processor
        .process_forgejo_delivery(tsf_activities::webhook::IncomingForgejoWebhookDelivery {
            delivery_id: "fj-r19-same-slug-pr-1".into(),
            git_host: tsf_policy::identity::GitHostId::new("forgejo_local").unwrap(),
            web_base_url: "http://127.0.0.1:3000".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "opened",
                "repository": {
                    "name": "app",
                    "full_name": "org/app",
                    "default_branch": "main",
                    "owner": { "login": "org", "username": "org" }
                },
                "pull_request": {
                    "number": 77,
                    "title": "Companion change",
                    "body": "Closes #5",
                    "draft": true,
                    "head": { "sha": "fjhead7777777777777777777777777777777777", "ref": "tsf/issue-5" },
                    "base": { "sha": "fjbase0000000000000000000000000000000000", "ref": "main" }
                },
                "sender": { "login": "mikeacjones", "username": "mikeacjones" }
            }),
            received_at_ms: 1_796_920_000_000,
            tracker_bindings: Vec::new(),
        })
        .await
        .unwrap();
    assert!(matches!(pr_out, WebhookProcessOutcome::Dispatched { .. }));
    {
        let starts = trigger.starts.lock().unwrap();
        let signals = trigger.signals.lock().unwrap();
        let sig = starts
            .first()
            .map(|(_, s)| s)
            .or_else(|| signals.first().map(|(_, s)| s))
            .expect("expected dispatched signal for same-slug companion PR");
        assert_eq!(sig.source_owner.as_deref(), Some("org"));
        assert_eq!(sig.source_repo.as_deref(), Some("app"));
        assert_eq!(
            sig.source_git_host.as_deref(),
            Some("forgejo_local"),
            "same-slug Forgejo companion PR MUST preserve source_git_host = Some(\"forgejo_local\")"
        );
    }

    // 2. P1-4: Base-branch push on canonical `repository = "org/lib"` on `forgejo_local`
    //    MUST resolve `forgejo_local` via `resolve_repo_for_host` (NOT fall back to GitHub primary!).
    let push_out = processor
        .process_forgejo_delivery(tsf_activities::webhook::IncomingForgejoWebhookDelivery {
            delivery_id: "fj-r19-canonical-push-1".into(),
            git_host: tsf_policy::identity::GitHostId::new("forgejo_local").unwrap(),
            web_base_url: "http://127.0.0.1:3000".into(),
            event_type: "push".into(),
            payload: json!({
                "ref": "refs/heads/main",
                "before": "1111111111111111111111111111111111111111",
                "after": "2222222222222222222222222222222222222222",
                "repository": {
                    "name": "lib",
                    "full_name": "org/lib",
                    "default_branch": "main",
                    "owner": { "login": "org", "username": "org" }
                },
                "commits": [{ "id": "2222222222222222222222222222222222222222", "message": "feat: lib", "modified": ["src/lib.rs"] }],
                "sender": { "login": "mikeacjones", "username": "mikeacjones" }
            }),
            received_at_ms: 1_796_920_005_000,
            tracker_bindings: Vec::new(),
        })
        .await
        .unwrap();
    assert!(matches!(
        push_out,
        WebhookProcessOutcome::BaseBranchSwept { .. }
    ));
    {
        let base_checks = trigger.base_checks.lock().unwrap();
        assert_eq!(base_checks.len(), 1);
        match &base_checks[0].1.task_kind {
            tsf_workflows::scheduled::ScheduledTaskKind::PostMergeBaseCheck(chk) => {
                assert_eq!(chk.owner, "org");
                assert_eq!(chk.repo, "lib");
                assert_eq!(
                    chk.git_host.as_deref(),
                    Some("forgejo_local"),
                    "canonical repository='org/lib' Forgejo base push MUST propagate git_host = Some(\"forgejo_local\")"
                );
            }
            other => panic!("expected PostMergeBaseCheck, got {other:?}"),
        }
    }

    // 3. Round-20 P2-1: Concurrent mirrored pushes with the EXACT SAME SHA on `github:org/app`
    //    and `forgejo_local:org/app` MUST produce distinct scheduled workflow IDs!
    let gh_push_out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "gh-r20-mirror-push-1".into(),
            owner_app: "org".into(),
            event_type: "push".into(),
            payload: json!({
                "ref": "refs/heads/main",
                "before": "1111111111111111111111111111111111111111",
                "after": "3333333333333333333333333333333333333333",
                "repository": {
                    "name": "app",
                    "full_name": "org/app",
                    "default_branch": "main",
                    "owner": { "login": "org" }
                },
                "commits": [{ "id": "3333333333333333333333333333333333333333", "message": "feat: mirror", "modified": ["src/main.rs"] }],
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_920_010_000,
        })
        .await
        .unwrap();
    assert!(matches!(
        gh_push_out,
        WebhookProcessOutcome::BaseBranchSwept { .. }
    ));

    let fj_push_out = processor
        .process_forgejo_delivery(tsf_activities::webhook::IncomingForgejoWebhookDelivery {
            delivery_id: "fj-r20-mirror-push-1".into(),
            git_host: tsf_policy::identity::GitHostId::new("forgejo_local").unwrap(),
            web_base_url: "http://127.0.0.1:3000".into(),
            event_type: "push".into(),
            payload: json!({
                "ref": "refs/heads/main",
                "before": "1111111111111111111111111111111111111111",
                "after": "3333333333333333333333333333333333333333",
                "repository": {
                    "name": "app",
                    "full_name": "org/app",
                    "default_branch": "main",
                    "owner": { "login": "org", "username": "org" }
                },
                "commits": [{ "id": "3333333333333333333333333333333333333333", "message": "feat: mirror", "modified": ["src/main.rs"] }],
                "sender": { "login": "mikeacjones", "username": "mikeacjones" }
            }),
            received_at_ms: 1_796_920_011_000,
            tracker_bindings: Vec::new(),
        })
        .await
        .unwrap();
    assert!(matches!(
        fj_push_out,
        WebhookProcessOutcome::BaseBranchSwept { .. }
    ));
    {
        let base_checks = trigger.base_checks.lock().unwrap();
        assert_eq!(base_checks.len(), 3);
        let gh_wf_id = &base_checks[1].0;
        let fj_wf_id = &base_checks[2].0;
        assert_ne!(
            gh_wf_id, fj_wf_id,
            "identical-SHA pushes on github vs forgejo_local MUST get distinct scheduled workflow IDs"
        );
        assert!(gh_wf_id.contains("github/org/app/333333333333"));
        assert!(fj_wf_id.contains("forgejo_local/org/app/333333333333"));
    }

    // 4. Round-21 P2-3: Hyphenated owner/repo ambiguity (`github:org-a/lib` vs `github:org/a-lib`)
    //    MUST produce strictly distinct scheduled workflow IDs for identical SHAs!
    let projects_hyphen = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "hyphen-collision"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "org-a/lib"
role = "primary"

[[projects.repos]]
git_host = "github"
repository = "org/a-lib"
role = "companion_working"
"#,
    )
    .unwrap();
    let hyphen_trigger = Arc::new(RecordingP4hTrigger::default());
    let hyphen_proc = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects_hyphen)),
        Arc::clone(&hyphen_trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_operator_login("mikeacjones");
    for (guid, owner, repo) in [
        ("gh-r21-hyphen-1", "org-a", "lib"),
        ("gh-r21-hyphen-2", "org", "a-lib"),
    ] {
        let out = hyphen_proc
            .process_delivery(IncomingWebhookDelivery {
                delivery_guid: guid.into(),
                owner_app: owner.into(),
                event_type: "push".into(),
                payload: json!({
                    "ref": "refs/heads/main",
                    "before": "1111111111111111111111111111111111111111",
                    "after": "4444444444444444444444444444444444444444",
                    "repository": {
                        "name": repo,
                        "full_name": format!("{owner}/{repo}"),
                        "default_branch": "main",
                        "owner": { "login": owner }
                    },
                    "commits": [{ "id": "4444444444444444444444444444444444444444", "message": "feat: hyphen", "modified": ["src/lib.rs"] }],
                    "sender": { "login": "mikeacjones" }
                }),
                received_at_ms: 1_796_920_020_000,
            })
            .await
            .unwrap();
        assert!(matches!(out, WebhookProcessOutcome::BaseBranchSwept { .. }));
    }
    {
        let checks = hyphen_trigger.base_checks.lock().unwrap();
        assert_eq!(checks.len(), 2);
        assert_ne!(
            checks[0].0, checks[1].0,
            "github:org-a/lib and github:org/a-lib MUST NOT collide on scheduled workflow ID"
        );
        assert!(checks[0].0.contains("github/org-a/lib/444444444444"));
        assert!(checks[1].0.contains("github/org/a-lib/444444444444"));
    }
}

/// Round 10 P1-4: When Temporal workflow start fails for a default-branch `check_run.rerequested`
/// delivery, the error MUST propagate, the delivery GUID claim MUST be released from
/// `RunsLedger`, and a subsequent redelivery with the exact same GUID MUST succeed!
#[tokio::test]
async fn round10_p1_4_base_branch_check_rerun_dispatch_failure_releases_delivery_guid_for_redelivery()
{
    use std::sync::atomic::{AtomicBool, Ordering};

    struct ToggleBaseCheckTrigger {
        fail_base_check: AtomicBool,
        base_checks: Mutex<Vec<(String, tsf_workflows::scheduled::ScheduledTriggerInput)>>,
    }

    impl WebhookTriggerClient for ToggleBaseCheckTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            _input: WorkItemWorkflowInput,
            _signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn signal_existing_workitem<'a>(
            &'a self,
            _workflow_id: String,
            _signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            Box::pin(async { Ok(true) })
        }

        fn start_post_merge_base_check<'a>(
            &'a self,
            workflow_id: String,
            input: tsf_workflows::scheduled::ScheduledTriggerInput,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            if self.fail_base_check.load(Ordering::SeqCst) {
                return Box::pin(async { Err("temporal unavailable".to_string()) });
            }
            self.base_checks.lock().unwrap().push((workflow_id, input));
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shelfarr"
role = "primary"
"#,
    )
    .unwrap();

    let trigger = Arc::new(ToggleBaseCheckTrigger {
        fail_base_check: AtomicBool::new(true),
        base_checks: Mutex::new(Vec::new()),
    });
    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects)),
        Arc::clone(&trigger) as Arc<dyn WebhookTriggerClient>,
    )
    .with_operator_login("mikeacjones");

    let guid = "gh-r10-base-rerun-guid-1";
    let payload = json!({
        "action": "rerequested",
        "check_run": {
            "name": "tsf/check",
            "head_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "pull_requests": [],
            "check_suite": {
                "head_branch": "main",
                "head_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
            }
        },
        "repository": {
            "name": "shelfarr",
            "full_name": "mikeacjones/shelfarr",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });

    // Attempt 1: Temporal fails -> error propagates AND delivery GUID claim is released!
    let err = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: guid.into(),
            owner_app: "mikeacjones".into(),
            event_type: "check_run".into(),
            payload: payload.clone(),
            received_at_ms: 1_796_920_050_000,
        })
        .await
        .expect_err("Temporal failure on base-branch check rerun MUST propagate");
    assert!(
        err.to_string().contains("temporal unavailable"),
        "expected temporal error, got: {err}"
    );
    assert!(
        !ledger.lock().unwrap().has_webhook_delivery(guid).unwrap(),
        "delivery GUID MUST be released on failed base-branch rerun dispatch so redelivery retries!"
    );

    // Attempt 2: Temporal recovers -> redelivering exact same GUID succeeds!
    trigger.fail_base_check.store(false, Ordering::SeqCst);
    let out = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: guid.into(),
            owner_app: "mikeacjones".into(),
            event_type: "check_run".into(),
            payload,
            received_at_ms: 1_796_920_055_000,
        })
        .await
        .expect("redelivery with same GUID after Temporal recovery MUST succeed");
    assert!(matches!(out, WebhookProcessOutcome::BaseBranchSwept { .. }));
    let checks = trigger.base_checks.lock().unwrap();
    assert_eq!(checks.len(), 1);
    assert!(
        checks[0].0.contains("/rerun-"),
        "expected unique /rerun- workflow ID, got: {}",
        checks[0].0
    );
}

#[tokio::test]
async fn prefixless_descriptive_branch_routes_pr_and_check_rerequested_to_delivery_ticket() {
    use tsf_policy::fault::CheckRunConclusion;
    use tsf_policy::identity::{GitHostId, RepositoryRef};
    use tsf_policy::trigger::{BrakePublicationIntent, BrakePublicationPolicy};

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger = Arc::new(RecordingTriggerClient::default());
    let processor = WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger.clone(),
    );

    // 1. `pull_request.synchronize` on a strictly descriptive prefixless branch (no `tsf/` and
    //    no `issue-<n>-`) MUST route via `<!-- tsf-workitem: issue/786 -->` in the PR body.
    let pr_sync = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-prefixless-pr-sync".into(),
            owner_app: "mikeacjones".into(),
            event_type: "pull_request".into(),
            payload: json!({
                "action": "synchronize",
                "repository": {
                    "name": "demo-repo",
                    "owner": { "login": "mikeacjones" }
                },
                "pull_request": {
                    "number": 808,
                    "draft": true,
                    "body": "Closes #786\n\n<!-- tsf-workitem: issue/786 -->\n\n## Summary\nExpose cancellation reason.",
                    "head": {
                        "ref": "workflow-expose-incoming-cancellation-reason",
                        "sha": "e6b239256ff46ab729db90bd226f0ce4174c9362"
                    },
                    "base": { "ref": "main", "sha": "ae058474d7" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_930_000_000,
        })
        .await
        .expect("prefixless PR synchronize must dispatch");
    match pr_sync {
        WebhookProcessOutcome::Dispatched { workflow_id, .. } => {
            assert_eq!(workflow_id, "workitem/mikeacjones/demo-repo/issue/786");
        }
        other => panic!("expected Dispatched, got {other:?}"),
    }

    // 2. Seed a `brake_publications` row linking PR #808 to `issue/786`, then deliver a
    //    `check_run.rerequested` webhook whose GitHub payload has ONLY the prefixless branch
    //    name (no `pull_request.body`) — WebhookProcessor MUST resolve `issue/786` via ledger
    //    fallback instead of misrouting to `.../pr/808`!
    ledger
        .lock()
        .unwrap()
        .upsert_brake_publication_intent(&BrakePublicationIntent {
            external_id: "brake-demo-808".into(),
            project_id: "demo".into(),
            workitem_id: "workitem/mikeacjones/demo-repo/issue/786".into(),
            run_id: "01jtestrun0000000000000001".into(),
            repository: RepositoryRef {
                git_host: GitHostId::github(),
                repository: "mikeacjones/demo-repo".into(),
                web_url: None,
            },
            head_sha: "e6b239256ff46ab729db90bd226f0ce4174c9362".into(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            summary_title: "tsf/check passed".into(),
            summary_markdown: "all checks green".into(),
            context_name: Some("tsf/check".into()),
            created_at_ms: 1_796_930_001_000,
            pr_number: Some(808),
            verification_target: None,
        })
        .expect("seed brake_publication for PR #808");

    let check_rerun = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-prefixless-check-rerun".into(),
            owner_app: "mikeacjones".into(),
            event_type: "check_run".into(),
            payload: json!({
                "action": "rerequested",
                "check_run": {
                    "name": "tsf/check",
                    "head_sha": "e6b239256ff46ab729db90bd226f0ce4174c9362",
                    "check_suite": {
                        "head_branch": "workflow-expose-incoming-cancellation-reason"
                    },
                    "pull_requests": [{
                        "number": 808,
                        "head": { "ref": "workflow-expose-incoming-cancellation-reason" },
                        "base": { "sha": "ae058474d7" }
                    }]
                },
                "repository": {
                    "name": "demo-repo",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: 1_796_930_010_000,
        })
        .await
        .expect("prefixless check_run.rerequested must dispatch");
    match check_rerun {
        WebhookProcessOutcome::Dispatched { workflow_id, .. } => {
            assert_eq!(workflow_id, "workitem/mikeacjones/demo-repo/issue/786");
        }
        other => panic!("expected Dispatched to issue/786, got {other:?}"),
    }

    let dispatched = trigger.calls.lock().unwrap();
    assert_eq!(dispatched.len(), 2);
    assert_eq!(dispatched[1].1.issue_number, Some(786));
    assert_eq!(dispatched[1].1.pr_number, Some(808));
}

#[derive(Default)]
struct QuarantineWakeTriggerClient {
    started: Mutex<Vec<(String, WorkItemSignal)>>,
    signaled_existing: Mutex<Vec<(String, WorkItemSignal, bool)>>,
    running_workflows: Mutex<std::collections::BTreeSet<String>>,
}

impl WebhookTriggerClient for QuarantineWakeTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.started
                .lock()
                .unwrap()
                .push((input.workitem_id, signal));
            Ok(())
        })
    }

    fn signal_existing_workitem<'a>(
        &'a self,
        workflow_id: String,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let is_running = self.running_workflows.lock().unwrap().contains(&workflow_id);
            self.signaled_existing
                .lock()
                .unwrap()
                .push((workflow_id, signal, is_running));
            // Mirrors `TemporalTriggerClient::signal_existing_workitem`:
            // `NotFound` / `WorkflowExecutionAlreadyCompleted` -> benign `Ok(false)`.
            Ok(is_running)
        })
    }
}

#[tokio::test]
async fn quarantine_wake_signals_only_running_workitems_and_never_calls_signal_with_start() {
    // Verify Temporal error classification treats NotFound and WorkflowExecutionAlreadyCompleted
    // as benign non-running outcomes while preserving transient errors.
    assert!(is_temporal_workflow_not_running_error(
        "status: NotFound, message: \"workflow execution not found\""
    ));
    assert!(is_temporal_workflow_not_running_error(
        "status: FailedPrecondition, message: \"WorkflowExecutionAlreadyCompleted\""
    ));
    assert!(is_temporal_workflow_not_running_error(
        "workflow execution already completed"
    ));
    assert!(!is_temporal_workflow_not_running_error(
        "status: Unavailable, message: \"connection reset by peer\""
    ));

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let now_ms = tsf_adapters::time::current_unix_ms();

    // Seed an active project quarantine tied to self-heal repair issue #28 with:
    // - #15: already merged & closed (NOT running — must NEVER be respawned via SignalWithStart!)
    // - #16: still running & parked on quarantine (must receive quarantine-wake signal)
    // - #28: the repair issue itself (must be skipped)
    {
        let guard = ledger.lock().unwrap();
        guard
            .upsert_active_project_quarantine(&ProjectQuarantineRow {
                quarantine_id: "q-self-heal-28".into(),
                project_id: "demo".into(),
                cluster_key: "CIRefused:sig_broken".into(),
                fault_code: "CIRefused".into(),
                action_kind: "open_ci_repair_ticket".into(),
                summary: "CI broken across tickets".into(),
                repair_issue_number: Some(28),
                affected_workitems: vec![
                    "workitem/mikeacjones/demo-repo/issue/15".into(),
                    "workitem/mikeacjones/demo-repo/issue/16".into(),
                    "workitem/mikeacjones/demo-repo/issue/28".into(),
                ],
                quarantined_at_ms: now_ms - 60_000,
                expires_at_ms: now_ms + 3_600_000,
                resolved_at_ms: None,
                resolution_detail: None,
            })
            .expect("seed active project quarantine");
    }

    let trigger = Arc::new(QuarantineWakeTriggerClient::default());
    // Only #16 is currently running; #15 is already completed/closed and #28 is closing now.
    trigger
        .running_workflows
        .lock()
        .unwrap()
        .insert("workitem/mikeacjones/demo-repo/issue/16".into());

    let processor = WebhookProcessor::new(
        ledger.clone(),
        Arc::new(StaticProjectsProvider::new(sample_projects())),
        trigger.clone(),
    );

    let outcome = processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: "guid-self-heal-28-closed".into(),
            owner_app: "mikeacjones".into(),
            event_type: "issues".into(),
            payload: json!({
                "action": "closed",
                "repository": { "name": "demo-repo", "owner": { "login": "mikeacjones" } },
                "issue": {
                    "number": 28,
                    "state": "closed",
                    "state_reason": "completed",
                    "labels": [{ "name": "tsf:self-heal" }]
                },
                "sender": { "login": "mikeacjones" }
            }),
            received_at_ms: now_ms,
        })
        .await
        .expect("closing self-heal #28 must succeed without failing on completed parked workitems");

    assert_eq!(
        outcome,
        WebhookProcessOutcome::IgnoredNoRunningWorkflow {
            workflow_id: "workitem/mikeacjones/demo-repo/issue/28".into(),
        }
    );

    // Regression assertion: `quarantine-wake` MUST NEVER invoke `signal_with_start_workitem`!
    let started = trigger.started.lock().unwrap();
    assert!(
        started.is_empty(),
        "quarantine-wake must NEVER call signal_with_start_workitem, got: {started:?}"
    );

    // Verify `signal_existing_workitem` was called for #15 (benign no-op `false`) and #16 (`true`),
    // and never sent a quarantine-wake signal to #28 itself.
    let signaled = trigger.signaled_existing.lock().unwrap();
    let wake_signals: Vec<_> = signaled
        .iter()
        .filter(|(_, sig, _)| sig.delivery_id.contains(":quarantine-wake-"))
        .collect();
    assert_eq!(
        wake_signals.len(),
        2,
        "expected quarantine-wake signal_existing_workitem calls for #15 and #16 only, got: {wake_signals:?}"
    );

    let wake_15 = wake_signals
        .iter()
        .find(|(wf, _, _)| wf == "workitem/mikeacjones/demo-repo/issue/15")
        .expect("expected signal_existing_workitem attempt for #15");
    assert_eq!(wake_15.1.delivery_id, "guid-self-heal-28-closed:quarantine-wake-15");
    assert!(!wake_15.2, "#15 is already completed so signal_existing_workitem returns false (benign no-op)");

    let wake_16 = wake_signals
        .iter()
        .find(|(wf, _, _)| wf == "workitem/mikeacjones/demo-repo/issue/16")
        .expect("expected signal_existing_workitem delivery for running #16");
    assert_eq!(wake_16.1.delivery_id, "guid-self-heal-28-closed:quarantine-wake-16");
    assert!(wake_16.2, "#16 is running so quarantine-wake delivers cleanly");

    // Active quarantine should now be resolved in the ledger.
    let still_active = ledger
        .lock()
        .unwrap()
        .active_project_quarantine("demo", now_ms + 1_000)
        .unwrap();
    assert!(still_active.is_none(), "quarantine must be resolved once self-heal #28 closes");
}
