//! Read-only snapshot, channel/thread/blackboard views, and monotonic cursor long-polling
//! (`GET /ui/api/events?after=<cursor>`) for `:7334` **`tsf ui`** (`#43`, Spec §1.2, §1.6).
//!
//! Never blocks on `tsf worker` and never holds `Mutex<RunsLedger>` across `.await`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::time::Instant;
use tsf_adapters::ledger::LedgerError;
use tsf_adapters::ledger_ui::{
    UiAttentionItem, UiConsoleSnapshot, UiEventBlock, UiLedgerVersion, UiProjectBlackboardView,
    UiQuotaGauge, UiWorkItemSnapshot,
};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::ui::UiCompactedChannelTree;

use crate::ui::UiConsoleState;
use crate::ui::auth::current_unix_ms;

/// Hard ceiling on long-poll wait duration (`30s`).
pub const MAX_LONG_POLL_TIMEOUT_MS: u64 = 30_000;
/// Default batch size for `GET /ui/api/events`.
pub const DEFAULT_EVENTS_POLL_LIMIT: usize = 100;
/// Maximum batch size for `GET /ui/api/events`.
pub const MAX_EVENTS_POLL_LIMIT: usize = 500;

#[derive(Debug, Default, Deserialize)]
pub struct EventsPollQuery {
    pub after: Option<i64>,
    pub timeout_ms: Option<u64>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ChannelEventsQuery {
    pub path: String,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ThreadEventsQuery {
    pub id: String,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct BlackboardQuery {
    pub project: String,
}

/// Response returned by `GET /ui/api/events?after=<cursor>`.
#[derive(Debug, Clone, Serialize)]
pub struct UiEventsPollResponse {
    pub cursor: i64,
    pub server_time_ms: i64,
    pub events: Vec<UiEventBlock>,
    pub channel_tree: UiCompactedChannelTree,
    pub attention_inbox: Vec<UiAttentionItem>,
    pub workitems: Vec<UiWorkItemSnapshot>,
    pub quota_gauges: Vec<UiQuotaGauge>,
    pub blackboards: BTreeMap<String, UiProjectBlackboardView>,
}

/// `GET /ui/api/snapshot` — returns the complete initial read-only Board snapshot.
pub async fn handle_get_snapshot(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
) -> Response {
    let now_ms = current_unix_ms();
    let session = match state.require_valid_session(&headers, now_ms) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let projects_cfg = load_projects_or_empty(&state);
    let snap_res: Result<UiConsoleSnapshot, LedgerError> = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.build_ui_console_snapshot(&projects_cfg, &state.quota_reserves, now_ms)
    };

    match snap_res {
        Ok(snap) => json_no_store_with_csrf(StatusCode::OK, &snap, Some(&session.csrf_token)),
        Err(err) => ledger_err_response(err),
    }
}

/// `GET /ui/api/events?after=<cursor>[&timeout_ms=<ms>][&limit=<n>]` — monotonic cursor
/// long-polling directly over `runs-ledger.db` WAL without blocking on `tsf worker`.
pub async fn handle_poll_events(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
    Query(query): Query<EventsPollQuery>,
) -> Response {
    let now_ms = current_unix_ms();
    let session = match state.require_valid_session(&headers, now_ms) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let after_cursor = query.after.unwrap_or(0).max(0);
    let timeout_ms = query
        .timeout_ms
        .unwrap_or(state.default_long_poll_timeout_ms)
        .min(MAX_LONG_POLL_TIMEOUT_MS);
    let limit = query
        .limit
        .unwrap_or(DEFAULT_EVENTS_POLL_LIMIT)
        .clamp(1, MAX_EVENTS_POLL_LIMIT);

    // Fast path: check immediately before registering any timer/waiter.
    let (baseline_ver, notifier, immediate) = match poll_once(&state, after_cursor, limit, None) {
        Ok(res) => res,
        Err(err) => return ledger_err_response(err),
    };
    if let Some(payload) = immediate {
        return json_no_store_with_csrf(StatusCode::OK, &payload, Some(&session.csrf_token));
    }
    if timeout_ms == 0 {
        return match build_poll_response(&state, after_cursor, Vec::new(), baseline_ver) {
            Ok(payload) => {
                json_no_store_with_csrf(StatusCode::OK, &payload, Some(&session.csrf_token))
            }
            Err(err) => ledger_err_response(err),
        };
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let poll_step = Duration::from_millis(state.poll_interval_ms.max(10));

    loop {
        let notified = notifier.notified();
        tokio::pin!(notified);
        // Enable notification interest BEFORE reading SQLite so in-process wakeups cannot race.
        notified.as_mut().enable();

        match poll_once(&state, after_cursor, limit, Some(baseline_ver)) {
            Ok((_, _, Some(payload))) => {
                return json_no_store_with_csrf(
                    StatusCode::OK,
                    &payload,
                    Some(&session.csrf_token),
                );
            }
            Ok(_) => {}
            Err(err) => return ledger_err_response(err),
        }

        let now_inst = Instant::now();
        if now_inst >= deadline {
            break;
        }
        let sleep_dur = deadline.saturating_duration_since(now_inst).min(poll_step);
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }

    // Timeout elapsed cleanly: return current monotonic cursor (`>= after_cursor`) and fresh gauges/views.
    let final_res = {
        let projects_cfg = load_projects_or_empty(&state);
        let ts = current_unix_ms();
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let events = guard.list_ui_events_after(after_cursor, limit);
        let snap = guard.build_ui_console_snapshot(&projects_cfg, &state.quota_reserves, ts);
        events.and_then(|evts| snap.map(|s| (evts, s)))
    };

    match final_res {
        Ok((events, snap)) => {
            let next_cursor = events
                .last()
                .map(|e| e.cursor_id)
                .unwrap_or(snap.cursor)
                .max(after_cursor);
            let payload = UiEventsPollResponse {
                cursor: next_cursor,
                server_time_ms: snap.server_time_ms,
                events,
                channel_tree: snap.channel_tree,
                attention_inbox: snap.attention_inbox,
                workitems: snap.workitems,
                quota_gauges: snap.quota_gauges,
                blackboards: snap.blackboards,
            };
            json_no_store_with_csrf(StatusCode::OK, &payload, Some(&session.csrf_token))
        }
        Err(err) => ledger_err_response(err),
    }
}

/// `GET /ui/api/channel?path=<channel_path>[&limit=<n>]` — fetches typed event blocks for a specific channel.
pub async fn handle_get_channel_events(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
    Query(query): Query<ChannelEventsQuery>,
) -> Response {
    let now_ms = current_unix_ms();
    if let Err(resp) = state.require_valid_session(&headers, now_ms) {
        return resp;
    }
    let limit = query.limit.unwrap_or(100).clamp(1, MAX_EVENTS_POLL_LIMIT);
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_ui_channel_events(&query.path, limit)
    };
    match res {
        Ok(events) => json_no_store_with_csrf(
            StatusCode::OK,
            &json!({
                "channel_path": tsf_policy::ui::canonical_ui_channel_path(&query.path),
                "events": events,
            }),
            None,
        ),
        Err(err) => ledger_err_response(err),
    }
}

/// `GET /ui/api/thread?id=<thread_id>[&limit=<n>]` — fetches typed event blocks for a specific thread.
pub async fn handle_get_thread_events(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
    Query(query): Query<ThreadEventsQuery>,
) -> Response {
    let now_ms = current_unix_ms();
    if let Err(resp) = state.require_valid_session(&headers, now_ms) {
        return resp;
    }
    let limit = query.limit.unwrap_or(100).clamp(1, MAX_EVENTS_POLL_LIMIT);
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_ui_thread_events(&query.id, limit)
    };
    match res {
        Ok(events) => json_no_store_with_csrf(
            StatusCode::OK,
            &json!({
                "thread_id": query.id,
                "events": events,
            }),
            None,
        ),
        Err(err) => ledger_err_response(err),
    }
}

/// `GET /ui/api/blackboard?project=<project_id>` — fetches the two-stream Evidence blackboard view
/// (`<project>/discoveries` + rolling `30d` `<project>/ci-health`) for a Project.
pub async fn handle_get_blackboard(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
    Query(query): Query<BlackboardQuery>,
) -> Response {
    let now_ms = current_unix_ms();
    if let Err(resp) = state.require_valid_session(&headers, now_ms) {
        return resp;
    }
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.build_project_blackboard_view(query.project.trim(), now_ms)
    };
    match res {
        Ok(view) => json_no_store_with_csrf(StatusCode::OK, &view, None),
        Err(err) => ledger_err_response(err),
    }
}

fn poll_once(
    state: &UiConsoleState,
    after_cursor: i64,
    limit: usize,
    baseline: Option<UiLedgerVersion>,
) -> Result<
    (
        UiLedgerVersion,
        Arc<tokio::sync::Notify>,
        Option<UiEventsPollResponse>,
    ),
    LedgerError,
> {
    let (ver, notifier, events) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let ver = guard.ui_ledger_version()?;
        let notifier = guard.ui_notifier();
        let events = guard.list_ui_events_after(after_cursor, limit)?;
        (ver, notifier, events)
    };

    let version_changed = baseline.is_some_and(|b| b != ver);
    if !events.is_empty() || version_changed {
        let resp = build_poll_response(state, after_cursor, events, ver)?;
        return Ok((ver, notifier, Some(resp)));
    }

    Ok((ver, notifier, None))
}

fn build_poll_response(
    state: &UiConsoleState,
    after_cursor: i64,
    events: Vec<UiEventBlock>,
    ver: UiLedgerVersion,
) -> Result<UiEventsPollResponse, LedgerError> {
    let projects_cfg = load_projects_or_empty(state);
    let now_ms = current_unix_ms();
    let snap = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.build_ui_console_snapshot(&projects_cfg, &state.quota_reserves, now_ms)?
    };
    let next_cursor = events
        .last()
        .map(|e| e.cursor_id)
        .unwrap_or(ver.latest_cursor.max(snap.cursor))
        .max(after_cursor);

    Ok(UiEventsPollResponse {
        cursor: next_cursor,
        server_time_ms: snap.server_time_ms,
        events,
        channel_tree: snap.channel_tree,
        attention_inbox: snap.attention_inbox,
        workitems: snap.workitems,
        quota_gauges: snap.quota_gauges,
        blackboards: snap.blackboards,
    })
}

fn load_projects_or_empty(state: &UiConsoleState) -> ProjectsConfig {
    state.projects.load_projects().unwrap_or(ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    })
}

fn json_no_store_with_csrf<T: Serialize>(
    status: StatusCode,
    payload: &T,
    csrf_token: Option<&str>,
) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(csrf) = csrf_token
        && let Ok(hv) = HeaderValue::from_str(csrf)
    {
        resp.headers_mut()
            .insert(crate::ui::auth::UI_CSRF_HEADER_NAME, hv);
    }
    resp
}

fn ledger_err_response(err: LedgerError) -> Response {
    tracing::error!(error = %err, "tsf ui ledger query failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "runs-ledger query error" })),
    )
        .into_response()
}
