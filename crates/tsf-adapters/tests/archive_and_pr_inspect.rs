use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, Query};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::archive_inspect::{
    ArchiveInspectError, CheckLogSliceQuery, MAX_DECOMPRESSED_ARCHIVE_BYTES,
    MAX_TRANSCRIPT_CARD_CHARS, TranscriptCardKind, inspect_check_log_zst,
    inspect_run_archive_summary, inspect_transcript_zst,
};
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::pr_inspect::{
    ArtifactLoadSource, BoxGitHubFuture, MAX_ARTIFACT_IMAGE_BYTES, MAX_PR_DIFF_BYTES,
    PrArtifactLink, PrCheckRunSummary, PrDiffFileEntry, PrDiffSource, PrInspectError,
    PrInspectionGitHubSource, PrReviewCommentSummary, PrReviewSummary, inspect_pull_request,
    load_authenticated_artifact, load_pr_artifact_image, load_run_artifact_image,
    verify_artifact_image_bytes,
};
use tsf_adapters::runner::{RunArchiveManifest, write_agent_archive_atomic, write_check_archive_zst};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::id::RunId;

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/contracts")
        .canonicalize()
        .expect("testdata/contracts exists")
}

fn next_run_id(seed: u128) -> RunId {
    RunId::from_parts(1_797_000_000_000, seed)
}

fn sample_manifest(run_id: RunId, task: &str) -> RunArchiveManifest {
    RunArchiveManifest {
        run_id: run_id.to_string(),
        workitem_id: Some("issue/57".to_string()),
        project_id: "demo".to_string(),
        task: task.to_string(),
        head_sha: Some("deadbeef".to_string()),
        base_sha: Some("cafebabe".to_string()),
        passed: true,
        fault_code: None,
        duration_ms: 1200,
        started_at_ms: 1_797_000_000_000,
        finished_at_ms: 1_797_000_001_200,
    }
}

fn png_bytes() -> Vec<u8> {
    let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
    b.extend_from_slice(&[0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R']);
    b
}

fn webp_bytes() -> Vec<u8> {
    let mut b = b"RIFF".to_vec();
    b.extend_from_slice(&[0x24, 0x00, 0x00, 0x00]);
    b.extend_from_slice(b"WEBP");
    b.extend_from_slice(b"VP8 ");
    b
}

fn jpeg_bytes() -> Vec<u8> {
    vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F']
}

fn clean_svg_bytes() -> Vec<u8> {
    br#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16"/></svg>"#.to_vec()
}

#[test]
fn archive_summary_reports_existence_sizes_manifest_and_image_artifacts() {
    let dir = TempDir::new().unwrap();
    let run_id = next_run_id(1);
    let ulid = run_id.to_string();

    let empty = inspect_run_archive_summary(dir.path(), &ulid).unwrap();
    assert!(!empty.run_dir_exists);
    assert!(!empty.check_log.exists);
    assert!(!empty.transcript.exists);
    assert!(!empty.proposal.exists);
    assert!(!empty.manifest_file.exists);
    assert!(empty.manifest.is_none());
    assert!(empty.artifacts.is_empty());

    let manifest = sample_manifest(run_id, "implement");
    write_check_archive_zst(dir.path(), run_id, b"line1\nline2\n", &manifest).unwrap();
    let agent_paths = write_agent_archive_atomic(
        dir.path(),
        &tsf_adapters::runner::AgentArchiveInput {
            run_id,
            repo_name: "demo",
            transcript_ndjson: b"{}\n",
            hooks_ndjson: b"",
            proposal_json: Some(br#"{"kind":"CodeChange"}"#),
            bundle_bytes: None,
            manifest: &manifest,
        },
    )
    .unwrap();

    let artifacts_dir = agent_paths.run_dir.join("artifacts");
    fs::create_dir_all(&artifacts_dir).unwrap();
    fs::write(artifacts_dir.join("shot1.png"), png_bytes()).unwrap();
    fs::write(artifacts_dir.join("diagram.svg"), clean_svg_bytes()).unwrap();
    fs::write(artifacts_dir.join(".hidden.png"), png_bytes()).unwrap();
    fs::write(artifacts_dir.join("notes.txt"), b"not an image").unwrap();

    let summary = inspect_run_archive_summary(dir.path(), &ulid).unwrap();
    assert!(summary.run_dir_exists);
    assert!(summary.check_log.exists);
    assert!(summary.check_log.size_bytes.unwrap() > 0);
    assert!(summary.transcript.exists);
    assert!(summary.proposal.exists);
    assert!(summary.manifest_file.exists);
    assert_eq!(
        summary.manifest.as_ref().and_then(|v| v["project_id"].as_str()),
        Some("demo")
    );
    assert_eq!(summary.artifacts, vec!["diagram.svg", "shot1.png"]);
}

#[test]
fn check_log_zst_supports_pagination_pattern_filter_missing_and_traversal_rejection() {
    let dir = TempDir::new().unwrap();
    let run_id = next_run_id(1);
    let ulid = run_id.to_string();

    // Missing check.log.zst returns NotFound cleanly.
    let err = inspect_check_log_zst(dir.path(), &ulid, &CheckLogSliceQuery::default()).unwrap_err();
    assert!(matches!(err, ArchiveInspectError::NotFound(_)));

    // Path-traversal ULIDs are rejected before touching disk.
    for bad in ["", "..", "../etc", "a/b", "a\\b", "01ABC-DEF", "01ABC.DEF"] {
        let err = inspect_check_log_zst(dir.path(), bad, &CheckLogSliceQuery::default())
            .expect_err("must reject invalid run ULID");
        assert!(
            matches!(err, ArchiveInspectError::InvalidRunUlid(_)),
            "unexpected error for {bad:?}: {err:?}"
        );
    }

    let raw_log = [
        "1: compiling crate alpha",
        "2: ERROR: assertion failed at foo.rs:10",
        "3: info: continuing",
        "4: Warning: unused variable",
        "5: error: timeout reached",
        "6: done",
    ]
    .join("\n");
    write_check_archive_zst(
        dir.path(),
        run_id,
        raw_log.as_bytes(),
        &sample_manifest(run_id, "check"),
    )
    .unwrap();

    // Unfiltered first page + clamping max_lines > 1000 down to 1000.
    let page1 = inspect_check_log_zst(
        dir.path(),
        &ulid,
        &CheckLogSliceQuery {
            pattern: None,
            start_line: 0, // normalized to 1
            max_lines: 2,
        },
    )
    .unwrap();
    assert_eq!(page1.total_lines, 6);
    assert_eq!(page1.matched_total, 6);
    assert_eq!(page1.start_line, 1);
    assert!(page1.has_more);
    assert_eq!(page1.lines.len(), 2);
    assert_eq!(page1.lines[0].line_number, 1);
    assert_eq!(page1.lines[1].line_number, 2);

    // Case-insensitive alternation filter + pagination across matches.
    let filtered_p1 = inspect_check_log_zst(
        dir.path(),
        &ulid,
        &CheckLogSliceQuery {
            pattern: Some("error|warning".to_string()),
            start_line: 1,
            max_lines: 2,
        },
    )
    .unwrap();
    assert_eq!(filtered_p1.total_lines, 6);
    assert_eq!(filtered_p1.matched_total, 3);
    assert!(filtered_p1.has_more);
    assert_eq!(
        filtered_p1
            .lines
            .iter()
            .map(|l| l.line_number)
            .collect::<Vec<_>>(),
        vec![2, 4]
    );

    let filtered_p2 = inspect_check_log_zst(
        dir.path(),
        &ulid,
        &CheckLogSliceQuery {
            pattern: Some("error|warning".to_string()),
            start_line: 5,
            max_lines: 5000, // clamped to 1000
        },
    )
    .unwrap();
    assert_eq!(filtered_p2.matched_total, 3);
    assert!(!filtered_p2.has_more);
    assert_eq!(filtered_p2.lines.len(), 1);
    assert_eq!(filtered_p2.lines[0].line_number, 5);
}

#[test]
fn check_log_zst_rejects_decompression_bomb_exceeding_32_mib_cap() {
    let dir = TempDir::new().unwrap();
    let run_id = next_run_id(1);
    let ulid = run_id.to_string();
    let run_dir = dir.path().join("runs").join(&ulid);
    fs::create_dir_all(&run_dir).unwrap();

    // 40 MiB of zeros compresses to just a few KiB on disk, but exceeds MAX_DECOMPRESSED_ARCHIVE_BYTES.
    let bomb = vec![0u8; 40 * 1024 * 1024];
    let compressed = zstd::encode_all(bomb.as_slice(), 3).unwrap();
    assert!(compressed.len() < 64 * 1024);
    fs::write(run_dir.join("check.log.zst"), compressed).unwrap();

    let err = inspect_check_log_zst(dir.path(), &ulid, &CheckLogSliceQuery::default())
        .expect_err("40 MiB archive must fail decompression cap");
    match err {
        ArchiveInspectError::ExceedsMaxSize { max_bytes, .. } => {
            assert_eq!(max_bytes, MAX_DECOMPRESSED_ARCHIVE_BYTES);
        }
        other => panic!("expected ExceedsMaxSize, got {other:?}"),
    }
}

#[test]
fn transcript_zst_parses_claude_and_agy_streams_proposal_truncation_and_pagination() {
    let dir = TempDir::new().unwrap();

    // 1. Claude golden fixture + corrupt trailing line + proposal.json
    let claude_run = next_run_id(4);
    let claude_ndjson = fs::read_to_string(
        contracts_dir()
            .join("claude")
            .join("stream-json-rmcp-exec-i.ndjson"),
    )
    .unwrap();
    let claude_with_noise = format!("{claude_ndjson}\n{{truncated-json-line\n");
    write_agent_archive_atomic(
        dir.path(),
        &tsf_adapters::runner::AgentArchiveInput {
            run_id: claude_run,
            repo_name: "demo",
            transcript_ndjson: claude_with_noise.as_bytes(),
            hooks_ndjson: b"",
            proposal_json: Some(br#"{"kind":"CodeChange","summary":"ok"}"#),
            bundle_bytes: None,
            manifest: &sample_manifest(claude_run, "implement"),
        },
    )
    .unwrap();

    let claude_slice = inspect_transcript_zst(dir.path(), &claude_run.to_string(), 0, 50).unwrap();
    assert!(!claude_slice.has_more);
    assert_eq!(claude_slice.cards[0].kind, TranscriptCardKind::System);
    assert_eq!(claude_slice.cards[0].title, "Init");
    assert!(
        claude_slice
            .cards
            .iter()
            .any(|c| c.kind == TranscriptCardKind::ToolCall && c.title == "mcp__tsf__get_context")
    );
    assert!(
        claude_slice
            .cards
            .iter()
            .any(|c| c.kind == TranscriptCardKind::ToolResult)
    );
    assert!(
        claude_slice
            .cards
            .iter()
            .any(|c| c.kind == TranscriptCardKind::Assistant && c.body == "OK")
    );
    let last = claude_slice.cards.last().unwrap();
    assert_eq!(last.kind, TranscriptCardKind::Proposal);
    assert_eq!(last.title, "Proposal");
    assert!(last.body.contains("CodeChange"));

    // 2. Agy golden fixture
    let agy_run = next_run_id(5);
    let agy_ndjson = fs::read_to_string(
        contracts_dir()
            .join("agy")
            .join("stream-json-rmcp-exec-i.ndjson"),
    )
    .unwrap();
    write_agent_archive_atomic(
        dir.path(),
        &tsf_adapters::runner::AgentArchiveInput {
            run_id: agy_run,
            repo_name: "demo",
            transcript_ndjson: agy_ndjson.as_bytes(),
            hooks_ndjson: b"",
            proposal_json: None,
            bundle_bytes: None,
            manifest: &sample_manifest(agy_run, "implement"),
        },
    )
    .unwrap();

    let agy_slice = inspect_transcript_zst(dir.path(), &agy_run.to_string(), 0, 50).unwrap();
    assert_eq!(agy_slice.cards[0].kind, TranscriptCardKind::System);
    assert_eq!(agy_slice.cards[0].title, "Init");
    assert!(
        agy_slice
            .cards
            .iter()
            .any(|c| c.kind == TranscriptCardKind::ToolCall && c.title == "mcp_tsf_get_context")
    );
    assert!(
        agy_slice
            .cards
            .iter()
            .any(|c| c.kind == TranscriptCardKind::ToolResult && c.title == "mcp_tsf_get_context")
    );
    assert!(
        agy_slice
            .cards
            .iter()
            .any(|c| c.kind == TranscriptCardKind::Assistant && c.body == "OK\n")
    );

    // 3. 4096-char truncation & pagination clamping
    let huge_text = "é".repeat(MAX_TRANSCRIPT_CARD_CHARS + 500);
    let huge_stream = format!(
        "{}\n{}\n{}\n",
        json!({"type": "system", "subtype": "init", "model": "claude-sonnet"}),
        json!({"type": "assistant", "message": {"content": [{"type": "text", "text": huge_text}]}}),
        json!({"type": "result", "subtype": "success", "is_error": false, "result": "done"})
    );
    let trunc_run = next_run_id(6);
    write_agent_archive_atomic(
        dir.path(),
        &tsf_adapters::runner::AgentArchiveInput {
            run_id: trunc_run,
            repo_name: "demo",
            transcript_ndjson: huge_stream.as_bytes(),
            hooks_ndjson: b"",
            proposal_json: None,
            bundle_bytes: None,
            manifest: &sample_manifest(trunc_run, "implement"),
        },
    )
    .unwrap();

    let p1 = inspect_transcript_zst(dir.path(), &trunc_run.to_string(), 1, 1).unwrap();
    assert_eq!(p1.total_cards, 3);
    assert_eq!(p1.offset, 1);
    assert_eq!(p1.limit, 1);
    assert!(p1.has_more);
    assert_eq!(p1.cards.len(), 1);
    assert_eq!(p1.cards[0].index, 1);
    assert!(p1.cards[0].truncated);
    assert_eq!(p1.cards[0].body.chars().count(), MAX_TRANSCRIPT_CARD_CHARS);

    let oob = inspect_transcript_zst(dir.path(), &trunc_run.to_string(), 99, 500).unwrap();
    assert_eq!(oob.limit, 200); // clamped to MAX_TRANSCRIPT_LIMIT
    assert!(!oob.has_more);
    assert!(oob.cards.is_empty());
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "TSF Test")
        .env("GIT_AUTHOR_EMAIL", "test@tsf.local")
        .env("GIT_COMMITTER_NAME", "TSF Test")
        .env("GIT_COMMITTER_EMAIL", "test@tsf.local")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn setup_local_mirror_with_pr_and_artifacts(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pr_number: u64,
    artifact_name: &str,
    artifact_bytes: &[u8],
) -> (BareMirrorStore, String, String) {
    let work = state_dir.join("seed-work");
    fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "-b", "main"]);
    fs::write(work.join("keep.txt"), "one\ntwo\n").unwrap();
    fs::write(work.join("remove.txt"), "bye\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "base"]);
    let base_sha = run_git(&work, &["rev-parse", "HEAD"]);

    run_git(&work, &["checkout", "-b", "feat/pr"]);
    fs::write(work.join("keep.txt"), "one\ntwo-updated\nthree\n").unwrap();
    fs::remove_file(work.join("remove.txt")).unwrap();
    fs::write(work.join("added.rs"), "pub fn hi() {}\n").unwrap();
    run_git(&work, &["add", "-A"]);
    run_git(&work, &["commit", "-m", "head"]);
    let head_sha = run_git(&work, &["rev-parse", "HEAD"]);

    // Create orphan _tsf-artifacts/pr-<n> branch with the artifact blob.
    let artifact_branch = format!("_tsf-artifacts/pr-{pr_number}");
    run_git(&work, &["checkout", "--orphan", &artifact_branch]);
    run_git(&work, &["rm", "-rf", "."]);
    fs::write(work.join(artifact_name), artifact_bytes).unwrap();
    run_git(&work, &["add", artifact_name]);
    run_git(&work, &["commit", "-m", "upload artifact"]);

    let store = BareMirrorStore::in_state_dir(state_dir);
    let mirror_path = store.repo_mirror_path(owner, repo).unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    let clone_out = Command::new("git")
        .args([
            "clone",
            "--bare",
            work.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "bare clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );

    (store, base_sha, head_sha)
}

#[derive(Default)]
struct MockPrInspectSource {
    body: String,
    base_sha: String,
    head_sha: String,
    api_files: Vec<PrDiffFileEntry>,
    remote_blobs: BTreeMap<(String, String), Vec<u8>>,
    fetch_calls: Mutex<usize>,
}

impl PrInspectionGitHubSource for MockPrInspectSource {
    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, tsf_adapters::github_review::ReviewPullRequestDetail> {
        Box::pin(async move {
            Ok(tsf_adapters::github_review::ReviewPullRequestDetail {
                number: pr_number,
                node_id: "PR_1".into(),
                title: "feat: operator console".into(),
                body: self.body.clone(),
                state: "open".into(),
                draft: false,
                mergeable: Some(true),
                html_url: Some(format!("https://github.com/acme/demo/pull/{pr_number}")),
                author_login: "tsf-bot[bot]".into(),
                author_is_bot: true,
                labels: vec!["tsf:review".into()],
                requested_reviewers: vec!["alice".into()],
                head_ref: "feat/pr".into(),
                head_sha: self.head_sha.clone(),
                base_ref: "main".into(),
                base_sha: self.base_sha.clone(),
            })
        })
    }

    fn list_check_runs_for_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PrCheckRunSummary>> {
        Box::pin(async {
            Ok(vec![PrCheckRunSummary {
                id: 10,
                name: "tsf/check".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                details_url: None,
                output_title: Some("All checks passed".into()),
                output_summary: None,
            }])
        })
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewSummary>> {
        Box::pin(async {
            Ok(vec![PrReviewSummary {
                id: 20,
                state: "COMMENTED".into(),
                body: "Looks solid".into(),
                commit_id: Some(self.head_sha.clone()),
                author_login: "alice".into(),
                author_is_bot: false,
                submitted_at: Some("2026-12-11T10:00:00Z".into()),
            }])
        })
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewCommentSummary>> {
        Box::pin(async {
            Ok(vec![PrReviewCommentSummary {
                id: 30,
                review_id: Some(20),
                path: "added.rs".into(),
                line: Some(1),
                diff_hunk: "@@ -0,0 +1 @@".into(),
                body: "Nice helper".into(),
                author_login: "alice".into(),
                in_reply_to_id: None,
                created_at: None,
            }])
        })
    }

    fn list_pull_request_files<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrDiffFileEntry>> {
        Box::pin(async { Ok(self.api_files.clone()) })
    }

    fn fetch_repo_file_bytes_at_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        path: &'a str,
        git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            *self.fetch_calls.lock().unwrap() += 1;
            Ok(self
                .remote_blobs
                .get(&(git_ref.to_string(), path.to_string()))
                .cloned())
        })
    }
}

#[tokio::test]
async fn inspect_pr_uses_local_mirror_diff_extracts_artifacts_and_caps_512kib() {
    let dir = TempDir::new().unwrap();
    let (store, base_sha, head_sha) = setup_local_mirror_with_pr_and_artifacts(
        dir.path(),
        "acme",
        "demo",
        42,
        "local_shot.png",
        &png_bytes(),
    );

    let body = concat!(
        "![one](tsf-artifact://local_shot.png)\n",
        "![two](https://raw.githubusercontent.com/acme/demo/_tsf-artifacts/pr-42/remote_shot.webp)\n",
        "![three](https://github.com/acme/demo/blob/_tsf-artifacts/pr-42/arch.svg)\n",
        "![bad](tsf-artifact://../secret.png)\n",
    );

    let mock = MockPrInspectSource {
        body: body.to_string(),
        base_sha: base_sha.clone(),
        head_sha: head_sha.clone(),
        api_files: vec![],
        remote_blobs: BTreeMap::from([(
            ("_tsf-artifacts/pr-42".to_string(), "remote_shot.webp".to_string()),
            webp_bytes(),
        )]),
        fetch_calls: Mutex::new(0),
    };

    let detail = inspect_pull_request(&mock, Some(&store), "acme", "demo", 42)
        .await
        .unwrap();
    assert_eq!(detail.diff_source, PrDiffSource::LocalMirror);
    assert!(!detail.diff_truncated);
    assert_eq!(detail.check_runs.len(), 1);
    assert_eq!(detail.reviews.len(), 1);
    assert_eq!(detail.review_comments.len(), 1);

    let added = detail.files.iter().find(|f| f.filename == "added.rs").unwrap();
    assert_eq!(added.status, "added");
    assert_eq!(added.additions, 1);
    assert_eq!(added.deletions, 0);
    assert!(added.patch.as_deref().unwrap().contains("pub fn hi()"));

    let modified = detail.files.iter().find(|f| f.filename == "keep.txt").unwrap();
    assert_eq!(modified.status, "modified");
    assert_eq!(modified.additions, 2);
    assert_eq!(modified.deletions, 1);

    let removed = detail.files.iter().find(|f| f.filename == "remove.txt").unwrap();
    assert_eq!(removed.status, "removed");
    assert_eq!(removed.deletions, 1);

    assert_eq!(
        detail.artifacts,
        vec![
            PrArtifactLink {
                filename: "local_shot.png".into(),
                source_url: "tsf-artifact://local_shot.png".into(),
                api_path: "/api/v1/artifacts/repo/acme/demo/pr/42/local_shot.png".into(),
            },
            PrArtifactLink {
                filename: "remote_shot.webp".into(),
                source_url: "https://raw.githubusercontent.com/acme/demo/_tsf-artifacts/pr-42/remote_shot.webp".into(),
                api_path: "/api/v1/artifacts/repo/acme/demo/pr/42/remote_shot.webp".into(),
            },
            PrArtifactLink {
                filename: "arch.svg".into(),
                source_url: "https://github.com/acme/demo/blob/_tsf-artifacts/pr-42/arch.svg".into(),
                api_path: "/api/v1/artifacts/repo/acme/demo/pr/42/arch.svg".into(),
            },
        ]
    );

    // Local bare mirror serves `local_shot.png` without calling GitHub API.
    let loaded_local = load_pr_artifact_image(
        Some(&store),
        &mock,
        "acme",
        "demo",
        42,
        "local_shot.png",
    )
    .await
    .unwrap();
    assert_eq!(loaded_local.content_type, "image/png");
    assert_eq!(loaded_local.bytes, png_bytes());
    assert_eq!(*mock.fetch_calls.lock().unwrap(), 0);

    // Missing from local mirror falls back to GitHub API.
    let loaded_remote = load_pr_artifact_image(
        Some(&store),
        &mock,
        "acme",
        "demo",
        42,
        "remote_shot.webp",
    )
    .await
    .unwrap();
    assert_eq!(loaded_remote.content_type, "image/webp");
    assert_eq!(loaded_remote.bytes, webp_bytes());
    assert_eq!(*mock.fetch_calls.lock().unwrap(), 1);

    // Missing commits in mirror fall back to GitHub API `list_pull_request_files` + 512 KiB cap.
    let big_patch = "a".repeat(MAX_PR_DIFF_BYTES + 1024);
    let fallback_mock = MockPrInspectSource {
        body: String::new(),
        base_sha: "0000000000000000000000000000000000000000".into(),
        head_sha: "1111111111111111111111111111111111111111".into(),
        api_files: vec![
            PrDiffFileEntry {
                filename: "huge.txt".into(),
                status: "modified".into(),
                additions: 100,
                deletions: 0,
                patch: Some(big_patch),
            },
            PrDiffFileEntry {
                filename: "after.txt".into(),
                status: "added".into(),
                additions: 1,
                deletions: 0,
                patch: Some("+tail".into()),
            },
        ],
        remote_blobs: BTreeMap::new(),
        fetch_calls: Mutex::new(0),
    };

    let capped = inspect_pull_request(&fallback_mock, Some(&store), "acme", "demo", 42)
        .await
        .unwrap();
    assert_eq!(capped.diff_source, PrDiffSource::GitHubApi);
    assert!(capped.diff_truncated);
    assert_eq!(
        capped.files[0].patch.as_ref().unwrap().len(),
        MAX_PR_DIFF_BYTES
    );
    assert!(capped.files[0].patch_truncated);
    assert!(capped.files[1].patch.is_none());
    assert!(capped.files[1].patch_truncated);
}

#[tokio::test]
async fn authenticated_artifact_loader_validates_formats_traversal_and_xss_svg() {
    let dir = TempDir::new().unwrap();
    let run_id = next_run_id(1);
    let ulid = run_id.to_string();
    let artifacts_dir = dir.path().join("runs").join(&ulid).join("artifacts");
    fs::create_dir_all(&artifacts_dir).unwrap();

    fs::write(artifacts_dir.join("ok.png"), png_bytes()).unwrap();
    fs::write(artifacts_dir.join("ok.webp"), webp_bytes()).unwrap();
    fs::write(artifacts_dir.join("ok.jpg"), jpeg_bytes()).unwrap();
    fs::write(artifacts_dir.join("ok.svg"), clean_svg_bytes()).unwrap();
    fs::write(
        artifacts_dir.join("xss.svg"),
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><SCRIPT>alert(1)</SCRIPT></svg>",
    )
    .unwrap();
    fs::write(artifacts_dir.join("fake.png"), b"<html>not png</html>").unwrap();
    fs::write(
        artifacts_dir.join("huge.png"),
        [png_bytes(), vec![0u8; MAX_ARTIFACT_IMAGE_BYTES + 16]].concat(),
    )
    .unwrap();

    let png = load_run_artifact_image(dir.path(), &ulid, "ok.png").unwrap();
    assert_eq!(png.content_type, "image/png");

    let webp = load_run_artifact_image(dir.path(), &ulid, "ok.webp").unwrap();
    assert_eq!(webp.content_type, "image/webp");

    let jpg = load_run_artifact_image(dir.path(), &ulid, "ok.jpg").unwrap();
    assert_eq!(jpg.content_type, "image/jpeg");

    let svg = load_authenticated_artifact::<MockPrInspectSource>(
        ArtifactLoadSource::Run {
            state_dir: dir.path(),
            run_ulid: &ulid,
        },
        "ok.svg",
        None,
    )
    .await
    .unwrap();
    assert_eq!(svg.content_type, "image/svg+xml");

    // Reject <script> SVG and non-image payloads.
    assert!(matches!(
        load_run_artifact_image(dir.path(), &ulid, "xss.svg"),
        Err(PrInspectError::UnsupportedImageFormat { .. })
    ));
    assert!(matches!(
        load_run_artifact_image(dir.path(), &ulid, "fake.png"),
        Err(PrInspectError::UnsupportedImageFormat { .. })
    ));

    // Reject > 8 MiB payload.
    assert!(matches!(
        load_run_artifact_image(dir.path(), &ulid, "huge.png"),
        Err(PrInspectError::ArtifactTooLarge { .. })
    ));

    // Reject traversal / invalid filenames.
    let too_long = format!("{}.png", "a".repeat(126));
    for bad_name in [
        "",
        "../ok.png",
        "a/b.png",
        "a\\b.png",
        ".hidden.png",
        "a..b.png",
        "space name.png",
        &too_long,
    ] {
        assert!(
            matches!(
                load_run_artifact_image(dir.path(), &ulid, bad_name),
                Err(PrInspectError::InvalidArtifactFilename(_))
            ),
            "expected InvalidArtifactFilename for {bad_name:?}"
        );
    }
}

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    fs::read(&priv_path).unwrap()
}

#[tokio::test]
async fn github_app_client_implements_pr_inspection_github_source_over_http() {
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_inspect_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}",
            get(|AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                Json(json!({
                    "number": num,
                    "node_id": "PR_57",
                    "title": "PR inspection",
                    "body": "![shot](tsf-artifact://ui.png)",
                    "state": "open",
                    "draft": true,
                    "mergeable": true,
                    "html_url": format!("https://github.com/acme/demo/pull/{num}"),
                    "user": { "login": "tsf[bot]", "type": "Bot" },
                    "labels": [],
                    "requested_reviewers": [],
                    "head": { "ref": "feat/57", "sha": "head1234" },
                    "base": { "ref": "main", "sha": "base1234" }
                }))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{git_ref}/check-runs",
            get(|| async {
                Json(json!({
                    "total_count": 1,
                    "check_runs": [{
                        "id": 901,
                        "name": "tsf/check",
                        "status": "completed",
                        "conclusion": "success",
                        "details_url": "https://ci.example/901",
                        "output": { "title": "Green", "summary": "All passed" }
                    }]
                }))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/reviews",
            get(|| async {
                Json(json!([{
                    "id": 501,
                    "state": "COMMENTED",
                    "body": "Automated review",
                    "commit_id": "head1234",
                    "user": { "login": "tsf[bot]", "type": "Bot" },
                    "submitted_at": "2026-12-11T12:00:00Z"
                }]))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/comments",
            get(|| async {
                Json(json!([{
                    "id": 601,
                    "pull_request_review_id": 501,
                    "path": "src/lib.rs",
                    "line": 12,
                    "diff_hunk": "@@ -10,3 +10,4 @@",
                    "body": "Inline note",
                    "user": { "login": "reviewer" },
                    "created_at": "2026-12-11T12:01:00Z"
                }]))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/files",
            get(|| async {
                Json(json!([{
                    "filename": "src/lib.rs",
                    "status": "modified",
                    "additions": 3,
                    "deletions": 1,
                    "patch": "@@ -10,3 +10,5 @@\n+pub mod pr_inspect;"
                }]))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/contents/{path}",
            get(
                |AxumPath((_o, _r, path)): AxumPath<(String, String, String)>,
                 Query(q): Query<BTreeMap<String, String>>| async move {
                    if path == "ui.png"
                        && q.get("ref").map(String::as_str) == Some("_tsf-artifacts/pr-57")
                    {
                        (StatusCode::OK, png_bytes())
                    } else {
                        (StatusCode::NOT_FOUND, Vec::new())
                    }
                },
            ),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("acme-key", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "acme".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 1,
            installation_id: 2,
            private_key_keychain_account: "acme-key".into(),
            webhook_secret_keychain_account: "acme-hook".into(),
        },
    );
    let client = GitHubAppClient::new(apps, secrets)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    let detail = inspect_pull_request(&client, None, "acme", "demo", 57)
        .await
        .unwrap();
    assert_eq!(detail.number, 57);
    assert!(detail.is_draft);
    assert_eq!(detail.diff_source, PrDiffSource::GitHubApi);
    assert_eq!(detail.check_runs[0].name, "tsf/check");
    assert_eq!(detail.check_runs[0].output_title.as_deref(), Some("Green"));
    assert_eq!(detail.reviews[0].author_login, "tsf[bot]");
    assert!(detail.reviews[0].author_is_bot);
    assert_eq!(detail.review_comments[0].path, "src/lib.rs");
    assert_eq!(detail.files[0].filename, "src/lib.rs");
    assert_eq!(
        detail.artifacts[0].api_path,
        "/api/v1/artifacts/repo/acme/demo/pr/57/ui.png"
    );

    let img = load_pr_artifact_image(None, &client, "acme", "demo", 57, "ui.png")
        .await
        .unwrap();
    assert_eq!(img.content_type, "image/png");
    assert_eq!(img.bytes, png_bytes());

    let missing = client
        .fetch_repo_file_bytes_at_ref("acme", "demo", "missing.png", "_tsf-artifacts/pr-57")
        .await
        .unwrap();
    assert!(missing.is_none());

    handle.abort();
}

#[tokio::test]
async fn local_mirror_diff_uses_merge_base_when_main_advances_and_bounds_giant_diffs() {
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("seed-work");
    fs::create_dir_all(&work).unwrap();
    run_git(&work, &["init", "-b", "main"]);
    fs::write(work.join("shared.txt"), "base-line\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "fork point"]);

    // PR branches off the fork point and adds `pr_only.rs`.
    run_git(&work, &["checkout", "-b", "feat/pr"]);
    fs::write(work.join("pr_only.rs"), "pub fn pr_feature() {}\n").unwrap();
    run_git(&work, &["add", "pr_only.rs"]);
    run_git(&work, &["commit", "-m", "pr commit"]);
    let head_sha = run_git(&work, &["rev-parse", "HEAD"]);

    // Meanwhile `main` advances with an unrelated commit that must NOT appear in the PR diff.
    run_git(&work, &["checkout", "main"]);
    fs::write(work.join("main_only.txt"), "landed on main after fork\n").unwrap();
    run_git(&work, &["add", "main_only.txt"]);
    run_git(&work, &["commit", "-m", "unrelated main commit"]);
    let advanced_main_sha = run_git(&work, &["rev-parse", "HEAD"]);

    let store = BareMirrorStore::in_state_dir(dir.path());
    let mirror_path = store.repo_mirror_path("acme", "demo").unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    let clone_out = Command::new("git")
        .args([
            "clone",
            "--bare",
            work.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_out.status.success());

    let mock = MockPrInspectSource {
        body: String::new(),
        base_sha: advanced_main_sha.clone(),
        head_sha: head_sha.clone(),
        api_files: vec![],
        remote_blobs: BTreeMap::new(),
        fetch_calls: Mutex::new(0),
    };

    let detail = inspect_pull_request(&mock, Some(&store), "acme", "demo", 77)
        .await
        .unwrap();
    assert_eq!(detail.diff_source, PrDiffSource::LocalMirror);
    assert_eq!(detail.files.len(), 1);
    assert_eq!(detail.files[0].filename, "pr_only.rs");
    assert_eq!(detail.files[0].status, "added");
    assert!(
        !detail.files.iter().any(|f| f.filename == "main_only.txt"),
        "merge-base diff must not invert main commits into deletions: {:?}",
        detail.files
    );

    // Verify giant (> 2 MiB) local diffs are bounded cleanly and mark remaining files `patch_truncated: true`.
    run_git(&work, &["checkout", "feat/pr"]);
    let giant_content: String = (0..120_000)
        .map(|i| format!("line-{i:06}-0123456789abcdef\n"))
        .collect();
    assert!(giant_content.len() > 2 * 1024 * 1024);
    fs::write(work.join("aaa_giant.lock"), &giant_content).unwrap();
    fs::write(work.join("zzz_tail.rs"), "pub fn tail() {}\n").unwrap();
    run_git(&work, &["add", "aaa_giant.lock", "zzz_tail.rs"]);
    run_git(&work, &["commit", "-m", "giant lockfile"]);
    let giant_head_sha = run_git(&work, &["rev-parse", "HEAD"]);

    let fetch_out = Command::new("git")
        .arg("--git-dir")
        .arg(&mirror_path)
        .args([
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/pr:refs/heads/feat/pr",
        ])
        .output()
        .unwrap();
    assert!(fetch_out.status.success());

    let giant_mock = MockPrInspectSource {
        body: String::new(),
        base_sha: advanced_main_sha,
        head_sha: giant_head_sha,
        api_files: vec![],
        remote_blobs: BTreeMap::new(),
        fetch_calls: Mutex::new(0),
    };
    let giant_detail = inspect_pull_request(&giant_mock, Some(&store), "acme", "demo", 78)
        .await
        .unwrap();
    assert_eq!(giant_detail.diff_source, PrDiffSource::LocalMirror);
    assert!(giant_detail.diff_truncated);
    let tail_file = giant_detail
        .files
        .iter()
        .find(|f| f.filename == "zzz_tail.rs")
        .expect("tail file listed from numstat/name-status");
    assert!(tail_file.patch_truncated);
    assert!(tail_file.patch.is_none());
}

#[tokio::test]
async fn local_mirror_and_github_reject_oversized_blobs_and_hardened_svg_vectors() {
    let dir = TempDir::new().unwrap();
    let mut oversized_png = png_bytes();
    oversized_png.resize(MAX_ARTIFACT_IMAGE_BYTES + 128, 0xAA);
    let (store, _base_sha, _head_sha) = setup_local_mirror_with_pr_and_artifacts(
        dir.path(),
        "acme",
        "demo",
        88,
        "too_big.png",
        &oversized_png,
    );

    let mock = MockPrInspectSource::default();
    let err = load_pr_artifact_image(Some(&store), &mock, "acme", "demo", 88, "too_big.png")
        .await
        .expect_err("oversized blob in bare mirror must be rejected via cat-file -s");
    assert!(
        matches!(
            err,
            PrInspectError::ArtifactTooLarge {
                max_bytes: MAX_ARTIFACT_IMAGE_BYTES,
                ..
            }
        ),
        "expected ArtifactTooLarge, got {err:?}"
    );
    assert_eq!(*mock.fetch_calls.lock().unwrap(), 0);

    // Verify hardened SVG XSS rejection vectors.
    for unsafe_svg in [
        r#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect/></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><rect ONERROR = "alert(1)"/></svg>"#,
        r#"<svg/onclick=alert(1)></svg>"#,
        r#"<svg><rect x="1"onmouseover="alert(1)"/></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><text>x</text></a></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><body>hi</body></foreignObject></svg>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="data:text/html,<script>"/></svg>"#,
    ] {
        let res = verify_artifact_image_bytes("bad.svg", unsafe_svg.as_bytes());
        assert!(
            matches!(res, Err(PrInspectError::UnsupportedImageFormat { .. })),
            "SVG vector must be rejected as UnsupportedImageFormat: {unsafe_svg} -> {res:?}"
        );
    }

    // Benign SVG containing `polygon` or `font` must still pass.
    let safe_svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><polygon points="0,0 10,10" font-size="12"/></svg>"#;
    assert_eq!(
        verify_artifact_image_bytes("safe.svg", safe_svg).unwrap(),
        "image/svg+xml"
    );

    // Oversized HTTP response from GitHub Contents API is bounded and mapped to ArtifactTooLarge.
    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_bounded_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/contents/{path}",
            get(|| async move {
                let mut big = png_bytes();
                big.resize(MAX_ARTIFACT_IMAGE_BYTES + 64, 0x11);
                (StatusCode::OK, big)
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("acme-key", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "acme".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 1,
            installation_id: 2,
            private_key_keychain_account: "acme-key".into(),
            webhook_secret_keychain_account: "acme-hook".into(),
        },
    );
    let client = GitHubAppClient::new(apps, secrets)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));
    let http_err = load_pr_artifact_image(None, &client, "acme", "demo", 88, "remote_big.png")
        .await
        .expect_err("oversized HTTP payload must fail");
    assert!(matches!(
        http_err,
        PrInspectError::ArtifactTooLarge {
            max_bytes: MAX_ARTIFACT_IMAGE_BYTES,
            ..
        }
    ));

    handle.abort();
}
