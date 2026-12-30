use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_activities::release_pipeline::{
    ExecuteLibraryReleaseInput, ExecuteLibraryReleaseOutcome, LibraryReleaseGitHubSurface,
    LiveLibraryReleaseConfig, LiveLibraryReleaseExecutor, ScratchCheckoutReleaseRunner,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::GitAuth;
use tsf_adapters::github::{CreateGitHubReleaseRequest, GitHubReleaseInfo};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{RunRecord, RunsLedger};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_adapters::time::current_unix_ms;
use tsf_policy::release_pipeline::{ReleaseBumpKind, ReleaseProposal, ReleaseStewardAction};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("git execution");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[derive(Default)]
struct MockReleaseGitHubState {
    external_ci_green: bool,
    open_self_heal_issues: usize,
    created_releases: Vec<CreateGitHubReleaseRequest>,
    release_is_draft: bool,
    published_release_ids: Vec<u64>,
    event_order: Vec<String>,
    uploaded_assets: Vec<(String, String, Vec<u8>)>,
    repair_issues: Vec<(String, String, String)>,
}

struct MockReleaseGitHub {
    state: Arc<Mutex<MockReleaseGitHubState>>,
}

impl LibraryReleaseGitHubSurface for MockReleaseGitHub {
    fn check_external_ci_green<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _head_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        let ok = self.state.lock().unwrap().external_ci_green;
        Box::pin(async move { Ok(ok) })
    }

    fn count_open_self_heal_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send + 'a>> {
        let cnt = self.state.lock().unwrap().open_self_heal_issues;
        Box::pin(async move { Ok(cnt) })
    }

    fn mint_tag_push_token<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GitAuth, String>> + Send + 'a>> {
        Box::pin(async { Ok(GitAuth::None) })
    }

    fn create_or_get_release<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateGitHubReleaseRequest,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubReleaseInfo, String>> + Send + 'a>> {
        let mut g = self.state.lock().unwrap();
        g.created_releases.push(req.clone());
        g.release_is_draft = req.draft;
        g.event_order.push(format!("create:draft={}", req.draft));
        let html_url = if req.draft {
            format!("https://github.com/{owner}/{repo}/releases/tag/untagged-draft42")
        } else {
            format!(
                "https://github.com/{owner}/{repo}/releases/tag/{}",
                req.tag_name
            )
        };
        let info = GitHubReleaseInfo {
            id: 42,
            tag_name: req.tag_name.clone(),
            html_url,
            upload_url: "https://uploads.github.com/repos/x/y/releases/42/assets{?name,label}".into(),
            draft: req.draft,
            prerelease: req.prerelease,
        };
        Box::pin(async move { Ok(info) })
    }

    fn upload_release_asset<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _upload_url_template: &'a str,
        asset_name: &'a str,
        content_type: &'a str,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        let mut g = self.state.lock().unwrap();
        // Enforce GitHub Immutable Releases behavior (Fix #82): uploading to a published release fails 422!
        if !g.release_is_draft {
            return Box::pin(async {
                Err("GitHub API error 422: Cannot upload assets to an immutable release".into())
            });
        }
        g.event_order.push(format!("upload:{asset_name}"));
        g.uploaded_assets.push((
            asset_name.to_string(),
            content_type.to_string(),
            bytes,
        ));
        Box::pin(async { Ok(()) })
    }

    fn publish_release<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        release_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubReleaseInfo, String>> + Send + 'a>> {
        let mut g = self.state.lock().unwrap();
        g.release_is_draft = false;
        g.published_release_ids.push(release_id);
        g.event_order.push(format!("publish:{release_id}"));
        let tag_name = g
            .created_releases
            .last()
            .map(|r| r.tag_name.clone())
            .unwrap_or_default();
        let prerelease = g
            .created_releases
            .last()
            .is_some_and(|r| r.prerelease);
        let info = GitHubReleaseInfo {
            id: release_id,
            tag_name: tag_name.clone(),
            html_url: format!("https://github.com/{owner}/{repo}/releases/tag/{tag_name}"),
            upload_url: format!(
                "https://uploads.github.com/repos/{owner}/{repo}/releases/{release_id}/assets{{?name,label}}"
            ),
            draft: false,
            prerelease,
        };
        Box::pin(async move { Ok(info) })
    }

    fn ensure_release_blocker_repair_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        dedup_marker: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, String>> + Send + 'a>> {
        let mut g = self.state.lock().unwrap();
        if let Some(idx) = g.repair_issues.iter().position(|(m, _, _)| m == dedup_marker) {
            return Box::pin(async move { Ok(Some((100 + idx) as u64)) });
        }
        let num = (100 + g.repair_issues.len()) as u64;
        g.repair_issues.push((
            dedup_marker.to_string(),
            title.to_string(),
            body.to_string(),
        ));
        Box::pin(async move { Ok(Some(num)) })
    }
}

#[tokio::test]
async fn generic_release_pipeline_runs_gates_smoke_binary_build_ssh_signed_tag_and_publish() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // 1. Set up bare remote + seed repo with `.tsf.toml` declaring `[release]` with pre/post smoke & artifact.
    let remote_bare = tmp.path().join("remote.git");
    let work = tmp.path().join("work");
    run_git(
        tmp.path(),
        &["init", "--bare", "--initial-branch=main", remote_bare.to_str().unwrap()],
    );
    run_git(
        tmp.path(),
        &["clone", remote_bare.to_str().unwrap(), work.to_str().unwrap()],
    );
    run_git(&work, &["config", "user.name", "Michael Jones"]);
    run_git(
        &work,
        &["config", "user.email", "25686778+mikeacjones@users.noreply.github.com"],
    );

    let tsf_toml = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 30

[git]
base_branch = "main"
branch_prefix = ""

[[checks]]
name = "test"
tier = "hermetic"
cmd = "true"

[release]
enabled = true
tag_prefix = "v"
allow_autonomous_minor = true
require_human_approval_for_major = true
pre_tag_smoke_commands = ["test \"$TSF_RELEASE_LIVE\" = \"0\" && test -n \"$TSF_RELEASE_TAG\""]
post_tag_smoke_commands = ["test \"$TSF_RELEASE_LIVE\" = \"1\" && test \"$TSF_RELEASE_TAG\" = \"v0.1.0\""]

[[release.artifacts]]
name = "libdemo-linux-arm64.tar.gz"
build_cmd = "mkdir -p dist && printf 'binary-payload-%s' \"$TSF_RELEASE_VERSION\" > dist/libdemo-linux-arm64.tar.gz"
output_path = "dist/libdemo-linux-arm64.tar.gz"
content_type = "application/gzip"
"#;
    fs::write(work.join(".tsf.toml"), tsf_toml).unwrap();
    fs::write(work.join("README.md"), "# Demo SDK\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "feat: initial SDK release candidate"]);
    let head_sha = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "-u", "origin", "main"]);

    // Clone into TSF bare mirror location.
    let mirror_path = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "demo-sdk")
        .unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            remote_bare.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ],
    );

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let secrets = Arc::new(InMemorySecretStore::default());
    secrets
        .set_secret("tsf/ssh-signing-key", key.private_key_openssh_pem.as_bytes())
        .unwrap();

    let gh_state = Arc::new(Mutex::new(MockReleaseGitHubState {
        external_ci_green: true,
        open_self_heal_issues: 0,
        ..Default::default()
    }));
    let exec = LiveLibraryReleaseExecutor::new(LiveLibraryReleaseConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        secret_store: secrets,
        signing_key_account: "tsf/ssh-signing-key".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        github: Arc::new(MockReleaseGitHub {
            state: Arc::clone(&gh_state),
        }),
        step_runner: Arc::new(ScratchCheckoutReleaseRunner::new(None)),
    });

    let proposal = ReleaseProposal {
        action: ReleaseStewardAction::CutRelease,
        bump: Some(ReleaseBumpKind::Minor),
        prerelease_channel: None,
        rationale: "Initial 0.1.0 release".into(),
        release_notes_md: Some("## Highlights\n- Initial SDK release".into()),
        blocker_title: None,
        blocker_dedupe_key: None,
        blocker_details_md: None,
    };

    // 2. Without passing PostMergeCheck in ledger -> Blocked with zero tags pushed!
    let blocked = exec
        .execute(ExecuteLibraryReleaseInput {
            project_id: "demo-sdk".into(),
            owner: "mikeacjones".into(),
            repo: "demo-sdk".into(),
            proposal: proposal.clone(),
            human_approved: false,
            dry_run: false,
            remote_url_override: Some(remote_bare.to_string_lossy().into_owned()),
            skip_mirror_sync: true,
        })
        .await
        .unwrap();
    assert!(matches!(blocked, ExecuteLibraryReleaseOutcome::Blocked { .. }), "got {blocked:?}");

    // 3. Record passing `check-base` run on `head_sha`.
    let now_ms = current_unix_ms();
    ledger
        .lock()
        .unwrap()
        .upsert_run(
            &RunRecord {
                run_ulid: "01CHECKBASE000000000000000".into(),
                workitem_id: "sched/demo-sdk/post-merge".into(),
                project_id: "demo-sdk".into(),
                repo: "mikeacjones/demo-sdk".into(),
                task: "check-base".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: None,
                model: None,
                effort: None,
                epoch_id: 1,
                base_sha: Some(head_sha.clone()),
                head_sha: Some(head_sha.clone()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(100),
                turns: None,
                input_tokens: None,
                output_tokens: None,
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: Some(now_ms),
                archive_pruned_stage: 0,
                started_at_ms: now_ms - 100,
                finished_at_ms: Some(now_ms),
            },
            None,
        )
        .unwrap();

    // 4. Execute autonomous minor release -> cuts SSH-signed `v0.1.0`, uploads binary + SHA256SUMS, runs post-smoke!
    let published = exec
        .execute(ExecuteLibraryReleaseInput {
            project_id: "demo-sdk".into(),
            owner: "mikeacjones".into(),
            repo: "demo-sdk".into(),
            proposal,
            human_approved: false,
            dry_run: false,
            remote_url_override: Some(remote_bare.to_string_lossy().into_owned()),
            skip_mirror_sync: true,
        })
        .await
        .unwrap();

    match published {
        ExecuteLibraryReleaseOutcome::Published {
            tag_name,
            version,
            target_sha,
            uploaded_assets,
            post_smoke_verified,
            ..
        } => {
            assert_eq!(tag_name, "v0.1.0");
            assert_eq!(version, "0.1.0");
            assert_eq!(target_sha, head_sha);
            assert!(post_smoke_verified);
            assert_eq!(
                uploaded_assets,
                vec!["libdemo-linux-arm64.tar.gz", "SHA256SUMS.txt"]
            );
        }
        other => panic!("expected Published, got {other:?}"),
    }

    // Verify the pushed tag on `remote_bare` is an Ed25519 SSH-signed annotated tag by Michael Jones!
    let tag_obj = run_git(&remote_bare, &["cat-file", "-p", "refs/tags/v0.1.0"]);
    assert!(tag_obj.contains("tagger Michael Jones <25686778+mikeacjones@users.noreply.github.com>"));
    assert!(tag_obj.contains("-----BEGIN SSH SIGNATURE-----"));
    assert!(!tag_obj.contains("tsf-factory[bot]"));

    // Verify 2-phase Immutable Releases protocol (Fix #82) + uploaded binary payload and SHA256SUMS.txt.
    {
        let g = gh_state.lock().unwrap();
        assert_eq!(g.created_releases.len(), 1);
        assert_eq!(g.created_releases[0].tag_name, "v0.1.0");
        assert!(
            g.created_releases[0].draft,
            "release with prebuilt artifacts must be created as draft first"
        );
        assert!(g.created_releases[0].body.contains("SHA-256 Checksums"));
        assert_eq!(g.published_release_ids, vec![42]);
        assert!(!g.release_is_draft, "release must be published after asset uploads");
        assert_eq!(
            g.event_order,
            vec![
                "create:draft=true",
                "upload:libdemo-linux-arm64.tar.gz",
                "upload:SHA256SUMS.txt",
                "publish:42",
            ]
        );
        assert_eq!(g.uploaded_assets.len(), 2);
        let bin_bytes = &g.uploaded_assets[0].2;
        assert_eq!(bin_bytes, b"binary-payload-0.1.0");
        let expected_sha = sha256_hex(bin_bytes);
        let sums = std::str::from_utf8(&g.uploaded_assets[1].2).unwrap();
        assert_eq!(sums, format!("{expected_sha}  libdemo-linux-arm64.tar.gz\n"));
    }

    // Verify durable RunsLedger record exists with `status = "verified"` and canonical published URL.
    let rows = ledger.lock().unwrap().list_library_releases("demo-sdk", 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tag_name, "v0.1.0");
    assert_eq!(rows[0].status, "verified");
    assert_eq!(
        rows[0].release_url.as_deref(),
        Some("https://github.com/mikeacjones/demo-sdk/releases/tag/v0.1.0")
    );

    // 5. Major bump requires human approval (`AwaitingHumanApproval`).
    let major_outcome = exec
        .execute(ExecuteLibraryReleaseInput {
            project_id: "demo-sdk".into(),
            owner: "mikeacjones".into(),
            repo: "demo-sdk".into(),
            proposal: ReleaseProposal {
                action: ReleaseStewardAction::CutRelease,
                bump: Some(ReleaseBumpKind::Major),
                prerelease_channel: None,
                rationale: "1.0.0 GA".into(),
                release_notes_md: Some("GA".into()),
                blocker_title: None,
                blocker_dedupe_key: None,
                blocker_details_md: None,
            },
            human_approved: false,
            dry_run: false,
            remote_url_override: Some(remote_bare.to_string_lossy().into_owned()),
            skip_mirror_sync: true,
        })
        .await
        .unwrap();
    // 0 commits since v0.1.0 -> Blocked first (monotonic commit floor!).
    assert!(matches!(major_outcome, ExecuteLibraryReleaseOutcome::Blocked { .. }));
}

#[tokio::test]
async fn pre_smoke_failure_aborts_before_tagging_and_opens_deduplicated_self_heal_issue() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let remote_bare = tmp.path().join("remote.git");
    let work = tmp.path().join("work");
    run_git(
        tmp.path(),
        &["init", "--bare", "--initial-branch=main", remote_bare.to_str().unwrap()],
    );
    run_git(
        tmp.path(),
        &["clone", remote_bare.to_str().unwrap(), work.to_str().unwrap()],
    );
    run_git(&work, &["config", "user.name", "Michael Jones"]);
    run_git(
        &work,
        &["config", "user.email", "25686778+mikeacjones@users.noreply.github.com"],
    );

    let tsf_toml = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = ""

[self_healing]
enabled = true
auto_open_repair_ticket = true

[release]
enabled = true
pre_tag_smoke_commands = ["echo 'capability refused' >&2; exit 1"]

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#;
    fs::write(work.join(".tsf.toml"), tsf_toml).unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "feat: seed failing smoke repo"]);
    run_git(&work, &["push", "origin", "main"]);
    let head_sha = run_git(&work, &["rev-parse", "HEAD"]);

    let mirror_path = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "demo-smoke")
        .unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            remote_bare.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ],
    );

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    ledger
        .lock()
        .unwrap()
        .upsert_run(
            &RunRecord {
                run_ulid: "01JCHECK000000000000000002".into(),
                workitem_id: "sched/demo-smoke/post-merge".into(),
                project_id: "demo-smoke".into(),
                repo: "mikeacjones/demo-smoke".into(),
                task: "check-base".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: None,
                model: None,
                effort: None,
                epoch_id: 1,
                base_sha: Some(head_sha.clone()),
                head_sha: Some(head_sha.clone()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(100),
                turns: None,
                input_tokens: None,
                output_tokens: None,
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: current_unix_ms(),
                finished_at_ms: Some(current_unix_ms()),
            },
            None,
        )
        .unwrap();

    let gh_state = Arc::new(Mutex::new(MockReleaseGitHubState {
        external_ci_green: true,
        open_self_heal_issues: 0,
        ..Default::default()
    }));
    let exec = LiveLibraryReleaseExecutor::new(LiveLibraryReleaseConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        secret_store: Arc::new(InMemorySecretStore::default()),
        signing_key_account: "unused".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        github: Arc::new(MockReleaseGitHub {
            state: Arc::clone(&gh_state),
        }),
        step_runner: Arc::new(ScratchCheckoutReleaseRunner::new(None)),
    });

    let outcome = exec
        .execute(ExecuteLibraryReleaseInput {
            project_id: "demo-smoke".into(),
            owner: "mikeacjones".into(),
            repo: "demo-smoke".into(),
            proposal: ReleaseProposal {
                action: ReleaseStewardAction::CutRelease,
                bump: Some(ReleaseBumpKind::Minor),
                prerelease_channel: None,
                rationale: "Initial release".into(),
                release_notes_md: Some("Initial release".into()),
                blocker_title: None,
                blocker_dedupe_key: None,
                blocker_details_md: None,
            },
            human_approved: false,
            dry_run: false,
            remote_url_override: Some(remote_bare.to_string_lossy().into_owned()),
            skip_mirror_sync: true,
        })
        .await
        .unwrap();

    assert!(
        matches!(
            outcome,
            ExecuteLibraryReleaseOutcome::PreSmokeFailed { exit_code: 1, .. }
        ),
        "expected PreSmokeFailed, got {outcome:?}"
    );
    {
        let g = gh_state.lock().unwrap();
        assert!(g.created_releases.is_empty(), "must never publish release on smoke failure");
        assert_eq!(g.repair_issues.len(), 1, "must open 1 self-heal repair ticket");
        assert!(g.repair_issues[0].2.contains("capability refused"));
    }

    let rows = ledger.lock().unwrap().list_library_releases("demo-smoke", 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "pre_smoke_failed");
    assert!(rows[0].rationale.contains("repair ticket #100"));

    // Steward-reported blocker also opens ONE deduplicated self-heal ticket without tagging.
    let blocker_out = exec
        .execute(ExecuteLibraryReleaseInput {
            project_id: "demo-smoke".into(),
            owner: "mikeacjones".into(),
            repo: "demo-smoke".into(),
            proposal: ReleaseProposal {
                action: ReleaseStewardAction::ReportBlocker,
                bump: None,
                prerelease_channel: None,
                rationale: "External package capability check refuses 15 definitions".into(),
                release_notes_md: None,
                blocker_title: Some("fix(release): separate host Env/Fs from pkg/temporal".into()),
                blocker_dedupe_key: Some("pkg-temporal-external-caps".into()),
                blocker_details_md: Some("Run `scripts/release-consumer-smoke.sh` to reproduce.".into()),
            },
            human_approved: false,
            dry_run: false,
            remote_url_override: Some(remote_bare.to_string_lossy().into_owned()),
            skip_mirror_sync: true,
        })
        .await
        .unwrap();
    assert!(
        matches!(blocker_out, ExecuteLibraryReleaseOutcome::Blocked { ref reasons } if reasons[0].contains("repair ticket #101")),
        "expected Blocked with repair ticket #101, got {blocker_out:?}"
    );
    let g = gh_state.lock().unwrap();
    assert_eq!(g.repair_issues.len(), 2);
    assert_eq!(
        g.repair_issues[1].0,
        "<!-- tsf-release-blocker: steward key=pkg-temporal-external-caps -->"
    );
    assert!(g.repair_issues[1].2.contains("scripts/release-consumer-smoke.sh"));
}
