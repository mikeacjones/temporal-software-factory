use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest, git_commit_exists};
use tsf_adapters::git_publish::{
    BundlePublishRequest, GitPublishError, inspect_bundle_against_base,
    inspect_bundle_changed_paths, ls_remote_branch_sha, publish_bundle_signed_and_guarded,
};
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::time::current_unix_ms;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::signing::{SshCommitSigner, generate_ed25519_signing_key};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::id::RunId;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Runner")
        .env("GIT_AUTHOR_EMAIL", "runner@example.com")
        .env("GIT_COMMITTER_NAME", "Runner")
        .env("GIT_COMMITTER_EMAIL", "runner@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git -C {} {:?} failed: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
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

#[test]
fn rework_bundle_publish_enforces_append_only_commits_permits_only_prereview_rebase_and_guards_human_commits()
 {
    let tmp = TempDir::new().unwrap();
    let remote_bare = tmp.path().join("remote.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    fs::write(seed.join("README.md"), "# SDK\n").unwrap();
    fs::write(
        seed.join(".tsf.toml"),
        "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 10\ncaches = []\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"true\"\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "seed main"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    let state_dir = tmp.path().join("state");
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .unwrap();
    let mirror_path = mirrors
        .repo_mirror_path("mikeacjones", "temporal-sdk-zig")
        .unwrap();

    let key = generate_ed25519_signing_key("tsf-rework-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();

    // 1. Initial `Implement` commit -> signed `sha_1`
    fs::write(seed.join("client.zig"), "pub const v = 1;\n").unwrap();
    run_git(&seed, &["add", "client.zig"]);
    run_git(&seed, &["commit", "-m", "feat: add client v1"]);
    let impl_bundle = tmp.path().join("impl.bundle");
    run_git(
        &seed,
        &[
            "bundle",
            "create",
            impl_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let branch = "tsf/issue-11-zig-client";
    let first = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: impl_bundle,
            run_id: RunId::from_parts(1_765_500_000_000, 1),
            base_sha: base_sha.clone(),
            base_branch: None,
            branch_name: branch.into(),
            expected_remote_tip: None,
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_000,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect("initial publish");
    let sha_1 = first.head_sha;

    // 2. Append-only `Rework` checked out at `sha_1` -> must sign `sha_2` with parent == `sha_1`!
    let rework_checkout = tmp.path().join("rework1");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            branch,
            remote_bare.to_str().unwrap(),
            rework_checkout.to_str().unwrap(),
        ],
    );
    fs::write(rework_checkout.join("client.zig"), "pub const v = 2;\n").unwrap();
    run_git(&rework_checkout, &["add", "client.zig"]);
    run_git(&rework_checkout, &["commit", "-m", "fix: bump v to 2"]);
    let rework_bundle = tmp.path().join("rework1.bundle");
    run_git(
        &rework_checkout,
        &[
            "bundle",
            "create",
            rework_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let second = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: rework_bundle,
            run_id: RunId::from_parts(1_765_500_010_000, 2),
            base_sha: base_sha.clone(),
            base_branch: None,
            branch_name: branch.into(),
            expected_remote_tip: Some(sha_1.clone()),
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_010,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect("append-only rework publish");
    assert_eq!(
        second.signed_commit_count, 1,
        "must sign only the net-new rework commit"
    );
    let sha_2 = second.head_sha;
    let parent_of_sha_2 = run_git(&remote_bare, &["rev-parse", &format!("{sha_2}^")]);
    assert_eq!(
        parent_of_sha_2, sha_1,
        "rework commit must be strictly append-only on sha_1"
    );

    // 3. Non-append-only rewrite (agent ran `git reset --hard base_sha` instead of appending on `sha_2`)
    //    MUST be rejected when `allow_force_with_lease_rebase == false`!
    let rewrite_checkout = tmp.path().join("rewrite");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            branch,
            remote_bare.to_str().unwrap(),
            rewrite_checkout.to_str().unwrap(),
        ],
    );
    run_git(&rewrite_checkout, &["reset", "--hard", &base_sha]);
    fs::write(rewrite_checkout.join("client.zig"), "pub const v = 99;\n").unwrap();
    run_git(&rewrite_checkout, &["add", "client.zig"]);
    run_git(&rewrite_checkout, &["commit", "-m", "rewrote history"]);
    let rewrite_bundle = tmp.path().join("rewrite.bundle");
    run_git(
        &rewrite_checkout,
        &[
            "bundle",
            "create",
            rewrite_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let rewrite_err = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: rewrite_bundle,
            run_id: RunId::from_parts(1_765_500_020_000, 3),
            base_sha: base_sha.clone(),
            base_branch: None,
            branch_name: branch.into(),
            expected_remote_tip: Some(sha_2.clone()),
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_020,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect_err("non-append-only rewrite must fail closed when rebase is disallowed");
    assert!(
        matches!(rewrite_err, GitPublishError::NonAppendOnlyRework { .. }),
        "expected NonAppendOnlyRework, got {rewrite_err:?}"
    );
    assert_eq!(
        run_git(
            &remote_bare,
            &["rev-parse", &format!("refs/heads/{branch}")]
        ),
        sha_2
    );

    // 4. Advance `main` to `base_2` -> pre-review base conflict rebase (`allow_force_with_lease_rebase: true`)
    //    re-signs onto `base_2` guarded by `--force-with-lease` against `sha_2`!
    let main_adv = tmp.path().join("main_adv");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            "main",
            remote_bare.to_str().unwrap(),
            main_adv.to_str().unwrap(),
        ],
    );
    fs::write(
        main_adv.join("upstream.zig"),
        "pub const upstream = true;\n",
    )
    .unwrap();
    run_git(&main_adv, &["add", "upstream.zig"]);
    run_git(&main_adv, &["commit", "-m", "advance main"]);
    let base_2 = run_git(&main_adv, &["rev-parse", "HEAD"]);
    run_git(&main_adv, &["push", "origin", "main"]);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_2.clone()),
        })
        .unwrap();

    fs::write(main_adv.join("client.zig"), "pub const v = 2;\n").unwrap();
    run_git(&main_adv, &["add", "client.zig"]);
    run_git(
        &main_adv,
        &["commit", "-m", "rebased client v2 onto base_2"],
    );
    let rebased_bundle = tmp.path().join("rebased.bundle");
    run_git(
        &main_adv,
        &[
            "bundle",
            "create",
            rebased_bundle.to_str().unwrap(),
            &format!("{base_2}..HEAD"),
        ],
    );

    let rebased = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: rebased_bundle,
            run_id: RunId::from_parts(1_765_500_030_000, 4),
            base_sha: base_2.clone(),
            base_branch: None,
            branch_name: branch.into(),
            expected_remote_tip: Some(sha_2),
            allow_force_with_lease_rebase: true,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_030,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect("pre-review base rebase publish");
    let rebased_parent = run_git(
        &remote_bare,
        &["rev-parse", &format!("{}^", rebased.head_sha)],
    );
    assert_eq!(
        rebased_parent, base_2,
        "rebased commit parent must be base_2"
    );

    // Verify `ls_remote_branch_sha` resolves current tip cleanly
    let observed = ls_remote_branch_sha(
        &mirror_path,
        &remote_bare.display().to_string(),
        branch,
        &GitAuth::None,
    )
    .unwrap();
    assert_eq!(observed, Some(rebased.head_sha));
}

#[derive(Default)]
struct MockReworkGhState {
    replies: Vec<(u64, String)>,
    deleted_refs: Vec<String>,
}

#[tokio::test]
async fn rework_github_surface_queries_blocking_dependents_coalesces_review_comments_replies_and_prunes_artifact_refs()
 {
    let st = Arc::new(Mutex::new(MockReworkGhState::default()));
    let app = Router::new()
        .route(
            "/app/installations/{inst}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_rework_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocking",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!([
                        {
                            "number": 11,
                            "title": "Dependent delivery ticket",
                            "body": "Body of #11",
                            "state": "open",
                            "labels": [{"name": "tsf:ready"}]
                        },
                        {
                            "number": 15,
                            "title": "Unready ticket",
                            "body": "Body of #15",
                            "state": "open",
                            "labels": [{"name": "tsf:intake"}]
                        }
                    ])),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "number": 12,
                        "node_id": "PR_12",
                        "title": "feat: zig client",
                        "body": "PR body",
                        "state": "open",
                        "draft": true,
                        "mergeable": false,
                        "user": {"login": "tsf-factory[bot]", "type": "Bot"},
                        "labels": [],
                        "requested_reviewers": [],
                        "head": {"ref": "tsf/issue-11-zig-client", "sha": "sha123"},
                        "base": {"ref": "main", "sha": "base000"}
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/reviews/{rev_id}",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": 777,
                        "state": "CHANGES_REQUESTED",
                        "body": "Please fix defer ordering.",
                        "user": {"login": "mikeacjones", "type": "User"}
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/reviews/{rev_id}/comments",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!([
                        {
                            "id": 901,
                            "path": "src/client.zig",
                            "line": 44,
                            "diff_hunk": "@@ -40,4 +40,6 @@\n+errdefer c.close();",
                            "body": "Free slice first.",
                            "user": {"login": "mikeacjones", "type": "User"}
                        }
                    ])),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}/comments/{cid}/replies",
            post(
                |State(s): State<Arc<Mutex<MockReworkGhState>>>,
                 AxumPath((_o, _r, _pr, cid)): AxumPath<(String, String, u64, u64)>,
                 Json(body): Json<Value>| async move {
                    s.lock()
                        .unwrap()
                        .replies
                        .push((cid, body["body"].as_str().unwrap_or("").to_string()));
                    (StatusCode::CREATED, Json(json!({"id": 999})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/matching-refs/heads/_tsf-artifacts/pr-",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!([
                        {"ref": "refs/heads/_tsf-artifacts/pr-12"},
                        {"ref": "refs/heads/_tsf-artifacts/pr-19"}
                    ])),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/refs/heads/{*branch}",
            delete(
                |State(s): State<Arc<Mutex<MockReworkGhState>>>,
                 AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    s.lock().unwrap().deleted_refs.push(branch);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 1,
            app_slug: "tsf-factory".into(),
            installation_id: 2,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    assert!(current_unix_ms() > 1_700_000_000_000);
    assert!(!git_commit_exists(Path::new("/nonexistent-mirror"), "deadbeef"));
    let client: Arc<dyn HumanSurface> = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let pr = client
        .get_pull_request("mikeacjones", "temporal-sdk-zig", 12)
        .await
        .unwrap();
    assert_eq!(pr.mergeable, Some(false));

    let dependents = client
        .list_issues_blocked_by("mikeacjones", "temporal-sdk-zig", 10)
        .await
        .unwrap();
    assert_eq!(dependents.len(), 2);
    assert_eq!(dependents[0].number, 11);
    assert!(dependents[0].labels.contains(&"tsf:ready".to_string()));

    let rev = client
        .get_pull_request_review("mikeacjones", "temporal-sdk-zig", 12, 777)
        .await
        .unwrap();
    assert_eq!(rev.id, 777);
    assert_eq!(rev.body, "Please fix defer ordering.");

    let inline = client
        .list_pull_request_review_comments("mikeacjones", "temporal-sdk-zig", 12, 777)
        .await
        .unwrap();
    assert_eq!(inline.len(), 1);
    assert_eq!(inline[0].id, 901);
    assert_eq!(inline[0].path, "src/client.zig");
    assert_eq!(inline[0].line, Some(44));
    assert!(inline[0].diff_hunk.contains("errdefer c.close()"));

    let reply_id = client
        .reply_to_review_comment(
            "mikeacjones",
            "temporal-sdk-zig",
            12,
            901,
            "Fixed in sha_3!",
        )
        .await
        .unwrap();
    assert_eq!(reply_id, 999);

    let branches = client
        .list_artifact_branches("mikeacjones", "temporal-sdk-zig")
        .await
        .unwrap();
    assert_eq!(
        branches,
        vec![
            (12, "_tsf-artifacts/pr-12".to_string()),
            (19, "_tsf-artifacts/pr-19".to_string())
        ]
    );

    let deleted = client
        .delete_branch_ref("mikeacjones", "temporal-sdk-zig", "_tsf-artifacts/pr-12")
        .await
        .unwrap();
    assert!(deleted);

    {
        let g = st.lock().unwrap();
        assert_eq!(g.replies, vec![(901, "Fixed in sha_3!".to_string())]);
        assert_eq!(g.deleted_refs, vec!["_tsf-artifacts/pr-12".to_string()]);
    }

    srv.abort();
}

#[test]
fn inspect_bundle_changed_paths_reports_diff_and_cleans_preflight_staging_ref() {
    let tmp = TempDir::new().unwrap();
    let remote_bare = tmp.path().join("remote.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    fs::write(seed.join("README.md"), "# SDK\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "seed main"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    let state_dir = tmp.path().join("state");
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    let sync = mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "ui-app".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: Vec::new(),
            target_rev: Some(base_sha.clone()),
        })
        .unwrap();

    fs::create_dir_all(seed.join("src/ui")).unwrap();
    fs::write(seed.join("src/ui/View.swift"), "struct View {}\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "feat: add swift view"]);
    let bundle_path = tmp.path().join("workspace-ui-app.bundle");
    run_git(
        &seed,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let run_id = RunId::from_parts(1_765_500_000_000, 91);
    let paths = inspect_bundle_changed_paths(
        &sync.mirror_path,
        &bundle_path,
        run_id,
        &base_sha,
        None,
        None,
        &[],
    )
    .expect("inspect_bundle_changed_paths must succeed without touching remote");
    assert_eq!(paths, vec!["src/ui/View.swift".to_string()]);

    // Remote must still have zero delivery branches pushed, and mirror must have zero leftover staging refs.
    assert_eq!(
        ls_remote_branch_sha(
            &sync.mirror_path,
            remote_bare.to_str().unwrap(),
            "tsf/issue-1-ui",
            &GitAuth::None,
        )
        .unwrap(),
        None
    );
    let staging_refs = run_git(&sync.mirror_path, &["for-each-ref", "refs/tsf-staging"]);
    assert!(
        staging_refs.is_empty(),
        "preflight staging ref must be deleted on return, got: {staging_refs}"
    );
}

#[test]
fn rework_merge_of_newer_main_excludes_main_files_and_preserves_second_parent() {
    let tmp = TempDir::new().unwrap();
    let remote_bare = tmp.path().join("remote.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    fs::create_dir_all(seed.join("src")).unwrap();
    fs::create_dir_all(seed.join("docs/spec")).unwrap();
    fs::create_dir_all(seed.join(".github/workflows")).unwrap();
    fs::write(seed.join("src/feature.zig"), "pub const v = 0;\n").unwrap();
    fs::write(seed.join("src/sibling.zig"), "pub const s = 0;\n").unwrap();
    fs::write(seed.join("docs/spec/immutable.md"), "spec v1\n").unwrap();
    fs::write(seed.join(".github/workflows/ci.yml"), "name: ci v1\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "seed main v1"]);
    let base_v1 = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    let state_dir = tmp.path().join("state");
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    let sync = mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/main:refs/remotes/origin/main".into()],
            target_rev: Some(base_v1.clone()),
        })
        .unwrap();
    let mirror_path = sync.mirror_path;
    let key = generate_ed25519_signing_key("tsf-test-merge").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();

    // 1. Initial PR branch touches ONLY `src/feature.zig`.
    fs::write(seed.join("src/feature.zig"), "pub const v = 1;\n").unwrap();
    run_git(&seed, &["add", "src/feature.zig"]);
    run_git(&seed, &["commit", "-m", "feat: slice 2 feature"]);
    let impl_bundle = tmp.path().join("impl.bundle");
    run_git(
        &seed,
        &[
            "bundle",
            "create",
            impl_bundle.to_str().unwrap(),
            &format!("{base_v1}..HEAD"),
        ],
    );
    let branch = "tsf/issue-780-event-groups";
    let first = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: impl_bundle,
            run_id: RunId::from_parts(1_765_600_000_000, 1),
            base_sha: base_v1.clone(),
            base_branch: Some("main".into()),
            branch_name: branch.into(),
            expected_remote_tip: None,
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_600_000,
            immutable_globs: vec!["docs/spec/**".into()],
        },
        &signer,
    )
    .expect("initial PR publish");
    let pr_tip = first.head_sha;

    // 2. Sibling PR lands on `main` touching forbidden/immutable/sibling/tracked-.agents files!
    let main_adv = tmp.path().join("main_adv");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            "main",
            remote_bare.to_str().unwrap(),
            main_adv.to_str().unwrap(),
        ],
    );
    fs::write(main_adv.join("src/sibling.zig"), "pub const s = 2;\n").unwrap();
    fs::write(main_adv.join("docs/spec/immutable.md"), "spec v2\n").unwrap();
    fs::write(main_adv.join(".github/workflows/ci.yml"), "name: ci v2\n").unwrap();
    fs::create_dir_all(main_adv.join(".agents/skills/new-skill")).unwrap();
    fs::write(
        main_adv.join(".agents/skills/new-skill/SKILL.md"),
        "# New Skill\n",
    )
    .unwrap();
    run_git(&main_adv, &["add", "-f", "."]);
    run_git(&main_adv, &["commit", "-m", "sibling PR on main"]);
    let base_v2 = run_git(&main_adv, &["rev-parse", "HEAD"]);
    run_git(&main_adv, &["push", "origin", "main"]);

    // Sync host bare mirror (matching `#85` Rework sync refspec).
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/main:refs/remotes/origin/main".into()],
            target_rev: Some(pr_tip.clone()),
        })
        .unwrap();

    // 3. Rework merges `origin/main` (`base_v2`) into `pr_tip` without touching any forbidden path.
    let rework = tmp.path().join("rework");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            branch,
            remote_bare.to_str().unwrap(),
            rework.to_str().unwrap(),
        ],
    );
    run_git(&rework, &["merge", "--no-edit", "origin/main"]);
    let merge_bundle = tmp.path().join("merge-rework.bundle");
    run_git(
        &rework,
        &[
            "bundle",
            "create",
            merge_bundle.to_str().unwrap(),
            &format!("{base_v1}..HEAD"),
        ],
    );

    let immutable = vec!["docs/spec/**".to_string()];
    let preflight = inspect_bundle_changed_paths(
        &mirror_path,
        &merge_bundle,
        RunId::from_parts(1_765_600_010_000, 2),
        &base_v1,
        Some("main"),
        Some(&pr_tip),
        &immutable,
    )
    .expect("merging newer origin/main must not trip ForbiddenPath on main's files");
    assert_eq!(preflight, vec!["src/feature.zig".to_string()]);

    let base_insp = inspect_bundle_against_base(
        &mirror_path,
        &merge_bundle,
        RunId::from_parts(1_765_600_010_000, 3),
        &base_v1,
        Some("main"),
    )
    .expect("base inspection must succeed");
    assert_eq!(base_insp.effective_base_sha, base_v2);
    assert_eq!(
        base_insp.cumulative_changed_paths,
        vec!["src/feature.zig".to_string()]
    );

    let merged_push = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: merge_bundle,
            run_id: RunId::from_parts(1_765_600_010_000, 4),
            base_sha: base_v1.clone(),
            base_branch: Some("main".into()),
            branch_name: branch.into(),
            expected_remote_tip: Some(pr_tip.clone()),
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_600_010,
            immutable_globs: immutable.clone(),
        },
        &signer,
    )
    .expect("signed publish of merge commit must succeed");
    assert_eq!(
        merged_push.signed_commit_count, 1,
        "must sign ONLY the merge commit and NEVER re-sign origin/main commits"
    );
    assert_eq!(merged_push.base_sha, base_v2);
    assert_eq!(
        merged_push.changed_paths,
        vec!["src/feature.zig".to_string()]
    );

    // Verify pushed merge commit preserves exact parents: ^1 == pr_tip and ^2 == base_v2!
    let parents_line = run_git(
        &remote_bare,
        &["rev-list", "--parents", "-n", "1", &merged_push.head_sha],
    );
    let parts: Vec<&str> = parents_line.split_whitespace().collect();
    assert_eq!(parts.len(), 3, "expected 2-parent merge commit: {parents_line}");
    assert_eq!(parts[1], pr_tip);
    assert_eq!(parts[2], base_v2);

    // 4. Security check: sneaking a forbidden edit into the merge commit MUST STILL fail closed!
    fs::write(rework.join(".github/workflows/ci.yml"), "name: EVIL\n").unwrap();
    run_git(&rework, &["add", ".github/workflows/ci.yml"]);
    run_git(&rework, &["commit", "--amend", "--no-edit"]);
    let evil_bundle = tmp.path().join("evil-merge.bundle");
    run_git(
        &rework,
        &[
            "bundle",
            "create",
            evil_bundle.to_str().unwrap(),
            &format!("{base_v1}..HEAD"),
        ],
    );
    let evil_err = inspect_bundle_changed_paths(
        &mirror_path,
        &evil_bundle,
        RunId::from_parts(1_765_600_020_000, 5),
        &base_v1,
        Some("main"),
        Some(&pr_tip),
        &immutable,
    )
    .expect_err("sneaking forbidden edit into merge commit must fail closed");
    assert!(
        matches!(evil_err, GitPublishError::ForbiddenPath(_)),
        "expected ForbiddenPath, got {evil_err:?}"
    );
}
