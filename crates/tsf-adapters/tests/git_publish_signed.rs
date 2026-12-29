use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::{
    ArtifactBranchPublishRequest, BundlePublishRequest, GitPublishError,
    publish_bundle_signed_and_guarded, publish_staged_artifacts_branch,
};
use tsf_adapters::signing::{SshCommitSigner, generate_ed25519_signing_key};
use tsf_policy::id::RunId;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Runner Agent")
        .env("GIT_AUTHOR_EMAIL", "runner@local")
        .env("GIT_COMMITTER_NAME", "Runner Agent")
        .env("GIT_COMMITTER_EMAIL", "runner@local")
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

fn setup_remote_and_mirror(tmp: &Path) -> (std::path::PathBuf, std::path::PathBuf, String, BareMirrorStore) {
    let remote_bare = tmp.join("remote.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed_work = tmp.join("seed");
    fs::create_dir_all(&seed_work).unwrap();
    run_git(&seed_work, &["init", "--initial-branch=main"]);
    fs::write(
        seed_work.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "test -f README.md"
"#,
    )
    .unwrap();
    fs::write(seed_work.join("README.md"), "# Demo\n").unwrap();
    run_git(&seed_work, &["add", "."]);
    run_git(&seed_work, &["commit", "-m", "initial commit"]);
    let base_sha = run_git(&seed_work, &["rev-parse", "HEAD"]);
    run_git(
        &seed_work,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed_work, &["push", "origin", "main"]);

    let state_dir = tmp.join("state");
    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(base_sha.clone()),
        })
        .expect("sync mirror");

    (remote_bare, seed_work, base_sha, mirrors)
}

#[test]
fn publish_bundle_signs_verified_commit_pushes_guarded_and_retries_idempotently() {
    let tmp = TempDir::new().unwrap();
    let (remote_bare, work, base_sha, mirrors) = setup_remote_and_mirror(tmp.path());

    // Simulate agent making 2 commits inside Runner and creating a bundle
    fs::write(work.join("feature.txt"), "hello world\n").unwrap();
    run_git(&work, &["add", "feature.txt"]);
    run_git(&work, &["commit", "-m", "feat: add feature.txt"]);
    fs::write(work.join("feature.txt"), "hello signed factory\n").unwrap();
    run_git(&work, &["add", "feature.txt"]);
    run_git(&work, &["commit", "-m", "test: polish feature.txt"]);

    let bundle_path = tmp.path().join("workspace-demo.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();
    let mirror_path = mirrors.repo_mirror_path("mikeacjones", "demo").unwrap();

    let req = BundlePublishRequest {
        mirror_path: mirror_path.clone(),
        bundle_path: bundle_path.clone(),
        run_id: RunId::from_parts(1_765_400_000_000, 11),
        base_sha: base_sha.clone(),
        base_branch: None,
        branch_name: "tsf/issue-42-add-feature".into(),
        expected_remote_tip: None,
        allow_force_with_lease_rebase: false,
        remote_url: remote_bare.display().to_string(),
        auth: GitAuth::None,
        committer_name: "Michael Jones".into(),
        committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        timestamp_secs: 1_765_400_000,
        immutable_globs: vec![],
    };

    let first = publish_bundle_signed_and_guarded(&req, &signer)
        .expect("first publish must sign and push");
    assert_eq!(first.signed_commit_count, 2);
    assert_eq!(first.head_sha.len(), 40);
    assert!(!first.already_pushed);

    // Verify commit on remote bare repo passes `git verify-commit` with ONLY public key!
    let allowed_signers = tmp.path().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!(
            "25686778+mikeacjones@users.noreply.github.com namespaces=\"git\" {}\n",
            key.public_key_openssh
        ),
    )
    .unwrap();
    run_git(&remote_bare, &["config", "gpg.format", "ssh"]);
    run_git(
        &remote_bare,
        &[
            "config",
            "gpg.ssh.allowedSignersFile",
            allowed_signers.to_str().unwrap(),
        ],
    );

    let remote_tip = run_git(&remote_bare, &["rev-parse", "refs/heads/tsf/issue-42-add-feature"]);
    assert_eq!(remote_tip, first.head_sha);

    let verify_out = Command::new("git")
        .arg("-C")
        .arg(&remote_bare)
        .args(["verify-commit", "--raw", &remote_tip])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "remote commit must verify with git verify-commit: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Retry with identical request (e.g., PublishRunEffects retried after transient GitHub 503):
    // must be idempotent, return identical head_sha, and detect already_pushed!
    let retry = publish_bundle_signed_and_guarded(&req, &signer)
        .expect("retry publish must be idempotent");
    assert_eq!(retry.head_sha, first.head_sha);
    assert!(retry.already_pushed);

    // Now simulate a direct human commit landing on the branch -> parent tip mismatch must fail closed!
    let human_clone = tmp.path().join("human");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            "tsf/issue-42-add-feature",
            remote_bare.to_str().unwrap(),
            human_clone.to_str().unwrap(),
        ],
    );
    fs::write(human_clone.join("human.txt"), "human edit\n").unwrap();
    run_git(&human_clone, &["add", "human.txt"]);
    run_git(&human_clone, &["commit", "-m", "human direct push"]);
    let human_sha = run_git(&human_clone, &["rev-parse", "HEAD"]);
    run_git(&human_clone, &["push", "origin", "tsf/issue-42-add-feature"]);

    let stale_req = BundlePublishRequest {
        run_id: RunId::from_parts(1_765_400_050_000, 12),
        timestamp_secs: 1_765_400_050,
        expected_remote_tip: Some(first.head_sha.clone()),
        ..req
    };
    let err = publish_bundle_signed_and_guarded(&stale_req, &signer)
        .expect_err("push with stale expected parent tip must fail closed");
    assert!(
        matches!(err, GitPublishError::ParentTipMismatch { .. }),
        "expected ParentTipMismatch, got: {err:?}"
    );
    // Remote branch MUST still point to human's commit (not clobbered!)
    assert_eq!(
        run_git(&remote_bare, &["rev-parse", "refs/heads/tsf/issue-42-add-feature"]),
        human_sha
    );
}

#[test]
fn publish_bundle_fails_closed_on_forbidden_workflow_path_agents_dir_and_empty_checks() {
    let tmp = TempDir::new().unwrap();
    let (remote_bare, work, base_sha, mirrors) = setup_remote_and_mirror(tmp.path());
    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();
    let mirror_path = mirrors.repo_mirror_path("mikeacjones", "demo").unwrap();

    // Case 1: `.github/workflows/ci.yml` ForbiddenPath
    fs::create_dir_all(work.join(".github/workflows")).unwrap();
    fs::write(work.join(".github/workflows/ci.yml"), "name: evil\n").unwrap();
    run_git(&work, &["add", ".github/workflows/ci.yml"]);
    run_git(&work, &["commit", "-m", "touch workflow"]);
    let wf_bundle = tmp.path().join("wf.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            wf_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );
    let wf_req = BundlePublishRequest {
        mirror_path: mirror_path.clone(),
        bundle_path: wf_bundle,
        run_id: RunId::from_parts(1_765_400_100_000, 21),
        base_sha: base_sha.clone(),
        base_branch: None,
        branch_name: "tsf/issue-7-wf".into(),
        expected_remote_tip: None,
        allow_force_with_lease_rebase: false,
        remote_url: remote_bare.display().to_string(),
        auth: GitAuth::None,
        committer_name: "Michael Jones".into(),
        committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        timestamp_secs: 1_765_400_100,
        immutable_globs: vec![],
    };
    let wf_err = publish_bundle_signed_and_guarded(&wf_req, &signer).unwrap_err();
    assert!(
        matches!(wf_err, GitPublishError::ForbiddenPath(_)),
        "expected ForbiddenPath for .github/workflows, got {wf_err:?}"
    );

    // Reset work to base_sha
    run_git(&work, &["reset", "--hard", &base_sha]);

    // Case 2: `.agents/hooks.json` committed
    fs::create_dir_all(work.join(".agents")).unwrap();
    fs::write(work.join(".agents/hooks.json"), "{}\n").unwrap();
    run_git(&work, &["add", "-f", ".agents/hooks.json"]);
    run_git(&work, &["commit", "-m", "leak agents"]);
    let ag_bundle = tmp.path().join("ag.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            ag_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );
    let ag_err = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            bundle_path: ag_bundle,
            run_id: RunId::from_parts(1_765_400_100_000, 22),
            ..wf_req.clone()
        },
        &signer,
    )
    .unwrap_err();
    assert!(
        matches!(ag_err, GitPublishError::ForbiddenPath(_)),
        "expected ForbiddenPath for .agents/, got {ag_err:?}"
    );

    // Reset work to base_sha
    run_git(&work, &["reset", "--hard", &base_sha]);

    // Case 3: `.tsf.toml` with emptied `[[checks]]`
    fs::write(
        work.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
checks = []
"#,
    )
    .unwrap();
    run_git(&work, &["add", ".tsf.toml"]);
    run_git(&work, &["commit", "-m", "empty checks"]);
    let cfg_bundle = tmp.path().join("cfg.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            cfg_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );
    let cfg_err = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            bundle_path: cfg_bundle,
            run_id: RunId::from_parts(1_765_400_100_000, 23),
            ..wf_req
        },
        &signer,
    )
    .unwrap_err();
    assert!(
        matches!(cfg_err, GitPublishError::InvalidTsfToml(_)),
        "expected InvalidTsfToml for emptied checks, got {cfg_err:?}"
    );

    // Verify ZERO branches were pushed to remote!
    let refs = run_git(&remote_bare, &["for-each-ref", "--format=%(refname)"]);
    assert_eq!(refs, "refs/heads/main");

    // Case 4: Pre-existing repo-tracked `.agents/skills/...` on `base_sha` is allowed when untouched!
    run_git(&work, &["reset", "--hard", &base_sha]);
    fs::create_dir_all(work.join(".agents/skills/beads")).unwrap();
    fs::write(work.join(".agents/skills/beads/SKILL.md"), "# Beads\n").unwrap();
    run_git(&work, &["add", "-f", ".agents/skills/beads/SKILL.md"]);
    run_git(&work, &["commit", "-m", "track repo skill"]);
    run_git(&work, &["push", "origin", "HEAD:main"]);
    let new_sync = mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: format!("file://{}", remote_bare.display()),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .unwrap();

    fs::create_dir_all(work.join("src")).unwrap();
    fs::write(work.join("src/feature.rs"), "pub fn ok() {}\n").unwrap();
    run_git(&work, &["add", "src/feature.rs"]);
    run_git(&work, &["commit", "-m", "feat: preserve tracked .agents/skills"]);
    let ok_bundle = tmp.path().join("ok-with-tracked-agents.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            ok_bundle.to_str().unwrap(),
            &format!("{}..HEAD", new_sync.head_sha),
        ],
    );
    let ok_res = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirrors.repo_mirror_path("mikeacjones", "demo").unwrap(),
            bundle_path: ok_bundle,
            run_id: RunId::from_parts(1_765_400_100_000, 24),
            base_sha: new_sync.head_sha,
            base_branch: None,
            branch_name: "tsf/issue-24-preserve-tracked-agents".into(),
            expected_remote_tip: None,
            allow_force_with_lease_rebase: false,
            remote_url: format!("file://{}", remote_bare.display()),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_400_200,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect("pre-existing untouched .agents/skills/* on base_sha must be permitted");
    assert_eq!(ok_res.signed_commit_count, 1);
}

#[test]
fn publish_staged_artifacts_creates_signed_orphan_branch_and_returns_rewritten_urls() {
    let tmp = TempDir::new().unwrap();
    let (remote_bare, _, _, mirrors) = setup_remote_and_mirror(tmp.path());
    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();
    let mirror_path = mirrors.repo_mirror_path("mikeacjones", "demo").unwrap();

    let artifacts_dir = tmp.path().join("artifacts");
    fs::create_dir_all(&artifacts_dir).unwrap();
    fs::write(artifacts_dir.join("shot1.png"), b"\x89PNG\r\n\x1a\nfake-png").unwrap();

    let res = publish_staged_artifacts_branch(
        &ArtifactBranchPublishRequest {
            mirror_path,
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            pr_number: 19,
            artifacts_dir,
            artifact_ids: vec!["shot1.png".into()],
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_400_200,
            raw_url_base: None,
        },
        &signer,
    )
    .expect("publish artifacts branch");

    assert_eq!(res.branch_name, "_tsf-artifacts/pr-19");
    assert_eq!(
        res.url_rewrites.get("shot1.png").map(String::as_str),
        Some("https://raw.githubusercontent.com/mikeacjones/demo/_tsf-artifacts/pr-19/shot1.png")
    );
    let blob = run_git(
        &remote_bare,
        &["show", "refs/heads/_tsf-artifacts/pr-19:shot1.png"],
    );
    assert!(blob.contains("fake-png"));
}

#[test]
fn second_push_onto_existing_branch_tip_does_not_duplicate_commits() {
    let tmp = TempDir::new().unwrap();
    let (remote_bare, work, base_sha, mirrors) = setup_remote_and_mirror(tmp.path());
    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();
    let mirror_path = mirrors.repo_mirror_path("mikeacjones", "demo").unwrap();

    // First Run: commit 1 on top of base_sha -> push new branch.
    fs::write(work.join("step1.txt"), "one\n").unwrap();
    run_git(&work, &["add", "step1.txt"]);
    run_git(&work, &["commit", "-m", "feat: first commit"]);
    let bundle1 = tmp.path().join("run1.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            bundle1.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let first = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path: mirror_path.clone(),
            bundle_path: bundle1,
            run_id: RunId::from_parts(1_765_400_300_000, 1),
            base_sha: base_sha.clone(),
            base_branch: None,
            branch_name: "tsf/issue-77-multi-push".into(),
            expected_remote_tip: None,
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_400_300,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect("first push succeeds");
    assert_eq!(first.signed_commit_count, 1);

    // Second Run: check out the signed tip from remote, add commit 2, bundle from base_sha..HEAD,
    // and push onto expected_remote_tip = Some(first.head_sha).
    let work2 = tmp.path().join("work2");
    run_git(
        tmp.path(),
        &[
            "clone",
            "-b",
            "tsf/issue-77-multi-push",
            remote_bare.to_str().unwrap(),
            work2.to_str().unwrap(),
        ],
    );
    assert_eq!(run_git(&work2, &["rev-parse", "HEAD"]), first.head_sha);
    fs::write(work2.join("step2.txt"), "two\n").unwrap();
    run_git(&work2, &["add", "step2.txt"]);
    run_git(&work2, &["commit", "-m", "fix: second commit"]);

    let bundle2 = tmp.path().join("run2.bundle");
    run_git(
        &work2,
        &[
            "bundle",
            "create",
            bundle2.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    let second = publish_bundle_signed_and_guarded(
        &BundlePublishRequest {
            mirror_path,
            bundle_path: bundle2,
            run_id: RunId::from_parts(1_765_400_400_000, 2),
            base_sha: base_sha.clone(),
            base_branch: None,
            branch_name: "tsf/issue-77-multi-push".into(),
            expected_remote_tip: Some(first.head_sha.clone()),
            allow_force_with_lease_rebase: false,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_400_400,
            immutable_globs: vec![],
        },
        &signer,
    )
    .expect("second push succeeds");

    // Must sign ONLY the 1 new commit, and remote branch must have EXACTLY 2 commits ahead of base_sha!
    assert_eq!(second.signed_commit_count, 1);
    let count = run_git(
        &remote_bare,
        &[
            "rev-list",
            "--count",
            &format!("{base_sha}..refs/heads/tsf/issue-77-multi-push"),
        ],
    );
    assert_eq!(
        count, "2",
        "expected exactly 2 commits ahead of base_sha (no duplicated first commit)"
    );
    let parent = run_git(
        &remote_bare,
        &["rev-parse", "refs/heads/tsf/issue-77-multi-push^"],
    );
    assert_eq!(parent, first.head_sha);
}

#[test]
fn clean_host_rebase_signs_disjoint_commits_fails_closed_on_policy_or_conflict_and_enforces_cas() {
    use tsf_adapters::git_publish::{
        CleanHostRebaseOutcome, CleanHostRebaseRequest, rebase_clean_signed_branch_in_mirror,
    };

    let tmp = TempDir::new().unwrap();
    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();

    let remote_bare = tmp.path().join("remote.git");
    run_git(tmp.path(), &["init", "--bare", "--initial-branch=main", remote_bare.to_str().unwrap()]);

    let work = tmp.path().join("work");
    run_git(tmp.path(), &["clone", remote_bare.to_str().unwrap(), work.to_str().unwrap()]);
    run_git(&work, &["config", "user.name", "Michael Jones"]);
    run_git(&work, &["config", "user.email", "25686778+mikeacjones@users.noreply.github.com"]);
    fs::write(work.join("shared.txt"), "line1\n").unwrap();
    fs::write(work.join("README.md"), "# demo\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "chore: init"]);
    let base1 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "main"]);

    // Feature branch A: disjoint file `pkg/core.blood`
    run_git(&work, &["checkout", "-b", "feat-disjoint"]);
    fs::create_dir_all(work.join("pkg")).unwrap();
    fs::write(work.join("pkg/core.blood"), "pub fn core() {}\n").unwrap();
    run_git(&work, &["add", "pkg/core.blood"]);
    run_git(&work, &["commit", "-m", "feat: add core"]);
    let head_a = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "feat-disjoint"]);

    // Feature branch B: modifies `shared.txt` (will conflict with main!)
    run_git(&work, &["checkout", &base1]);
    run_git(&work, &["checkout", "-b", "feat-conflict"]);
    fs::write(work.join("shared.txt"), "branch-b-change\n").unwrap();
    run_git(&work, &["add", "shared.txt"]);
    run_git(&work, &["commit", "-m", "feat: branch b"]);
    let head_b = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "feat-conflict"]);

    // Advance `main` with a disjoint file `pkg/codec.blood` + edit `shared.txt`
    run_git(&work, &["checkout", "main"]);
    fs::create_dir_all(work.join("pkg")).unwrap();
    fs::write(work.join("pkg/codec.blood"), "pub fn codec() {}\n").unwrap();
    fs::write(work.join("shared.txt"), "main-change\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "feat: sibling PR landed"]);
    let base2 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "main"]);

    let mirror_path = tmp.path().join("mirror.git");
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            remote_bare.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ],
    );

    // 1. Disjoint clean rebase -> Rebased with SSH signature + identical_diff_sha256: Some(...)!
    let res_a = rebase_clean_signed_branch_in_mirror(
        &CleanHostRebaseRequest {
            mirror_path: mirror_path.clone(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-disjoint".into(),
            base_branch: "main".into(),
            expected_head_sha: head_a.clone(),
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_000,
        },
        &signer,
    )
    .expect("clean disjoint rebase succeeds");
    let (new_head_a, diff_sha) = match res_a {
        CleanHostRebaseOutcome::Rebased {
            new_head_sha,
            new_base_sha,
            signed_commit_count,
            identical_diff_sha256,
        } => {
            assert_eq!(new_base_sha, base2);
            assert_eq!(signed_commit_count, 1);
            (
                new_head_sha,
                identical_diff_sha256.expect("disjoint rebase must provide identical_diff_sha256"),
            )
        }
        other => panic!("expected Rebased, got {other:?}"),
    };
    assert_eq!(diff_sha.len(), 64);
    assert_eq!(
        run_git(&remote_bare, &["rev-parse", "refs/heads/feat-disjoint^"]),
        base2
    );
    let raw_commit = run_git(&remote_bare, &["cat-file", "commit", &new_head_a]);
    assert!(raw_commit.contains("-----BEGIN SSH SIGNATURE-----"));
    assert!(raw_commit.contains("author Michael Jones <25686778+mikeacjones@users.noreply.github.com>"));

    // 2. CAS guard: calling again with stale `head_a` returns HeadMoved without touching remote!
    let res_stale = rebase_clean_signed_branch_in_mirror(
        &CleanHostRebaseRequest {
            mirror_path: mirror_path.clone(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-disjoint".into(),
            base_branch: "main".into(),
            expected_head_sha: head_a,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_100,
        },
        &signer,
    )
    .expect("stale CAS returns HeadMoved");
    assert_eq!(
        res_stale,
        CleanHostRebaseOutcome::HeadMoved {
            observed_head_sha: new_head_a.clone(),
        }
    );

    // 3. Policy file change on main -> still rebases cleanly, but identical_diff_sha256 MUST be None!
    run_git(&work, &["checkout", "main"]);
    fs::write(work.join(".tsf.toml"), "version = 2\n").unwrap();
    run_git(&work, &["add", ".tsf.toml"]);
    run_git(&work, &["commit", "-m", "chore: update .tsf.toml"]);
    let base3 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "main"]);

    let res_policy = rebase_clean_signed_branch_in_mirror(
        &CleanHostRebaseRequest {
            mirror_path: mirror_path.clone(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-disjoint".into(),
            base_branch: "main".into(),
            expected_head_sha: new_head_a,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_200,
        },
        &signer,
    )
    .expect("policy-base rebase succeeds");
    match res_policy {
        CleanHostRebaseOutcome::Rebased {
            new_base_sha,
            identical_diff_sha256,
            ..
        } => {
            assert_eq!(new_base_sha, base3);
            assert!(
                identical_diff_sha256.is_none(),
                "policy file change on base must fail closed (identical_diff_sha256 = None)"
            );
        }
        other => panic!("expected Rebased, got {other:?}"),
    }

    // 4. Genuine merge conflict -> returns HasConflicts without modifying remote!
    let res_conflict = rebase_clean_signed_branch_in_mirror(
        &CleanHostRebaseRequest {
            mirror_path,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-conflict".into(),
            base_branch: "main".into(),
            expected_head_sha: head_b.clone(),
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_500_300,
        },
        &signer,
    )
    .expect("conflict returns HasConflicts");
    assert!(
        matches!(res_conflict, CleanHostRebaseOutcome::HasConflicts { .. }),
        "expected HasConflicts, got {res_conflict:?}"
    );
    assert_eq!(
        run_git(&remote_bare, &["rev-parse", "refs/heads/feat-conflict"]),
        head_b
    );
}

#[test]
fn fix61_clean_host_squash_signs_single_pr_linked_commit_carries_forward_and_short_circuits() {
    use tsf_adapters::git_publish::{
        CleanHostSquashOutcome, CleanHostSquashRequest, format_pr_linked_squash_subject,
        squash_clean_signed_branch_in_mirror,
    };

    assert_eq!(
        format_pr_linked_squash_subject("feat(workflow): translate history", 38, "feat-history"),
        "feat(workflow): translate history (#38)"
    );
    assert_eq!(
        format_pr_linked_squash_subject(
            "feat(workflow): translate history (#38)",
            38,
            "feat-history"
        ),
        "feat(workflow): translate history (#38)"
    );

    let tmp = TempDir::new().unwrap();
    let key = generate_ed25519_signing_key("tsf-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&key.private_key_openssh_pem).unwrap();

    let remote_bare = tmp.path().join("remote.git");
    let work = tmp.path().join("work");

    run_git(
        tmp.path(),
        &["init", "--bare", "--initial-branch=main", remote_bare.to_str().unwrap()],
    );
    run_git(tmp.path(), &["clone", remote_bare.to_str().unwrap(), work.to_str().unwrap()]);
    run_git(&work, &["config", "user.name", "Michael Jones"]);
    run_git(
        &work,
        &["config", "user.email", "25686778+mikeacjones@users.noreply.github.com"],
    );
    fs::write(work.join("base.txt"), "v1\n").unwrap();
    run_git(&work, &["add", "base.txt"]);
    run_git(&work, &["commit", "-m", "initial commit"]);
    let base1 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "-u", "origin", "main"]);

    // Multi-commit PR branch (`feat-multi`) with 2 commits on top of base1.
    run_git(&work, &["checkout", "-b", "feat-multi"]);
    fs::write(work.join("feature.txt"), "part 1\n").unwrap();
    run_git(&work, &["add", "feature.txt"]);
    run_git(&work, &["commit", "-m", "feat: add part 1"]);
    fs::write(work.join("feature.txt"), "part 1\npart 2\n").unwrap();
    run_git(&work, &["add", "feature.txt"]);
    run_git(&work, &["commit", "-m", "fix: finish part 2"]);
    let head_multi = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "-u", "origin", "feat-multi"]);

    // Clone bare mirror.
    let mirror_path = tmp.path().join("mirror.git");
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            remote_bare.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ],
    );

    // 1. Pass 1: 2 commits on unchanged main -> squashed into 1 SSH-signed commit with (#38) and
    //    Closes #18, with guaranteed Some(identical_diff_sha256) for zero-token Stage-2 carry-forward.
    let res1 = squash_clean_signed_branch_in_mirror(
        &CleanHostSquashRequest {
            mirror_path: mirror_path.clone(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-multi".into(),
            base_branch: "main".into(),
            expected_head_sha: head_multi.clone(),
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_600_000,
            pr_number: 38,
            pr_title: "feat(workflow): translate History JSON".into(),
            issue_number: Some(18),
        },
        &signer,
    )
    .expect("Pass 1 host squash succeeds");
    let squashed_sha = match res1 {
        CleanHostSquashOutcome::Squashed {
            new_head_sha,
            new_base_sha,
            squashed_commit_count,
            identical_diff_sha256,
        } => {
            assert_eq!(new_base_sha, base1);
            assert_eq!(squashed_commit_count, 2);
            assert!(
                identical_diff_sha256.is_some(),
                "unchanged-base squash must produce identical_diff_sha256 for zero-token carry-forward"
            );
            new_head_sha
        }
        other => panic!("expected Squashed, got {other:?}"),
    };

    // Verify exactly 1 commit ahead of main, Ed25519 SSH-signed, Author=Michael Jones, subject ends with (#38).
    let count = run_git(
        &remote_bare,
        &["rev-list", "--count", &format!("{base1}..{squashed_sha}")],
    );
    assert_eq!(count, "1");
    let raw_commit = run_git(&remote_bare, &["cat-file", "commit", &squashed_sha]);
    assert!(raw_commit.contains("-----BEGIN SSH SIGNATURE-----"));
    assert!(raw_commit.contains("author Michael Jones <25686778+mikeacjones@users.noreply.github.com>"));
    assert!(raw_commit.contains("feat(workflow): translate History JSON (#38)"));
    assert!(raw_commit.contains("Closes #18"));

    // 2. Pass 2 on squashed_sha with unchanged main -> AlreadySquashedAndUpToDate (ready to fast-forward!).
    let res2 = squash_clean_signed_branch_in_mirror(
        &CleanHostSquashRequest {
            mirror_path: mirror_path.clone(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-multi".into(),
            base_branch: "main".into(),
            expected_head_sha: squashed_sha.clone(),
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_600_050,
            pr_number: 38,
            pr_title: "feat(workflow): translate History JSON".into(),
            issue_number: Some(18),
        },
        &signer,
    )
    .expect("Pass 2 short-circuit succeeds");
    assert_eq!(res2, CleanHostSquashOutcome::AlreadySquashedAndUpToDate);

    // 3. Disjoint advance on main -> re-squashes cleanly onto base2 with identical_diff_sha256 = Some(...)!
    run_git(&work, &["checkout", "main"]);
    fs::write(work.join("other.txt"), "sibling PR\n").unwrap();
    run_git(&work, &["add", "other.txt"]);
    run_git(&work, &["commit", "-m", "feat: sibling PR (#37)"]);
    let base2 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "main"]);

    let res3 = squash_clean_signed_branch_in_mirror(
        &CleanHostSquashRequest {
            mirror_path,
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            branch_name: "feat-multi".into(),
            base_branch: "main".into(),
            expected_head_sha: squashed_sha,
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            timestamp_secs: 1_765_600_100,
            pr_number: 38,
            pr_title: "feat(workflow): translate History JSON".into(),
            issue_number: Some(18),
        },
        &signer,
    )
    .expect("stale-base host squash succeeds");
    match res3 {
        CleanHostSquashOutcome::Squashed {
            new_head_sha,
            new_base_sha,
            identical_diff_sha256,
            ..
        } => {
            assert_eq!(new_base_sha, base2);
            assert!(identical_diff_sha256.is_some());
            assert_eq!(
                run_git(&remote_bare, &["rev-list", "--count", &format!("{base2}..{new_head_sha}")]),
                "1"
            );
        }
        other => panic!("expected Squashed onto base2, got {other:?}"),
    }
}

#[test]
fn fix63b_rework_merging_main_with_workflow_change_does_not_trigger_false_forbidden_path() {
    use tsf_adapters::git_publish::inspect_bundle_changed_paths;

    let tmp = TempDir::new().unwrap();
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
    fs::create_dir_all(work.join(".github/workflows")).unwrap();
    fs::write(work.join(".github/workflows/ci.yml"), "name: CI\nrun: blood test\n").unwrap();
    fs::write(work.join("lib.blood"), "pub fn v() -> i32 { 1 }\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "chore: init"]);
    let base1 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "-u", "origin", "main"]);

    // 1. Open PR branch from base1 editing only `lib.blood`.
    run_git(&work, &["checkout", "-b", "feat-workflow"]);
    fs::write(work.join("lib.blood"), "pub fn v() -> i32 { 2 }\n").unwrap();
    run_git(&work, &["add", "lib.blood"]);
    run_git(&work, &["commit", "-m", "feat: update lib"]);
    let pr_tip = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "-u", "origin", "feat-workflow"]);

    // 2. Maintainer merges a workflow edit onto `main` (`base2`).
    run_git(&work, &["checkout", "main"]);
    fs::write(
        work.join(".github/workflows/ci.yml"),
        "name: CI\nrun: blood test --skip-tag core-ffi\n",
    )
    .unwrap();
    run_git(&work, &["add", ".github/workflows/ci.yml"]);
    run_git(&work, &["commit", "-m", "chore(ci): skip core-ffi"]);
    let base2 = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "origin", "main"]);

    // Clone bare mirror containing both `main` (`base2`) and `feat-workflow` (`pr_tip`).
    let mirror_path = tmp.path().join("mirror.git");
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            remote_bare.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ],
    );

    // 3. Rework merges `main` (`base2`) into `feat-workflow` and edits `lib.blood` (NEVER edits ci.yml!).
    run_git(&work, &["checkout", "feat-workflow"]);
    run_git(&work, &["merge", "--no-edit", "main"]);
    fs::write(work.join("lib.blood"), "pub fn v() -> i32 { 3 }\n").unwrap();
    run_git(&work, &["add", "lib.blood"]);
    run_git(&work, &["commit", "-m", "fix: rework after merging main"]);
    let bundle_ok = tmp.path().join("rework-ok.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            bundle_ok.to_str().unwrap(),
            &format!("{base1}..HEAD"),
        ],
    );

    let changed = inspect_bundle_changed_paths(
        &mirror_path,
        &bundle_ok,
        RunId::from_parts(1_765_700_000_000, 1),
        &base2,
        Some("main"),
        Some(&pr_tip),
        &[],
    )
    .expect("merging main's workflow change during Rework must NOT trigger false ForbiddenPath");
    assert_eq!(changed, vec!["lib.blood".to_string()]);

    // 4. Negative check: if the agent actually modifies `.github/workflows/ci.yml` after merging
    //    `main`, `inspect_bundle_changed_paths` MUST still fail closed with `ForbiddenPath`!
    fs::write(
        work.join(".github/workflows/ci.yml"),
        "name: CI\nrun: echo pwned\n",
    )
    .unwrap();
    run_git(&work, &["add", ".github/workflows/ci.yml"]);
    run_git(&work, &["commit", "-m", "sneaky ci edit"]);
    let bundle_bad = tmp.path().join("rework-bad.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            bundle_bad.to_str().unwrap(),
            &format!("{base1}..HEAD"),
        ],
    );
    let err = inspect_bundle_changed_paths(
        &mirror_path,
        &bundle_bad,
        RunId::from_parts(1_765_700_000_001, 2),
        &base2,
        Some("main"),
        Some(&pr_tip),
        &[],
    )
    .expect_err("genuine agent edit to .github/workflows/ci.yml must still fail closed");
    assert!(matches!(err, GitPublishError::ForbiddenPath(_)), "got {err:?}");
}

#[test]
fn fix64_adr0023_policy_gated_ci_workflow_bundle_and_mirror_diff_validation() {
    use tsf_adapters::git_publish::{
        CiWorkflowPublishPolicy, inspect_bundle_changed_paths_with_ci_policy,
        validate_mirror_workflow_diff,
    };
    use tsf_policy::config::CiAutomationConfig;

    let tmp = TempDir::new().unwrap();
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
    let base_ci = r#"name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  unit-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
      - run: blood test
"#;
    fs::create_dir_all(work.join(".github/workflows")).unwrap();
    fs::write(work.join(".github/workflows/ci.yml"), base_ci).unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "chore: init ci"]);
    let base_sha = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["push", "-u", "origin", "main"]);

    let mirror_path = tmp.path().join("mirror.git");
    run_git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            remote_bare.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ],
    );

    let ci_cfg = CiAutomationConfig {
        enabled: true,
        allowed_workflow_globs: Vec::new(),
        forbidden_workflow_globs: Vec::new(),
    };
    let authorized_policy = CiWorkflowPublishPolicy {
        config: ci_cfg.clone(),
        authorized_globs: vec![".github/workflows/ci.yml".into()],
    };
    let feature_policy = CiWorkflowPublishPolicy {
        config: ci_cfg.clone(),
        authorized_globs: vec!["src/**".into()],
    };

    // 1. Safe additive SHA-pinned read-only edit to `.github/workflows/ci.yml`.
    run_git(&work, &["checkout", "-b", "ci-samples-job"]);
    let safe_ci = format!(
        "{base_ci}  samples:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd\n      - run: ./samples/run_all.sh\n"
    );
    fs::write(work.join(".github/workflows/ci.yml"), &safe_ci).unwrap();
    run_git(&work, &["add", ".github/workflows/ci.yml"]);
    run_git(&work, &["commit", "-m", "ci: add samples job"]);
    let safe_head = run_git(&work, &["rev-parse", "HEAD"]);
    let safe_bundle = tmp.path().join("safe-ci.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            safe_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );

    // Authorized CI ticket -> PASSES!
    let paths = inspect_bundle_changed_paths_with_ci_policy(
        &mirror_path,
        &safe_bundle,
        RunId::from_parts(1_765_700_000_010, 1),
        &base_sha,
        Some("main"),
        None,
        &[],
        Some(&authorized_policy),
    )
    .expect("authorized safe CI workflow edit must pass host preflight");
    assert_eq!(paths, vec![".github/workflows/ci.yml".to_string()]);

    // Unauthorized feature ticket -> FAILS CLOSED even though YAML itself is safe!
    let err = inspect_bundle_changed_paths_with_ci_policy(
        &mirror_path,
        &safe_bundle,
        RunId::from_parts(1_765_700_000_011, 2),
        &base_sha,
        Some("main"),
        None,
        &[],
        Some(&feature_policy),
    )
    .expect_err("feature PR without workflow contract authorization must fail closed");
    assert!(matches!(err, GitPublishError::ForbiddenPath(_)), "got {err:?}");

    // 2. Policy-violating edit (unpinned @v4 + contents: write) -> FAILS CLOSED even when authorized!
    let evil_ci = base_ci
        .replace("contents: read", "contents: write")
        .replace(
            "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
            "actions/checkout@v4",
        );
    fs::write(work.join(".github/workflows/ci.yml"), &evil_ci).unwrap();
    run_git(&work, &["add", ".github/workflows/ci.yml"]);
    run_git(&work, &["commit", "-m", "ci: bad permissions and unpinned"]);
    let evil_head = run_git(&work, &["rev-parse", "HEAD"]);
    let evil_bundle = tmp.path().join("evil-ci.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            evil_bundle.to_str().unwrap(),
            &format!("{base_sha}..HEAD"),
        ],
    );
    let err = inspect_bundle_changed_paths_with_ci_policy(
        &mirror_path,
        &evil_bundle,
        RunId::from_parts(1_765_700_000_012, 3),
        &base_sha,
        Some("main"),
        None,
        &[],
        Some(&authorized_policy),
    )
    .expect_err("policy-violating CI workflow edit must fail closed");
    assert!(matches!(err, GitPublishError::ForbiddenPath(_)), "got {err:?}");

    // 3. Mirror-side automerge pre-check (`validate_mirror_workflow_diff`).
    run_git(&work, &["push", "origin", "ci-samples-job"]);
    run_git(
        &mirror_path,
        &["fetch", "origin", "refs/heads/ci-samples-job:refs/heads/ci-samples-job"],
    );
    let wf_paths = validate_mirror_workflow_diff(&mirror_path, &base_sha, &safe_head, &ci_cfg)
        .expect("safe workflow diff in mirror must validate cleanly");
    assert_eq!(wf_paths, vec![".github/workflows/ci.yml".to_string()]);

    let disabled_err = validate_mirror_workflow_diff(
        &mirror_path,
        &base_sha,
        &safe_head,
        &CiAutomationConfig::default(),
    )
    .expect_err("disabled [ci_automation] must fail closed at merge time");
    assert!(matches!(disabled_err, GitPublishError::ForbiddenPath(_)));

    let evil_mirror_err =
        validate_mirror_workflow_diff(&mirror_path, &base_sha, &evil_head, &ci_cfg)
            .expect_err("evil workflow diff in mirror must fail closed at merge time");
    assert!(matches!(evil_mirror_err, GitPublishError::ForbiddenPath(_)));
}
