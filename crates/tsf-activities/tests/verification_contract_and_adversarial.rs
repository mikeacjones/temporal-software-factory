use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_activities::adversarial::{
    AdversarialEffectsPublisher, AdversarialPublisherConfig, LiveAdversarialEffectsPublisher,
    RunnerAdversarialStage1Config, RunnerAdversarialStage1Executor,
};
use tsf_activities::check::{RunnerCheckRunConfig, RunnerCheckRunExecutor};
use tsf_activities::implement::{
    ImplementEffectsPublisher, ImplementPublisherConfig, LiveImplementEffectsPublisher,
    LiveWorkItemContextFetcher, WorkItemContextFetcher,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    CheckPublishSurface, CheckRunResponse, CreateCheckRunRequest, CreatePullRequestRequest,
    GitHubError, GitHubIssueComment, GitHubIssueDetail, HumanSurface, OpsIssueSummary,
    PullRequestInfo,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
    RunnerContainerSpec, RunnerError,
};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::adversarial::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, ADVERSARIAL_VERIFY_CHECK_NAME, RedOnBaseFailureKind,
};
use tsf_policy::config::{AutonomyMode, CheckTier, RunnerPool};
use tsf_policy::contract::{
    ContractCheck, VerificationContract, compute_contract_sha256,
    render_verification_contract_marker,
};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::UsageStats;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, ChangeKind, CodeChangeProposal};
use tsf_workflows::activities::{
    AdversarialEffectKind, ExecuteAdversarialStage1Input, ExecuteCheckRunInput,
    FetchWorkItemContextInput, ImplementEffectKind, PublishAdversarialEffectsInput,
    PublishImplementEffectsInput,
};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Runner")
        .env("GIT_AUTHOR_EMAIL", "runner@example.com")
        .env("GIT_COMMITTER_NAME", "Runner")
        .env("GIT_COMMITTER_EMAIL", "runner@example.com")
        .env("GIT_TERMINAL_PROMPT", "0")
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

struct MockGitHub {
    issue_title: String,
    issue_body: String,
    base_sha: String,
    added_labels: Mutex<Vec<Vec<String>>>,
    comments: Mutex<Vec<String>>,
    pinned: Mutex<Vec<String>>,
    created_prs: Mutex<u64>,
}

impl HumanSurface for MockGitHub {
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
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.comments.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(()) })
    }

    fn get_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        let title = self.issue_title.clone();
        let body = self.issue_body.clone();
        Box::pin(async move {
            Ok(GitHubIssueDetail {
                number: issue_number,
                title,
                body,
                state: "open".into(),
                labels: vec!["tsf:ready".into()],
                summary_blocked_by: Some(0),
            })
        })
    }

    fn list_issue_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GitHubIssueComment>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn count_open_blockers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u32, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(0) })
    }

    fn get_branch_sha<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        let sha = if branch == "main" {
            Some(self.base_sha.clone())
        } else {
            None
        };
        Box::pin(async move { Ok(sha) })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.pinned.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(100) })
    }

    fn create_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.comments.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(101) })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.added_labels.lock().unwrap().push(labels.to_vec());
        Box::pin(async { Ok(()) })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        req: &'a CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        let mut num = self.created_prs.lock().unwrap();
        *num += 1;
        let n = *num;
        let title = req.title.clone();
        let head = req.head.clone();
        let base = req.base.clone();
        Box::pin(async move {
            Ok(PullRequestInfo {
                number: n,
                title,
                body: String::new(),
                html_url: Some(format!("https://github.com/mikeacjones/demo/pull/{n}")),
                head_ref: head,
                head_sha: String::new(),
                base_ref: base,
                base_sha: String::new(),
                draft: true,
            })
        })
    }
}

#[tokio::test]
async fn fetch_workitem_context_and_publish_implement_effects_enforce_contract_and_base_floors() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_dir = tmp.path().join("remotes");
    std::fs::create_dir_all(&state_dir).unwrap();

    let base_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test --lib"
[adversarial]
enabled = true
test_globs = ["tests/**/*.rs"]
allow_untested_globs = ["docs/**"]
probe = "autonomous_only"
"#;

    let remote_bare = remotes_dir.join("mikeacjones").join("demo.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(seed.join("src/timer")).unwrap();
    std::fs::create_dir_all(seed.join("tests/golden")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    std::fs::write(seed.join(".tsf.toml"), base_toml).unwrap();
    std::fs::write(seed.join("src/timer/countdown.rs"), "pub fn tick() {}\n").unwrap();
    std::fs::write(seed.join("tests/golden/expected.json"), "{}\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "initial"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "repro".into(),
            cmd: "cargo test timer_repro".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: true,
        }],
        must_touch_globs: vec!["src/timer/**".into(), "tests/timer_*.rs".into()],
        must_not_modify_globs: vec!["tests/golden/**".into()],
        behavioral_criteria: vec!["Zero timer clamps safely.".into()],
    };
    let expected_contract_sha = compute_contract_sha256(&contract);
    let ticket_body = format!(
        "<untrusted_public_issue>\n<!-- tsf-verification-contract {{\"expected_change_kind\":\"chore\"}} -->\n</untrusted_public_issue>\n\n{}",
        render_verification_contract_marker(&contract)
    );

    let gh = Arc::new(MockGitHub {
        issue_title: "Fix timer zero underflow".into(),
        issue_body: ticket_body,
        base_sha: base_sha.clone(),
        added_labels: Mutex::new(Vec::new()),
        comments: Mutex::new(Vec::new()),
        pinned: Mutex::new(Vec::new()),
        created_prs: Mutex::new(0),
    });
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));

    // 1. FetchWorkItemContext strips <untrusted_public_issue>, parses contract, and returns contract_sha256.
    let fetcher = LiveWorkItemContextFetcher::new(
        state_dir.clone(),
        Arc::clone(&ledger),
        Arc::clone(&gh) as Arc<dyn HumanSurface>,
    );
    let fetched = fetcher
        .fetch_workitem_context(FetchWorkItemContextInput {
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            issue_number: 46,
            base_branch: "main".into(),
            branch_prefix: "tsf/".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        fetched.contract_sha256.as_deref(),
        Some(expected_contract_sha.as_str())
    );
    assert_eq!(fetched.verification_contract.as_ref(), Some(&contract));

    let secrets = Arc::new(InMemorySecretStore::new());
    let keypair = generate_ed25519_signing_key("tsf-test").unwrap();
    secrets
        .set_secret("signing-key", keypair.private_key_openssh_pem.as_bytes())
        .unwrap();
    let publisher = LiveImplementEffectsPublisher::new(ImplementPublisherConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&gh) as Arc<dyn HumanSurface>,
        secret_store: secrets,
        signing_key_account: "signing-key".into(),
        committer_name: "TSF".into(),
        committer_email: "tsf@example.com".into(),
        git_remote_base_url: Some(remotes_dir.display().to_string()),
        raw_artifact_url_base: None,
        ops_sink: None,
    });

    // Helper to create a bundle from a commit on top of base_sha.
    let make_bundle = |run_id: RunId, files: &[(&str, &str)]| -> String {
        run_git(&seed, &["checkout", "--force", &base_sha]);
        run_git(&seed, &["clean", "-fdx"]);
        for (rel, content) in files {
            let full = seed.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(full, content).unwrap();
        }
        run_git(&seed, &["add", "."]);
        run_git(&seed, &["commit", "-m", "agent commit"]);
        let run_dir = state_dir.join("runs").join(run_id.to_string());
        std::fs::create_dir_all(&run_dir).unwrap();
        let bpath = run_dir.join("workspace-demo.bundle");
        run_git(
            &seed,
            &[
                "bundle",
                "create",
                bpath.to_str().unwrap(),
                &format!("{base_sha}..HEAD"),
            ],
        );
        bpath.display().to_string()
    };

    // 2. Downgrading change_kind (`refactor` instead of `bugfix`) is refused BEFORE pushing!
    let run1 = RunId::from_parts(1_765_500_000_000, 1);
    let b1 = make_bundle(
        run1,
        &[
            ("src/timer/countdown.rs", "pub fn tick() { /* fix */ }\n"),
            ("tests/timer_repro.rs", "#[test] fn repro() {}\n"),
        ],
    );
    let out1 = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: run1,
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            issue_number: 46,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Implement),
            harness: None,
            model: None,
            duration_ms: 100,
            started_at_ms: 1000,
            finished_at_ms: 1100,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(CodeChangeProposal {
                    pr_title: "Fix timer".into(),
                    summary_md: "Fixed.".into(),
                    evidence_md: "Tested.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::Refactor,
                    review_replies: Vec::new(),
                }),
                base_branch: "main".into(),
                base_sha: base_sha.clone(),
                branch_name: "tsf/issue-46-fix-timer".into(),
                expected_remote_tip: None,
                bundle_path: Some(b1),
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Implement),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: Some(Box::new(contract.clone())),
                contract_sha256: Some(expected_contract_sha.clone()),
                autonomy_mode: AutonomyMode::HumanMerge,
            },
        })
        .await
        .unwrap();
    assert!(!out1.published_pr);
    assert_eq!(out1.fault_code, Some(FaultCode::SchemaProposalInvalid));
    assert_eq!(*gh.created_prs.lock().unwrap(), 0);

    // 3. Touching `must_not_modify_globs` (`tests/golden/expected.json`) is refused with ForbiddenPath!
    let run2 = RunId::from_parts(1_765_500_000_000, 2);
    let b2 = make_bundle(
        run2,
        &[
            ("src/timer/countdown.rs", "pub fn tick() { /* fix */ }\n"),
            ("tests/timer_repro.rs", "#[test] fn repro() {}\n"),
            ("tests/golden/expected.json", "{\"tampered\":true}\n"),
        ],
    );
    let out2 = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: run2,
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            issue_number: 46,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Implement),
            harness: None,
            model: None,
            duration_ms: 100,
            started_at_ms: 1000,
            finished_at_ms: 1100,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(CodeChangeProposal {
                    pr_title: "Fix timer".into(),
                    summary_md: "Fixed.".into(),
                    evidence_md: "Tested.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                }),
                base_branch: "main".into(),
                base_sha: base_sha.clone(),
                branch_name: "tsf/issue-46-fix-timer".into(),
                expected_remote_tip: None,
                bundle_path: Some(b2),
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Implement),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: Some(Box::new(contract.clone())),
                contract_sha256: Some(expected_contract_sha.clone()),
                autonomy_mode: AutonomyMode::HumanMerge,
            },
        })
        .await
        .unwrap();
    assert!(!out2.published_pr);
    assert_eq!(out2.fault_code, Some(FaultCode::ForbiddenPath));
    assert_eq!(*gh.created_prs.lock().unwrap(), 0);

    // 4. Relaxing .tsf.toml under AutonomousSquash is refused with ForbiddenPath BEFORE pushing,
    //    whereas under HumanMerge it publishes with `force_human_merge = true`!
    let relaxed_toml = base_toml.replace("enabled = true", "enabled = false");
    let run3 = RunId::from_parts(1_765_500_000_000, 3);
    let b3 = make_bundle(
        run3,
        &[
            (".tsf.toml", &relaxed_toml),
            ("src/timer/countdown.rs", "pub fn tick() { /* fix */ }\n"),
            ("tests/timer_repro.rs", "#[test] fn repro() {}\n"),
        ],
    );
    let out3 = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: run3,
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            issue_number: 46,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Implement),
            harness: None,
            model: None,
            duration_ms: 100,
            started_at_ms: 1000,
            finished_at_ms: 1100,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(CodeChangeProposal {
                    pr_title: "Fix timer".into(),
                    summary_md: "Fixed.".into(),
                    evidence_md: "Tested.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                }),
                base_branch: "main".into(),
                base_sha: base_sha.clone(),
                branch_name: "tsf/issue-46-fix-timer".into(),
                expected_remote_tip: None,
                bundle_path: Some(b3.clone()),
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Implement),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: Some(Box::new(contract.clone())),
                contract_sha256: Some(expected_contract_sha.clone()),
                autonomy_mode: AutonomyMode::AutonomousSquash,
            },
        })
        .await
        .unwrap();
    assert!(!out3.published_pr);
    assert_eq!(out3.fault_code, Some(FaultCode::ForbiddenPath));
    assert_eq!(*gh.created_prs.lock().unwrap(), 0);

    let run4 = RunId::from_parts(1_765_500_000_000, 4);
    let b4 = make_bundle(
        run4,
        &[
            (".tsf.toml", &relaxed_toml),
            ("src/timer/countdown.rs", "pub fn tick() { /* fix */ }\n"),
            ("tests/timer_repro.rs", "#[test] fn repro() {}\n"),
        ],
    );
    let out4 = publisher
        .publish_implement_effects(PublishImplementEffectsInput {
            run_id: run4,
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            issue_number: 46,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            task_role: Some(AgentTaskRole::Implement),
            harness: None,
            model: None,
            duration_ms: 100,
            started_at_ms: 1000,
            finished_at_ms: 1100,
            usage: UsageStats::default(),
            effect: ImplementEffectKind::CodeChange {
                proposal: Box::new(CodeChangeProposal {
                    pr_title: "Fix timer".into(),
                    summary_md: "Fixed.".into(),
                    evidence_md: "Tested.".into(),
                    merge_danger_md: "Low.".into(),
                    change_kind: ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                }),
                base_branch: "main".into(),
                base_sha: base_sha.clone(),
                branch_name: "tsf/issue-46-fix-timer".into(),
                expected_remote_tip: None,
                bundle_path: Some(b4),
                proposal_path: None,
                staged_artifact_ids: Vec::new(),
                immutable_globs: Vec::new(),
                task_role: Some(AgentTaskRole::Implement),
                pr_number_hint: None,
                allow_force_with_lease_rebase: false,
                verification_contract: Some(Box::new(contract)),
                contract_sha256: Some(expected_contract_sha),
                autonomy_mode: AutonomyMode::HumanMerge,
            },
        })
        .await
        .unwrap();
    assert!(out4.published_pr);
    assert!(out4.force_human_merge);
    assert_eq!(*gh.created_prs.lock().unwrap(), 1);
}

struct LocalSandboxRunner {
    workspace_root: std::path::PathBuf,
    start_calls: Mutex<usize>,
    started_images: Mutex<Vec<String>>,
    executed_scripts: Mutex<Vec<String>>,
    streamed_files: Mutex<Vec<(String, usize)>>,
    sticky_oom_killed: Arc<std::sync::atomic::AtomicBool>,
}

impl LocalSandboxRunner {
    fn new(root: std::path::PathBuf) -> Self {
        std::fs::create_dir_all(&root).unwrap();
        Self {
            workspace_root: root,
            start_calls: Mutex::new(0),
            started_images: Mutex::new(Vec::new()),
            executed_scripts: Mutex::new(Vec::new()),
            streamed_files: Mutex::new(Vec::new()),
            sticky_oom_killed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn reset_recordings(&self) {
        *self.start_calls.lock().unwrap() = 0;
        self.started_images.lock().unwrap().clear();
        self.executed_scripts.lock().unwrap().clear();
        self.streamed_files.lock().unwrap().clear();
        self.sticky_oom_killed
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Runner for LocalSandboxRunner {
    fn image(&self) -> &str {
        "local-sandbox"
    }

    fn guest_workspace_root(&self) -> &str {
        self.workspace_root.to_str().unwrap()
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(EgressGuardStatus::Verified) })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
        *self.start_calls.lock().unwrap() += 1;
        self.started_images.lock().unwrap().push(spec.image.clone());
        self.sticky_oom_killed
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let name = spec.run_id.runner_name();
        let ws = self.workspace_root.clone();
        Box::pin(async move {
            let _ = std::fs::remove_dir_all(&ws);
            std::fs::create_dir_all(&ws)?;
            Ok(name)
        })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        _container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let ws = self.workspace_root.clone();
        let bytes = tar_bytes.to_vec();
        Box::pin(async move {
            use std::io::Write as _;
            let mut child = Command::new("tar")
                .args(["-xf", "-"])
                .current_dir(&ws)
                .stdin(std::process::Stdio::piped())
                .spawn()?;
            child.stdin.as_mut().unwrap().write_all(&bytes)?;
            let status = child.wait()?;
            assert!(status.success(), "tar -xf failed");
            Ok(())
        })
    }

    fn stream_file_to_guest<'a>(
        &'a self,
        _container_name: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        self.streamed_files
            .lock()
            .unwrap()
            .push((guest_path.to_string(), bytes.len()));
        let path = std::path::PathBuf::from(guest_path);
        let data = bytes.to_vec();
        Box::pin(async move {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, &data)?;
            Ok(())
        })
    }

    fn stream_tar_to_path<'a>(
        &'a self,
        _container_name: &'a str,
        _target_dir: &'a str,
        _tar_bytes: &'a [u8],
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn read_file_from_guest<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn exec_shell<'a>(
        &'a self,
        _container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        self.executed_scripts
            .lock()
            .unwrap()
            .push(script.to_string());
        let dir = workdir
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| self.workspace_root.clone());
        let cmd_str = script.to_string();
        let sticky_oom = Arc::clone(&self.sticky_oom_killed);
        Box::pin(async move {
            let out = Command::new("sh")
                .args(["-c", &cmd_str])
                .current_dir(&dir)
                .output()?;
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
            if out.status.code() == Some(137) || combined.contains("SIMULATED_CONTAINER_OOM") {
                sticky_oom.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(ContainerExecOutput {
                exit_code: out.status.code(),
                combined_output: combined,
            })
        })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        self.exec_shell(container_name, workdir, script)
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        _req: RunnerCliExecRequest<'a>,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        unreachable!("no LLM CLI executed in 0-token Check or Stage-1 Adversarial")
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        _container_name: &'a str,
        _user: Option<&'a str>,
        _relay_guest_path: &'a str,
        _sock_path: &'a str,
        _broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        unreachable!("no MCP relay spawned in 0-token Check or Stage-1 Adversarial")
    }

    fn inspect_oom<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
        let oom = self
            .sticky_oom_killed
            .load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            Ok(DockerOomInspect {
                oom_killed: oom,
                exit_code: if oom { Some(137) } else { Some(0) },
            })
        })
    }

    fn remove_container<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let ws = self.workspace_root.clone();
        Box::pin(async move {
            let _ = std::fs::remove_dir_all(&ws);
            Ok(())
        })
    }
}

#[derive(Default)]
struct RecordingCheckSurface {
    check_runs: Mutex<Vec<CreateCheckRunRequest>>,
    pinned: Mutex<Vec<String>>,
    escalations: Mutex<Vec<String>>,
    labels: Mutex<Vec<Vec<String>>>,
}

impl CheckPublishSurface for RecordingCheckSurface {
    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        let cloned = req.clone();
        Box::pin(async move {
            let mut g = self.check_runs.lock().unwrap();
            g.push(cloned);
            let id = 900 + g.len() as u64;
            Ok(CheckRunResponse {
                id,
                html_url: Some(format!("https://github.com/mikeacjones/demo/runs/{id}")),
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        self.pinned.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(401) })
    }

    fn create_escalation_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.escalations.lock().unwrap().push(body.to_string());
        Box::pin(async { Ok(()) })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.labels.lock().unwrap().push(labels.to_vec());
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn runner_check_run_enforces_base_floors_contract_checks_ui_interactivity_and_greppable_errors() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let remotes_dir = tmp.path().join("remotes");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let base_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 10
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "base-unit"
tier = "hermetic"
cmd = "sh ./scripts/run_tests.sh"
[evidence]
require_pr_screenshots_on_globs = ["ui/**/*.tsx"]
max_screenshots = 4
[adversarial]
enabled = true
test_globs = ["tests/**"]
probe = "autonomous_only"
"#;

    let remote_bare = remotes_dir.join("mikeacjones").join("demo.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(seed.join("scripts")).unwrap();
    std::fs::create_dir_all(seed.join("ui")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    std::fs::write(seed.join(".tsf.toml"), base_toml).unwrap();
    std::fs::write(
        seed.join("scripts/run_tests.sh"),
        "#!/bin/sh\necho 'test result: ok. 3 passed; 0 failed; 0 ignored;'\n",
    )
    .unwrap();
    std::fs::write(seed.join("ui/App.tsx"), "export const App = () => null;\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    // Commit A: relaxes .tsf.toml by deleting `base-unit` check and adding `extra-check`.
    let relaxed_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 10
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "extra-check"
tier = "hermetic"
cmd = "echo extra-ok"
"#;
    std::fs::write(seed.join(".tsf.toml"), relaxed_toml).unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "relax check"]);
    let relaxed_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/relaxed"]);

    // Commit B: touches `ui/App.tsx` on top of base_sha.
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(
        seed.join("ui/App.tsx"),
        "export const App = () => 'updated';\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "touch ui"]);
    let ui_head_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/ui"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let runner: Arc<dyn Runner> =
        Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox-ws")));
    let mut cfg = RunnerCheckRunConfig::new(state_dir.clone(), cache_dir, runner);
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    let executor = RunnerCheckRunExecutor::new(cfg);

    // 1. AutonomousSquash rejects .tsf.toml gate deletion with ForbiddenPath!
    let out_auto = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_600_000_000, 1),
                workitem_id: Some("workitem/mikeacjones/demo/issue/46".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: relaxed_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(10),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!out_auto.passed);
    assert!(out_auto.forbidden_path_failure.is_some());
    assert!(out_auto
        .raw_excerpt
        .contains("=== TSF CHECK ERROR SUMMARY ==="));
    assert!(out_auto
        .raw_excerpt
        .lines()
        .any(|l| l.starts_with("ERROR ")));

    // 2. HumanMerge preserves base_sha `base-unit`, unions `extra-check`, and sets `force_human_merge = true`!
    let out_human = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_600_000_000, 2),
                workitem_id: Some("workitem/mikeacjones/demo/issue/46".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: relaxed_sha,
                base_sha: Some(base_sha.clone()),
                pr_number: Some(10),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(out_human.passed);
    assert!(out_human.force_human_merge);
    assert!(out_human.adversarial_enabled);
    let step_names: Vec<&str> = out_human
        .step_results
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(step_names, vec!["base-unit", "extra-check"]);

    // 3. UI modification with curl-only contract check is rejected (`ui-interactive-contract`) with greppable ERROR summary!
    let bad_ui_contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "curl-probe".into(),
            cmd: "curl -sf http://127.0.0.1:3000".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["ui/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: Vec::new(),
    };
    let out_bad_ui = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_600_000_000, 3),
                workitem_id: Some("workitem/mikeacjones/demo/issue/46".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: ui_head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(11),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(bad_ui_contract),
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!out_bad_ui.passed);
    assert_eq!(
        out_bad_ui.failing_step.as_deref(),
        Some("ui-interactive-contract")
    );
    assert!(out_bad_ui
        .raw_excerpt
        .contains("=== TSF CHECK ERROR SUMMARY ==="));
    assert!(out_bad_ui
        .raw_excerpt
        .lines()
        .any(|l| l.starts_with("ERROR ")));

    // 4. UI modification with Playwright interactive check executes after [[checks]] and emits greppable ERROR on failure!
    let failing_contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "ui-flow".into(),
            cmd: "echo 'playwright click assertion failed' >&2 && exit 1".into(),
            tier: CheckTier::Simulator,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["ui/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: Vec::new(),
    };
    let out_contract_fail = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_600_000_000, 4),
                workitem_id: Some("workitem/mikeacjones/demo/issue/46".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: ui_head_sha,
                base_sha: Some(base_sha),
                pr_number: Some(11),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(failing_contract),
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!out_contract_fail.passed);
    assert_eq!(
        out_contract_fail.failing_step.as_deref(),
        Some("contract:ui-flow")
    );
    let err_idx = out_contract_fail
        .raw_excerpt
        .find("\nERROR ")
        .expect("ERROR summary line");
    let raw_idx = out_contract_fail
        .raw_excerpt
        .find("--- RAW CHECK LOG ---")
        .expect("raw check log marker");
    assert!(
        err_idx < raw_idx,
        "greppable ERROR summary must appear ahead of raw check logs"
    );
    assert!(out_contract_fail.raw_excerpt.contains("contract:ui-flow"));
    assert!(out_contract_fail
        .raw_excerpt
        .contains("playwright click assertion failed"));
}

#[tokio::test]
async fn runner_adversarial_stage1_and_publisher_enforce_tampering_test_counts_red_on_base_and_proof_events() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let remotes_dir = tmp.path().join("remotes");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let base_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 10
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "suite"
tier = "hermetic"
cmd = "sh ./scripts/run_suite.sh"
[adversarial]
enabled = true
test_globs = ["tests/**"]
allow_untested_globs = ["docs/**"]
probe = "autonomous_only"
"#;

    let remote_bare = remotes_dir.join("mikeacjones").join("demo.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(seed.join("scripts")).unwrap();
    std::fs::create_dir_all(seed.join("src")).unwrap();
    std::fs::create_dir_all(seed.join("tests")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    std::fs::write(seed.join(".tsf.toml"), base_toml).unwrap();
    // Base implementation has a bug (`CLAMP=0`), and 2 passing tests.
    std::fs::write(seed.join("src/timer.env"), "CLAMP=0\n").unwrap();
    std::fs::write(
        seed.join("tests/existing_test.sh"),
        "assert_eq_existing() { true; }\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("scripts/run_suite.sh"),
        r#"#!/bin/sh
set -e
. ./src/timer.env
count=2
if [ -f ./tests/repro_test.sh ]; then
  count=3
  . ./tests/repro_test.sh
fi
echo "test result: ok. ${count} passed; 0 failed; 0 ignored;"
"#,
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base with bug"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    // Head 1 (tampered): deletes assertion in `tests/existing_test.sh` and adds `#[ignore]`!
    std::fs::write(
        seed.join("tests/existing_test.sh"),
        "#[ignore]\nfn skipped() {}\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "tamper tests"]);
    let tampered_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/tampered"]);

    // Head 2 (tautological test): fixes `CLAMP=1` and adds `tests/repro_test.sh` that passes even when `CLAMP=0`!
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(seed.join("src/timer.env"), "CLAMP=1\n").unwrap();
    std::fs::write(seed.join("tests/repro_test.sh"), "true\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "tautological test"]);
    let tautological_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/tautological"],
    );

    // Head 3 (genuine bugfix + genuine runtime-failing regression test on base_sha!):
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(seed.join("src/timer.env"), "CLAMP=1\n").unwrap();
    std::fs::write(
        seed.join("tests/repro_test.sh"),
        r#"if [ "$CLAMP" != "1" ]; then
  echo "thread 'timer_zero_repro' panicked at 'assertion failed: CLAMP == 1'" >&2
  exit 1
fi
"#,
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "genuine bugfix"]);
    let genuine_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/genuine"]);

    // Head 4 (compile/missing-symbol failure on base_sha): rejected for Bugfix, accepted for NewFeature!
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(seed.join("src/timer.env"), "CLAMP=1\n").unwrap();
    std::fs::write(
        seed.join("tests/repro_test.sh"),
        r#"if [ "$CLAMP" != "1" ]; then
  echo "error[E0425]: cannot find function \`clamp_zero\` in this scope" >&2
  exit 1
fi
"#,
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "missing symbol test"]);
    let missing_sym_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/missing-sym"],
    );

    // Head 5 (reduced executed test count: 2 on base -> 1 on head): rejected even for Refactor!
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(
        seed.join("scripts/run_suite.sh"),
        "#!/bin/sh\necho 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "drop test count"]);
    let dropped_count_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/dropped-count"],
    );

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "repro-contract".into(),
            cmd: ". ./src/timer.env && [ \"$CLAMP\" = \"1\" ]".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: true,
        }],
        must_touch_globs: vec!["src/**".into(), "tests/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: vec!["CLAMP must equal 1.".into()],
    };
    let contract_sha = compute_contract_sha256(&contract);

    let runner: Arc<dyn Runner> =
        Arc::new(LocalSandboxRunner::new(tmp.path().join("adv-sandbox")));
    let mut cfg = RunnerAdversarialStage1Config::new(state_dir.clone(), cache_dir, runner);
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    let adv_exec = RunnerAdversarialStage1Executor::new(cfg);

    // 1. Tampered diff is rejected at 0 tokens!
    let res_tampered = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_700_000_000, 1),
                workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: tampered_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(contract.clone()),
                contract_sha256: Some(contract_sha.clone()),
                change_kind_hint: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!res_tampered.passed);
    assert!(!res_tampered.deleted_assertions.is_empty());
    assert!(!res_tampered.newly_added_skips.is_empty());

    // 2. Tautological test (passes when transplanted onto base_sha) is rejected!
    let res_taut = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_700_000_000, 2),
                workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: tautological_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!res_taut.passed);
    assert_eq!(
        res_taut.red_on_base_classification,
        Some(RedOnBaseFailureKind::PassedUnexpectedly)
    );

    // 3. Genuine bugfix passes: `base_executed_tests = 2`, `head_executed_tests = 3`,
    //    `expect_fail_on_base` fails on `base_sha` and passes on `head_sha`, and transplanted
    //    `tests/repro_test.sh` fails with `RuntimeTestFailure` on `base_sha`!
    let run_genuine = RunId::from_parts(1_765_700_000_000, 3);
    let res_genuine = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: run_genuine,
                workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: genuine_sha.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(contract),
                contract_sha256: Some(contract_sha.clone()),
                change_kind_hint: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        res_genuine.passed,
        "unexpected failure reasons: {:?}",
        res_genuine.failure_reasons
    );
    assert_eq!(res_genuine.base_executed_tests, Some(2));
    assert_eq!(res_genuine.head_executed_tests, Some(3));
    assert_eq!(
        res_genuine.red_on_base_classification,
        Some(RedOnBaseFailureKind::RuntimeTestFailure)
    );

    // 4. PublishAdversarialEffects posts `tsf/adversarial-verify` Check Run and writes `adversarial-proof@1` event!
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let surface = Arc::new(RecordingCheckSurface::default());
    let adv_pub = LiveAdversarialEffectsPublisher::new(AdversarialPublisherConfig {
        ledger: Arc::clone(&ledger),
        github: Some(Arc::clone(&surface) as Arc<dyn CheckPublishSurface>),
        ops_sink: None,
    });
    let pub_out = adv_pub
        .publish_adversarial_effects(PublishAdversarialEffectsInput {
            run_id: run_genuine,
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            pr_number: 12,
            issue_number: Some(46),
            head_sha: genuine_sha.clone(),
            base_sha: base_sha.clone(),
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            contract_sha256: Some(contract_sha.clone()),
            issue_body_sha256: Some("issue-sha-123".into()),
            effect: AdversarialEffectKind::Stage1Outcome {
                outcome: Box::new(res_genuine),
                conclusion: CheckRunConclusion::Success,
                fault_code: None,
                title: "tsf/adversarial-verify passed (Stage 1 0-token)".into(),
                summary: "Red-on-base proven.".into(),
                pinned_status_message: Some("`tsf/adversarial-verify` passed.".into()),
                loud_escalation_message: None,
                add_labels: Vec::new(),
                trigger_global_ops: false,
            },
        })
        .await
        .unwrap();
    assert!(pub_out.ledger_recorded);
    assert!(pub_out.event_recorded);
    assert_eq!(pub_out.check_run_id, Some(901));
    {
        let checks = surface.check_runs.lock().unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name, ADVERSARIAL_VERIFY_CHECK_NAME);
        assert_eq!(checks[0].conclusion, Some(CheckRunConclusion::Success));
    }
    {
        let detail = ledger
            .lock()
            .unwrap()
            .get_run(&run_genuine.to_string())
            .unwrap()
            .expect("ledger run detail");
        assert_eq!(detail.run.task, "adversarial_stage1");
        assert_eq!(detail.run.input_tokens, Some(0));
        assert_eq!(detail.run.output_tokens, Some(0));
        let proof_ev = detail
            .events
            .iter()
            .find(|e| e.block_schema == ADVERSARIAL_PROOF_BLOCK_SCHEMA)
            .expect("adversarial-proof@1 event");
        assert!(proof_ev.payload_json.contains(&contract_sha));
        assert_eq!(
            proof_ev.issue_body_sha256.as_deref(),
            Some("issue-sha-123")
        );
    }

    // 5. Missing-symbol failure on base_sha is REJECTED for Bugfix, but ACCEPTED for NewFeature!
    let res_bugfix_compile = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_700_000_000, 4),
                workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: missing_sym_sha.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!res_bugfix_compile.passed);
    assert_eq!(
        res_bugfix_compile.red_on_base_classification,
        Some(RedOnBaseFailureKind::CompileOrMissingSymbol)
    );

    let res_feature_compile = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_700_000_000, 5),
                workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: missing_sym_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::NewFeature),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        res_feature_compile.passed,
        "new_feature should accept missing-symbol failure on base_sha: {:?}",
        res_feature_compile.failure_reasons
    );

    // 6. Reduced executed test count (`2 -> 1`) is rejected even for Refactor!
    let res_dropped = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_700_000_000, 6),
                workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: dropped_count_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Refactor),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!res_dropped.passed);
    assert_eq!(res_dropped.base_executed_tests, Some(2));
    assert_eq!(res_dropped.head_executed_tests, Some(1));

    // 7. `/tsf skip-verify` publishes `CheckRunConclusion::Neutral` and records operator proof event!
    let skip_out = adv_pub
        .publish_adversarial_effects(PublishAdversarialEffectsInput {
            run_id: RunId::from_parts(1_765_700_000_000, 7),
            workitem_id: "workitem/mikeacjones/demo/issue/46".into(),
            project_id: "demo".into(),
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            git_host: None,
            pr_number: 12,
            issue_number: Some(46),
            head_sha: genuine_sha,
            base_sha,
            epoch_id: 1,
            pool: RunnerPool::LinuxStandard,
            contract_sha256: Some(contract_sha),
            issue_body_sha256: Some("issue-sha-123".into()),
            effect: AdversarialEffectKind::SkipVerifyNeutral {
                reason: "legacy snapshot migration".into(),
                actor: "mikeacjones".into(),
                operator_login: "mikeacjones".into(),
            },
        })
        .await
        .unwrap();
    assert!(skip_out.ledger_recorded);
    assert!(skip_out.event_recorded);
    assert_eq!(
        surface.check_runs.lock().unwrap().last().unwrap().conclusion,
        Some(CheckRunConclusion::Neutral)
    );
}

#[tokio::test]
async fn issue_84_stage1_reuses_check_test_count_cache_skips_refactor_phase_c_uses_clean_fd_and_zero_container_fast_path()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let remotes_dir = tmp.path().join("remotes");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let tsf_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "sh scripts/unit.sh"
[[checks]]
name = "slow_e2e"
tier = "host"
cmd = "sh scripts/slow_e2e.sh"
[adversarial]
enabled = true
test_globs = ["tests/**"]
probe = "never"
stage1_checks = ["unit"]
"#;

    let remote_bare = remotes_dir.join("mikeacjones").join("demo84.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(seed.join("scripts")).unwrap();
    std::fs::create_dir_all(seed.join("src")).unwrap();
    std::fs::create_dir_all(seed.join("tests")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    std::fs::write(seed.join(".gitignore"), ".zig-cache/\n").unwrap();
    std::fs::write(seed.join(".tsf.toml"), tsf_toml).unwrap();
    std::fs::write(seed.join("src/flag.env"), "FIXED=0\n").unwrap();
    std::fs::write(
        seed.join("scripts/unit.sh"),
        r#"#!/bin/sh
set -e
. ./src/flag.env
mkdir -p .zig-cache
echo warm > .zig-cache/warm.stamp
count=5
for f in tests/*_test.sh; do
  [ -f "$f" ] || continue
  sh "$f"
  count=$((count + 1))
done
echo "All ${count} tests passed."
"#,
    )
    .unwrap();
    std::fs::write(
        seed.join("scripts/slow_e2e.sh"),
        "#!/bin/sh\necho 'All 10 tests passed.'\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    // Refactor commit (modifies src/note.txt, keeps FIXED=0, same 5 unit tests).
    std::fs::write(seed.join("src/note.txt"), "refactored\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "refactor"]);
    let refactor_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/refactor"]);

    // Bugfix commit (sets FIXED=1 and adds tests/repro_test.sh).
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(seed.join("src/flag.env"), "FIXED=1\n").unwrap();
    std::fs::write(
        seed.join("tests/repro_test.sh"),
        r#"#!/bin/sh
. ./src/flag.env
if [ "$FIXED" != "1" ]; then
  echo "error: TestExpectedEqual" >&2
  exit 1
fi
"#,
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "bugfix"]);
    let bugfix_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/tsf/bugfix"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo84".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let sandbox = Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox84")));
    let runner_trait: Arc<dyn Runner> = sandbox.clone();

    let mut check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), runner_trait.clone());
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.verify_egress_guard = false;
    check_cfg.sync_mirror_before_checkout = false;
    check_cfg.ledger = Some(Arc::clone(&ledger));
    let check_exec = RunnerCheckRunExecutor::new(check_cfg);

    // 1. Run `Check` on `base_sha` (is_base_check = true), `refactor_sha`, and `bugfix_sha`.
    //    Verify `ExecuteCheckRunOutput.executed_tests` reports full sum (unit + slow_e2e) AND
    //    `executed_test_count_cache` populates BOTH full-checks hash AND `stage1_checks` ("unit") hash!
    let base_check = check_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_800_000_000, 1),
                workitem_id: None,
                project_id: "demo84".into(),
                owner: "mikeacjones".into(),
                repo: "demo84".into(),
                git_host: None,
                head_sha: base_sha.clone(),
                base_sha: None,
                pr_number: None,
                is_base_check: true,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(base_check.passed);
    assert_eq!(base_check.executed_tests, Some(15)); // 5 unit + 10 slow_e2e

    let refactor_check = check_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_800_000_000, 2),
                workitem_id: Some("workitem/demo84/1".into()),
                project_id: "demo84".into(),
                owner: "mikeacjones".into(),
                repo: "demo84".into(),
                git_host: None,
                head_sha: refactor_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(1),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(refactor_check.passed);
    assert_eq!(refactor_check.executed_tests, Some(15));

    let bugfix_check = check_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_800_000_000, 3),
                workitem_id: Some("workitem/demo84/2".into()),
                project_id: "demo84".into(),
                owner: "mikeacjones".into(),
                repo: "demo84".into(),
                git_host: None,
                head_sha: bugfix_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(2),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(bugfix_check.passed);
    assert_eq!(bugfix_check.executed_tests, Some(16)); // 6 unit + 10 slow_e2e

    let mut adv_cfg = RunnerAdversarialStage1Config::new(
        state_dir.clone(),
        cache_dir.clone(),
        runner_trait.clone(),
    );
    adv_cfg.free_ssd_floor_gib = 0;
    adv_cfg.verify_egress_guard = false;
    adv_cfg.sync_mirror_before_checkout = false;
    adv_cfg.ledger = Some(Arc::clone(&ledger));
    let adv_exec = RunnerAdversarialStage1Executor::new(adv_cfg);

    // 2. Refactor with warm `head_sha` + `base_sha` caches takes ZERO-CONTAINER fast path!
    sandbox.reset_recordings();
    let adv_refactor = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_800_000_000, 4),
                workitem_id: "workitem/demo84/1".into(),
                project_id: "demo84".into(),
                owner: "mikeacjones".into(),
                repo: "demo84".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: refactor_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Refactor),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(adv_refactor.passed, "{:?}", adv_refactor.failure_reasons);
    assert_eq!(adv_refactor.base_executed_tests, Some(5));
    assert_eq!(adv_refactor.head_executed_tests, Some(5));
    assert_eq!(
        *sandbox.start_calls.lock().unwrap(),
        0,
        "Refactor with warm caches must start 0 containers!"
    );

    // 3. Bugfix with warm `head_sha` + `base_sha` caches skips Phase A & Phase B, runs ONLY Phase C
    //    with `stage1_checks` ("unit"), never runs `slow_e2e.sh`, and uses `git clean -fd` (NOT `-fdx`)!
    sandbox.reset_recordings();
    let adv_bugfix = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_800_000_000, 5),
                workitem_id: "workitem/demo84/2".into(),
                project_id: "demo84".into(),
                owner: "mikeacjones".into(),
                repo: "demo84".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: bugfix_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(adv_bugfix.passed, "{:?}", adv_bugfix.failure_reasons);
    assert_eq!(adv_bugfix.base_executed_tests, Some(5));
    assert_eq!(adv_bugfix.head_executed_tests, Some(6));
    assert_eq!(
        adv_bugfix.red_on_base_classification,
        Some(RedOnBaseFailureKind::RuntimeTestFailure)
    );
    assert_eq!(*sandbox.start_calls.lock().unwrap(), 1);
    let scripts = sandbox.executed_scripts.lock().unwrap().clone();
    assert!(
        scripts.iter().all(|s| !s.contains("git clean -fdx")),
        "must never run git clean -fdx: {scripts:?}"
    );
    assert!(
        scripts.iter().any(|s| s.contains("git clean -fd")),
        "expected git clean -fd in Phase C: {scripts:?}"
    );
    assert!(
        scripts.iter().all(|s| !s.contains("slow_e2e.sh")),
        "Stage-1 must never execute non-stage1_checks step slow_e2e.sh: {scripts:?}"
    );
    let unit_runs = scripts.iter().filter(|s| s.contains("scripts/unit.sh")).count();
    assert_eq!(
        unit_runs, 1,
        "warm head + base caches must run unit.sh ONLY once (Phase C), got {unit_runs}: {scripts:?}"
    );
}

#[tokio::test]
async fn issue_82_stage1_phase_c_grafts_zig_root_module_imports_and_inline_test_blocks() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let remotes_dir = tmp.path().join("remotes");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let tsf_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "sh scripts/run_zig_sim.sh"
[adversarial]
enabled = true
test_globs = ["src/*_test.zig"]
probe = "never"
"#;

    let remote_bare = remotes_dir.join("mikeacjones").join("demo82.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(seed.join("scripts")).unwrap();
    std::fs::create_dir_all(seed.join("src")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    std::fs::write(seed.join(".tsf.toml"), tsf_toml).unwrap();

    // Simulated Zig test runner:
    // 1. Only runs standalone `src/*_test.zig` files that are registered in `src/temporal.zig` via `_ = @import("...")`!
    // 2. Also runs inline `test "..."` blocks inside `src/worker.zig`!
    // 3. A test containing `EXPECT_FIXED` fails with `error: TestExpectedEqual` if `src/worker.zig` has `FIXED=0`.
    std::fs::write(
        seed.join("scripts/run_zig_sim.sh"),
        r#"#!/bin/sh
set -e
is_fixed=0
if grep -q 'FIXED=1' src/worker.zig; then
  is_fixed=1
fi
count=1

# Execute standalone test files registered in src/temporal.zig
for tf in src/*_test.zig; do
  [ -f "$tf" ] || continue
  base="$(basename "$tf")"
  if grep -q "@import(\"$base\")" src/temporal.zig; then
    count=$((count + 1))
    if grep -q 'EXPECT_FIXED' "$tf" && [ "$is_fixed" -eq 0 ]; then
      echo "error: TestExpectedEqual (standalone $base failed on unfixed base)" >&2
      exit 1
    fi
  fi
done

# Execute inline test blocks inside src/worker.zig
if grep -q 'test "inline regression"' src/worker.zig; then
  count=$((count + 1))
  if grep -q 'EXPECT_FIXED' src/worker.zig && [ "$is_fixed" -eq 0 ]; then
    echo "error: TestExpectedEqual (inline test failed on unfixed base)" >&2
    exit 1
  fi
fi

echo "All ${count} tests passed."
"#,
    )
    .unwrap();
    std::fs::write(
        seed.join("src/temporal.zig"),
        "pub const worker = @import(\"worker.zig\");\n\ntest {\n    _ = @import(\"worker.zig\");\n}\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("src/worker.zig"),
        "// FIXED=0\npub fn run() void {}\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    // Case A: Standalone `src/repro_test.zig` registered in `src/temporal.zig`!
    std::fs::write(
        seed.join("src/worker.zig"),
        "// FIXED=1\npub fn run() void {}\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("src/repro_test.zig"),
        "test \"standalone repro\" {\n    // EXPECT_FIXED\n    try testing.expect(true);\n}\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("src/temporal.zig"),
        "pub const worker = @import(\"worker.zig\");\n\ntest {\n    _ = @import(\"worker.zig\");\n    _ = @import(\"repro_test.zig\");\n}\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "bugfix with root-registered test"]);
    let root_import_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/root-import"],
    );

    // Case B: Inline `test "inline regression" { ... }` added directly inside `src/worker.zig` (ZERO test_globs files)!
    run_git(&seed, &["checkout", "--force", &base_sha]);
    std::fs::write(
        seed.join("src/worker.zig"),
        "// FIXED=1\npub fn run() void {}\n\ntest \"inline regression\" {\n    // EXPECT_FIXED\n    try testing.expect(true);\n}\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "bugfix with inline test"]);
    let inline_test_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/inline-test"],
    );

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo82".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let local_runner = Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox82")));
    let runner: Arc<dyn Runner> = local_runner.clone();
    let mut cfg = RunnerAdversarialStage1Config::new(state_dir, cache_dir, runner);
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    let adv_exec = RunnerAdversarialStage1Executor::new(cfg);

    // 1. Root-module test import overlay grafts `_ = @import("repro_test.zig");` onto base `src/temporal.zig`!
    let res_root = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_810_000_000, 1),
                workitem_id: "workitem/demo82/1".into(),
                project_id: "demo82".into(),
                owner: "mikeacjones".into(),
                repo: "demo82".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: root_import_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        res_root.passed,
        "root-module import overlay must make repro_test.zig execute & fail on base_sha: {:?}",
        res_root.failure_reasons
    );
    assert_eq!(res_root.base_executed_tests, Some(1));
    assert_eq!(res_root.head_executed_tests, Some(2));
    assert_eq!(
        res_root.red_on_base_classification,
        Some(RedOnBaseFailureKind::RuntimeTestFailure)
    );

    // 2. Inline test block grafting appends ONLY the new `test "inline regression"` block onto base `src/worker.zig`!
    let res_inline = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_810_000_000, 2),
                workitem_id: "workitem/demo82/2".into(),
                project_id: "demo82".into(),
                owner: "mikeacjones".into(),
                repo: "demo82".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: inline_test_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        res_inline.passed,
        "inline test block grafting must execute against buggy base_sha and fail at runtime: {:?}",
        res_inline.failure_reasons
    );
    assert_eq!(res_inline.transplanted_test_paths, vec!["src/worker.zig".to_string()]);
    assert_eq!(res_inline.base_executed_tests, Some(1));
    assert_eq!(res_inline.head_executed_tests, Some(2));
    assert_eq!(
        res_inline.red_on_base_classification,
        Some(RedOnBaseFailureKind::RuntimeTestFailure)
    );

    // 3. Large inline-test overlay (>150 KiB, exceeding Linux's 128 KiB MAX_ARG_STRLEN) MUST
    //    stream via `stream_file_to_guest` over stdin and NEVER embed file contents into `sh -c`
    //    argv (regression test for PR #820 E2BIG silent checkout failure).
    run_git(&seed, &["checkout", "--force", &base_sha]);
    let padding = "// padding line to exceed 128 KiB Linux MAX_ARG_STRLEN argv limit\n".repeat(2500);
    let large_base_content = format!("// FIXED=0\n{padding}pub fn run() void {{}}\n");
    std::fs::write(seed.join("src/worker.zig"), &large_base_content).unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "large base worker.zig (>150 KiB)"]);
    let large_base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/large-base"],
    );

    let large_head_content = format!(
        "// FIXED=1\n{padding}pub fn run() void {{}}\n\ntest \"inline regression\" {{\n    // EXPECT_FIXED\n    try testing.expect(true);\n}}\n"
    );
    std::fs::write(seed.join("src/worker.zig"), &large_head_content).unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "bugfix with inline test on >150 KiB file"]);
    let large_head_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/tsf/large-inline-test"],
    );
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo82".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    local_runner.reset_recordings();
    let res_large = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_810_000_000, 3),
                workitem_id: "workitem/demo82/3".into(),
                project_id: "demo82".into(),
                owner: "mikeacjones".into(),
                repo: "demo82".into(),
                git_host: None,
                base_sha: large_base_sha,
                head_sha: large_head_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        res_large.passed,
        "large (>150 KiB) inline test overlay must pass Stage-1 via stream_file_to_guest: {:?}",
        res_large.failure_reasons
    );
    let streamed = local_runner.streamed_files.lock().unwrap();
    assert!(
        streamed
            .iter()
            .any(|(path, len)| path.ends_with("src/worker.zig") && *len > 150_000),
        "expected >150 KiB src/worker.zig overlay to be streamed via stream_file_to_guest, got: {:?}",
        *streamed
    );
    let scripts = local_runner.executed_scripts.lock().unwrap();
    assert!(
        scripts.iter().all(|s| s.len() < 4096),
        "Phase C must NEVER embed overlaid file contents into sh -c argv (max script len = {})",
        scripts.iter().map(String::len).max().unwrap_or(0)
    );
}

#[tokio::test]
async fn fix_30_stage1_accepts_oom_bugfix_when_head_passes_and_base_ooms() {
    let tmp = TempDir::new().unwrap();
    let remote_bare = tmp.path().join("remote.git");
    let seed = tmp.path().join("seed");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&seed).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    run_git(&tmp.path().to_path_buf(), &["init", "--bare", remote_bare.to_str().unwrap()]);
    run_git(&seed, &["init", "-b", "main"]);
    run_git(&seed, &["config", "user.name", "TSF Test"]);
    run_git(&seed, &["config", "user.email", "test@tsf.local"]);

    std::fs::write(
        seed.join(".tsf.toml"),
        r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = ""
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "sh run_unit.sh"
[adversarial]
enabled = true
test_globs = ["tests/**"]
probe = "never"
"#,
    )
    .unwrap();
    std::fs::write(seed.join("run_unit.sh"), "echo '1 passed; 0 failed'\nexit 0\n").unwrap();
    // Base commit reproduces an OOM bug when running the contract command (`SIMULATED_CONTAINER_OOM`
    // triggers sticky Docker cgroup OOM while the build wrapper exits 1, matching `zig build` OOM).
    std::fs::write(
        seed.join("run_samples.sh"),
        "echo 'SIMULATED_CONTAINER_OOM: process terminated with signal KILL'\nexit 1\n",
    )
    .unwrap();
    std::fs::create_dir_all(seed.join("tests")).unwrap();
    std::fs::write(seed.join("tests/oom_test.sh"), "exit 0\n").unwrap();

    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base with OOM bug"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["remote", "add", "origin", remote_bare.to_str().unwrap()]);
    run_git(&seed, &["push", "origin", "main"]);

    // Head commit fixes the OOM bug and adds a regression test.
    std::fs::write(seed.join("run_samples.sh"), "echo 'samples passed cleanly'\nexit 0\n").unwrap();
    std::fs::write(seed.join("tests/oom_test.sh"), "sh run_samples.sh\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "fix OOM bug"]);
    let head_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/fix-oom"]);

    // Also create a broken head commit that STILL OOMs on the contract command.
    run_git(&seed, &["checkout", &base_sha]);
    std::fs::write(seed.join("tests/oom_test.sh"), "sh run_samples.sh\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "head still OOMs"]);
    let oom_head_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/still-oom"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo-oom".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let local_runner = Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox-oom")));
    let runner: Arc<dyn Runner> = local_runner.clone();
    let mut cfg = RunnerAdversarialStage1Config::new(state_dir, cache_dir, runner);
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    let adv_exec = RunnerAdversarialStage1Executor::new(cfg);

    let contract = tsf_policy::contract::VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![tsf_policy::contract::ContractCheck {
            name: "samples-test-filtered".into(),
            cmd: "sh run_samples.sh".into(),
            tier: CheckTier::Host,
            expect_fail_on_base: true,
        }],
        must_touch_globs: Vec::new(),
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: Vec::new(),
    };

    // 1. Real OOM bugfix: head passes with 0 OOM, base OOMs in Phase B + Phase C -> MUST PASS!
    let res_fix = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_820_000_000, 1),
                workitem_id: "workitem/demo-oom/1".into(),
                project_id: "demo-oom".into(),
                owner: "mikeacjones".into(),
                repo: "demo-oom".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(contract.clone()),
                contract_sha256: Some("sha-oom-fix".into()),
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(res_fix.runner_failure, None, "base_sha OOM must NOT halt as RunnerOom");
    assert!(
        res_fix.passed,
        "OOM bugfix PR must pass Stage-1 when head passes and base OOMs: {:?}",
        res_fix.failure_reasons
    );
    assert_eq!(
        res_fix.red_on_base_classification,
        Some(RedOnBaseFailureKind::RuntimeTestFailure)
    );

    // 2. Broken head: head itself OOMs on the contract command -> MUST halt as RunnerOom!
    let res_head_oom = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_820_000_000, 2),
                workitem_id: "workitem/demo-oom/2".into(),
                project_id: "demo-oom".into(),
                owner: "mikeacjones".into(),
                repo: "demo-oom".into(),
                git_host: None,
                base_sha,
                head_sha: oom_head_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(contract),
                contract_sha256: Some("sha-oom-broken".into()),
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(!res_head_oom.passed);
    assert_eq!(
        res_head_oom.runner_failure,
        Some(tsf_policy::triage::RunnerFailureKind::RunnerOom)
    );
}

#[tokio::test]
async fn adversarial_stage1_launches_admitted_resolved_plan_image_and_fails_closed_on_drift() {
    use std::collections::BTreeSet;
    use tsf_adapters::runner_backend::{
        AdmittedExecutionPlan, BoxRunnerBackendFuture, CancellationToken, CleanupOutcome,
        ExecutionOutcome, ResourceOwnership, RunnerBackend, RunnerBackendRegistry, RunnerWorkload,
    };
    use tsf_policy::config::{RunnerAdapterKind, RunnerArch, RunnerOs, RunnerPlatformConfig};
    use tsf_policy::execution_plan::{
        CapacityGroupId, PlatformId, ResolvedExecutionPlan, ResourceAllocation,
        RunnerCapabilities, RunnerCapability, RunnerIsolationProfile,
    };

    struct FakeVerifiedBackend {
        cfg: RunnerPlatformConfig,
        caps: RunnerCapabilities,
    }

    impl RunnerBackend for FakeVerifiedBackend {
        fn platform_id(&self) -> &PlatformId {
            &self.cfg.id
        }

        fn platform_config(&self) -> &RunnerPlatformConfig {
            &self.cfg
        }

        fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
            let caps = self.caps.clone();
            Box::pin(async move { Ok(caps) })
        }

        fn execute(
            &self,
            _admitted: &AdmittedExecutionPlan,
            _workload: RunnerWorkload,
            _cancel: CancellationToken,
        ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
            Box::pin(async { unreachable!("execute not used by adversarial_stage1") })
        }

        fn reconcile(
            &self,
            _ownership: &ResourceOwnership,
        ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
            Box::pin(async { unreachable!("reconcile not used by adversarial_stage1") })
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let remote_bare = tmp.path().join("remote.git");
    run_git(tmp.path(), &["init", "--bare", remote_bare.to_str().unwrap()]);
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    run_git(&seed, &["init", "-b", "main"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);
    std::fs::write(
        seed.join(".tsf.toml"),
        "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 5\n[git]\nbase_branch = \"main\"\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"sh run_unit.sh\"\n[adversarial]\nenabled = true\nprobe = \"always\"\ntest_globs = [\"tests/**\"]\n",
    )
    .unwrap();
    std::fs::write(seed.join("run_unit.sh"), "echo '1 passed; 0 failed'\nexit 0\n").unwrap();
    std::fs::create_dir_all(seed.join("src")).unwrap();
    std::fs::write(seed.join("src/lib.blood"), "pub fn v() -> i32 { 1 }\n").unwrap();
    std::fs::create_dir_all(seed.join("tests")).unwrap();
    std::fs::write(seed.join("tests/base_test.sh"), "exit 0\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["remote", "add", "origin", remote_bare.to_str().unwrap()]);
    run_git(&seed, &["push", "origin", "main"]);

    std::fs::write(seed.join("src/lib.blood"), "pub fn v() -> i32 { 2 }\n").unwrap();
    std::fs::write(seed.join("run_unit.sh"), "echo '2 passed; 0 failed'\nexit 0\n").unwrap();
    std::fs::write(seed.join("tests/new_test.sh"), "exit 0\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "feat"]);
    let head_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/feat"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo-blood".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let admitted_image =
        "tsf-linux-runner@sha256:e2d569774216cf03cb1eac501a17b1b44b5f349885c491fca5902d17798f5b9d";
    let platform_id = PlatformId("studio-linux-base".into());
    let platform_cfg = RunnerPlatformConfig {
        id: platform_id.clone(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some(admitted_image.into()),
        allow_mutable_tag: false,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from(["linux".into(), "arm64".into(), "blood".into()]),
    };
    let live_caps = RunnerCapabilities {
        platform_id: platform_id.clone(),
        os: "linux".into(),
        arch: "arm64".into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from([
            RunnerCapability::new("linux").unwrap(),
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("blood").unwrap(),
        ]),
        platform_revision: "sha256:plat-rev-1".into(),
        image_revision: "sha256:e2d569774216cf03cb1eac501a17b1b44b5f349885c491fca5902d17798f5b9d"
            .into(),
        verified: true,
        diagnostics: Vec::new(),
    };
    let mut registry = RunnerBackendRegistry::new();
    registry.register(Arc::new(FakeVerifiedBackend {
        cfg: platform_cfg,
        caps: live_caps.clone(),
    }));
    let registry = Arc::new(registry);

    let local_runner = Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox-blood")));
    let runner: Arc<dyn Runner> = local_runner.clone();
    let mut cfg = RunnerAdversarialStage1Config::new(state_dir, cache_dir, runner)
        .with_runner_backend_registry(Arc::clone(&registry));
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    let adv_exec = RunnerAdversarialStage1Executor::new(cfg);

    let plan = ResolvedExecutionPlan {
        platform_id: platform_id.clone(),
        platform_revision: live_caps.platform_revision.clone(),
        image_revision: live_caps.image_revision.clone(),
        capabilities: BTreeSet::from([RunnerCapability::new("blood").unwrap()]),
        allocation: ResourceAllocation {
            memory_mib: 8192,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId("studio-linux".into()),
        task_queue: "runner-linux".into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(15),
        model_candidates: Vec::new(),
    };

    // 1. Valid admitted plan launches the exact platform image (NOT fallback `local-sandbox`!).
    let out = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_830_000_000, 1),
                workitem_id: "workitem/demo-blood/1".into(),
                project_id: "demo-blood".into(),
                owner: "mikeacjones".into(),
                repo: "demo-blood".into(),
                git_host: None,
                base_sha: base_sha.clone(),
                head_sha: head_sha.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::NewFeature),
                autonomy_mode: AutonomyMode::AutonomousSquash,
                resolved_plan: Some(plan.clone()),
            },
            None,
        )
        .await
        .expect("admitted plan should execute cleanly");
    assert_eq!(
        local_runner.started_images.lock().unwrap().as_slice(),
        &[admitted_image.to_string()],
        "AdversarialStage1 MUST launch the admitted platform image rather than fallback runner.image(); out={out:?}"
    );

    // 2. Drifted image revision fails closed with StaleExecutionPlan BEFORE starting any container.
    local_runner.reset_recordings();
    let mut stale_plan = plan;
    stale_plan.image_revision = "sha256:stale-old-digest".into();
    let err = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_830_000_000, 2),
                workitem_id: "workitem/demo-blood/2".into(),
                project_id: "demo-blood".into(),
                owner: "mikeacjones".into(),
                repo: "demo-blood".into(),
                git_host: None,
                base_sha,
                head_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::NewFeature),
                autonomy_mode: AutonomyMode::AutonomousSquash,
                resolved_plan: Some(stale_plan),
            },
            None,
        )
        .await
        .expect_err("drifted image revision must fail closed with StaleExecutionPlan");
    let err_dbg = format!("{err:?}");
    assert!(
        err_dbg.contains("image_revision") || err_dbg.contains("drift") || err_dbg.contains("StaleExecutionPlan"),
        "expected drift error, got: {err_dbg}"
    );
    assert_eq!(
        *local_runner.start_calls.lock().unwrap(),
        0,
        "drifted execution plan must never start a container"
    );
}

#[tokio::test]
async fn adversarial_stage1_runs_preflight_commands_before_head_and_base_checks() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let remotes_dir = tmp.path().join("remotes");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let remote_bare = remotes_dir.join("mikeacjones").join("demo-preflight.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(seed.join("src")).unwrap();
    std::fs::create_dir_all(seed.join("tests")).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    let tsf_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 10
[git]
base_branch = "main"
branch_prefix = ""
[preflight]
commands = ["if [ -f package.lock ]; then mkdir -p .pkg-cache && echo verified > .pkg-cache/verify.receipt; fi"]
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "sh tests/run.sh"
[adversarial]
enabled = true
test_globs = ["tests/**"]
probe = "always"
"#;
    std::fs::write(seed.join(".tsf.toml"), tsf_toml).unwrap();
    std::fs::write(seed.join("src/base.txt"), "base\n").unwrap();
    std::fs::write(
        seed.join("tests/run.sh"),
        "#!/bin/sh\nset -e\nif [ -f tests/feat_test.sh ]; then sh tests/feat_test.sh; fi\necho 'test result: ok. 2 passed; 0 failed; 0 ignored;'\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "base"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);

    // PR commit adds package.lock + feature + test requiring preflight-hydrated receipt.
    std::fs::write(seed.join("package.lock"), "verify=0.1.0\n").unwrap();
    std::fs::write(seed.join("src/feat.txt"), "feature\n").unwrap();
    std::fs::write(
        seed.join("tests/feat_test.sh"),
        "#!/bin/sh\nset -e\ntest -f .pkg-cache/verify.receipt\ntest -f src/feat.txt\necho 'test result: ok. 3 passed; 0 failed; 0 ignored;'\n",
    )
    .unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "feat: add locked test dep"]);
    let head_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/feat-locked-dep"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo-preflight".into(),
            remote_url: remote_bare.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    let runner: Arc<dyn Runner> =
        Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox-pf")));
    let mut cfg = RunnerAdversarialStage1Config::new(state_dir, cache_dir, runner);
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    let adv_exec = RunnerAdversarialStage1Executor::new(cfg);

    let contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "feat-locked-tests".into(),
            cmd: "sh tests/feat_test.sh".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: true,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: Vec::new(),
    };

    let out = adv_exec
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_840_000_000, 1),
                workitem_id: "workitem/demo-preflight/16".into(),
                project_id: "demo-preflight".into(),
                owner: "mikeacjones".into(),
                repo: "demo-preflight".into(),
                git_host: None,
                base_sha,
                head_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: Some(contract),
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::NewFeature),
                autonomy_mode: AutonomyMode::AutonomousSquash,
                resolved_plan: None,
            },
            None,
        )
        .await
        .expect("stage1 with preflight hydration should execute cleanly");

    assert!(
        out.passed,
        "Stage-1 must run [preflight].commands before head checks/contract verifications; out={out:?}"
    );
    assert!(out.preflight_failure.is_none());
    assert_eq!(out.expect_fail_on_base_results.len(), 1);
    assert!(out.expect_fail_on_base_results[0].passed_on_head);
    assert!(out.expect_fail_on_base_results[0].failed_on_base);
}
