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
}

impl LocalSandboxRunner {
    fn new(root: std::path::PathBuf) -> Self {
        std::fs::create_dir_all(&root).unwrap();
        Self {
            workspace_root: root,
        }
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
        _guest_path: &'a str,
        _bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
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
        let dir = workdir
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| self.workspace_root.clone());
        let cmd_str = script.to_string();
        Box::pin(async move {
            let out = Command::new("sh")
                .args(["-c", &cmd_str])
                .current_dir(&dir)
                .output()?;
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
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
        Box::pin(async {
            Ok(DockerOomInspect {
                oom_killed: false,
                exit_code: Some(0),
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
                head_sha: relaxed_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(10),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
                climb_name: None,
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
                head_sha: relaxed_sha,
                base_sha: Some(base_sha.clone()),
                pr_number: Some(10),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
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
                head_sha: ui_head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(11),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: Some(bad_ui_contract),
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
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
                head_sha: ui_head_sha,
                base_sha: Some(base_sha),
                pr_number: Some(11),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: Some(failing_contract),
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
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
                base_sha: base_sha.clone(),
                head_sha: tampered_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: Some(contract.clone()),
                contract_sha256: Some(contract_sha.clone()),
                change_kind_hint: None,
                autonomy_mode: AutonomyMode::HumanMerge,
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
                base_sha: base_sha.clone(),
                head_sha: tautological_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: None,
                autonomy_mode: AutonomyMode::HumanMerge,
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
                base_sha: base_sha.clone(),
                head_sha: genuine_sha.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: Some(contract),
                contract_sha256: Some(contract_sha.clone()),
                change_kind_hint: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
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
                base_sha: base_sha.clone(),
                head_sha: missing_sym_sha.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Bugfix),
                autonomy_mode: AutonomyMode::HumanMerge,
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
                base_sha: base_sha.clone(),
                head_sha: missing_sym_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::NewFeature),
                autonomy_mode: AutonomyMode::HumanMerge,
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
                base_sha: base_sha.clone(),
                head_sha: dropped_count_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(5),
                extra_refspecs: Vec::new(),
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Refactor),
                autonomy_mode: AutonomyMode::HumanMerge,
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
