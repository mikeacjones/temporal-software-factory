use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::adversarial::{
    AdversarialPublisherConfig, LiveAdversarialEffectsPublisher, RunnerAdversarialStage1Config,
    RunnerAdversarialStage1Executor,
};
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::check::{LiveCheckEffectsPublisher, RunnerCheckRunConfig, RunnerCheckRunExecutor};
use tsf_activities::climb::{ClimbExecutor, LiveClimbConfig, LiveClimbExecutor};
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher, ReviewPublisherConfig,
};
use tsf_activities::webhook::{
    IncomingWebhookDelivery, StaticProjectsProvider, TemporalTriggerClient, WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    CheckPublishSurface, CheckRunResponse, CreateCheckRunRequest, CreatePullRequestRequest,
    GitHubError, GitHubIssueComment, GitHubIssueDetail, HumanSurface, OpsIssueSummary,
    PullRequestInfo,
};
use tsf_adapters::github_review::{
    ExistingPullRequestReview, ReviewPullRequestDetail, SubmitPullRequestReviewRequest,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{CiHealthRow, RunRecord, RunsLedger};
use tsf_adapters::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
    RunnerContainerSpec, RunnerError,
};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::ProjectsConfig;
use tsf_policy::fault::FaultCode;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ClimbOutcomeProposal, ClimbStatus, CodeChangeProposal,
    ReviewVerdictProposal, RunProposal,
};
use tsf_policy::ui::CLIMB_RESULT_BLOCK_SCHEMA;
use tsf_workflows::activities::{
    ExecuteAgentRunInput, ExecuteAgentRunOutput, FetchClimbContextInput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::scheduled::{
    ScheduledRatchetInput, ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::WorkItemWorkflow;
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Debug, Clone)]
struct RecordedPr {
    info: PullRequestInfo,
    open: bool,
}

#[derive(Default)]
struct MockClimbGitHub {
    remote_bare: Mutex<Option<PathBuf>>,
    issues: Mutex<Vec<GitHubIssueDetail>>,
    prs: Mutex<Vec<RecordedPr>>,
    closed_prs: Mutex<Vec<(u64, Option<String>)>>,
    deleted_branches: Mutex<Vec<String>>,
    check_runs: Mutex<Vec<CreateCheckRunRequest>>,
    comments: Mutex<Vec<(u64, String)>>,
    undrafted: Mutex<Vec<String>>,
    review_requests: Mutex<Vec<(u64, Vec<String>)>>,
    submitted_reviews: Mutex<Vec<SubmitPullRequestReviewRequest>>,
}

impl MockClimbGitHub {
    fn for_remote(remote_bare: PathBuf) -> Self {
        Self {
            remote_bare: Mutex::new(Some(remote_bare)),
            ..Self::default()
        }
    }
}

impl HumanSurface for MockClimbGitHub {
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
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.issues.lock().unwrap();
            let num = 100 + g.len() as u64;
            g.push(GitHubIssueDetail {
                number: num,
                title: title.to_string(),
                body: body.to_string(),
                state: "open".into(),
                labels: labels.to_vec(),
                summary_blocked_by: None,
            });
            Ok(num)
        })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.comments
                .lock()
                .unwrap()
                .push((issue_number, body.to_string()));
            Ok(())
        })
    }

    fn get_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.issues.lock().unwrap();
            if let Some(found) = guard.iter().find(|i| i.number == issue_number) {
                return Ok(found.clone());
            }
            Ok(GitHubIssueDetail {
                number: issue_number,
                title: format!("Climb ticket #{issue_number}"),
                body: "Improve metric_cmd score safely.".into(),
                state: "open".into(),
                labels: vec!["tsf:climb:p95-latency".into()],
                summary_blocked_by: None,
            })
        })
    }

    fn list_issue_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GitHubIssueComment>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn create_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_or_pr_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.comments.lock().unwrap();
            let id = 400 + g.len() as u64;
            g.push((issue_or_pr_number, body.to_string()));
            Ok(id)
        })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.prs.lock().unwrap();
            let number = 301 + guard.len() as u64;
            let remote_bare = self.remote_bare.lock().unwrap().clone();
            let (head_sha, base_sha) = if let Some(ref bare) = remote_bare {
                let h = git_out(bare, &["rev-parse", &format!("refs/heads/{}", req.head)]);
                let b = git_out(bare, &["rev-parse", &format!("refs/heads/{}", req.base)]);
                // Populate `refs/pull/<n>/head` in the bare remote just like GitHub so
                // `RunnerCheckRunExecutor` & `RunnerAdversarialStage1Executor` fetch it cleanly.
                let _ = Command::new("git")
                    .arg("--git-dir")
                    .arg(bare)
                    .args([
                        "update-ref",
                        &format!("refs/pull/{number}/head"),
                        &format!("refs/heads/{}", req.head),
                    ])
                    .output();
                (h, b)
            } else {
                ("head-sha".into(), "base-sha".into())
            };
            let info = PullRequestInfo {
                number,
                title: req.title.clone(),
                body: req.body.clone(),
                draft: req.draft,
                html_url: Some(format!("https://github.com/{owner}/{repo}/pull/{number}")),
                head_ref: req.head.clone(),
                head_sha,
                base_ref: req.base.clone(),
                base_sha,
            };
            guard.push(RecordedPr {
                info: info.clone(),
                open: true,
            });
            Ok(info)
        })
    }

    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            let guard = self.prs.lock().unwrap();
            let p = guard
                .iter()
                .find(|p| p.info.number == pr_number)
                .ok_or_else(|| GitHubError::Api {
                    status: 404,
                    message: format!("PR #{pr_number} not found"),
                })?;
            Ok(ReviewPullRequestDetail {
                number: p.info.number,
                node_id: format!("PR_kwDO{pr_number}"),
                title: p.info.title.clone(),
                body: p.info.body.clone(),
                state: if p.open { "open".into() } else { "closed".into() },
                draft: p.info.draft,
                mergeable: Some(true),
                html_url: p.info.html_url.clone(),
                author_login: "tsf-factory[bot]".into(),
                author_is_bot: true,
                labels: vec![],
                requested_reviewers: vec![],
                head_ref: p.info.head_ref.clone(),
                head_sha: p.info.head_sha.clone(),
                base_ref: p.info.base_ref.clone(),
                base_sha: p.info.base_sha.clone(),
            })
        })
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<ExistingPullRequestReview>, GitHubError>> + Send + 'a>,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn submit_pull_request_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        req: &'a SubmitPullRequestReviewRequest,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.submitted_reviews.lock().unwrap();
            let id = 700 + g.len() as u64;
            g.push(req.clone());
            Ok(id)
        })
    }

    fn list_open_prs_matching_branch_prefix<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        branch_prefix: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PullRequestInfo>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.prs.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|p| p.open && p.info.head_ref.starts_with(branch_prefix))
                .map(|p| p.info.clone())
                .collect())
        })
    }

    fn close_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
        comment: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.prs.lock().unwrap();
            for pr in guard.iter_mut() {
                if pr.info.number == pr_number {
                    pr.open = false;
                }
            }
            self.closed_prs
                .lock()
                .unwrap()
                .push((pr_number, comment.map(str::to_string)));
            Ok(())
        })
    }

    fn delete_branch_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.deleted_branches
                .lock()
                .unwrap()
                .push(branch_name.to_string());
            Ok(true)
        })
    }

    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.check_runs.lock().unwrap();
            let id = 8001 + g.len() as u64;
            g.push(req.clone());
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
        _issue_or_pr_number: u64,
        _workitem_id: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(9002) })
    }

    fn mark_pull_request_ready_for_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_node_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.undrafted.lock().unwrap().push(pr_node_id.to_string());
            Ok(())
        })
    }

    fn request_pull_request_reviewers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        pr_number: u64,
        reviewers: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.review_requests
                .lock()
                .unwrap()
                .push((pr_number, reviewers.to_vec()));
            Ok(())
        })
    }
}

impl CheckPublishSurface for MockClimbGitHub {
    fn create_check_run<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        <Self as HumanSurface>::create_check_run(self, owner, repo, req)
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        <Self as HumanSurface>::upsert_pinned_status_comment(
            self,
            owner,
            repo,
            issue_number,
            workitem_id,
            body,
        )
    }

    fn create_escalation_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.comments
                .lock()
                .unwrap()
                .push((issue_number, body.to_string()));
            Ok(())
        })
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

struct LocalSandboxRunner {
    workspace_root: PathBuf,
}

impl LocalSandboxRunner {
    fn new(workspace_root: PathBuf) -> Self {
        Self { workspace_root }
    }

    fn dir_for(&self, container_name: &str) -> PathBuf {
        self.workspace_root.join(container_name)
    }
}

impl Runner for LocalSandboxRunner {
    fn image(&self) -> &str {
        "local-sandbox"
    }

    fn guest_workspace_root(&self) -> &str {
        "/workspace"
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
        let ws = self.dir_for(&name);
        Box::pin(async move {
            let _ = std::fs::remove_dir_all(&ws);
            std::fs::create_dir_all(&ws)?;
            Ok(name)
        })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let ws = self.dir_for(container_name);
        let bytes = tar_bytes.to_vec();
        Box::pin(async move {
            use std::io::Write as _;
            std::fs::create_dir_all(&ws)?;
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
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        // `RunnerCheckRunExecutor` passes `<workspace_root>/<repo>`; find the extracted repo subdir
        // inside this container's isolated sandbox directory.
        let cdir = self.dir_for(container_name);
        let repo_subdir = workdir
            .and_then(|w| Path::new(w).file_name())
            .map(|n| cdir.join(n))
            .filter(|p| p.exists())
            .unwrap_or(cdir);
        let cmd_str = script.to_string();
        Box::pin(async move {
            let out = Command::new("sh")
                .args(["-c", &cmd_str])
                .current_dir(&repo_subdir)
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
        unreachable!("no MCP relay spawned")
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
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let ws = self.dir_for(container_name);
        Box::pin(async move {
            let _ = std::fs::remove_dir_all(&ws);
            Ok(())
        })
    }
}

type AgentResponseFn = Box<dyn Fn(&ExecuteAgentRunInput) -> ExecuteAgentRunOutput + Send>;

struct ScriptedAgentExecutor {
    responses: Mutex<VecDeque<AgentResponseFn>>,
    observed_inputs: Mutex<Vec<ExecuteAgentRunInput>>,
}

impl ScriptedAgentExecutor {
    fn new(fns: Vec<AgentResponseFn>) -> Self {
        Self {
            responses: Mutex::new(fns.into()),
            observed_inputs: Mutex::new(Vec::new()),
        }
    }
}

impl AgentRunExecutor for ScriptedAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.observed_inputs.lock().unwrap().push(input.clone());
            let next_fn = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra ExecuteAgentRun call");
            Ok(next_fn(&input))
        })
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap_or_else(|e| panic!("git {args:?} failed: {e}"));
    assert!(
        out.status.success(),
        "git {:?} in {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        dir,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_out(git_dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(git_dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap_or_else(|e| panic!("git {args:?} failed: {e}"));
    assert!(
        out.status.success(),
        "git --git-dir {:?} {:?} failed: {}",
        git_dir,
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn create_candidate_bundle(
    remote_bare: &Path,
    base_sha: &str,
    run_id: RunId,
    state_dir: &Path,
    file_rel: &str,
    new_contents: &str,
    commit_msg: &str,
) -> PathBuf {
    let work_tmp = TempDir::new().unwrap();
    let wt = work_tmp.path().join("wt");
    Command::new("git")
        .args([
            "clone",
            remote_bare.to_str().unwrap(),
            wt.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    run_git(&wt, &["checkout", "--force", base_sha]);
    run_git(&wt, &["config", "user.name", "TSF Bot"]);
    run_git(&wt, &["config", "user.email", "tsf@example.test"]);

    let target = wt.join(file_rel);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&target, new_contents).unwrap();
    run_git(&wt, &["add", "."]);
    run_git(&wt, &["commit", "-m", commit_msg]);

    let run_dir = state_dir.join("runs").join(run_id.to_string());
    std::fs::create_dir_all(&run_dir).unwrap();
    let bundle_path = run_dir.join("workspace-demo.bundle");
    run_git(
        &wt,
        &["bundle", "create", bundle_path.to_str().unwrap(), "HEAD"],
    );
    bundle_path
}

fn init_climb_repo(
    root: &Path,
    state_dir: &Path,
    tsf_toml: &str,
) -> (PathBuf, String) {
    let remote_bare = root.join("remotes/mikeacjones/demo.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);
    run_git(&remote_bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    run_git(&remote_bare, &["config", "uploadpack.allowReachableSHA1InWant", "true"]);

    let seed = root.join("seed");
    std::fs::create_dir_all(seed.join("bench")).unwrap();
    std::fs::create_dir_all(seed.join("src")).unwrap();
    std::fs::write(seed.join(".tsf.toml"), tsf_toml).unwrap();
    std::fs::write(seed.join("src/score.txt"), "100.0\n").unwrap();
    // Deterministic check + metric_cmd reading `src/score.txt`:
    std::fs::write(
        seed.join("bench/check.sh"),
        "#!/bin/sh\nset -e\nval=$(tr -d '[:space:]' < src/score.txt)\n[ \"$val\" != \"fail-check\" ]\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("bench/score.sh"),
        "#!/bin/sh\nset -e\nval=$(tr -d '[:space:]' < src/score.txt)\nprintf '{\"score\": %s, \"unit\": \"ms\"}\\n' \"$val\"\n",
    )
    .unwrap();

    run_git(&seed, &["init", "--initial-branch=main"]);
    run_git(&seed, &["config", "user.name", "Author"]);
    run_git(&seed, &["config", "user.email", "author@example.test"]);
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "init climb repo"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "HEAD:refs/heads/main"]);

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: format!("file://{}", remote_bare.display()),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: None,
        })
        .unwrap();

    (remote_bare, base_sha)
}

fn write_projects_toml(state_dir: &Path, autonomy_mode: &str) {
    std::fs::write(
        state_dir.join("projects.toml"),
        format!(
            r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "{autonomy_mode}"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 10
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#
        ),
    )
    .unwrap();
}

fn seed_rung1_readiness(ledger: &RunsLedger, now_ms: i64) {
    for idx in 1..=10_u64 {
        ledger
            .record_merged_delivery_pr(
                "demo",
                &format!("workitem/mikeacjones/demo/issue/{idx}"),
                idx,
                true,
                now_ms - 5_000 + (idx as i64),
            )
            .unwrap();
        ledger
            .upsert_run(
                &RunRecord {
                    run_ulid: format!("01JCLMB00000000000000{:05}", idx),
                    workitem_id: format!("workitem/mikeacjones/demo/issue/{idx}"),
                    project_id: "demo".into(),
                    repo: "mikeacjones/demo".into(),
                    task: "check".into(),
                    tier: "deterministic".into(),
                    runner_pool: "linux-standard".into(),
                    harness: None,
                    model: None,
                    effort: None,
                    epoch_id: 1,
                    base_sha: Some("b0".into()),
                    head_sha: Some("h0".into()),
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
                    started_at_ms: now_ms - 4_000 + (idx as i64),
                    finished_at_ms: Some(now_ms - 3_900 + (idx as i64)),
                },
                None,
            )
            .unwrap();
        ledger
            .record_ci_health(&CiHealthRow {
                sighting_id: 0,
                project_id: "demo".into(),
                repo: "mikeacjones/demo".into(),
                step_name: "unit".into(),
                event_kind: "pass".into(),
                duration_ms: 100,
                failure_sig_hash: None,
                fault_code: None,
                run_ulid: format!("01JCLMB00000000000000{:05}", idx),
                recorded_at_ms: now_ms - 3_900 + (idx as i64),
            })
            .unwrap();
    }
}

fn default_climb_toml(immutable_globs_line: &str) -> String {
    format!(
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[adversarial]
enabled = true
probe = "never"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "sh bench/check.sh"

[[climbs]]
name = "p95-latency"
metric_cmd = "sh bench/score.sh"
direction = "minimize"
samples = 3
min_delta = 5.0
{immutable_globs_line}
"#
    )
}

#[tokio::test]
async fn climb_ac1_rung1_gate_forbidden_path_open_pr_guard_and_noop() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    write_projects_toml(&state_dir, "human_merge");

    // Seed with missing `.tsf.toml` coverage first to test ForbiddenPath too, plus Rung-1 check.
    let unsafe_toml = default_climb_toml("immutable_globs = [\"bench/score.sh\"]");
    let (remote_bare, base_sha) = init_climb_repo(tmp.path(), &state_dir, &unsafe_toml);

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let gh = Arc::new(MockClimbGitHub::for_remote(remote_bare.clone()));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let keypair = generate_ed25519_signing_key("tsf@example.test").unwrap();
    secret_store
        .set_secret("tsf-signing", keypair.private_key_openssh_pem.as_bytes())
        .unwrap();

    let climb_exec: Arc<dyn ClimbExecutor> = Arc::new(LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh.clone() as Arc<dyn HumanSurface>,
        secret_store,
        signing_key_account: "tsf-signing".into(),
        committer_name: "TSF Bot".into(),
        committer_email: "tsf@example.test".into(),
        git_remote_base_url: Some(format!("file://{}", remote_bare.display())),
    }));

    let now_ms = 1_780_100_000_000_i64;
    let agent_exec = Arc::new(ScriptedAgentExecutor::new(vec![Box::new(|input| {
        ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded: true,
            harness: Some(HarnessKind::Agy),
            model: Some("gemini-4-neon-high".into()),
            observed_model_family: None,
            rebind_cli_slot: None,
            proposal: Some(RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                status: ClimbStatus::Noop,
                hypothesis: "All candidate paths already exhausted".into(),
                reason: Some("Zero safe improvement found".into()),
                code_change: None,
            })),
            failure_bucket: None,
            fault_code: None,
            error_detail: None,
            quota_exhausted_reset_ms: None,
            runner_failure: None,
            disk_floor_refused: None,
            bundle_path: None,
            proposal_path: None,
            transcript_path: None,
            hooks_path: None,
            manifest_path: None,
            staged_artifact_ids: Vec::new(),
            discoveries_recorded: 0,
            num_turns: 2,
            usage: UsageStats::default(),
            duration_ms: 25,
            started_at_ms: 10,
            finished_at_ms: 35,
        }
    })]));

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_impl = OrchestratorActivitiesImpl::default().with_climb_executor(Arc::clone(&climb_exec));
    let runner_impl = RunnerActivitiesImpl::default().with_agent_executor(agent_exec.clone());

    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<ScheduledTriggerWorkflow>()
            .unwrap()
            .register_activities(orch_impl)
            .build(),
    )
    .unwrap();
    let mut runner_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(runner_impl)
            .build(),
    )
    .unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let ratchet_input = |sched_name: &str| ScheduledTriggerInput {
                schedule_name: sched_name.into(),
                project_id: "demo".into(),
                task_kind: ScheduledTaskKind::Ratchet(ScheduledRatchetInput {
                    owner: "mikeacjones".into(),
                    repo: "demo".into(),
                    climb_name: "p95-latency".into(),
                    prompt_file: None,
                    pool: None,
                    manual_trigger: false,
                }),
                timing: WorkflowTimingConfig::fast_test(),
            };

            // 1. Fails Rung-1 readiness (`0 < 10` merged PRs) -> skips safely without running Ratchet.
            let r1_out = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ratchet_input("ratchet-1"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched-ratchet-1").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(r1_out.skipped);
            assert!(!r1_out.succeeded);
            assert!(r1_out.detail.as_deref().unwrap().contains("Rung 1"));
            assert!(agent_exec.observed_inputs.lock().unwrap().is_empty());

            // 2. Seed Rung-1 readiness (`10` merged PRs), still unsafe `immutable_globs` -> PolicyStop:ForbiddenPath!
            {
                let guard = ledger.lock().unwrap();
                seed_rung1_readiness(&guard, now_ms);
            }
            let r2_out = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ratchet_input("ratchet-2"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched-ratchet-2").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(r2_out.skipped);
            assert!(!r2_out.succeeded);
            assert_eq!(r2_out.fault_code, Some(FaultCode::ForbiddenPath));
            assert!(agent_exec.observed_inputs.lock().unwrap().is_empty());

            // 3. Push safe `.tsf.toml` covering both `.tsf.toml` and `bench/score.sh`, then create an
            //    open `tsf/climb-p95-latency-*` PR -> overlap guard skips launch!
            let safe_toml =
                default_climb_toml("immutable_globs = [\".tsf.toml\", \"bench/score.sh\"]");
            let push_wt = TempDir::new().unwrap();
            let wt = push_wt.path().join("wt");
            Command::new("git")
                .args([
                    "clone",
                    remote_bare.to_str().unwrap(),
                    wt.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            run_git(&wt, &["checkout", "--force", &base_sha]);
            run_git(&wt, &["config", "user.name", "Author"]);
            run_git(&wt, &["config", "user.email", "author@example.test"]);
            std::fs::write(wt.join(".tsf.toml"), &safe_toml).unwrap();
            run_git(&wt, &["add", "."]);
            run_git(&wt, &["commit", "-m", "fix immutable_globs"]);
            run_git(&wt, &["push", "origin", "HEAD:refs/heads/main"]);

            gh.prs.lock().unwrap().push(RecordedPr {
                info: PullRequestInfo {
                    number: 77,
                    title: "climb: existing".into(),
                    body: String::new(),
                    html_url: None,
                    head_ref: "tsf/climb-p95-latency-existing".into(),
                    head_sha: "abc".into(),
                    base_ref: "main".into(),
                    base_sha: base_sha.clone(),
                    draft: true,
                },
                open: true,
            });

            let r3_out = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ratchet_input("ratchet-3"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched-ratchet-3").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(r3_out.skipped);
            assert!(r3_out.succeeded);
            assert!(r3_out.detail.as_deref().unwrap().contains("#77"));
            assert!(agent_exec.observed_inputs.lock().unwrap().is_empty());

            // 4. Close the blocking PR -> Ratchet launches and accepts zero-noise `ClimbStatus::Noop`!
            gh.prs.lock().unwrap()[0].open = false;
            let r4_out = client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    ratchet_input("ratchet-4"),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, "sched-ratchet-4").build(),
                )
                .await
                .unwrap()
                .get_result(Default::default())
                .await
                .unwrap();
            assert!(!r4_out.skipped);
            assert!(r4_out.succeeded);
            assert_eq!(r4_out.opened_pr_number, None);
            assert_eq!(agent_exec.observed_inputs.lock().unwrap().len(), 1);
            assert_eq!(
                agent_exec.observed_inputs.lock().unwrap()[0].role,
                AgentTaskRole::Ratchet
            );

            let events = ledger
                .lock()
                .unwrap()
                .list_events_after(0, 50)
                .unwrap();
            assert!(
                events
                    .iter()
                    .any(|e| e.block_schema == CLIMB_RESULT_BLOCK_SCHEMA
                        && e.payload_json.contains("\"noop\"")),
                "expected climb-result@1 noop event: {events:?}"
            );

            orch_sd();
            runner_sd();
            let _ = tokio::join!(h1, h2);
        })
        .await;
}

#[tokio::test]
async fn climb_ac2_ac3_ac4_clean_room_pareto_discard_dead_end_memory_and_uphill_advancement() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    write_projects_toml(&state_dir, "human_merge");

    let safe_toml = default_climb_toml("immutable_globs = [\".tsf.toml\", \"bench/score.sh\"]");
    let (remote_bare, base_sha) = init_climb_repo(tmp.path(), &state_dir, &safe_toml);

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = 1_780_200_000_000_i64;
    {
        let guard = ledger.lock().unwrap();
        seed_rung1_readiness(&guard, now_ms);
    }

    let gh = Arc::new(MockClimbGitHub::for_remote(remote_bare.clone()));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let keypair = generate_ed25519_signing_key("tsf@example.test").unwrap();
    secret_store
        .set_secret("tsf-signing", keypair.private_key_openssh_pem.as_bytes())
        .unwrap();

    let remotes_base_url = format!("file://{}", tmp.path().join("remotes").display());
    let runner: Arc<dyn Runner> =
        Arc::new(LocalSandboxRunner::new(tmp.path().join("sandbox-ws")));
    let mut check_cfg =
        RunnerCheckRunConfig::new(state_dir.clone(), cache_dir.clone(), Arc::clone(&runner));
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.verify_egress_guard = false;
    check_cfg.sync_mirror_before_checkout = true;
    check_cfg.git_remote_base_url = Some(remotes_base_url.clone());

    let mut adv_cfg = RunnerAdversarialStage1Config::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&runner),
    );
    adv_cfg.free_ssd_floor_gib = 0;
    adv_cfg.verify_egress_guard = false;
    adv_cfg.sync_mirror_before_checkout = true;
    adv_cfg.git_remote_base_url = Some(remotes_base_url.clone());

    let climb_exec = Arc::new(LiveClimbExecutor::new(LiveClimbConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: gh.clone() as Arc<dyn HumanSurface>,
        secret_store,
        signing_key_account: "tsf-signing".into(),
        committer_name: "TSF Bot".into(),
        committer_email: "tsf@example.test".into(),
        git_remote_base_url: Some(remotes_base_url.clone()),
    }));

    let state_dir_1 = state_dir.clone();
    let remote_1 = remote_bare.clone();
    let state_dir_2 = state_dir.clone();
    let remote_2 = remote_bare.clone();
    let state_dir_3 = state_dir.clone();
    let remote_3 = remote_bare.clone();
    let agent_exec = Arc::new(ScriptedAgentExecutor::new(vec![
        // Candidate 1 (AC 3): regression / sub-min_delta score `103.0` (`base=100.0`, needs `<= 95.0`).
        Box::new(move |input| {
            let bundle = create_candidate_bundle(
                &remote_1,
                &input.base_sha,
                input.run_id,
                &state_dir_1,
                "src/score.txt",
                "103.0\n",
                "climb candidate: buffered writer (regress)",
            );
            ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                    status: ClimbStatus::Candidate,
                    hypothesis: "Use buffered batch writer on hot path".into(),
                    reason: Some("Expected lower latency".into()),
                    code_change: Some(CodeChangeProposal {
                        pr_title: "perf: buffered writer experiment".into(),
                        summary_md: "Switches writer to buffered mode.".into(),
                        evidence_md: "Compiled cleanly.".into(),
                        merge_danger_md: "Single file change.".into(),
                        change_kind: ChangeKind::NewFeature,
                        review_replies: Vec::new(),
                    }),
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some(bundle.display().to_string()),
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 4,
                usage: UsageStats::default(),
                duration_ms: 40,
                started_at_ms: 100,
                finished_at_ms: 140,
            }
        }),
        // Candidate 2 (AC 4): uphill candidate `88.0 ms` (`improvement = 12.0 >= 5.0`), checks pass!
        Box::new(move |input| {
            let bundle = create_candidate_bundle(
                &remote_2,
                &input.base_sha,
                input.run_id,
                &state_dir_2,
                "src/score.txt",
                "88.0\n",
                "climb candidate: lock-free ring buffer",
            );
            ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                    status: ClimbStatus::Candidate,
                    hypothesis: "Replace mutex queue with lock-free ring buffer".into(),
                    reason: Some("Eliminates lock contention".into()),
                    code_change: Some(CodeChangeProposal {
                        pr_title: "perf: lock-free ring buffer".into(),
                        summary_md: "Replaces mutex queue with lock-free ring buffer.".into(),
                        evidence_md: "Clean bench improvement.".into(),
                        merge_danger_md: "Low risk.".into(),
                        change_kind: ChangeKind::Refactor,
                        review_replies: Vec::new(),
                    }),
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some(bundle.display().to_string()),
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 4,
                usage: UsageStats::default(),
                duration_ms: 40,
                started_at_ms: 200,
                finished_at_ms: 240,
            }
        }),
        // Cold AutomatedReview verdict for Candidate 2 (`blocking = []`, cross-family Claude Opus).
        Box::new(|input| {
            assert_eq!(input.role, AgentTaskRole::AutomatedReview);
            ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::ReviewVerdict(ReviewVerdictProposal {
                    blocking: Vec::new(),
                    judgement_calls: Vec::new(),
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 20,
                started_at_ms: 300,
                finished_at_ms: 320,
            }
        }),
        // Candidate 3 (AC 3 check-failure path): fails `[[checks]]` -> auto-close PR, delete branch, dead_end!
        Box::new(move |input| {
            let bundle = create_candidate_bundle(
                &remote_3,
                &input.base_sha,
                input.run_id,
                &state_dir_3,
                "src/score.txt",
                "fail-check\n",
                "climb candidate: breaks unit check",
            );
            ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                    status: ClimbStatus::Candidate,
                    hypothesis: "Unsafe inline assembly skip check".into(),
                    reason: Some("Experimental".into()),
                    code_change: Some(CodeChangeProposal {
                        pr_title: "perf: unsafe inline path".into(),
                        summary_md: "Test candidate that fails [[checks]].".into(),
                        evidence_md: "Pending.".into(),
                        merge_danger_md: "High risk.".into(),
                        change_kind: ChangeKind::Refactor,
                        review_replies: Vec::new(),
                    }),
                })),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: Some(bundle.display().to_string()),
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 3,
                usage: UsageStats::default(),
                duration_ms: 30,
                started_at_ms: 400,
                finished_at_ms: 430,
            }
        }),
    ]));

    let projects_cfg = ProjectsConfig::from_toml_str(
        &std::fs::read_to_string(state_dir.join("projects.toml")).unwrap(),
    )
    .unwrap();
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let webhook_processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(projects_cfg)),
        Arc::new(
            TemporalTriggerClient::new(client.clone())
                .with_timing(WorkflowTimingConfig::fast_test())
                .with_coordinator(COORDINATOR_WORKFLOW_ID),
        ),
    )
    .with_state_dir(state_dir.clone());

    let check_pub_surface: Arc<dyn CheckPublishSurface> = gh.clone();
    let orch_impl = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_climb_executor(Arc::clone(&climb_exec) as Arc<dyn ClimbExecutor>)
        .with_check_publisher(Arc::new(
            LiveCheckEffectsPublisher::new(Arc::clone(&ledger), Some(check_pub_surface), None)
                .with_state_dir(state_dir.clone()),
        ))
        .with_adversarial_publisher(Arc::new(LiveAdversarialEffectsPublisher::new(
            AdversarialPublisherConfig {
                ledger: Arc::clone(&ledger),
                github: Some(gh.clone()),
                ops_sink: None,
            },
        )))
        .with_review_context_fetcher(Arc::new(
            LiveReviewContextFetcher::new(state_dir.clone(), gh.clone() as Arc<dyn HumanSurface>)
                .with_git_remote_base_url(remotes_base_url),
        ))
        .with_review_publisher(Arc::new(LiveReviewEffectsPublisher::new(
            ReviewPublisherConfig {
                state_dir: state_dir.clone(),
                ledger: Arc::clone(&ledger),
                github: gh.clone() as Arc<dyn HumanSurface>,
                ops_sink: None,
            },
        )));

    let runner_impl = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(RunnerCheckRunExecutor::new(check_cfg)))
        .with_adversarial_executor(Arc::new(RunnerAdversarialStage1Executor::new(adv_cfg)))
        .with_agent_executor(agent_exec.clone());

    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_workflow::<WorkItemWorkflow>()
            .unwrap()
            .register_activities(orch_impl)
            .build(),
    )
    .unwrap();
    let mut runner_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(runner_impl)
            .build(),
    )
    .unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let runner_sd = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { runner_worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // ── Part A (AC 2 & AC 3): `tsf:climb:p95-latency` label triggers Run 1 (103.0 ms vs 100.0 ms) ──
            let label_payload = json!({
                "action": "labeled",
                "sender": { "login": "mikeacjones" },
                "label": { "name": "tsf:climb:p95-latency" },
                "repository": {
                    "name": "demo",
                    "owner": { "login": "mikeacjones" }
                },
                "issue": {
                    "number": 510,
                    "title": "Climb p95 latency",
                    "body": "Optimize hot path latency.",
                    "labels": [{ "name": "tsf:climb:p95-latency" }]
                }
            });
            webhook_processor
                .process_delivery(IncomingWebhookDelivery {
                    owner_app: "mikeacjones".into(),
                    delivery_guid: "deliv-climb-1".into(),
                    event_type: "issues".into(),
                    payload: label_payload,
                    received_at_ms: now_ms,
                })
                .await
                .unwrap();

            let wf1_id = "workitem/mikeacjones/demo/issue/510";
            let handle1 = client.get_workflow_handle::<WorkItemWorkflow>(wf1_id);
            for _ in 0..120 {
                let snap = handle1
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "climb_discarded" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap1 = handle1
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            let debug_runs = ledger
                .lock()
                .unwrap()
                .list_runs(&tsf_adapters::ledger::RunListFilter::default())
                .unwrap();
            assert_eq!(
                snap1.phase_label, "climb_discarded",
                "expected Run 1 discarded: {snap1:?}\nruns={debug_runs:?}\ncheck_runs={:?}",
                gh.check_runs.lock().unwrap()
            );
            assert!(!snap1.halted, "discarded climb must leave issue clean, not halted");
            assert_eq!(snap1.pr_number, None, "PR cleared after automatic close & branch delete");

            // Verify PR #301 closed automatically + branch deleted locally & via GitHub + dead_end discovery recorded!
            assert_eq!(gh.closed_prs.lock().unwrap().len(), 1);
            assert_eq!(gh.closed_prs.lock().unwrap()[0].0, 301);
            let deleted_branch = gh.deleted_branches.lock().unwrap()[0].clone();
            assert!(deleted_branch.starts_with("tsf/climb-p95-latency-"));
            let remote_refs = git_out(&remote_bare, &["show-ref"]);
            assert!(
                !remote_refs.contains(&deleted_branch),
                "unlanded branch must be deleted from remote: {remote_refs}"
            );

            // Verify `climb_score_cache` persisted score(base_sha) = 100.0 ms!
            let config_sha = sha256_hex(safe_toml.as_bytes());
            let cached_base = ledger
                .lock()
                .unwrap()
                .get_climb_score_cache("mikeacjones/demo", &base_sha, "p95-latency", &config_sha)
                .unwrap()
                .expect("base_sha score must be cached in climb_score_cache");
            assert_eq!(cached_base.median_score, 100.0);
            assert_eq!(cached_base.unit, "ms");

            // Verify `dead_end` discovery@1 + `climb-result@1` event persisted in RunsLedger!
            {
                let guard = ledger.lock().unwrap();
                let discs = guard
                    .list_active_discoveries("demo", now_ms + 1_000, 20)
                    .unwrap();
                assert_eq!(discs.len(), 1);
                assert_eq!(discs[0].kind, "dead_end");
                assert!(discs[0].summary.contains("Use buffered batch writer on hot path"));
                assert!(discs[0].summary.contains("100.0000 ms"));
                assert!(discs[0].summary.contains("103.0000 ms"));
                let evs = guard.list_events_after(0, 50).unwrap();
                assert!(evs.iter().any(|e| {
                    e.block_schema == CLIMB_RESULT_BLOCK_SCHEMA
                        && e.payload_json.contains("discarded_below_min_delta")
                }));
            }

            // ── Part B (AC 3 + AC 4): Subsequent Run receives prior `dead_end` AND uphill 88.0 ms
            //    reuses `climb_score_cache` + advances through Adversarial verification -> AutomatedReview -> awaiting_human_review! ──
            let peek_ctx = climb_exec
                .fetch_climb_context(FetchClimbContextInput {
                    run_id: RunId::from_parts(now_ms as u64, 99),
                    project_id: "demo".into(),
                    owner: "mikeacjones".into(),
                    repo: "demo".into(),
                    climb_name: "p95-latency".into(),
                    schedule_name: None,
                    issue_number: Some(511),
                    prompt_file: None,
                    pool: None,
                    is_scheduled_tick: false,
                    manual_trigger: true,
                    now_ms: now_ms + 2_000,
                })
                .await
                .unwrap();
            assert!(peek_ctx.skip_reason.is_none());
            assert_eq!(peek_ctx.cached_base_score, Some(100.0));
            assert!(
                peek_ctx
                    .prompt_packet_md
                    .contains("Use buffered batch writer on hot path"),
                "subsequent Run prompt must inject prior dead_end so hypotheses do not repeat:\n{}",
                peek_ctx.prompt_packet_md
            );

            let label_payload_2 = json!({
                "action": "labeled",
                "sender": { "login": "mikeacjones" },
                "label": { "name": "tsf:climb:p95-latency" },
                "repository": {
                    "name": "demo",
                    "owner": { "login": "mikeacjones" }
                },
                "issue": {
                    "number": 511,
                    "title": "Climb p95 latency round 2",
                    "body": "Second climb hypothesis.",
                    "labels": [{ "name": "tsf:climb:p95-latency" }]
                }
            });
            webhook_processor
                .process_delivery(IncomingWebhookDelivery {
                    owner_app: "mikeacjones".into(),
                    delivery_guid: "deliv-climb-2".into(),
                    event_type: "issues".into(),
                    payload: label_payload_2,
                    received_at_ms: now_ms + 2_000,
                })
                .await
                .unwrap();

            let wf2_id = "workitem/mikeacjones/demo/issue/511";
            let handle2 = client.get_workflow_handle::<WorkItemWorkflow>(wf2_id);
            for _ in 0..160 {
                let snap = handle2
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "awaiting_human_review" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap2 = handle2
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(
                snap2.phase_label, "awaiting_human_review",
                "expected uphill candidate to reach human_merge review handoff: {snap2:?}"
            );
            assert!(snap2.completed_adversarial_runs >= 1, "must run Adversarial verification: {snap2:?}");
            assert!(snap2.completed_review_runs >= 1, "must run cold Automated review: {snap2:?}");
            assert_eq!(snap2.pr_number, Some(302));

            assert!(
                !gh.review_requests.lock().unwrap().is_empty(),
                "expected human reviewer handoff on accepted climb PR #302"
            );
            let evs = ledger.lock().unwrap().list_events_after(0, 100).unwrap();
            assert!(
                evs.iter().any(|e| {
                    e.block_schema == CLIMB_RESULT_BLOCK_SCHEMA
                        && e.payload_json.contains("accepted_candidate")
                        && e.payload_json.contains("88")
                }),
                "expected climb-result@1 accepted_candidate event: {evs:?}"
            );

            // ── Part C (AC 3 check-failure path): Close PR #302 so a 3rd candidate can launch
            //    and fail `[[checks]]` -> must close PR #303, delete branch, and record `dead_end`! ──
            let _ = gh.close_pull_request("mikeacjones", "demo", 302, None).await;
            let label_payload_3 = json!({
                "action": "labeled",
                "sender": { "login": "mikeacjones" },
                "label": { "name": "tsf:climb:p95-latency" },
                "repository": {
                    "name": "demo",
                    "owner": { "login": "mikeacjones" }
                },
                "issue": {
                    "number": 512,
                    "title": "Climb p95 latency round 3",
                    "body": "Check failure path.",
                    "labels": [{ "name": "tsf:climb:p95-latency" }]
                }
            });
            webhook_processor
                .process_delivery(IncomingWebhookDelivery {
                    owner_app: "mikeacjones".into(),
                    delivery_guid: "deliv-climb-3".into(),
                    event_type: "issues".into(),
                    payload: label_payload_3,
                    received_at_ms: now_ms + 3_000,
                })
                .await
                .unwrap();

            let wf3_id = "workitem/mikeacjones/demo/issue/512";
            let handle3 = client.get_workflow_handle::<WorkItemWorkflow>(wf3_id);
            for _ in 0..160 {
                let snap = handle3
                    .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                    .await
                    .unwrap();
                if snap.phase_label == "climb_discarded" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let snap3 = handle3
                .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
                .await
                .unwrap();
            assert_eq!(snap3.phase_label, "climb_discarded", "expected check-failing climb discarded: {snap3:?}");
            assert!(!snap3.halted);
            assert!(gh.closed_prs.lock().unwrap().iter().any(|(pr, _)| *pr == 303));
            let deleted_3 = gh.deleted_branches.lock().unwrap().last().unwrap().clone();
            assert!(!git_out(&remote_bare, &["show-ref"]).contains(&deleted_3));
            {
                let guard = ledger.lock().unwrap();
                let discs = guard.list_active_discoveries("demo", now_ms + 4_000, 20).unwrap();
                assert!(
                    discs.iter().any(|d| d.kind == "dead_end" && d.summary.contains("Unsafe inline assembly skip check")),
                    "expected check-failing dead_end discovery: {discs:?}"
                );
                let evs3 = guard.list_events_after(0, 100).unwrap();
                assert!(evs3.iter().any(|e| {
                    e.block_schema == CLIMB_RESULT_BLOCK_SCHEMA
                        && e.payload_json.contains("discarded_check_failed")
                }));
            }

            let _ = handle1
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await;
            let _ = handle2
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await;
            let _ = handle3
                .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                .await;
            let _ = handle1.get_result(Default::default()).await;
            let _ = handle2.get_result(Default::default()).await;
            let _ = handle3.get_result(Default::default()).await;

            orch_sd();
            runner_sd();
            let _ = tokio::join!(h1, h2);
        })
        .await;
}
