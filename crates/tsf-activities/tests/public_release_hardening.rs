use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_activities::public_release::{
    LivePublicReleaseConfig, LivePublicReleaseExecutor, PublicReleaseExecutor,
    strip_png_ancillary_metadata,
};
use tsf_adapters::github::{GitHubError, GitHubIssueDetail, HumanSurface, OpsIssueSummary};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{ReleaseStagingRecordRow, RunsLedger};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_workflows::activities::{
    FinalizePublicReleaseInput, PreparePublicReleaseTreeInput, PublishPublicReleasePrInput,
    StageAndScanPublicReleaseInput, StageSpokenShelfDraftPrInput,
};

#[derive(Default)]
struct NoopBotSurface;

impl HumanSurface for NoopBotSurface {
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
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn get_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(GitHubIssueDetail {
                number: issue_number,
                title: String::new(),
                body: String::new(),
                state: "open".into(),
                labels: Vec::new(),
                summary_blocked_by: Some(0),
            })
        })
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgSign=false",
            "-c",
            "tag.forceSignAnnotated=false",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Operator")
        .env("GIT_AUTHOR_EMAIL", "mikeacjones@users.noreply.github.com")
        .env("GIT_COMMITTER_NAME", "Operator")
        .env("GIT_COMMITTER_EMAIL", "mikeacjones@users.noreply.github.com")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut chunk = Vec::with_capacity(12 + data.len());
    chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
    chunk.extend_from_slice(chunk_type);
    chunk.extend_from_slice(data);
    chunk.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // synthetic CRC for chunk-framing tests
    chunk
}

fn make_png_with_metadata(secret_text: &str) -> Vec<u8> {
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    png.extend(png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    png.extend(png_chunk(b"tEXt", format!("Comment\0{secret_text}").as_bytes()));
    png.extend(png_chunk(b"eXIf", b"Exif\0\0MacStudioSerial1234"));
    png.extend(png_chunk(b"tIME", &[0x07, 0xEA, 12, 17, 22, 0, 0]));
    png.extend(png_chunk(b"sRGB", &[0]));
    png.extend(png_chunk(b"IDAT", &[0x08, 0xD7, 0x63, 0x60, 0x00, 0x00]));
    png.extend(png_chunk(b"IEND", &[]));
    png
}

fn write_fake_gh(dir: &Path, log_path: &Path) -> std::path::PathBuf {
    let fake_gh = dir.join("fake-gh");
    let script = format!(
        r#"#!/bin/sh
echo "$@" >> "{log}"
if [ "$1" = "api" ] && [ "$4" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$1" = "auth" ] && [ "$2" = "token" ]; then
  echo "gho_operator_test_token"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  echo "[]"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  echo "https://github.com/mikeacjones/SpokenShelf/pull/55"
  exit 0
fi
if [ "$1" = "release" ] && [ "$2" = "view" ]; then
  exit 1
fi
if [ "$1" = "release" ] && [ "$2" = "create" ]; then
  echo "https://github.com/mikeacjones/SpokenShelf/releases/tag/$3"
  exit 0
fi
exit 1
"#,
        log = log_path.display()
    );
    std::fs::write(&fake_gh, script).unwrap();
    std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    fake_gh
}

fn setup_paired_fixture(
    temp: &TempDir,
    extra_sanitization_toml: &str,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
    Arc<Mutex<RunsLedger>>,
    LivePublicReleaseExecutor,
) {
    let state_dir = temp.path().join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let remotes_dir = temp.path().join("remotes");
    let primary_remote = remotes_dir.join("mikeacjones/audiobookshelf-ios.git");
    let public_remote = remotes_dir.join("mikeacjones/SpokenShelf.git");
    std::fs::create_dir_all(&primary_remote).unwrap();
    std::fs::create_dir_all(&public_remote).unwrap();
    git(&primary_remote, &["init", "--bare", "--initial-branch=main"]);
    git(&public_remote, &["init", "--bare", "--initial-branch=main"]);

    // Seed public_release with independent history.
    let public_work = temp.path().join("work-public");
    std::fs::create_dir_all(&public_work).unwrap();
    git(&public_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(public_work.join("LICENSE"), "MIT License\n").unwrap();
    std::fs::write(public_work.join("README.md"), "# SpokenShelf\n").unwrap();
    std::fs::write(public_work.join("changelog.md"), "## 1.0.0\n- Initial\n").unwrap();
    git(&public_work, &["add", "."]);
    git(&public_work, &["commit", "-m", "Initial public release"]);
    git(
        &public_work,
        &["remote", "add", "origin", public_remote.to_str().unwrap()],
    );
    git(&public_work, &["push", "origin", "main"]);

    let projects_toml = format!(
        r#"
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**", "project.yml"]
public_owned_paths = ["LICENSE", "README.md", "changelog.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml", "tsf-factory", "MacStudioSerial"]
public_pages_urls = []
ingest_public_issues = true
{extra_sanitization_toml}
"#
    );
    std::fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    let gh_log = temp.path().join("gh.log");
    let fake_gh = write_fake_gh(temp.path(), &gh_log);

    let ssh_key = generate_ed25519_signing_key("tsf-hardening-test").unwrap();
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(
            "github-ssh-signing-ed25519",
            ssh_key.private_key_openssh_pem.as_bytes(),
        )
        .unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let exec = LivePublicReleaseExecutor::new(LivePublicReleaseConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::new(NoopBotSurface),
        secret_store: secrets,
        signing_key_account: "github-ssh-signing-ed25519".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "mikeacjones@users.noreply.github.com".into(),
        gh_bin: Some(fake_gh),
        git_remote_base_url: Some(remotes_dir.display().to_string()),
        git_host_override: None,
    });

    (
        state_dir,
        remotes_dir,
        primary_remote,
        public_remote,
        gh_log,
        ledger,
        exec,
    )
}

#[test]
fn strip_png_ancillary_metadata_removes_text_exif_time_while_preserving_critical_and_srgb() {
    let raw = make_png_with_metadata("audiobookshelf-ios private build host");
    assert!(raw.windows(b"tEXt".len()).any(|w| w == b"tEXt"));
    assert!(raw.windows(b"eXIf".len()).any(|w| w == b"eXIf"));
    assert!(raw.windows(b"tIME".len()).any(|w| w == b"tIME"));

    let stripped = strip_png_ancillary_metadata(&raw);
    assert!(stripped.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
    assert!(stripped.windows(b"IHDR".len()).any(|w| w == b"IHDR"));
    assert!(stripped.windows(b"sRGB".len()).any(|w| w == b"sRGB"));
    assert!(stripped.windows(b"IDAT".len()).any(|w| w == b"IDAT"));
    assert!(stripped.windows(b"IEND".len()).any(|w| w == b"IEND"));
    assert!(!stripped.windows(b"tEXt".len()).any(|w| w == b"tEXt"));
    assert!(!stripped.windows(b"eXIf".len()).any(|w| w == b"eXIf"));
    assert!(!stripped.windows(b"tIME".len()).any(|w| w == b"tIME"));
    assert!(!String::from_utf8_lossy(&stripped).contains("audiobookshelf-ios"));
    assert!(!String::from_utf8_lossy(&stripped).contains("MacStudioSerial"));
}

#[tokio::test]
async fn layer1_asset_copies_strips_png_metadata_and_pre_tag_staging_opens_draft_pr_without_tag() {
    let temp = TempDir::new().unwrap();
    let asset_toml = r#"
[[projects.public_sanitization.asset_copies]]
src = "fastlane/screenshots/en-US"
dst = "screenshots"
strip_png_metadata = true

[[projects.public_sanitization.asset_copies]]
src = "docs/licenses"
dst = "licenses"
strip_png_metadata = false
"#;
    let (_state_dir, _remotes, primary_remote, public_remote, gh_log, _ledger, exec) =
        setup_paired_fixture(&temp, asset_toml);

    // Seed `primary` with NO git tag (strictly pre-tag `source_sha`!).
    let primary_work = temp.path().join("work-primary");
    std::fs::create_dir_all(primary_work.join("SpokenShelf")).unwrap();
    std::fs::create_dir_all(primary_work.join("fastlane/screenshots/en-US")).unwrap();
    std::fs::create_dir_all(primary_work.join("docs/licenses")).unwrap();
    git(&primary_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(primary_work.join(".tsf.toml"), "version = 1\n").unwrap();
    std::fs::write(primary_work.join("project.yml"), "name: SpokenShelf\n").unwrap();
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct App {}\n").unwrap();
    // PNG embeds forbidden strings inside ancillary `tEXt` + `eXIf` chunks; `strip_png_metadata = true` strips them!
    std::fs::write(
        primary_work.join("fastlane/screenshots/en-US/01-home.png"),
        make_png_with_metadata("audiobookshelf-ios internal screenshot"),
    )
    .unwrap();
    std::fs::write(
        primary_work.join("docs/licenses/THIRD_PARTY.txt"),
        "Swift Collections — Apache 2.0\n",
    )
    .unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "Prepare pre-tag 2.0.0"]);
    let source_sha = git(&primary_work, &["rev-parse", "HEAD"]);
    git(
        &primary_work,
        &["remote", "add", "origin", primary_remote.to_str().unwrap()],
    );
    git(&primary_work, &["push", "origin", "main"]);

    // Execute pre-tag Draft PR staging (NO `v2.0.0` tag exists on primary!).
    let staged = exec
        .stage_pre_tag_public_draft_pr(StageSpokenShelfDraftPrInput {
            run_id: RunId::from_parts(1_770_000_000_000, 1),
            candidate_id: "audiobookshelf-ios-2.0.0-g1".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            version: "2.0.0".into(),
            source_sha,
            operator_login: "mikeacjones".into(),
            now_ms: 1_770_000_000_000,
        })
        .await
        .expect("pre-tag Draft PR staging must succeed with PNG metadata stripped");

    assert_eq!(staged.public_pr_number, 55);
    assert_eq!(staged.branch_name, "release/v2.0.0");

    // Verify copied assets landed in `SpokenShelf` branch and PNG metadata was stripped.
    let files: Vec<String> = git(
        &public_remote,
        &["ls-tree", "-r", "--name-only", "refs/heads/release/v2.0.0"],
    )
    .lines()
    .map(str::to_string)
    .collect();
    assert!(files.contains(&"screenshots/01-home.png".to_string()), "got {files:?}");
    assert!(files.contains(&"licenses/THIRD_PARTY.txt".to_string()), "got {files:?}");
    assert!(!files.iter().any(|f| f.contains(".tsf.toml") || f.starts_with("fastlane/")));

    let png_out = Command::new("git")
        .arg("--git-dir")
        .arg(&public_remote)
        .args(["show", "refs/heads/release/v2.0.0:screenshots/01-home.png"])
        .output()
        .unwrap();
    assert!(png_out.status.success());
    assert!(!String::from_utf8_lossy(&png_out.stdout).contains("audiobookshelf-ios"));
    assert!(!String::from_utf8_lossy(&png_out.stdout).contains("MacStudioSerial"));

    // Verify `gh pr create --draft` was invoked and ZERO git tags were pushed!
    let gh_log_text = std::fs::read_to_string(&gh_log).unwrap();
    assert!(
        gh_log_text.contains("pr create") && gh_log_text.contains("--draft"),
        "expected gh pr create --draft, got:\n{gh_log_text}"
    );
    let tags = git(&public_remote, &["tag", "-l"]);
    assert!(tags.is_empty(), "pre-tag staging must push ZERO tags, got: {tags}");
}

#[tokio::test]
async fn layer1_rejects_symlink_escape_and_asset_copy_symlink_exfiltration_fail_closed() {
    let temp = TempDir::new().unwrap();
    let asset_toml = r#"
[[projects.public_sanitization.asset_copies]]
src = "fastlane/screenshots/en-US"
dst = "screenshots"
strip_png_metadata = false
"#;
    let (_state_dir, _remotes, primary_remote, public_remote, _gh_log, _ledger, exec) =
        setup_paired_fixture(&temp, asset_toml);

    // Case 1: Symlink inside `asset_copies` pointing to private `.tsf.toml`.
    let primary_work = temp.path().join("work-primary");
    std::fs::create_dir_all(primary_work.join("SpokenShelf")).unwrap();
    std::fs::create_dir_all(primary_work.join("fastlane/screenshots/en-US")).unwrap();
    git(&primary_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(primary_work.join(".tsf.toml"), "version = 1\n").unwrap();
    std::fs::write(primary_work.join("project.yml"), "name: SpokenShelf\n").unwrap();
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct App {}\n").unwrap();
    std::os::unix::fs::symlink(
        "../../../.tsf.toml",
        primary_work.join("fastlane/screenshots/en-US/exfil.txt"),
    )
    .unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "Add symlink inside asset_copies"]);
    let sha_asset_symlink = git(&primary_work, &["rev-parse", "HEAD"]);
    git(&primary_work, &["tag", "v2.0.1"]);

    // Case 2: Symlink escaping extraction root completely (`/etc/hosts`).
    std::fs::remove_file(primary_work.join("fastlane/screenshots/en-US/exfil.txt")).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", primary_work.join("SpokenShelf/escape.txt")).unwrap();
    git(&primary_work, &["add", "-A"]);
    git(&primary_work, &["commit", "-m", "Add root-escaping symlink"]);
    git(&primary_work, &["tag", "v2.0.2"]);

    git(
        &primary_work,
        &["remote", "add", "origin", primary_remote.to_str().unwrap()],
    );
    git(
        &primary_work,
        &["push", "origin", "main", "refs/tags/v2.0.1", "refs/tags/v2.0.2"],
    );

    // Case 1 must fail closed with ForbiddenPath.
    let err1 = exec
        .stage_pre_tag_public_draft_pr(StageSpokenShelfDraftPrInput {
            run_id: RunId::from_parts(1_770_000_001_000, 1),
            candidate_id: "audiobookshelf-ios-2.0.1-g1".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            version: "2.0.1".into(),
            source_sha: sha_asset_symlink,
            operator_login: "mikeacjones".into(),
            now_ms: 1_770_000_001_000,
        })
        .await
        .expect_err("symlink inside asset_copies must be rejected");
    let msg1 = format!("{err1:?}");
    assert!(
        msg1.contains(FaultCode::ForbiddenPath.as_str()) && msg1.contains("symlink"),
        "expected ForbiddenPath for asset_copies symlink, got: {msg1}"
    );

    // Case 2 must fail closed with ForbiddenPath during `prepare_public_release_tree`.
    let err2 = exec
        .prepare_public_release_tree(PreparePublicReleaseTreeInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.0.2".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            tag: "v2.0.2".into(),
        })
        .await
        .expect_err("root-escaping symlink must be rejected");
    let msg2 = format!("{err2:?}");
    assert!(
        msg2.contains(FaultCode::ForbiddenPath.as_str()),
        "expected ForbiddenPath for escaping symlink, got: {msg2}"
    );

    // Confirm ZERO release branches were pushed to `public_remote`.
    let branches = git(&public_remote, &["for-each-ref", "--format=%(refname)", "refs/heads/"]);
    assert_eq!(branches.trim(), "refs/heads/main");
}

#[tokio::test]
async fn layer2_forbidden_pattern_scan_runs_after_asset_copies_and_blocks_leaking_asset() {
    let temp = TempDir::new().unwrap();
    let asset_toml = r#"
[[projects.public_sanitization.asset_copies]]
src = "docs/licenses"
dst = "licenses"
strip_png_metadata = false
"#;
    let (_state_dir, _remotes, primary_remote, public_remote, _gh_log, _ledger, exec) =
        setup_paired_fixture(&temp, asset_toml);

    let primary_work = temp.path().join("work-primary");
    std::fs::create_dir_all(primary_work.join("SpokenShelf")).unwrap();
    std::fs::create_dir_all(primary_work.join("docs/licenses")).unwrap();
    git(&primary_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(primary_work.join("project.yml"), "name: SpokenShelf\n").unwrap();
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct App {}\n").unwrap();
    // Leak forbidden private repo slug inside an asset copied by Layer-1 `asset_copies`!
    std::fs::write(
        primary_work.join("docs/licenses/LEAK.txt"),
        "Generated from private audiobookshelf-ios repo\n",
    )
    .unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "v2.0.3"]);
    let sha = git(&primary_work, &["rev-parse", "HEAD"]);
    git(&primary_work, &["tag", "v2.0.3"]);
    git(
        &primary_work,
        &["remote", "add", "origin", primary_remote.to_str().unwrap()],
    );
    git(&primary_work, &["push", "origin", "main", "refs/tags/v2.0.3"]);

    // 1. Tag-driven Step 1A -> 1C catches the copied-asset leak during Layer-2 scan.
    let prep = exec
        .prepare_public_release_tree(PreparePublicReleaseTreeInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.0.3".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            tag: "v2.0.3".into(),
        })
        .await
        .expect("prepare_public_release_tree succeeds");

    let scan = exec
        .stage_and_scan_public_release(StageAndScanPublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.0.3".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: prep.public_owner,
            public_repo: prep.public_repo,
            public_base_sha: prep.public_base_sha,
            tag: "v2.0.3".into(),
            pre_agent_sha: prep.pre_agent_sha,
            agent_run_id: None,
            agent_bundle_path: None,
            proposal: None,
        })
        .await
        .expect("stage_and_scan returns refusal result");
    assert!(!scan.passed);
    assert_eq!(scan.fault_code, Some(FaultCode::LeakScanRefused));
    assert!(
        scan.fault_detail
            .as_deref()
            .unwrap_or("")
            .contains("licenses/LEAK.txt"),
        "expected finding pointing to copied asset licenses/LEAK.txt, got: {:?}",
        scan.fault_detail
    );

    // 2. Pre-tag Draft PR staging also fails closed with LeakScanRefused before any push.
    let pre_tag_err = exec
        .stage_pre_tag_public_draft_pr(StageSpokenShelfDraftPrInput {
            run_id: RunId::from_parts(1_770_000_002_000, 2),
            candidate_id: "audiobookshelf-ios-2.0.3-g1".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            version: "2.0.3".into(),
            source_sha: sha,
            operator_login: "mikeacjones".into(),
            now_ms: 1_770_000_002_000,
        })
        .await
        .expect_err("pre-tag staging must refuse leaking copied asset");
    assert!(
        format!("{pre_tag_err:?}").contains(FaultCode::LeakScanRefused.as_str()),
        "unexpected error: {pre_tag_err:?}"
    );
    let branches = git(&public_remote, &["for-each-ref", "--format=%(refname)", "refs/heads/"]);
    assert_eq!(branches.trim(), "refs/heads/main");
}

#[tokio::test]
async fn cas_force_with_lease_refuses_to_clobber_human_edits_on_release_branch() {
    let temp = TempDir::new().unwrap();
    let (_state_dir, _remotes, primary_remote, public_remote, _gh_log, _ledger, exec) =
        setup_paired_fixture(&temp, "");

    let primary_work = temp.path().join("work-primary");
    std::fs::create_dir_all(primary_work.join("SpokenShelf")).unwrap();
    git(&primary_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(primary_work.join("project.yml"), "name: SpokenShelf\n").unwrap();
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct AppV1 {}\n").unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "v2.1.0 gen 1"]);
    let sha1 = git(&primary_work, &["rev-parse", "HEAD"]);
    git(
        &primary_work,
        &["remote", "add", "origin", primary_remote.to_str().unwrap()],
    );
    git(&primary_work, &["push", "origin", "main"]);

    // 1. Initial CAS push succeeds (`--force-with-lease=refs/heads/release/v2.1.0:`).
    let first = exec
        .stage_pre_tag_public_draft_pr(StageSpokenShelfDraftPrInput {
            run_id: RunId::from_parts(1_770_000_010_000, 1),
            candidate_id: "audiobookshelf-ios-2.1.0-g1".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            version: "2.1.0".into(),
            source_sha: sha1,
            operator_login: "mikeacjones".into(),
            now_ms: 1_770_000_010_000,
        })
        .await
        .expect("initial CAS push must succeed");

    // 2. Simulate human pushing a manual edit onto `public_remote` `refs/heads/release/v2.1.0`!
    let human_clone = temp.path().join("human-public-edit");
    git(
        temp.path(),
        &[
            "clone",
            "--quiet",
            "-b",
            "release/v2.1.0",
            public_remote.to_str().unwrap(),
            human_clone.to_str().unwrap(),
        ],
    );
    std::fs::write(
        human_clone.join("README.md"),
        "# SpokenShelf (human release note tweak)\n",
    )
    .unwrap();
    git(&human_clone, &["add", "README.md"]);
    git(&human_clone, &["commit", "-m", "Human tweak on release/v2.1.0"]);
    let human_sha = git(&human_clone, &["rev-parse", "HEAD"]);
    assert_ne!(human_sha, first.public_head_sha);
    git(&human_clone, &["push", "origin", "release/v2.1.0"]);

    // 3. Advance `primary` `main` and attempt to restage `release/v2.1.0` -> MUST FAIL CLOSED!
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct AppV2 {}\n").unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "v2.1.0 gen 2"]);
    let sha2 = git(&primary_work, &["rev-parse", "HEAD"]);
    git(&primary_work, &["push", "origin", "main"]);

    let cas_err = exec
        .stage_pre_tag_public_draft_pr(StageSpokenShelfDraftPrInput {
            run_id: RunId::from_parts(1_770_000_020_000, 2),
            candidate_id: "audiobookshelf-ios-2.1.0-g2".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            version: "2.1.0".into(),
            source_sha: sha2,
            operator_login: "mikeacjones".into(),
            now_ms: 1_770_000_020_000,
        })
        .await
        .expect_err("CAS --force-with-lease must refuse to clobber diverged human edits");
    let err_msg = format!("{cas_err:?}");
    assert!(
        err_msg.contains("CAS push rejected") && err_msg.contains("--force-with-lease"),
        "expected CAS push rejection message, got: {err_msg}"
    );

    // Confirm human's commit on `refs/heads/release/v2.1.0` is completely untouched!
    assert_eq!(
        git(&public_remote, &["rev-parse", "refs/heads/release/v2.1.0"]),
        human_sha,
        "human commit on release/v2.1.0 must NOT be overwritten"
    );
}

#[tokio::test]
async fn finalize_public_release_fails_closed_on_missing_or_mismatched_merge_and_passes_verify_tag() {
    let temp = TempDir::new().unwrap();
    let (_state_dir, _remotes, primary_remote, public_remote, gh_log, ledger, exec) =
        setup_paired_fixture(&temp, "");

    let primary_work = temp.path().join("work-primary");
    std::fs::create_dir_all(primary_work.join("SpokenShelf")).unwrap();
    git(&primary_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(primary_work.join("project.yml"), "name: SpokenShelf\n").unwrap();
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct AppV220 {}\n").unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "v2.2.0"]);
    git(&primary_work, &["tag", "v2.2.0"]);
    git(
        &primary_work,
        &["remote", "add", "origin", primary_remote.to_str().unwrap()],
    );
    git(&primary_work, &["push", "origin", "main", "refs/tags/v2.2.0"]);

    // Run Step 1A -> 1C -> 1E to stage `release/v2.2.0` and record its exact `public_tree_sha`.
    let prep = exec
        .prepare_public_release_tree(PreparePublicReleaseTreeInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            tag: "v2.2.0".into(),
        })
        .await
        .unwrap();
    let scan = exec
        .stage_and_scan_public_release(StageAndScanPublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: prep.public_owner.clone(),
            public_repo: prep.public_repo.clone(),
            public_base_sha: prep.public_base_sha.clone(),
            tag: "v2.2.0".into(),
            pre_agent_sha: prep.pre_agent_sha.clone(),
            agent_run_id: None,
            agent_bundle_path: None,
            proposal: None,
        })
        .await
        .unwrap();
    assert!(scan.passed);
    let pub_out = exec
        .publish_public_release_pr(PublishPublicReleasePrInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            primary_tag_sha: prep.primary_tag_sha.clone(),
            public_owner: prep.public_owner.clone(),
            public_repo: prep.public_repo.clone(),
            public_base_branch: prep.public_base_branch.clone(),
            public_base_sha: prep.public_base_sha.clone(),
            tag: "v2.2.0".into(),
            final_tree_sha: scan.final_tree_sha.clone(),
            pr_title: scan.pr_title.clone(),
            pr_body: scan.pr_body.clone(),
            run_id: None,
        })
        .await
        .unwrap();

    // Also record expected `public_tree_sha` in `release_staging_records`.
    {
        let guard = ledger.lock().unwrap();
        guard
            .insert_release_staging_record(&ReleaseStagingRecordRow {
                candidate_id: "audiobookshelf-ios-2.2.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "2.2.0".into(),
                generation: 1,
                source_sha: prep.primary_tag_sha.clone(),
                private_pr_number: None,
                private_pr_head_sha: None,
                public_pr_number: Some(pub_out.pr_number as i64),
                public_head_sha: Some(pub_out.signed_head_sha.clone()),
                public_tree_sha: Some(scan.final_tree_sha.clone()),
                build_number: None,
                asc_build_id: None,
                state: "staged".into(),
                updated_at_ms: 1_770_000_000_000,
            })
            .unwrap();
    }

    let original_main_sha = git(&public_remote, &["rev-parse", "refs/heads/main"]);

    // 1. Missing `merge_commit_sha: None` MUST fail closed (never fall back to public `main`).
    let err_none = exec
        .finalize_public_release(FinalizePublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: "mikeacjones".into(),
            public_repo: "SpokenShelf".into(),
            public_base_branch: "main".into(),
            tag: "v2.2.0".into(),
            pr_number: pub_out.pr_number,
            merge_commit_sha: None,
            expected_tree_sha: Some(scan.final_tree_sha.clone()),
            release_notes_md: "Release 2.2.0".into(),
        })
        .await
        .expect_err("finalize must reject missing merge_commit_sha");
    assert!(format!("{err_none:?}").contains("missing explicit merge_commit_sha"));
    assert!(git(&public_remote, &["tag", "-l"]).is_empty());

    // 2. Unresolvable `merge_commit_sha` MUST fail closed (never fall back to public `main`).
    let err_unknown = exec
        .finalize_public_release(FinalizePublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: "mikeacjones".into(),
            public_repo: "SpokenShelf".into(),
            public_base_branch: "main".into(),
            tag: "v2.2.0".into(),
            pr_number: pub_out.pr_number,
            merge_commit_sha: Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into()),
            expected_tree_sha: Some(scan.final_tree_sha.clone()),
            release_notes_md: "Release 2.2.0".into(),
        })
        .await
        .expect_err("finalize must reject unresolvable merge_commit_sha");
    assert!(format!("{err_unknown:?}").contains("could not be resolved"));
    assert!(git(&public_remote, &["tag", "-l"]).is_empty());

    // 3. `merge_commit_sha` whose tree does NOT match `public_tree_sha` MUST fail closed!
    let err_tree = exec
        .finalize_public_release(FinalizePublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: "mikeacjones".into(),
            public_repo: "SpokenShelf".into(),
            public_base_branch: "main".into(),
            tag: "v2.2.0".into(),
            pr_number: pub_out.pr_number,
            merge_commit_sha: Some(original_main_sha),
            expected_tree_sha: Some(scan.final_tree_sha.clone()),
            release_notes_md: "Release 2.2.0".into(),
        })
        .await
        .expect_err("finalize must reject merge_commit_sha with mismatched public_tree_sha");
    assert!(format!("{err_tree:?}").contains("does not match expected staged public_tree_sha"));
    assert!(git(&public_remote, &["tag", "-l"]).is_empty());

    // 3b. Missing/empty `expected_tree_sha` MUST fail closed (NEVER skip tree verification!).
    let err_missing_tree = exec
        .finalize_public_release(FinalizePublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: "mikeacjones".into(),
            public_repo: "SpokenShelf".into(),
            public_base_branch: "main".into(),
            tag: "v2.2.0".into(),
            pr_number: pub_out.pr_number,
            merge_commit_sha: Some(pub_out.signed_head_sha.clone()),
            expected_tree_sha: None,
            release_notes_md: "Release 2.2.0".into(),
        })
        .await
        .expect_err("finalize must reject missing expected_tree_sha");
    assert!(format!("{err_missing_tree:?}").contains("missing explicit expected_tree_sha"));
    assert!(git(&public_remote, &["tag", "-l"]).is_empty());

    // 4. Merge the exact staged commit into `main` -> finalize succeeds AND passes `--verify-tag`!
    git(
        &public_remote,
        &["update-ref", "refs/heads/main", &pub_out.signed_head_sha],
    );
    let fin = exec
        .finalize_public_release(FinalizePublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.2.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: "mikeacjones".into(),
            public_repo: "SpokenShelf".into(),
            public_base_branch: "main".into(),
            tag: "v2.2.0".into(),
            pr_number: pub_out.pr_number,
            merge_commit_sha: Some(pub_out.signed_head_sha.clone()),
            expected_tree_sha: Some(scan.final_tree_sha.clone()),
            release_notes_md: "Release 2.2.0".into(),
        })
        .await
        .expect("finalize must succeed when merge_commit_sha and public_tree_sha match");

    assert_eq!(fin.tagged_sha, pub_out.signed_head_sha);
    assert_eq!(
        git(&public_remote, &["rev-parse", "refs/tags/v2.2.0"]),
        pub_out.signed_head_sha
    );

    let gh_log_text = std::fs::read_to_string(&gh_log).unwrap();
    assert!(
        gh_log_text.contains("release create v2.2.0") && gh_log_text.contains("--verify-tag"),
        "expected gh release create --verify-tag, got:\n{gh_log_text}"
    );
}

#[tokio::test]
async fn stage_and_scan_public_release_fails_closed_when_primary_tag_mismatches_staged_candidate_source_sha() {
    let temp = TempDir::new().unwrap();
    let (_state_dir, _remotes, primary_remote, _public_remote, _gh_log, ledger, exec) =
        setup_paired_fixture(&temp, "");

    let primary_work = temp.path().join("work-primary");
    std::fs::create_dir_all(primary_work.join("SpokenShelf")).unwrap();
    git(&primary_work, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(primary_work.join("project.yml"), "name: SpokenShelf\n").unwrap();
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct AppV1 {}\n").unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "QA candidate commit"]);
    let staged_sha = git(&primary_work, &["rev-parse", "HEAD"]);

    // Advance primary with a DIFFERENT commit and tag THAT commit as `v2.3.0`.
    std::fs::write(primary_work.join("SpokenShelf/App.swift"), "struct AppV2 {}\n").unwrap();
    git(&primary_work, &["add", "."]);
    git(&primary_work, &["commit", "-m", "untested follow-up commit"]);
    let tagged_sha = git(&primary_work, &["rev-parse", "HEAD"]);
    assert_ne!(staged_sha, tagged_sha);
    git(&primary_work, &["tag", "-a", "v2.3.0", "-m", "Release 2.3.0"]);
    git(
        &primary_work,
        &["remote", "add", "origin", primary_remote.to_str().unwrap()],
    );
    git(&primary_work, &["push", "origin", "main", "refs/tags/v2.3.0"]);

    let prep = exec
        .prepare_public_release_tree(PreparePublicReleaseTreeInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.3.0".into(),
            project_id: "audiobookshelf-ios".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "audiobookshelf-ios".into(),
            tag: "v2.3.0".into(),
        })
        .await
        .unwrap();
    assert_eq!(prep.primary_tag_sha, tagged_sha);

    // Record a staged TestFlight candidate pointing at `staged_sha` (!= `tagged_sha`).
    {
        let guard = ledger.lock().unwrap();
        guard
            .insert_release_staging_record(&ReleaseStagingRecordRow {
                candidate_id: "audiobookshelf-ios-2.3.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "2.3.0".into(),
                generation: 1,
                source_sha: staged_sha.clone(),
                private_pr_number: Some(12),
                private_pr_head_sha: Some(staged_sha.clone()),
                public_pr_number: Some(55),
                public_head_sha: None,
                public_tree_sha: None,
                build_number: Some(42),
                asc_build_id: Some("asc-build-42".into()),
                state: "staged".into(),
                updated_at_ms: 1_770_000_000_000,
            })
            .unwrap();
    }

    let mismatch_err = exec
        .stage_and_scan_public_release(StageAndScanPublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.3.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: prep.public_owner.clone(),
            public_repo: prep.public_repo.clone(),
            public_base_sha: prep.public_base_sha.clone(),
            tag: "v2.3.0".into(),
            pre_agent_sha: prep.pre_agent_sha.clone(),
            agent_run_id: None,
            agent_bundle_path: None,
            proposal: None,
        })
        .await
        .expect_err("stage_and_scan_public_release must fail closed on primary tag vs staged source_sha mismatch");
    let msg = format!("{mismatch_err:?}");
    assert!(
        msg.contains(&tagged_sha) && msg.contains(&staged_sha) && msg.contains("audiobookshelf-ios-2.3.0-g1"),
        "expected diagnostic mismatch error with both SHAs and candidate id, got: {msg}"
    );

    // Once a newer generation matches `tagged_sha` (or is cancelled), staging succeeds!
    {
        let guard = ledger.lock().unwrap();
        guard
            .insert_release_staging_record(&ReleaseStagingRecordRow {
                candidate_id: "audiobookshelf-ios-2.3.0-g2".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "2.3.0".into(),
                generation: 2,
                source_sha: tagged_sha.clone(),
                private_pr_number: Some(13),
                private_pr_head_sha: Some(tagged_sha.clone()),
                public_pr_number: Some(56),
                public_head_sha: None,
                public_tree_sha: None,
                build_number: Some(43),
                asc_build_id: Some("asc-build-43".into()),
                state: "staged".into(),
                updated_at_ms: 1_770_000_001_000,
            })
            .unwrap();
    }

    let ok_scan = exec
        .stage_and_scan_public_release(StageAndScanPublicReleaseInput {
            workitem_id: "workitem/mikeacjones/audiobookshelf-ios/release/v2.3.0".into(),
            project_id: "audiobookshelf-ios".into(),
            public_owner: prep.public_owner.clone(),
            public_repo: prep.public_repo.clone(),
            public_base_sha: prep.public_base_sha.clone(),
            tag: "v2.3.0".into(),
            pre_agent_sha: prep.pre_agent_sha.clone(),
            agent_run_id: None,
            agent_bundle_path: None,
            proposal: None,
        })
        .await
        .expect("stage_and_scan_public_release must succeed when peeled tag matches staged source_sha");
    assert!(ok_scan.passed);
}
