use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::{
    BareMirrorStore, CheckoutStreamRequest, GitAuth, MirrorSyncRequest, parse_gitmodules,
    resolve_submodule_url,
};

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "TSF Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "TSF Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("spawn git");
    assert!(
        output.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_bare_repo(path: &Path) {
    fs::create_dir_all(path).expect("mkdir bare");
    git(path, &["init", "--bare", "--initial-branch=main"]);
}

fn clone_work(remote: &Path, dest: &Path) {
    let parent = dest.parent().expect("dest parent");
    git(
        parent,
        &[
            "-c",
            "protocol.file.allow=always",
            "clone",
            remote.to_str().unwrap(),
            dest.to_str().unwrap(),
        ],
    );
    git(dest, &["config", "user.name", "TSF Test"]);
    git(dest, &["config", "user.email", "test@example.com"]);
}

fn extract_tar_bytes(tar_bytes: &[u8], dest: &Path) {
    fs::create_dir_all(dest).expect("mkdir extract dest");
    let mut child = Command::new("tar")
        .args(["-xf", "-", "-C", dest.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tar -xf");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(tar_bytes)
        .expect("write tar bytes");
    let out = child.wait_with_output().expect("wait tar");
    assert!(
        out.status.success(),
        "tar extract failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn parses_gitmodules_and_resolves_relative_urls() {
    let raw = r#"
[submodule "deps/sdk-core"]
    path = deps/sdk-core
    url = ../sdk-core.git
[submodule "vendor/abs"]
    path = vendor/abs
    url = https://github.com/example/abs.git
"#;
    let entries = parse_gitmodules(raw);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].path, "deps/sdk-core");
    assert_eq!(entries[0].url, "../sdk-core.git");
    assert_eq!(entries[1].path, "vendor/abs");
    assert_eq!(entries[1].url, "https://github.com/example/abs.git");

    assert_eq!(
        resolve_submodule_url(
            "https://github.com/mikeacjones/temporal-sdk-zig.git",
            "../sdk-core.git"
        ),
        "https://github.com/mikeacjones/sdk-core.git"
    );
    assert_eq!(
        resolve_submodule_url(
            "git@github.com:mikeacjones/temporal-sdk-zig.git",
            "../sdk-core.git"
        ),
        "git@github.com:mikeacjones/sdk-core.git"
    );
    assert_eq!(
        resolve_submodule_url("/tmp/remotes/app.git", "../sub.git"),
        "/tmp/remotes/sub.git"
    );
    assert_eq!(
        resolve_submodule_url("file:///tmp/remotes/app.git", "../sub.git"),
        "file:///tmp/remotes/sub.git"
    );
    assert_eq!(
        resolve_submodule_url(
            "https://github.com/mikeacjones/app.git",
            "https://github.com/other/lib.git"
        ),
        "https://github.com/other/lib.git"
    );
}

#[test]
fn bare_mirror_syncs_recursive_submodules_and_streams_clean_exact_sha_checkouts_without_worktrees()
{
    let tmp = TempDir::new().expect("tempdir");
    let remotes = tmp.path().join("remotes");
    let work = tmp.path().join("authoring");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&remotes).unwrap();
    fs::create_dir_all(&work).unwrap();

    // Create 3 upstream bare repos: leaf <- mid <- app (nested relative submodules!).
    let leaf_remote = remotes.join("leaf.git");
    let mid_remote = remotes.join("mid.git");
    let app_remote = remotes.join("app.git");
    init_bare_repo(&leaf_remote);
    init_bare_repo(&mid_remote);
    init_bare_repo(&app_remote);

    // Leaf commit l1
    let leaf_work = work.join("leaf");
    clone_work(&leaf_remote, &leaf_work);
    fs::write(leaf_work.join("leaf.txt"), "leaf-v1\n").unwrap();
    git(&leaf_work, &["add", "."]);
    git(&leaf_work, &["commit", "-m", "leaf v1"]);
    let leaf_sha_v1 = git(&leaf_work, &["rev-parse", "HEAD"]);
    git(&leaf_work, &["push", "origin", "HEAD:main"]);

    // Mid commit m1 pointing at ../leaf.git @ leaf_sha_v1
    let mid_work = work.join("mid");
    clone_work(&mid_remote, &mid_work);
    fs::write(mid_work.join("mid.txt"), "mid-v1\n").unwrap();
    git(&mid_work, &["add", "mid.txt"]);
    git(
        &mid_work,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "../leaf.git",
            "vendor/leaf",
        ],
    );
    git(&mid_work, &["commit", "-m", "mid v1 with leaf"]);
    let mid_sha_v1 = git(&mid_work, &["rev-parse", "HEAD"]);
    git(&mid_work, &["push", "origin", "HEAD:main"]);

    // App commit c1 pointing at ../mid.git @ mid_sha_v1, with valid .tsf.toml v1
    let app_work = work.join("app");
    clone_work(&app_remote, &app_work);
    fs::write(
        app_work.join(".tsf.toml"),
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#,
    )
    .unwrap();
    fs::write(app_work.join("README.md"), "app v1\n").unwrap();
    git(&app_work, &["add", ".tsf.toml", "README.md"]);
    git(
        &app_work,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "../mid.git",
            "deps/mid",
        ],
    );
    git(&app_work, &["commit", "-m", "app v1"]);
    let app_sha_v1 = git(&app_work, &["rev-parse", "HEAD"]);
    git(&app_work, &["push", "origin", "HEAD:main"]);

    // Advance leaf -> l2, mid -> m2, app -> c2
    fs::write(leaf_work.join("leaf.txt"), "leaf-v2\n").unwrap();
    git(&leaf_work, &["add", "."]);
    git(&leaf_work, &["commit", "-m", "leaf v2"]);
    let leaf_sha_v2 = git(&leaf_work, &["rev-parse", "HEAD"]);
    git(&leaf_work, &["push", "origin", "HEAD:main"]);

    let mid_leaf = mid_work.join("vendor/leaf");
    git(&mid_leaf, &["fetch", "origin"]);
    git(&mid_leaf, &["checkout", &leaf_sha_v2]);
    fs::write(mid_work.join("mid.txt"), "mid-v2\n").unwrap();
    git(&mid_work, &["add", "mid.txt", "vendor/leaf"]);
    git(&mid_work, &["commit", "-m", "mid v2"]);
    let mid_sha_v2 = git(&mid_work, &["rev-parse", "HEAD"]);
    git(&mid_work, &["push", "origin", "HEAD:main"]);

    let app_mid = app_work.join("deps/mid");
    git(&app_mid, &["fetch", "origin"]);
    git(&app_mid, &["checkout", &mid_sha_v2]);
    fs::write(app_work.join("v2.txt"), "only-in-v2\n").unwrap();
    git(&app_work, &["add", "v2.txt", "deps/mid"]);
    git(&app_work, &["commit", "-m", "app v2"]);
    let app_sha_v2 = git(&app_work, &["rev-parse", "HEAD"]);
    git(&app_work, &["push", "origin", "HEAD:main"]);

    // Sync via BareMirrorStore
    let store = BareMirrorStore::in_state_dir(&state_dir);
    let sync = store
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "app".into(),
            remote_url: app_remote.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .expect("mirror sync must succeed");

    assert!(sync.created);
    assert_eq!(sync.head_sha, app_sha_v2);
    assert_eq!(
        sync.mirror_path,
        state_dir.join("mirrors").join("mikeacjones__app.git")
    );
    assert!(sync.mirror_path.exists());

    // Verify cached submodule bare mirrors exist at mirrors/_submodules/<sha256>.git
    let expected_mid_mirror = state_dir
        .join("mirrors")
        .join("_submodules")
        .join(format!("{}.git", sha256_hex(mid_remote.to_str().unwrap().as_bytes())));
    let expected_leaf_mirror = state_dir
        .join("mirrors")
        .join("_submodules")
        .join(format!("{}.git", sha256_hex(leaf_remote.to_str().unwrap().as_bytes())));
    assert!(expected_mid_mirror.exists(), "mid submodule bare mirror missing");
    assert!(expected_leaf_mirror.exists(), "nested leaf submodule bare mirror missing");

    // Verify direct bare-mirror blob reading (.tsf.toml) works without any worktree.
    let tsf_toml_bytes = store
        .read_blob("mikeacjones", "app", &app_sha_v1, ".tsf.toml")
        .expect("read_blob")
        .expect(".tsf.toml exists");
    let tsf_toml_str = String::from_utf8(tsf_toml_bytes).unwrap();
    assert!(tsf_toml_str.contains("pool = \"linux-standard\""));

    // Stream clean checkout at exact older commit app_sha_v1 (must populate mid@m1 and leaf@l1!).
    let mut tar_v1 = Vec::new();
    let summary_v1 = store
        .stream_checkout_tar(
            &CheckoutStreamRequest {
                owner: "mikeacjones".into(),
                repo: "app".into(),
                commit_sha: app_sha_v1.clone(),
                extra_shas: vec![],
                extra_refs: Vec::new(),
                workspace_dir_name: None,
                remote_url: Some(app_remote.to_str().unwrap().into()),
            },
            &mut tar_v1,
        )
        .expect("stream checkout v1");
    assert_eq!(summary_v1.commit_sha, app_sha_v1);
    assert_eq!(summary_v1.populated_submodules.len(), 2);

    let guest_v1 = tmp.path().join("guest_v1");
    extract_tar_bytes(&tar_v1, &guest_v1);
    let repo_v1 = guest_v1.join("app");
    assert_eq!(git(&repo_v1, &["rev-parse", "HEAD"]), app_sha_v1);
    assert!(!repo_v1.join("v2.txt").exists(), "v2.txt must not exist in v1 checkout");
    assert_eq!(
        fs::read_to_string(repo_v1.join("deps/mid/mid.txt")).unwrap(),
        "mid-v1\n"
    );
    assert_eq!(
        git(&repo_v1.join("deps/mid"), &["rev-parse", "HEAD"]),
        mid_sha_v1
    );
    assert_eq!(
        fs::read_to_string(repo_v1.join("deps/mid/vendor/leaf/leaf.txt")).unwrap(),
        "leaf-v1\n"
    );
    assert_eq!(
        git(&repo_v1.join("deps/mid/vendor/leaf"), &["rev-parse", "HEAD"]),
        leaf_sha_v1
    );
    assert_eq!(
        git(&repo_v1, &["status", "--porcelain"]),
        "",
        "guest checkout must have a clean working tree"
    );
    assert!(
        !repo_v1.join(".git/objects/info/alternates").exists(),
        "guest checkout must not reference host alternates"
    );
    let git_config_v1 = fs::read_to_string(repo_v1.join(".git/config")).unwrap();
    assert!(
        !git_config_v1.contains(state_dir.to_str().unwrap()),
        "guest .git/config must not leak host mirror path: {git_config_v1}"
    );

    // Stream clean checkout at app_sha_v2 (must populate mid@m2 and leaf@l2 and include v2.txt!).
    let mut tar_v2 = Vec::new();
    store
        .stream_checkout_tar(
            &CheckoutStreamRequest {
                owner: "mikeacjones".into(),
                repo: "app".into(),
                commit_sha: app_sha_v2.clone(),
                extra_shas: vec![app_sha_v1.clone()],
                extra_refs: Vec::new(),
                workspace_dir_name: Some("custom-app".into()),
                remote_url: Some(app_remote.to_str().unwrap().into()),
            },
            &mut tar_v2,
        )
        .expect("stream checkout v2");

    let guest_v2 = tmp.path().join("guest_v2");
    extract_tar_bytes(&tar_v2, &guest_v2);
    let repo_v2 = guest_v2.join("custom-app");
    assert_eq!(git(&repo_v2, &["rev-parse", "HEAD"]), app_sha_v2);
    assert!(repo_v2.join("v2.txt").exists());
    assert_eq!(
        fs::read_to_string(repo_v2.join("deps/mid/mid.txt")).unwrap(),
        "mid-v2\n"
    );
    assert_eq!(
        fs::read_to_string(repo_v2.join("deps/mid/vendor/leaf/leaf.txt")).unwrap(),
        "leaf-v2\n"
    );
    assert_eq!(git(&repo_v2, &["status", "--porcelain"]), "");
    // Extra SHA (base_sha) is also reachable inside guest for `git diff --merge-base`.
    assert_eq!(
        git(&repo_v2, &["cat-file", "-t", &app_sha_v1]),
        "commit"
    );

    // Zero host git worktree state on every bare mirror.
    for mirror in [&sync.mirror_path, &expected_mid_mirror, &expected_leaf_mirror] {
        assert!(
            !mirror.join("worktrees").exists(),
            "bare mirror {} must have zero git worktrees",
            mirror.display()
        );
        let wt_list = git(mirror, &["worktree", "list", "--porcelain"]);
        let worktree_count = wt_list
            .lines()
            .filter(|l| l.starts_with("worktree "))
            .count();
        assert_eq!(
            worktree_count, 1,
            "expected only bare repo entry in worktree list: {wt_list}"
        );
    }

    // Verify no macOS ._ AppleDouble junk files exist in extracted checkout.
    fn assert_no_appledouble(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            assert!(
                !name_str.starts_with("._"),
                "found AppleDouble junk file: {}",
                entry.path().display()
            );
            if entry.file_type().unwrap().is_dir() {
                assert_no_appledouble(&entry.path());
            }
        }
    }
    assert_no_appledouble(&guest_v1);
    assert_no_appledouble(&guest_v2);

    // Re-syncing existing mirror is idempotent (`created = false`).
    let resync = store
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "app".into(),
            remote_url: app_remote.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .expect("re-sync succeeds");
    assert!(!resync.created);
    assert_eq!(resync.head_sha, app_sha_v2);
}

#[test]
fn bare_mirror_rejects_path_traversal_in_owner_or_repo() {
    let tmp = TempDir::new().unwrap();
    let store = BareMirrorStore::in_state_dir(tmp.path());
    assert!(store.repo_mirror_path("../evil", "repo").is_err());
    assert!(store.repo_mirror_path("owner", "a/b").is_err());
    assert!(store.repo_mirror_path("", "repo").is_err());
    let valid: PathBuf = store.repo_mirror_path("mikeacjones", "temporal-sdk-zig").unwrap();
    assert_eq!(
        valid,
        tmp.path().join("mirrors").join("mikeacjones__temporal-sdk-zig.git")
    );
}

#[test]
fn sibling_submodules_pinning_same_commit_are_both_populated() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes = tmp.path().join("remotes");
    fs::create_dir_all(&remotes).unwrap();

    // Shared submodule repo with 1 commit
    let shared_remote = remotes.join("shared.git");
    init_bare_repo(&shared_remote);
    let shared_work = tmp.path().join("shared_work");
    fs::create_dir_all(&shared_work).unwrap();
    git(&shared_work, &["init", "-b", "main"]);
    fs::write(shared_work.join("lib.txt"), "shared-lib-v1\n").unwrap();
    git(&shared_work, &["add", "."]);
    git(&shared_work, &["commit", "-m", "shared v1"]);
    let shared_sha = git(&shared_work, &["rev-parse", "HEAD"]);
    git(&shared_work, &["remote", "add", "origin", shared_remote.to_str().unwrap()]);
    git(&shared_work, &["push", "origin", "main"]);

    // Parent repo pinning the EXACT same submodule URL & commit SHA at TWO sibling paths
    let app_remote = remotes.join("dupapp.git");
    init_bare_repo(&app_remote);
    let app_work = tmp.path().join("dupapp_work");
    fs::create_dir_all(&app_work).unwrap();
    git(&app_work, &["init", "-b", "main"]);
    git(
        &app_work,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            shared_remote.to_str().unwrap(),
            "libs/first",
        ],
    );
    git(
        &app_work,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            shared_remote.to_str().unwrap(),
            "libs/second",
        ],
    );
    git(&app_work, &["commit", "-m", "add two sibling submodules at same SHA"]);
    let app_sha = git(&app_work, &["rev-parse", "HEAD"]);
    git(&app_work, &["remote", "add", "origin", app_remote.to_str().unwrap()]);
    git(&app_work, &["push", "origin", "main"]);

    let store = BareMirrorStore::in_state_dir(&state_dir);
    store
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "dupapp".into(),
            remote_url: app_remote.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: None,
        })
        .expect("sync dupapp");

    let mut tar_bytes = Vec::new();
    let summary = store
        .stream_checkout_tar(
            &CheckoutStreamRequest {
                owner: "mikeacjones".into(),
                repo: "dupapp".into(),
                commit_sha: app_sha,
                extra_shas: vec![],
                extra_refs: Vec::new(),
                workspace_dir_name: None,
                remote_url: Some(app_remote.to_str().unwrap().into()),
            },
            &mut tar_bytes,
        )
        .expect("stream checkout tar");
    assert_eq!(summary.populated_submodules.len(), 2);

    let extracted = tmp.path().join("extracted");
    extract_tar_bytes(&tar_bytes, &extracted);
    let repo_dir = extracted.join("dupapp");
    assert_eq!(
        fs::read_to_string(repo_dir.join("libs/first/lib.txt")).unwrap(),
        "shared-lib-v1\n"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("libs/second/lib.txt")).unwrap(),
        "shared-lib-v1\n"
    );
    assert_eq!(git(&repo_dir.join("libs/first"), &["rev-parse", "HEAD"]), shared_sha);
    assert_eq!(git(&repo_dir.join("libs/second"), &["rev-parse", "HEAD"]), shared_sha);
}

#[test]
fn stream_checkout_tar_materializes_extra_refs_for_offline_origin_base_merge() {
    let tmp = TempDir::new().expect("tempdir");
    let remotes = tmp.path().join("remotes");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&remotes).unwrap();

    let remote_repo = remotes.join("demo.git");
    init_bare_repo(&remote_repo);

    let work = tmp.path().join("work");
    clone_work(&remote_repo, &work);
    fs::write(work.join("base.txt"), "base v1\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "base v1"]);
    let base_sha = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["push", "origin", "HEAD:main"]);

    // Create feature branch from base_sha
    git(&work, &["checkout", "-b", "tsf/issue-85-feature"]);
    fs::write(work.join("feature.txt"), "feature work\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "feat: feature work"]);
    let feature_sha = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["push", "origin", "HEAD:tsf/issue-85-feature"]);

    // Advance main ahead of base_sha
    git(&work, &["checkout", "main"]);
    fs::write(work.join("main_ahead.txt"), "main v2\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "main v2"]);
    let main_v2_sha = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["push", "origin", "HEAD:main"]);

    let store = BareMirrorStore::in_state_dir(&state_dir);
    store
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "demo".into(),
            remote_url: remote_repo.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec![
                "+refs/heads/tsf/issue-85-feature:refs/heads/tsf/issue-85-feature".into(),
                "+refs/heads/main:refs/remotes/origin/main".into(),
            ],
            target_rev: Some(feature_sha.clone()),
        })
        .expect("sync mirror");

    let resolved_origin_main = store
        .resolve_commit_sha("mikeacjones", "demo", "refs/remotes/origin/main")
        .expect("refs/remotes/origin/main resolved in bare mirror");
    assert_eq!(resolved_origin_main, main_v2_sha);

    let mut tar_bytes = Vec::new();
    store
        .stream_checkout_tar(
            &CheckoutStreamRequest {
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                commit_sha: feature_sha.clone(),
                extra_shas: vec![base_sha],
                extra_refs: vec![("refs/remotes/origin/main".into(), main_v2_sha.clone())],
                workspace_dir_name: Some("demo".into()),
                remote_url: None,
            },
            &mut tar_bytes,
        )
        .expect("stream checkout with extra_refs");

    let guest = tmp.path().join("guest");
    extract_tar_bytes(&tar_bytes, &guest);
    let repo_dir = guest.join("demo");
    assert_eq!(git(&repo_dir, &["rev-parse", "HEAD"]), feature_sha);
    assert_eq!(
        git(&repo_dir, &["rev-parse", "origin/main"]),
        main_v2_sha,
        "offline guest checkout must have refs/remotes/origin/main staged"
    );
    // Offline `git merge origin/main` must work with zero network access!
    git(&repo_dir, &["merge", "--no-edit", "origin/main"]);
    assert_eq!(
        fs::read_to_string(repo_dir.join("main_ahead.txt")).unwrap(),
        "main v2\n"
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("feature.txt")).unwrap(),
        "feature work\n"
    );

    // Invalid refname must be rejected cleanly
    let mut bad_tar = Vec::new();
    assert!(
        store
            .stream_checkout_tar(
                &CheckoutStreamRequest {
                    owner: "mikeacjones".into(),
                    repo: "demo".into(),
                    commit_sha: feature_sha,
                    extra_shas: vec![],
                    extra_refs: vec![("bad/../ref".into(), main_v2_sha)],
                    workspace_dir_name: Some("demo".into()),
                    remote_url: None,
                },
                &mut bad_tar,
            )
            .is_err()
    );
}

/// R4 P1-5 regression: `read_blob_at_verified_commit_from_git_dir` MUST establish absence via
/// `git ls-tree -z` and fail closed (`Err(...)`) when a commit's tree references a blob whose
/// underlying object is missing/corrupt — while returning `Ok(None)` when `.tsf.toml` is
/// genuinely absent from the commit's tree.
#[test]
fn p4c_r4_p1_5_read_blob_at_verified_commit_rejects_missing_referenced_blob_and_allows_absent_file()
{
    use tsf_adapters::git_mirror::read_blob_at_verified_commit_from_git_dir;

    let tmp = TempDir::new().unwrap();
    let work = tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    git(&work, &["config", "user.email", "tsf@test.local"]);
    git(&work, &["config", "user.name", "TSF Test"]);

    // Commit 1: genuinely lacks `.tsf.toml`.
    fs::write(work.join("README.md"), "# no config\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "init without tsf toml"]);
    let sha_without_toml = git(&work, &["rev-parse", "HEAD"]);

    // Commit 2: includes `.tsf.toml`.
    fs::write(
        work.join(".tsf.toml"),
        "version = 1\n[runner]\npool = \"linux-standard\"\n[[checks]]\nname = \"ok\"\ncmd = \"true\"\n",
    )
    .unwrap();
    git(&work, &["add", ".tsf.toml"]);
    git(&work, &["commit", "-m", "add tsf toml"]);
    let sha_with_toml = git(&work, &["rev-parse", "HEAD"]);
    let blob_oid = git(&work, &["rev-parse", &format!("{sha_with_toml}:.tsf.toml")]);
    assert_eq!(blob_oid.len(), 40);

    let git_dir = work.join(".git");

    // 1. Genuinely absent `.tsf.toml` -> Ok(None).
    let absent = read_blob_at_verified_commit_from_git_dir(&git_dir, &sha_without_toml, ".tsf.toml")
        .expect("verified commit genuinely lacking .tsf.toml must return Ok(None)");
    assert!(absent.is_none());

    // 2. Present readable `.tsf.toml` -> Ok(Some(...)).
    let present = read_blob_at_verified_commit_from_git_dir(&git_dir, &sha_with_toml, ".tsf.toml")
        .expect("readable .tsf.toml must succeed")
        .expect("blob bytes expected");
    assert!(String::from_utf8_lossy(&present).contains("linux-standard"));

    // 3. Delete the loose blob object while leaving commit & tree intact -> MUST FAIL CLOSED (`Err`)!
    let loose_blob_path = git_dir
        .join("objects")
        .join(&blob_oid[..2])
        .join(&blob_oid[2..]);
    assert!(
        loose_blob_path.is_file(),
        "expected loose blob object at {}",
        loose_blob_path.display()
    );
    fs::remove_file(&loose_blob_path).expect("delete loose blob object");

    let corrupt_res =
        read_blob_at_verified_commit_from_git_dir(&git_dir, &sha_with_toml, ".tsf.toml");
    assert!(
        corrupt_res.is_err(),
        "commit whose tree references a missing/deleted blob MUST return Err (fail closed), NOT Ok(None)! got: {corrupt_res:?}"
    );
}

#[test]
fn concurrent_sync_repo_calls_serialize_on_per_mirror_flock_without_ref_lock_races() {
    use std::sync::{Arc, Barrier};

    let tmp = TempDir::new().unwrap();
    let remote = tmp.path().join("remote.git");
    init_bare_repo(&remote);

    let work = tmp.path().join("work");
    clone_work(&remote, &work);
    fs::write(work.join("README.md"), "v1\n").unwrap();
    git(&work, &["add", "README.md"]);
    git(&work, &["commit", "-m", "v1"]);
    git(&work, &["push", "origin", "main"]);

    let store = Arc::new(BareMirrorStore::new(tmp.path().join("state")));
    let remote_url = format!("file://{}", remote.display());

    // Phase 1: 4 threads concurrently run the initial `clone --mirror` + `fetch --prune` on the same repo.
    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let store = Arc::clone(&store);
        let remote_url = remote_url.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            store.sync_repo(&MirrorSyncRequest {
                owner: "mikeacjones".into(),
                repo: "concurrent-demo".into(),
                remote_url,
                auth: GitAuth::None,
                extra_refspecs: vec![],
                target_rev: Some("refs/heads/main".into()),
            })
        }));
    }
    let mut created_count = 0usize;
    for h in handles {
        let res = h
            .join()
            .expect("worker thread panicked")
            .expect("concurrent initial sync_repo must succeed cleanly under flock");
        if res.created {
            created_count += 1;
        }
    }
    assert_eq!(
        created_count, 1,
        "exactly one concurrent caller should perform initial clone --mirror"
    );

    // Phase 2: advance multiple refs on the remote and fetch concurrently from 6 threads.
    for round in 2..=4 {
        fs::write(work.join("README.md"), format!("v{round}\n")).unwrap();
        git(&work, &["add", "README.md"]);
        git(&work, &["commit", "-m", &format!("v{round}")]);
        let sha = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["push", "origin", "main"]);
        git(&work, &["push", "--force", "origin", "HEAD:refs/pull/820/head"]);

        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let store = Arc::clone(&store);
            let remote_url = remote_url.clone();
            let barrier = Arc::clone(&barrier);
            let sha = sha.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let res = store.sync_repo(&MirrorSyncRequest {
                    owner: "mikeacjones".into(),
                    repo: "concurrent-demo".into(),
                    remote_url,
                    auth: GitAuth::None,
                    extra_refspecs: vec![],
                    target_rev: Some("refs/pull/820/head".into()),
                })?;
                assert_eq!(res.head_sha, sha);
                Ok::<_, tsf_adapters::git_mirror::GitMirrorError>(())
            }));
        }
        for h in handles {
            h.join()
                .expect("fetch thread panicked")
                .expect("concurrent fetch --prune must not fail with cannot lock ref");
        }
    }
}

#[test]
fn mirror_sync_lock_guard_serializes_concurrent_update_ref_and_fetch_prune() {
    use std::sync::{Arc, Barrier};
    use tsf_adapters::git_mirror::MirrorSyncLockGuard;

    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().join("state");
    let remote = tmp.path().join("remote.git");
    init_bare_repo(&remote);

    let work = tmp.path().join("work");
    clone_work(&remote, &work);
    fs::write(work.join("README.md"), "v1\n").unwrap();
    git(&work, &["add", "README.md"]);
    git(&work, &["commit", "-m", "v1"]);
    git(&work, &["push", "origin", "HEAD:refs/heads/feature"]);
    let sha_v1 = git(&work, &["rev-parse", "HEAD"]);

    let store = Arc::new(BareMirrorStore::in_state_dir(&state_dir));
    let remote_url = remote.to_str().unwrap().to_string();
    let mirror_path = store
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "publish-fetch-race".into(),
            remote_url: remote_url.clone(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some("refs/heads/feature".into()),
        })
        .expect("initial mirror sync")
        .mirror_path;

    // Advance remote branch across multiple rounds while concurrent threads race
    // `sync_repo` (`git fetch --prune origin`) against `MirrorSyncLockGuard`-guarded
    // bare-mirror `git update-ref` writes (as performed by `git_publish`).
    let mut prev_sha = sha_v1;
    for round in 2..=6 {
        fs::write(work.join("README.md"), format!("v{round}\n")).unwrap();
        git(&work, &["add", "README.md"]);
        git(&work, &["commit", "-m", &format!("v{round}")]);
        let new_sha = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["push", "origin", "HEAD:refs/heads/feature"]);

        let barrier = Arc::new(Barrier::new(5));
        let mut handles = Vec::new();
        for idx in 0..5 {
            let store = Arc::clone(&store);
            let remote_url = remote_url.clone();
            let mirror_path = mirror_path.clone();
            let barrier = Arc::clone(&barrier);
            let target_sha = if idx % 2 == 0 {
                new_sha.clone()
            } else {
                prev_sha.clone()
            };
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                if idx < 3 {
                    store
                        .sync_repo(&MirrorSyncRequest {
                            owner: "mikeacjones".into(),
                            repo: "publish-fetch-race".into(),
                            remote_url,
                            auth: GitAuth::None,
                            extra_refspecs: vec![],
                            target_rev: Some("refs/heads/feature".into()),
                        })
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                } else {
                    let _guard = MirrorSyncLockGuard::acquire(&mirror_path)
                        .map_err(|e| e.to_string())?;
                    // Object may not be fetched yet if writer runs first; update-ref on an
                    // already-fetched parent SHA still exercises ref-lock serialization.
                    let _ = Command::new("git")
                        .arg("--git-dir")
                        .arg(&mirror_path)
                        .args(["update-ref", "refs/heads/feature", &target_sha])
                        .env("GIT_TERMINAL_PROMPT", "0")
                        .output();
                    Ok(())
                }
            }));
        }
        for h in handles {
            h.join()
                .expect("worker thread panicked")
                .expect("serialized fetch --prune and update-ref must not fail with cannot lock ref");
        }
        prev_sha = new_sha;
    }
}
