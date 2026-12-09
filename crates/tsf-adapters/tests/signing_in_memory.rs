use std::fs;
use std::process::Command;

use tempfile::TempDir;
use tsf_adapters::signing::{CommitMetadata, SshCommitSigner, generate_ed25519_signing_key};

#[test]
fn in_memory_ed25519_commit_verifies_with_git_and_ssh_keygen_without_key_files() {
    let generated = generate_ed25519_signing_key("tsf-test-signing")
        .expect("should generate ed25519 signing key in memory");
    assert!(
        generated.public_key_openssh.starts_with("ssh-ed25519 "),
        "unexpected pubkey format: {}",
        generated.public_key_openssh
    );
    assert!(
        generated
            .private_key_openssh_pem
            .contains("BEGIN OPENSSH PRIVATE KEY"),
        "expected OpenSSH PEM private key"
    );

    let signer = SshCommitSigner::from_openssh_pem(&generated.private_key_openssh_pem)
        .expect("should load signer from in-memory PEM");
    assert_eq!(
        signer.public_key_openssh().unwrap(),
        generated.public_key_openssh
    );

    // Initialize an isolated temporary git repository
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .expect("git invocation failed");
        assert!(
            out.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "-b", "main"]);
    fs::write(repo.join("hello.txt"), b"hello factory\n").unwrap();
    run_git(&["add", "hello.txt"]);
    let tree_sha = run_git(&["write-tree"]);

    let meta = CommitMetadata {
        tree: tree_sha,
        parents: vec![],
        author_name: "Michael Jones".into(),
        author_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        author_timestamp_secs: 1_765_300_000,
        author_tz: "+0000".into(),
        committer_name: "Michael Jones".into(),
        committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
        committer_timestamp_secs: 1_765_300_000,
        committer_tz: "+0000".into(),
        message: "feat: signed in memory\n\nBody line.\n".into(),
    };

    let commit_sha = signer
        .write_signed_commit(&repo, &meta)
        .expect("should write signed commit via git hash-object");
    assert_eq!(commit_sha.len(), 40);
    run_git(&["update-ref", "refs/heads/main", &commit_sha]);

    // Configure git to verify SSH signatures using ONLY the public key in allowedSignersFile
    let allowed_signers = dir.path().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!(
            "25686778+mikeacjones@users.noreply.github.com namespaces=\"git\" {}\n",
            generated.public_key_openssh
        ),
    )
    .unwrap();
    run_git(&["config", "gpg.format", "ssh"]);
    run_git(&[
        "config",
        "gpg.ssh.allowedSignersFile",
        allowed_signers.to_str().unwrap(),
    ]);

    // Independent verification via `git verify-commit`
    let verify_out = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["verify-commit", "--raw", &commit_sha])
        .output()
        .expect("git verify-commit failed to spawn");
    assert!(
        verify_out.status.success(),
        "git verify-commit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&verify_out.stderr);
    assert!(
        stderr_str.contains("GOODSIG") || stderr_str.contains("Good \"git\" signature"),
        "expected valid git SSH signature output, got: {stderr_str}"
    );

    // Ensure no private key files were left in the repo or temp dir
    for entry in fs::read_dir(&repo).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.contains("key") && !name.contains("pem") && !name.contains("sig"),
            "unexpected file left in repo: {name}"
        );
    }

    // Second commit with parent also verifies cleanly with git verify-commit
    fs::write(repo.join("hello.txt"), b"hello factory v2\n").unwrap();
    run_git(&["add", "hello.txt"]);
    let tree2 = run_git(&["write-tree"]);
    let meta2 = CommitMetadata {
        tree: tree2,
        parents: vec![commit_sha.clone()],
        ..meta
    };
    let commit2 = signer
        .write_signed_commit(&repo, &meta2)
        .expect("second signed commit should succeed");
    run_git(&["update-ref", "refs/heads/main", &commit2]);
    let verify2 = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["verify-commit", &commit2])
        .output()
        .unwrap();
    assert!(
        verify2.status.success(),
        "second commit verification failed: {}",
        String::from_utf8_lossy(&verify2.stderr)
    );
}

#[test]
fn ssh_keygen_y_verify_accepts_in_memory_signature() {
    use std::io::Write as _;
    use std::process::Stdio;

    let generated = generate_ed25519_signing_key("tsf-ssh-keygen-test").unwrap();
    let signer = SshCommitSigner::from_openssh_pem(&generated.private_key_openssh_pem).unwrap();

    let payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Test <t@example.com> 1700000000 +0000\ncommitter Test <t@example.com> 1700000000 +0000\n\ntest\n";
    let sig_pem = signer.sign_git_payload(payload).unwrap();

    let dir = TempDir::new().unwrap();
    let allowed = dir.path().join("allowed_signers");
    let sig_file = dir.path().join("sig.pub");
    fs::write(
        &allowed,
        format!(
            "t@example.com namespaces=\"git\" {}\n",
            generated.public_key_openssh
        ),
    )
    .unwrap();
    fs::write(&sig_file, &sig_pem).unwrap();

    let mut child = Command::new("ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            allowed.to_str().unwrap(),
            "-I",
            "t@example.com",
            "-n",
            "git",
            "-s",
            sig_file.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh-keygen failed to spawn");
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "ssh-keygen -Y verify failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
