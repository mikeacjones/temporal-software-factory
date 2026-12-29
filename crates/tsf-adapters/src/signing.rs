//! In-memory Ed25519 SSH commit signing via `ssh-key` + `git hash-object` (ADR-0004).
//!
//! Private key material is wrapped with `Zeroize`/`Zeroizing` and never written to disk
//! or passed through temporary files or FIFOs (avoiding `OpenSSH 10.5p1`'s double-open
//! deadlock on `/dev/fd/N` and FIFOs).

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use aws_lc_rs::rand::fill as random_fill;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, SshSig};
use thiserror::Error;
use zeroize::Zeroizing;

/// Git's standard SSH signature namespace (`gpg.format = ssh`).
pub const GIT_SSH_SIG_NAMESPACE: &str = "git";

#[derive(Debug, Error)]
pub enum SigningError {
    #[error("CSPRNG failure generating Ed25519 seed")]
    RngFailed,

    #[error("SSH key operation failed: {0}")]
    SshKey(#[from] ssh_key::Error),

    #[error("unsupported SSH signing key algorithm '{0}'; expected ssh-ed25519")]
    UnsupportedAlgorithm(String),

    #[error("invalid commit metadata: {0}")]
    InvalidMetadata(String),

    #[error("failed to execute git hash-object: {0}")]
    Io(#[from] std::io::Error),

    #[error("git hash-object exited with status {code}: {stderr}")]
    GitHashObjectFailed { code: i32, stderr: String },
}

/// Newly generated in-memory Ed25519 SSH signing keypair.
pub struct GeneratedSshSigningKey {
    pub private_key_openssh_pem: Zeroizing<String>,
    pub public_key_openssh: String,
}

/// Git commit metadata for deterministic in-memory signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitMetadata {
    pub tree: String,
    pub parents: Vec<String>,
    pub author_name: String,
    pub author_email: String,
    pub author_timestamp_secs: i64,
    pub author_tz: String,
    pub committer_name: String,
    pub committer_email: String,
    pub committer_timestamp_secs: i64,
    pub committer_tz: String,
    pub message: String,
}

/// Generate a fresh Ed25519 SSH signing key entirely in memory (`Zeroizing` seed and PEM).
pub fn generate_ed25519_signing_key(comment: &str) -> Result<GeneratedSshSigningKey, SigningError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    random_fill(seed.as_mut()).map_err(|_| SigningError::RngFailed)?;

    let keypair = Ed25519Keypair::from_seed(&seed);
    let private_key = PrivateKey::new(KeypairData::Ed25519(keypair), comment)?;
    let private_key_openssh_pem = private_key.to_openssh(LineEnding::LF)?;
    let public_key_openssh = private_key.public_key().to_openssh()?;

    Ok(GeneratedSshSigningKey {
        private_key_openssh_pem,
        public_key_openssh,
    })
}

/// In-memory Ed25519 SSH commit signer.
///
/// `ssh_key::PrivateKey` implements `ZeroizeOnDrop`, wiping key material when dropped.
pub struct SshCommitSigner {
    private_key: PrivateKey,
}

impl SshCommitSigner {
    /// Load an unencrypted OpenSSH Ed25519 private key from in-memory PEM text.
    pub fn from_openssh_pem(pem: &str) -> Result<Self, SigningError> {
        let private_key = PrivateKey::from_openssh(pem)?;
        if private_key.algorithm() != Algorithm::Ed25519 {
            return Err(SigningError::UnsupportedAlgorithm(
                private_key.algorithm().to_string(),
            ));
        }
        Ok(Self { private_key })
    }

    /// Return the corresponding OpenSSH public key line (`ssh-ed25519 AAAA... [comment]`).
    pub fn public_key_openssh(&self) -> Result<String, SigningError> {
        Ok(self.private_key.public_key().to_openssh()?)
    }

    /// Sign arbitrary commit payload bytes in memory under the `"git"` namespace using SHA-512.
    pub fn sign_git_payload(&self, payload: &[u8]) -> Result<String, SigningError> {
        let sig = SshSig::sign(
            &self.private_key,
            GIT_SSH_SIG_NAMESPACE,
            HashAlg::Sha512,
            payload,
        )?;
        Ok(sig.to_pem(LineEnding::LF)?)
    }

    /// Construct the raw signed Git commit object bytes containing the `gpgsig` header.
    pub fn build_signed_commit_payload(&self, meta: &CommitMetadata) -> Result<Vec<u8>, SigningError> {
        validate_commit_metadata(meta)?;

        let headers = format_commit_headers(meta);
        let unsigned_payload = format!("{headers}\n{}", meta.message);
        let sig_pem = self.sign_git_payload(unsigned_payload.as_bytes())?;

        // Git multi-line commit headers indent every continuation line with a single ASCII space.
        let sig_trimmed = sig_pem.trim_end_matches('\n');
        let mut signed = String::with_capacity(unsigned_payload.len() + sig_trimmed.len() + 64);
        signed.push_str(&headers);
        signed.push_str("gpgsig ");
        for (idx, line) in sig_trimmed.split('\n').enumerate() {
            if idx > 0 {
                signed.push(' ');
            }
            signed.push_str(line);
            signed.push('\n');
        }
        signed.push('\n');
        signed.push_str(&meta.message);

        Ok(signed.into_bytes())
    }

    /// Sign and write a commit object into `repo_dir` via `git hash-object -t commit -w --stdin`.
    ///
    /// Returns the resulting commit SHA. Never writes private key material to disk.
    pub fn write_signed_commit(
        &self,
        repo_dir: &Path,
        meta: &CommitMetadata,
    ) -> Result<String, SigningError> {
        let payload = self.build_signed_commit_payload(meta)?;

        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&payload)?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(SigningError::GitHashObjectFailed {
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// Construct the raw Ed25519 SSH-signed Git annotated tag object bytes (ADR-0026, Fix #67).
    ///
    /// Matches Git's canonical SSH-signed tag object format (`git tag -s` with `gpg.format = ssh`),
    /// verifiable via `git verify-tag` and GitHub's Verified badge with zero keys written to disk.
    pub fn build_signed_tag_payload(&self, meta: &TagMetadata) -> Result<Vec<u8>, SigningError> {
        validate_tag_metadata(meta)?;

        let mut unsigned = String::new();
        let _ = writeln!(&mut unsigned, "object {}", meta.object_sha.trim());
        let _ = writeln!(&mut unsigned, "type commit");
        let _ = writeln!(&mut unsigned, "tag {}", meta.tag_name.trim());
        let _ = writeln!(
            &mut unsigned,
            "tagger {} <{}> {} {}",
            meta.tagger_name, meta.tagger_email, meta.timestamp_secs, meta.tz
        );
        unsigned.push('\n');
        unsigned.push_str(&meta.message);
        if !meta.message.ends_with('\n') {
            unsigned.push('\n');
        }

        let sig_pem = self.sign_git_payload(unsigned.as_bytes())?;
        let mut signed = String::with_capacity(unsigned.len() + sig_pem.len() + 8);
        signed.push_str(&unsigned);
        signed.push_str(&sig_pem);
        if !signed.ends_with('\n') {
            signed.push('\n');
        }
        Ok(signed.into_bytes())
    }

    /// Sign and write an annotated Git tag object into `repo_dir` via
    /// `git hash-object -t tag -w --stdin`, returning the tag object SHA.
    pub fn write_signed_tag(
        &self,
        repo_dir: &Path,
        meta: &TagMetadata,
    ) -> Result<String, SigningError> {
        let payload = self.build_signed_tag_payload(meta)?;

        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(["hash-object", "-t", "tag", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(&payload)?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(SigningError::GitHashObjectFailed {
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

/// Git annotated tag metadata for deterministic in-memory Ed25519 SSH signing (ADR-0026).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagMetadata {
    pub object_sha: String,
    pub tag_name: String,
    pub tagger_name: String,
    pub tagger_email: String,
    pub timestamp_secs: i64,
    pub tz: String,
    pub message: String,
}

fn validate_tag_metadata(meta: &TagMetadata) -> Result<(), SigningError> {
    if meta.object_sha.trim().is_empty() {
        return Err(SigningError::InvalidMetadata(
            "tag object_sha must not be empty".into(),
        ));
    }
    if meta.tag_name.trim().is_empty() || meta.tag_name.contains('\n') || meta.tag_name.contains(' ')
    {
        return Err(SigningError::InvalidMetadata(
            "tag_name must be non-empty and contain no whitespace/newlines".into(),
        ));
    }
    if meta.tagger_name.contains('\n') || meta.tagger_email.contains('\n') {
        return Err(SigningError::InvalidMetadata(
            "tagger name/email must not contain newlines".into(),
        ));
    }
    Ok(())
}

fn validate_commit_metadata(meta: &CommitMetadata) -> Result<(), SigningError> {
    if meta.tree.trim().is_empty() {
        return Err(SigningError::InvalidMetadata("tree SHA must not be empty".into()));
    }
    if meta.author_name.contains('\n') || meta.author_email.contains('\n') {
        return Err(SigningError::InvalidMetadata(
            "author name/email must not contain newlines".into(),
        ));
    }
    if meta.committer_name.contains('\n') || meta.committer_email.contains('\n') {
        return Err(SigningError::InvalidMetadata(
            "committer name/email must not contain newlines".into(),
        ));
    }
    Ok(())
}

fn format_commit_headers(meta: &CommitMetadata) -> String {
    let mut headers = String::new();
    let _ = writeln!(&mut headers, "tree {}", meta.tree);
    for parent in &meta.parents {
        let _ = writeln!(&mut headers, "parent {parent}");
    }
    let _ = writeln!(
        &mut headers,
        "author {} <{}> {} {}",
        meta.author_name, meta.author_email, meta.author_timestamp_secs, meta.author_tz
    );
    let _ = writeln!(
        &mut headers,
        "committer {} <{}> {} {}",
        meta.committer_name, meta.committer_email, meta.committer_timestamp_secs, meta.committer_tz
    );
    headers
}
