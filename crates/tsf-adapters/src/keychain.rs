//! Dedicated isolated macOS factory Keychain (`tsf.keychain-db`) and local code-signing (ADR-0008).
//!
//! Avoids touching `login.keychain-db`: all secrets live in an isolated `0600` Keychain unlocked
//! headlessly via a `0400` 32-byte random `keychain.pass` with `SecKeychainSetUserInteractionAllowed(0)`,
//! using explicit key and generic-password partition lists so rebuilt `tsf` Mach-O binaries on fresh
//! inodes read secrets with zero GUI prompts while ad-hoc binaries fail closed (`-25293`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::RwLock;

use aws_lc_rs::rand::fill as random_fill;
use thiserror::Error;
use zeroize::Zeroizing;

pub const KEYCHAIN_SERVICE: &str = "com.mikeacjones.tsf";
pub const CODESIGN_IDENTIFIER: &str = "com.mikeacjones.tsf";
pub const CODESIGN_CERT_CN: &str = "tsf-local-codesign";
pub const KEYCHAIN_FILENAME: &str = "tsf.keychain-db";
pub const KEYCHAIN_PASS_FILENAME: &str = "keychain.pass";
pub const KEY_PARTITION_LIST: &str = "apple-tool:,apple:,codesign:";
pub const GENERIC_PASSWORD_PARTITION_LIST: &str = "apple-tool:,apple:,unsigned:";

/// Default macOS Security.framework status codes.
pub const ERR_SEC_AUTH_FAILED: i32 = -25293;
pub const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

#[derive(Debug, Error)]
pub enum KeychainError {
    #[error("factory Keychain operations require macOS")]
    UnsupportedPlatform,

    #[error("CSPRNG failure generating random key material")]
    RngFailed,

    #[error("unable to resolve home directory for default state path")]
    HomeDirUnavailable,

    #[error("invalid codesign certificate SHA-1 fingerprint '{0}'")]
    InvalidFingerprint(String),

    #[error("secret '{0}' not found in factory Keychain")]
    NotFound(String),

    #[error("factory Keychain authentication failed for '{account}' (OSStatus {code})")]
    AuthFailed { account: String, code: i32 },

    #[error("Security.framework error ({context}): OSStatus {code} ({message})")]
    SecurityFramework {
        context: String,
        code: i32,
        message: String,
    },

    #[error("command '{program}' failed (exit {code}): {stderr}")]
    CommandFailed {
        program: String,
        code: i32,
        stderr: String,
    },

    #[error("unexpected tool output: {0}")]
    ParseOutput(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Trait seam allowing adapters (`GitHubAppClient`, host checks) to be tested hermetically
/// against an in-memory store or live against `FactoryKeychain`.
pub trait SecretStore: Send + Sync {
    fn read_secret(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, KeychainError>;
    fn set_secret(&self, account: &str, value: &[u8]) -> Result<(), KeychainError>;
}

/// Hermetic in-memory `SecretStore` for unit and mock-server tests.
#[derive(Default)]
pub struct InMemorySecretStore {
    secrets: RwLock<HashMap<String, Vec<u8>>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn read_secret(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, KeychainError> {
        let guard = self.secrets.read().expect("poisoned secret store lock");
        guard
            .get(account)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| KeychainError::NotFound(account.to_string()))
    }

    fn set_secret(&self, account: &str, value: &[u8]) -> Result<(), KeychainError> {
        let mut guard = self.secrets.write().expect("poisoned secret store lock");
        guard.insert(account.to_string(), value.to_vec());
        Ok(())
    }
}

/// Handle to the isolated factory macOS Keychain (`tsf.keychain-db` + `keychain.pass`).
#[derive(Debug, Clone)]
pub struct FactoryKeychain {
    keychain_path: PathBuf,
    pass_path: PathBuf,
    service: String,
    trusted_bins: Vec<PathBuf>,
}

impl FactoryKeychain {
    /// Construct a handle pointing to `<state_dir>/tsf.keychain-db` and `<state_dir>/keychain.pass`.
    pub fn in_dir(state_dir: impl AsRef<Path>) -> Self {
        let dir = state_dir.as_ref();
        Self {
            keychain_path: dir.join(KEYCHAIN_FILENAME),
            pass_path: dir.join(KEYCHAIN_PASS_FILENAME),
            service: KEYCHAIN_SERVICE.to_string(),
            trusted_bins: Vec::new(),
        }
    }

    /// Resolve the default macOS location (`~/Library/Application Support/tsf`).
    pub fn default_location() -> Result<Self, KeychainError> {
        Ok(Self::in_dir(default_state_dir()?))
    }

    /// Attach a trusted binary path for `SecretStore::set_secret` (`-T <bin>`).
    pub fn with_trusted_bin(mut self, bin_path: impl Into<PathBuf>) -> Self {
        self.trusted_bins.push(bin_path.into());
        self
    }

    pub fn keychain_path(&self) -> &Path {
        &self.keychain_path
    }

    pub fn pass_path(&self) -> &Path {
        &self.pass_path
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    /// Idempotently create the isolated `0600` factory Keychain and `0400` 32-byte unlock key,
    /// disable autolock, and verify headless unlock with `SecKeychainSetUserInteractionAllowed(0)`.
    #[cfg(target_os = "macos")]
    pub fn init(&self) -> Result<(), KeychainError> {
        if let Some(parent) = self.keychain_path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        let password = self.ensure_unlock_pass()?;

        if !self.keychain_path.exists() {
            run_checked(
                "/usr/bin/security",
                &[
                    "create-keychain",
                    "-p",
                    password.as_str(),
                    path_str(&self.keychain_path)?,
                ],
            )?;
        }

        fs::set_permissions(&self.keychain_path, fs::Permissions::from_mode(0o600))?;

        // No `-t` or `-l` flags => disables autolock on timeout/sleep.
        run_checked(
            "/usr/bin/security",
            &["set-keychain-settings", path_str(&self.keychain_path)?],
        )?;

        self.unlock_in_process(password.as_str())?;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn init(&self) -> Result<(), KeychainError> {
        Err(KeychainError::UnsupportedPlatform)
    }

    /// Idempotently provision the self-signed `tsf-local-codesign` certificate inside
    /// `tsf.keychain-db`, apply `set-key-partition-list -S apple-tool:,apple:,codesign:`,
    /// and return its uppercase 40-hex SHA-1 fingerprint.
    #[cfg(target_os = "macos")]
    pub fn ensure_codesign_identity(&self) -> Result<String, KeychainError> {
        let password = self.read_unlock_pass()?;
        self.unlock_in_process(password.as_str())?;

        if let Some(existing) = self.find_codesign_cert_sha1()? {
            self.apply_key_partition_list(password.as_str())?;
            return Ok(existing);
        }

        let work = TempWorkDir::create()?;
        let cnf_path = work.path().join("openssl.cnf");
        let key_path = work.path().join("key.pem");
        let cert_path = work.path().join("cert.pem");
        let p12_path = work.path().join("identity.p12");

        let openssl_cnf = format!(
            "[req]\n\
             distinguished_name = req_dn\n\
             x509_extensions = v3_codesign\n\
             prompt = no\n\
             \n\
             [req_dn]\n\
             CN = {CODESIGN_CERT_CN}\n\
             \n\
             [v3_codesign]\n\
             basicConstraints = CA:FALSE\n\
             keyUsage = critical, digitalSignature\n\
             extendedKeyUsage = critical, codeSigning\n"
        );
        fs::write(&cnf_path, openssl_cnf)?;

        run_checked(
            "/usr/bin/openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                path_str(&key_path)?,
                "-out",
                path_str(&cert_path)?,
                "-days",
                "3650",
                "-config",
                path_str(&cnf_path)?,
            ],
        )?;

        let p12_pass = random_hex(24)?;
        let passout_arg = Zeroizing::new(format!("pass:{}", p12_pass.as_str()));
        run_checked(
            "/usr/bin/openssl",
            &[
                "pkcs12",
                "-export",
                "-out",
                path_str(&p12_path)?,
                "-inkey",
                path_str(&key_path)?,
                "-in",
                path_str(&cert_path)?,
                "-passout",
                passout_arg.as_str(),
            ],
        )?;

        run_checked(
            "/usr/bin/security",
            &[
                "import",
                path_str(&p12_path)?,
                "-k",
                path_str(&self.keychain_path)?,
                "-P",
                p12_pass.as_str(),
                "-T",
                "/usr/bin/codesign",
                "-T",
                "/usr/bin/security",
            ],
        )?;

        drop(work);

        self.apply_key_partition_list(password.as_str())?;

        self.find_codesign_cert_sha1()?.ok_or_else(|| {
            KeychainError::ParseOutput(format!(
                "imported '{CODESIGN_CERT_CN}' certificate but could not locate SHA-1 fingerprint"
            ))
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn ensure_codesign_identity(&self) -> Result<String, KeychainError> {
        Err(KeychainError::UnsupportedPlatform)
    }

    /// Sign a Mach-O binary on a fresh inode using the 40-hex SHA-1 fingerprint from
    /// `tsf.keychain-db` and the invariant bundle identifier `com.mikeacjones.tsf`.
    #[cfg(target_os = "macos")]
    pub fn codesign_binary(&self, cert_sha1: &str, binary_path: &Path) -> Result<(), KeychainError> {
        if cert_sha1.len() != 40 || !cert_sha1.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KeychainError::InvalidFingerprint(cert_sha1.to_string()));
        }
        let password = self.read_unlock_pass()?;
        self.unlock_in_process(password.as_str())?;

        run_checked(
            "/usr/bin/codesign",
            &[
                "-f",
                "--keychain",
                path_str(&self.keychain_path)?,
                "-s",
                cert_sha1,
                "-i",
                CODESIGN_IDENTIFIER,
                path_str(binary_path)?,
            ],
        )?;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn codesign_binary(
        &self,
        _cert_sha1: &str,
        _binary_path: &Path,
    ) -> Result<(), KeychainError> {
        Err(KeychainError::UnsupportedPlatform)
    }

    /// Store or update a generic password in `tsf.keychain-db` using hex encoding (preserving
    /// multiline PEM/SSH keys losslessly), `-T <bin>` ACL entries, and the explicit
    /// `apple-tool:,apple:,unsigned:` partition list for cross-inode rebuilds.
    #[cfg(target_os = "macos")]
    pub fn set_generic_password(
        &self,
        account: &str,
        secret: &[u8],
        trusted_bins: &[&Path],
    ) -> Result<(), KeychainError> {
        let password = self.read_unlock_pass()?;
        self.unlock_in_process(password.as_str())?;

        let secret_hex = encode_hex(secret);
        let mut args: Vec<String> = vec![
            "add-generic-password".into(),
            "-U".into(),
            "-a".into(),
            account.into(),
            "-s".into(),
            self.service.clone(),
            "-X".into(),
            secret_hex.to_string(),
        ];

        if trusted_bins.is_empty() {
            args.push("-T".into());
            args.push(String::new());
        } else {
            for bin in trusted_bins {
                args.push("-T".into());
                args.push(path_str(bin)?.to_string());
            }
        }
        args.push(path_str(&self.keychain_path)?.to_string());

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_checked("/usr/bin/security", &arg_refs)?;

        run_checked(
            "/usr/bin/security",
            &[
                "set-generic-password-partition-list",
                "-S",
                GENERIC_PASSWORD_PARTITION_LIST,
                "-k",
                password.as_str(),
                "-a",
                account,
                "-s",
                &self.service,
                path_str(&self.keychain_path)?,
            ],
        )?;
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn set_generic_password(
        &self,
        _account: &str,
        _secret: &[u8],
        _trusted_bins: &[&Path],
    ) -> Result<(), KeychainError> {
        Err(KeychainError::UnsupportedPlatform)
    }

    /// Headlessly unlock `tsf.keychain-db` with `SecKeychainSetUserInteractionAllowed(0)` and
    /// read a generic password secret into `Zeroizing<Vec<u8>>`.
    #[cfg(target_os = "macos")]
    pub fn read_generic_password(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, KeychainError> {
        let password = self.read_unlock_pass()?;
        let kc = self.unlock_in_process(password.as_str())?;

        match kc.find_generic_password(&self.service, account) {
            Ok((bytes, _item)) => Ok(Zeroizing::new(bytes.to_vec())),
            Err(err) => {
                let code = err.code();
                if code == ERR_SEC_ITEM_NOT_FOUND {
                    Err(KeychainError::NotFound(account.to_string()))
                } else if code == ERR_SEC_AUTH_FAILED {
                    Err(KeychainError::AuthFailed {
                        account: account.to_string(),
                        code,
                    })
                } else {
                    Err(KeychainError::SecurityFramework {
                        context: format!("find_generic_password({account})"),
                        code,
                        message: err.to_string(),
                    })
                }
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn read_generic_password(&self, _account: &str) -> Result<Zeroizing<Vec<u8>>, KeychainError> {
        Err(KeychainError::UnsupportedPlatform)
    }

    #[cfg(target_os = "macos")]
    fn ensure_unlock_pass(&self) -> Result<Zeroizing<String>, KeychainError> {
        if self.pass_path.exists() {
            let pw = self.read_unlock_pass()?;
            fs::set_permissions(&self.pass_path, fs::Permissions::from_mode(0o400))?;
            return Ok(pw);
        }

        let pw = random_hex(32)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.pass_path)?;
        file.write_all(pw.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);

        fs::set_permissions(&self.pass_path, fs::Permissions::from_mode(0o400))?;
        Ok(pw)
    }

    #[cfg(target_os = "macos")]
    fn read_unlock_pass(&self) -> Result<Zeroizing<String>, KeychainError> {
        let raw = Zeroizing::new(fs::read_to_string(&self.pass_path)?);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(KeychainError::ParseOutput(format!(
                "unlock key file '{}' is empty",
                self.pass_path.display()
            )));
        }
        Ok(Zeroizing::new(trimmed.to_string()))
    }

    #[cfg(target_os = "macos")]
    fn unlock_in_process(
        &self,
        password: &str,
    ) -> Result<security_framework::os::macos::keychain::SecKeychain, KeychainError> {
        // SAFETY: `SecKeychainSetUserInteractionAllowed(0)` is a process-wide macOS Security.framework
        // setting preventing any modal SecurityAgent GUI prompt during headless launchd/test execution.
        let status =
            unsafe { security_framework_sys::keychain::SecKeychainSetUserInteractionAllowed(0) };
        if status != 0 {
            return Err(KeychainError::SecurityFramework {
                context: "SecKeychainSetUserInteractionAllowed(0)".into(),
                code: status,
                message: "failed to disable Keychain user interaction".into(),
            });
        }

        let mut kc = security_framework::os::macos::keychain::SecKeychain::open(&self.keychain_path)
            .map_err(|err| KeychainError::SecurityFramework {
                context: format!("SecKeychain::open({})", self.keychain_path.display()),
                code: err.code(),
                message: err.to_string(),
            })?;

        kc.unlock(Some(password))
            .map_err(|err| KeychainError::SecurityFramework {
                context: format!("SecKeychain::unlock({})", self.keychain_path.display()),
                code: err.code(),
                message: err.to_string(),
            })?;

        Ok(kc)
    }

    #[cfg(target_os = "macos")]
    fn find_codesign_cert_sha1(&self) -> Result<Option<String>, KeychainError> {
        let output = Command::new("/usr/bin/security")
            .args([
                "find-certificate",
                "-c",
                CODESIGN_CERT_CN,
                "-Z",
                path_str(&self.keychain_path)?,
            ])
            .output()?;
        if !output.status.success() {
            return Ok(None);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Some(rest) = line.strip_prefix("SHA-1 hash:") {
                let sha1 = rest.trim().to_ascii_uppercase();
                if sha1.len() == 40 && sha1.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Ok(Some(sha1));
                }
            }
        }
        Ok(None)
    }

    #[cfg(target_os = "macos")]
    fn apply_key_partition_list(&self, password: &str) -> Result<(), KeychainError> {
        run_checked(
            "/usr/bin/security",
            &[
                "set-key-partition-list",
                "-S",
                KEY_PARTITION_LIST,
                "-s",
                "-k",
                password,
                path_str(&self.keychain_path)?,
            ],
        )?;
        Ok(())
    }
}

impl SecretStore for FactoryKeychain {
    fn read_secret(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, KeychainError> {
        self.read_generic_password(account)
    }

    fn set_secret(&self, account: &str, value: &[u8]) -> Result<(), KeychainError> {
        let refs: Vec<&Path> = self.trusted_bins.iter().map(PathBuf::as_path).collect();
        self.set_generic_password(account, value, &refs)
    }
}

/// Resolve the default host state directory (`~/Library/Application Support/tsf`).
pub fn default_state_dir() -> Result<PathBuf, KeychainError> {
    let home = std::env::var_os("HOME").ok_or(KeychainError::HomeDirUnavailable)?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("tsf"))
}

/// Generate `num_bytes` cryptographically random bytes encoded as lowercase hex.
pub fn random_hex(num_bytes: usize) -> Result<Zeroizing<String>, KeychainError> {
    let mut buf = Zeroizing::new(vec![0u8; num_bytes]);
    random_fill(buf.as_mut()).map_err(|_| KeychainError::RngFailed)?;
    Ok(encode_hex(&buf))
}

fn encode_hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Zeroizing::new(out)
}

#[cfg(target_os = "macos")]
fn path_str(path: &Path) -> Result<&str, KeychainError> {
    path.to_str().ok_or_else(|| {
        KeychainError::ParseOutput(format!("non-UTF-8 filesystem path: {}", path.display()))
    })
}

#[cfg(target_os = "macos")]
fn run_checked(program: &str, args: &[&str]) -> Result<String, KeychainError> {
    let output = Command::new(program).args(args).output()?;
    if !output.status.success() {
        return Err(KeychainError::CommandFailed {
            program: program.to_string(),
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "macos")]
struct TempWorkDir {
    path: PathBuf,
}

#[cfg(target_os = "macos")]
impl TempWorkDir {
    fn create() -> Result<Self, KeychainError> {
        let suffix = random_hex(12)?;
        let path = std::env::temp_dir().join(format!("tsf-cert-gen-{}", suffix.as_str()));
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(target_os = "macos")]
impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
