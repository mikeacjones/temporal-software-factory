use std::fs;
use std::os::unix::fs::PermissionsExt;

use tempfile::TempDir;
use tsf_adapters::stage_home::{
    AgyUsageRunner, HostAgyUsageRunner, StageRunnerHomeRequest, stage_runner_home,
};
use tsf_policy::harness::{AgyInvocationSpec, HarnessKind, build_agy_command};
use tsf_policy::id::RunId;

#[tokio::test]
async fn host_agy_usage_runner_forces_file_token_storage_and_persists_atomic_rename_refresh() {
    let tmp = TempDir::new().unwrap();
    let auth_dir = tmp.path().join("auth").join("agy-runner");
    fs::create_dir_all(&auth_dir).unwrap();
    let tok_path = auth_dir.join("antigravity-oauth-token");
    let scope_path = auth_dir.join("credential-user-scope");
    fs::write(&tok_path, b"stale-dec9-token").unwrap();
    fs::write(&scope_path, b"user-scope-v1").unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&scope_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Fake `agy` binary verifying zero-Keychain env contract, macOS + XDG scope paths,
    // and simulating Go's atomic `os.Rename` over `antigravity-oauth-token`.
    let fake_agy = tmp.path().join("fake-agy");
    fs::write(
        &fake_agy,
        r#"#!/bin/sh
set -eu
if [ "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:-}" != "true" ]; then
  echo "missing AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true (would trigger macOS Keychain popup)" >&2
  exit 11
fi
if [ "${AGY_CLI_DISABLE_AUTO_UPDATE:-}" != "true" ]; then
  echo "missing AGY_CLI_DISABLE_AUTO_UPDATE=true" >&2
  exit 12
fi
if [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
  echo "DBUS_SESSION_BUS_ADDRESS leaked" >&2
  exit 13
fi
if [ ! -f "$HOME/.config/antigravity/credential-user-scope" ]; then
  echo "missing XDG credential-user-scope" >&2
  exit 14
fi
if [ ! -f "$HOME/Library/Application Support/antigravity/credential-user-scope" ]; then
  echo "missing macOS Application Support credential-user-scope" >&2
  exit 15
fi
# Simulate Go atomic rename (unlinks symlink if target was a symlink!).
printf '%s' "refreshed-fresh-token" > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token.tmp"
mv "$HOME/.gemini/antigravity-cli/antigravity-oauth-token.tmp" "$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
printf '%s\n' '{"quotas":[]}'
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o755)).unwrap();

    let runner = HostAgyUsageRunner::new(&fake_agy);
    let out = runner
        .run_usage_json(&auth_dir)
        .await
        .expect("HostAgyUsageRunner should succeed without Keychain");
    assert!(out.contains("quotas"));

    let updated = fs::read_to_string(&tok_path).unwrap();
    assert_eq!(
        updated, "refreshed-fresh-token",
        "atomic rename token refresh inside tmp_home must persist back to auth/agy-runner/antigravity-oauth-token"
    );
    let mode = fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn agy_command_and_staged_home_enforce_file_token_storage_and_macos_scope_path() {
    let cmd = build_agy_command(&AgyInvocationSpec::new("gemini-4-neon-high", 60, "hi"));
    assert_eq!(
        cmd.env_set
            .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
            .map(String::as_str),
        Some("true")
    );

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("host-home");
    let auth_dir = state_dir.join("auth").join("agy-runner");
    fs::create_dir_all(&auth_dir).unwrap();
    fs::create_dir_all(&host_home).unwrap();
    fs::write(auth_dir.join("antigravity-oauth-token"), b"tok").unwrap();
    fs::write(auth_dir.join("credential-user-scope"), b"scope-1").unwrap();

    let run_id = RunId::from_parts(1_796_840_000_000, 42);
    let staged = stage_runner_home(&StageRunnerHomeRequest {
        run_id,
        harness: HarnessKind::Agy,
        host_home_dir: host_home,
        state_dir,
        cache_dir,
        secret_store: None,
        system_prompt: "sys".into(),
    })
    .unwrap();

    assert!(
        staged
            .home_dir()
            .join(".config/antigravity/credential-user-scope")
            .is_file()
    );
    assert!(
        staged
            .home_dir()
            .join("Library/Application Support/antigravity/credential-user-scope")
            .is_file()
    );
}
