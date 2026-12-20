//! Temporal client connection helpers (`--address` / `--namespace` or `envconfig` profile).

use std::path::{Path, PathBuf};

use temporalio_client::envconfig::{DataSource, LoadClientConfigProfileOptions};
use temporalio_client::{Client, ClientOptions, ConnectionOptions, Url};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TemporalConnectError {
    #[error("invalid Temporal server address '{address}': {source}")]
    InvalidAddress {
        address: String,
        #[source]
        source: url::ParseError,
    },

    #[error("failed to load Temporal envconfig profile '{profile}': {message}")]
    EnvConfig { profile: String, message: String },

    #[error("failed to connect to Temporal server: {0}")]
    Connect(String),
}

/// Resolve Temporal connection and client options from explicit `--address` / `--namespace`
/// overrides or an `envconfig` `[profile.<name>]` in `config_path` (or `TEMPORAL_CONFIG_FILE` /
/// `~/.config/temporalio/temporal.toml`).
pub fn resolve_temporal_connection_options(
    address: Option<&str>,
    namespace: Option<&str>,
    profile: &str,
    config_path: Option<&Path>,
) -> Result<(ConnectionOptions, ClientOptions), TemporalConnectError> {
    let trimmed_addr = address.map(str::trim).filter(|s| !s.is_empty());
    let trimmed_ns = namespace.map(str::trim).filter(|s| !s.is_empty());
    let resolved_profile = {
        let trimmed = profile.trim();
        if trimmed.is_empty() {
            "factory"
        } else {
            trimmed
        }
    };

    if let Some(addr) = trimmed_addr {
        let normalized = if addr.contains("://") {
            addr.to_string()
        } else {
            format!("http://{addr}")
        };
        let url =
            Url::parse(&normalized).map_err(|source| TemporalConnectError::InvalidAddress {
                address: addr.to_string(),
                source,
            })?;
        let conn = ConnectionOptions::new(url).identity("tsf-cli").build();
        let client = ClientOptions::new(trimmed_ns.unwrap_or("factory")).build();
        Ok((conn, client))
    } else {
        // Explicit `--temporal-config-path` wins over environment/default fallback so
        // `--write-temporal-profile`, `--install-launch-agents`, and `--reconcile-temporal`
        // all target the exact same profile and config file (P2 #10).
        // Otherwise, on macOS `temporalio_client::envconfig` defaults to `dirs::config_dir()`
        // (`~/Library/Application Support/temporalio/temporal.toml`), whereas Spec §1.4 & §3.2
        // place `[profile.factory]` in `~/.config/temporalio/temporal.toml`. Honor
        // `TEMPORAL_CONFIG_FILE` first, then fall back to `~/.config/temporalio/temporal.toml`
        // when present so LaunchAgents and CLI commands resolve profiles consistently.
        let config_source = if let Some(path) = config_path {
            Some(DataSource::Path(path.display().to_string()))
        } else if std::env::var_os("TEMPORAL_CONFIG_FILE").is_none() {
            std::env::var_os("HOME").and_then(|home| {
                let xdg_path = PathBuf::from(home)
                    .join(".config")
                    .join("temporalio")
                    .join("temporal.toml");
                xdg_path
                    .is_file()
                    .then(|| DataSource::Path(xdg_path.display().to_string()))
            })
        } else {
            None
        };
        let load_opts = LoadClientConfigProfileOptions::builder()
            .config_file_profile(resolved_profile.to_string())
            .maybe_config_source(config_source)
            .build();
        let (conn, mut client) = ClientOptions::load_from_config(load_opts).map_err(|err| {
            TemporalConnectError::EnvConfig {
                profile: resolved_profile.to_string(),
                message: err.to_string(),
            }
        })?;
        if let Some(ns) = trimmed_ns {
            client.namespace = ns.to_string();
        }
        Ok((conn, client))
    }
}

/// Connect to Temporal using an explicit `--address` (and optional `--namespace`,
/// defaulting to `"factory"`) or falling back to Temporal `envconfig` (`[profile.<name>]`)
/// in an optional explicit `config_path`.
pub async fn connect_temporal_client_with_config_path(
    address: Option<&str>,
    namespace: Option<&str>,
    profile: &str,
    config_path: Option<&Path>,
) -> Result<Client, TemporalConnectError> {
    let (conn_opts, client_opts) =
        resolve_temporal_connection_options(address, namespace, profile, config_path)?;

    Client::connect(conn_opts, client_opts)
        .await
        .map_err(|err| TemporalConnectError::Connect(err.to_string()))
}

/// Connect to Temporal using an explicit `--address` (and optional `--namespace`,
/// defaulting to `"factory"`) or falling back to Temporal `envconfig` (`[profile.<name>]`).
pub async fn connect_temporal_client(
    address: Option<&str>,
    namespace: Option<&str>,
    profile: &str,
) -> Result<Client, TemporalConnectError> {
    connect_temporal_client_with_config_path(address, namespace, profile, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codex_p2_10_resolve_temporal_connection_options_uses_trimmed_profile_and_explicit_config_path()
    {
        let dir = tempfile::TempDir::new().unwrap();
        let cfg_path = dir.path().join("custom-temporal.toml");
        std::fs::write(
            &cfg_path,
            "[profile.custom-staging]\naddress = \"127.0.0.1:7444\"\nnamespace = \"staging-ns\"\n",
        )
        .unwrap();

        let (conn, client) = resolve_temporal_connection_options(
            None,
            None,
            "  custom-staging  ",
            Some(&cfg_path),
        )
        .expect("explicit config path with trimmed custom profile must resolve");
        assert_eq!(conn.target.as_str(), "http://127.0.0.1:7444/");
        assert_eq!(client.namespace, "staging-ns");

        // Whitespace-only profile falls back to `factory`.
        let factory_cfg = dir.path().join("factory-temporal.toml");
        std::fs::write(
            &factory_cfg,
            "[profile.factory]\naddress = \"127.0.0.1:7333\"\nnamespace = \"factory\"\n",
        )
        .unwrap();
        let (conn_default, client_default) =
            resolve_temporal_connection_options(None, None, "   ", Some(&factory_cfg))
                .expect("blank profile should default to factory");
        assert_eq!(conn_default.target.as_str(), "http://127.0.0.1:7333/");
        assert_eq!(client_default.namespace, "factory");
    }
}
