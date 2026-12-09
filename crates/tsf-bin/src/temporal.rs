//! Temporal client connection helpers (`--address` / `--namespace` or `envconfig` profile).

use std::path::PathBuf;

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

/// Connect to Temporal using an explicit `--address` (and optional `--namespace`,
/// defaulting to `"factory"`) or falling back to Temporal `envconfig` (`[profile.<name>]`).
pub async fn connect_temporal_client(
    address: Option<&str>,
    namespace: Option<&str>,
    profile: &str,
) -> Result<Client, TemporalConnectError> {
    let (conn_opts, client_opts) = if let Some(addr) = address {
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
        let client = ClientOptions::new(namespace.unwrap_or("factory")).build();
        (conn, client)
    } else {
        // On macOS `temporalio_client::envconfig` defaults to `dirs::config_dir()`
        // (`~/Library/Application Support/temporalio/temporal.toml`), whereas Spec §1.4 & §3.2
        // place `[profile.factory]` in `~/.config/temporalio/temporal.toml`. Honor
        // `TEMPORAL_CONFIG_FILE` first, otherwise fall back to `~/.config/temporalio/temporal.toml`
        // when present so LaunchAgents and CLI commands resolve `[profile.factory]` consistently.
        let config_source = if std::env::var_os("TEMPORAL_CONFIG_FILE").is_none() {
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
            .config_file_profile(profile.to_string())
            .maybe_config_source(config_source)
            .build();
        let (conn, mut client) = ClientOptions::load_from_config(load_opts).map_err(|err| {
            TemporalConnectError::EnvConfig {
                profile: profile.to_string(),
                message: err.to_string(),
            }
        })?;
        if let Some(ns) = namespace {
            client.namespace = ns.to_string();
        }
        (conn, client)
    };

    Client::connect(conn_opts, client_opts)
        .await
        .map_err(|err| TemporalConnectError::Connect(err.to_string()))
}
