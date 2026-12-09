use thiserror::Error;

/// Errors returned when parsing or validating factory configuration files.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to parse TOML syntax or deserialize fields (including unknown fields).
    #[error("configuration parse error: {0}")]
    Parse(#[from] toml::de::Error),

    /// Semantic invariant violation after deserialization.
    #[error("configuration validation error: {0}")]
    Validation(String),
}

impl ConfigError {
    pub(crate) fn validation(msg: impl Into<String>) -> Self {
        Self::Validation(msg.into())
    }
}
