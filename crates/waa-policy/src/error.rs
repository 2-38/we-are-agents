use thiserror::Error;

/// Sanitized policy/guardrail error that never embeds raw secrets, API keys,
/// webhook URLs, or untrusted peer bodies.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("{0}")]
    Config(String),

    #[error("{0}")]
    Validation(String),

    #[error("{0}")]
    Storage(String),

    #[error("{0}")]
    Dlp(String),

    #[error("{0}")]
    ProjectionRejected(String),

    #[error("{0}")]
    RateLimited(String),
}

impl PolicyError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    pub fn validation(msg: impl Into<String>) -> Self {
        Self::Validation(msg.into())
    }

    pub fn storage(msg: impl Into<String>) -> Self {
        Self::Storage(msg.into())
    }

    pub fn dlp(msg: impl Into<String>) -> Self {
        Self::Dlp(msg.into())
    }

    pub fn projection_rejected(msg: impl Into<String>) -> Self {
        Self::ProjectionRejected(msg.into())
    }

    pub fn rate_limited(msg: impl Into<String>) -> Self {
        Self::RateLimited(msg.into())
    }
}
