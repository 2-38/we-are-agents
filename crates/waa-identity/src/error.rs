use thiserror::Error;

/// A local configuration or signing failure, without secret-bearing details.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct IdentityError(pub String);

impl IdentityError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}
