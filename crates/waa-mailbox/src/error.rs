use thiserror::Error;
use waa_core::{CoreError, NetworkError};
use waa_identity::IdentityError;

#[derive(Debug, Error)]
pub enum MailboxError {
    #[error("{0}")]
    Message(String),

    #[error(transparent)]
    Identity(#[from] IdentityError),

    #[error(transparent)]
    Network(#[from] NetworkError),

    #[error(transparent)]
    Core(#[from] CoreError),
}

impl MailboxError {
    pub fn msg(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }
}
