use std::io;
use thiserror::Error;

/// A sanitized core error that never embeds raw secrets, invite tickets, or upstream error blobs.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{0}")]
    Validation(String),

    #[error("{0}")]
    Bootstrap(String),

    #[error("{0}")]
    Runtime(String),

    #[error("{0}")]
    Io(String),
}

impl CoreError {
    pub fn validation(msg: impl Into<String>) -> Self {
        Self::Validation(msg.into())
    }

    pub fn bootstrap(msg: impl Into<String>) -> Self {
        Self::Bootstrap(msg.into())
    }

    pub fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }

    pub fn io(msg: impl Into<String>) -> Self {
        Self::Io(msg.into())
    }
}

/// Errors from communicating with the local Reason Network daemon Unix socket.
#[derive(Debug, Error)]
pub enum ReasonError {
    #[error("{0}")]
    Disconnected(String),

    #[error("{0}")]
    Protocol(String),

    #[error("Engine transport I/O error")]
    Io(#[source] io::Error),
}

impl ReasonError {
    /// Returns true if the error represents a transient connection/socket outage
    /// that a persistent sidecar may recover from after backoff.
    pub fn is_recoverable_transport(&self) -> bool {
        match self {
            Self::Disconnected(_) => true,
            Self::Protocol(_) => false,
            Self::Io(err) => matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::Interrupted
                    | io::ErrorKind::UnexpectedEof
            ),
        }
    }
}
