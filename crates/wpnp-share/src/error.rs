//! The error type of the share index.

use std::io;

/// Result alias using [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Errors of the share index.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// File system error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The share configuration is not usable.
    #[error("invalid share configuration: {0}")]
    Config(String),
    /// Another task panicked or was cancelled while holding the work.
    #[error("background task failed: {0}")]
    Task(String),
}
