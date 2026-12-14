//! Node errors.

/// Errors of [`PrimaryNode`](crate::PrimaryNode).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Binding or another socket operation failed.
    #[error("socket error: {0}")]
    Io(#[from] std::io::Error),
    /// The node has stopped.
    #[error("the node has stopped")]
    Stopped,
}

/// Result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;
