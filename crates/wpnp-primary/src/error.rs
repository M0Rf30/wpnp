//! Node errors.

/// Errors of [`PrimaryNode`](crate::PrimaryNode).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Binding or another socket operation failed.
    #[error("socket error: {0}")]
    Io(#[from] std::io::Error),
    /// A wait ran out before the awaited state was reached.
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
    /// [`NodeHandle::local_user`](crate::NodeHandle::local_user) was called while the previous
    /// local user is still attached.
    #[error("the node's local user is already attached")]
    LocalUserInUse,
    /// The local user's session could not be set up.
    #[error("local user: {0}")]
    LocalUser(#[source] Box<wpnp_net::Error>),
    /// The node has stopped.
    #[error("the node has stopped")]
    Stopped,
}

/// Result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;
