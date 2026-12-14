//! The crate error type.

use std::io;

use crate::proto::Text;

/// Result alias of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in the OpenNap crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Socket or file failure.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// A frame announced or carried more payload than the transport allows.
    #[error("payload of {0} bytes does not fit a frame")]
    FrameTooLong(usize),
    /// A payload does not follow the message's syntax (07 §1.1).
    #[error("malformed message {ty}: {reason}")]
    Malformed {
        /// Message number.
        ty: u16,
        /// What is wrong.
        reason: &'static str,
    },
    /// A speed outside the enum of 07 §1.2 (servers answer `<n>: invalid speed`).
    #[error("{0}: invalid speed")]
    InvalidSpeed(u32),
    /// The server refused the login (`0`, `10` or `404` before `3`).
    #[error("login refused: {0}")]
    LoginRefused(Text),
    /// The server did not answer in time.
    #[error("timed out: {0}")]
    Timeout(&'static str),
    /// The connection is closed (or the client has been shut down).
    #[error("connection closed")]
    Closed,
    /// The server sent something that is not allowed at this point of the conversation.
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    /// The request cannot be made (wrong state, bad argument).
    #[error("invalid request: {0}")]
    Invalid(&'static str),
    /// A server-side refusal carried as text (`404`, `206`, ...).
    #[error("refused by server: {0}")]
    Refused(Text),
    /// A transfer was cancelled by its owner ([`Download::cancel`](crate::client::Download::cancel),
    /// [`DataServer::cancel_upload`](crate::client::DataServer::cancel_upload)).
    #[error("cancelled")]
    Cancelled,
    /// A direct transfer failed.
    #[error("transfer failed: {0}")]
    Transfer(String),
}
