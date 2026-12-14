//! Errors of the programmatic API of a running [`Server`](super::Server).

use super::store::StoreError;

/// Why a control operation ([`Server::kick`](super::Server::kick),
/// [`Server::register_account`](super::Server::register_account), …) or a settings change did
/// not happen.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ControlError {
    /// Nobody of that nick is online.
    #[error("{0} is not online")]
    NotOnline(String),
    /// The nick is neither online nor registered.
    #[error("{0} is not a known user")]
    UnknownUser(String),
    /// The nick is not registered.
    #[error("{0} is not registered")]
    NotRegistered(String),
    /// The nick is not a valid nick of this server.
    #[error("invalid nick")]
    InvalidNick,
    /// The name is not a valid channel name.
    #[error("{0} is not a valid channel name")]
    InvalidChannel(String),
    /// The channel exists already.
    #[error("{0} exists already")]
    ChannelExists(String),
    /// The channel does not exist.
    #[error("{0} does not exist")]
    NoSuchChannel(String),
    /// The ban target is empty or contains blanks: a ban names a nick, an address pattern or
    /// `nick!pattern`.
    #[error("a ban target is a nick, an address pattern or nick!pattern")]
    InvalidBanTarget,
    /// There is no ban on that target.
    #[error("{0} is not banned")]
    NotBanned(String),
    /// The peer is not in the configuration.
    #[error("{0} is not a configured peer")]
    UnknownPeer(String),
    /// The `810` variable does not exist.
    #[error("no such variable")]
    UnknownVariable(String),
    /// The value does not parse as the variable's type.
    #[error("invalid value")]
    InvalidValue(String),
    /// The account store refused the change.
    #[error("account store: {0}")]
    Store(#[from] StoreError),
    /// The server is shutting down or its dial queue is full.
    #[error("the server cannot take the request now")]
    Busy,
}
