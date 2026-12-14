//! Secondary ↔ primary session messages (03-secondary).
//!
//! Every message has its own type implementing [`Payload`](crate::Payload). To decode a frame by
//! ID use [`crate::session::ToPrimary`] (what a secondary sends, S→P) and
//! [`crate::session::FromPrimary`] (what a primary sends, P→S): they cover this module, the
//! transfer signalling and the channel-list messages in one `from_frame`.

mod browse;
mod index;
mod search;
mod session;
mod user;

pub use browse::{BrowseDone, BrowseEnd, BrowseEntry, BrowseRequest};
pub use index::{
    IndexAddFile, IndexAddFolder, IndexFolderFile, IndexRemoveFile, IndexRemoveFolder,
};
pub use search::{HashSearch, KeywordSearch, SearchResult, StopSearch};
pub use session::{
    AltPrimaries, AnnounceName, ClientId, Keepalive, Login, PrimaryRenamed, RenameQueued,
    SetQueueStatus,
};
pub use user::{PmAck, PmDelivery, PmStatus, SecondaryWhoisReply, SendPm, Whois, WhoisFailed};

/// Message IDs (03-secondary §14).
pub mod id {
    /// `0x0384` queue status, S→P.
    pub const QUEUE_STATUS: u16 = 0x0384;
    /// `0x038D` name announcement, S→P.
    pub const ANNOUNCE_NAME: u16 = 0x038D;
    /// `0x038E` rename while queued, S→P.
    pub const RENAME_QUEUED: u16 = 0x038E;
    /// `0x039D` primary renamed, P→S.
    pub const PRIMARY_RENAMED: u16 = 0x039D;
    /// `0x03A1` alternative primaries, P→S.
    pub const ALT_PRIMARIES: u16 = 0x03A1;
    /// `0x03E9` login, S→P.
    pub const LOGIN: u16 = 0x03E9;
    /// `0x0460` client ID, P→S.
    pub const CLIENT_ID: u16 = 0x0460;
    /// `0x0FA1` add one file, S→P.
    pub const INDEX_ADD_FILE: u16 = 0x0FA1;
    /// `0x0FA2` remove one file, S→P.
    pub const INDEX_REMOVE_FILE: u16 = 0x0FA2;
    /// `0x0FA3` add a folder, S→P.
    pub const INDEX_ADD_FOLDER: u16 = 0x0FA3;
    /// `0x0FA4` remove a folder, S→P.
    pub const INDEX_REMOVE_FOLDER: u16 = 0x0FA4;
    /// `0x1389` whois, S→P.
    pub const WHOIS: u16 = 0x1389;
    /// `0x138A` whois reply, P→S.
    pub const WHOIS_REPLY: u16 = 0x138A;
    /// `0x138B` whois failure, P→S.
    pub const WHOIS_FAILED: u16 = 0x138B;
    /// `0x13EC` send PM, S→P.
    pub const SEND_PM: u16 = 0x13EC;
    /// `0x13ED` PM status, P→S.
    pub const PM_STATUS: u16 = 0x13ED;
    /// `0x13F6` PM delivery, P→S.
    pub const PM_DELIVERY: u16 = 0x13F6;
    /// `0x144F` PM acknowledge, S→P.
    pub const PM_ACK: u16 = 0x144F;
    /// `0x1771` keyword search, S→P.
    pub const KEYWORD_SEARCH: u16 = 0x1771;
    /// `0x1772` hash search, S→P.
    pub const HASH_SEARCH: u16 = 0x1772;
    /// `0x1775` stop search, S→P.
    pub const STOP_SEARCH: u16 = 0x1775;
    /// `0x177A` search result, P→S.
    pub const SEARCH_RESULT: u16 = 0x177A;
    /// `0x1B59` browse request, S→P.
    pub const BROWSE_REQUEST: u16 = 0x1B59;
    /// `0x1B5A` browse end, S→P.
    pub const BROWSE_END: u16 = 0x1B5A;
    /// `0x1BBC` browse entry, P→S.
    pub const BROWSE_ENTRY: u16 = 0x1BBC;
    /// `0x1BC6` browse finished, P→S.
    pub const BROWSE_FINISHED: u16 = 0x1BC6;
    /// `0x1BD0` browse finished (alternative ID), P→S.
    pub const BROWSE_FINISHED_ALT: u16 = 0x1BD0;
    /// `0xFDE8` keepalive, both directions.
    pub const KEEPALIVE: u16 = 0xFDE8;
}

/// Sender-side length limits of the original primary (03-secondary §7–§12). Messages a
/// primary receives (S→P) are rejected on decode when they exceed these, and encoding them is
/// refused. The violation is [`Error::TooLong`](crate::Error::TooLong); whether the primary then
/// drops the message or the connection is the receiver's decision, see
/// [`Error::is_limit_violation`](crate::Error::is_limit_violation).
pub mod limits {
    /// Base name in `0x03E9` / new name in `0x038E`.
    pub const LOGIN_NAME: usize = 61;
    /// Payload of `0x038D` / `0x038E`.
    pub const NAME_NOTIFY: usize = 96;
    /// Text of `0x0384`.
    pub const QUEUE_STATUS: usize = 200;
    /// Each string of `0x1771`.
    pub const SEARCH_STRING: usize = 400;
    /// Path in `0x0FA1`.
    pub const INDEX_PATH: usize = 1024;
    /// Folder and file names in `0x0FA3`.
    pub const INDEX_FOLDER_NAME: usize = 500;
    /// Peer ID string in `0x1389`, `0x13EC`, `0x144F`, `0x1B59` and `0x1B5A` (the spec's close
    /// threshold; the strings a primary writes itself are at most 63 bytes).
    pub const PEER_ID: usize = 64;
    /// Full user name in `0x1389`, `0x13EC`, `0x144F`, `0x1B59` and `0x1B5A`.
    pub const USER_NAME: usize = 61;
}

/// Check the peer ID and user name strings of a message a primary receives.
fn check_peer_user(
    msg: &'static str,
    peer: &crate::types::PeerId,
    user: &crate::types::UserName,
) -> crate::error::Result<()> {
    crate::wire::check_len(msg, "peer ID", peer.len(), limits::PEER_ID)?;
    crate::wire::check_len(msg, "user name", user.len(), limits::USER_NAME)
}
