//! Secondary ↔ primary session messages (03-secondary).
//!
//! Every message has its own type implementing [`Payload`]. Two enums dispatch a
//! [`Frame`] by ID: [`SecondaryMessage`] for what a secondary sends (S→P, decoded by a primary)
//! and [`PrimaryMessage`] for what a primary sends (P→S, decoded by a secondary). IDs a side does
//! not know decode to `Unknown`, which receivers ignore (03-secondary §3). Transfer IDs
//! `0x1F40`–`0x1FFF` and chat IDs are not covered here and also land in `Unknown`.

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
pub use user::{PmAck, PmDelivery, PmStatus, SendPm, Whois, WhoisFailed, WhoisReply};

use crate::Payload;
use crate::error::Result;
use crate::frame::Frame;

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

/// Sender-side length limits of the original primary (03-secondary §7, §8, §12). Messages a
/// primary receives are rejected on decode when they exceed these, and encoding them is refused.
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
}

macro_rules! message_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $var:ident($ty:ty) = $id:path, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub enum $name {
            $( $(#[$vmeta])* $var($ty), )*
            /// A message ID this enum does not define; receivers ignore these.
            Unknown(Frame),
        }

        impl $name {
            /// Decode a frame by its ID. Unknown IDs yield [`Self::Unknown`]; a known ID with a
            /// malformed payload is an error (the caller ignores the packet or closes the
            /// connection, as the spec says per message).
            pub fn from_frame(frame: &Frame) -> Result<Self> {
                match frame.id {
                    $( $id => Ok(Self::$var(<$ty as Payload>::decode(&frame.payload)?)), )*
                    _ => Ok(Self::Unknown(frame.clone())),
                }
            }

            /// The message ID.
            #[must_use]
            pub fn id(&self) -> u16 {
                match self {
                    $( Self::$var(_) => $id, )*
                    Self::Unknown(f) => f.id,
                }
            }

            /// Encode into a frame. Fails on sender-side limit violations and when the payload
            /// does not fit a frame.
            pub fn to_frame(&self) -> Result<Frame> {
                match self {
                    $( Self::$var(m) => {
                        let payload = m.to_bytes()?;
                        if payload.len() > crate::frame::MAX_PAYLOAD {
                            return Err(crate::Error::PayloadTooLong { len: payload.len() });
                        }
                        Ok(Frame::new($id, payload))
                    } )*
                    Self::Unknown(f) => Ok(f.clone()),
                }
            }
        }
    };
}

message_enum! {
    /// A message sent by a secondary (S→P), as a primary decodes it.
    SecondaryMessage {
        /// `0x03E9` login (§7.2).
        Login(Login) = id::LOGIN,
        /// `0x0384` queue status (§7.4).
        QueueStatus(SetQueueStatus) = id::QUEUE_STATUS,
        /// `0x038D` name announcement (§7.6).
        AnnounceName(AnnounceName) = id::ANNOUNCE_NAME,
        /// `0x038E` rename while queued (§7.6).
        RenameQueued(RenameQueued) = id::RENAME_QUEUED,
        /// `0x0FA1` add one file (§12.1).
        IndexAddFile(IndexAddFile) = id::INDEX_ADD_FILE,
        /// `0x0FA2` remove one file (§12.2).
        IndexRemoveFile(IndexRemoveFile) = id::INDEX_REMOVE_FILE,
        /// `0x0FA3` add a folder (§12.3).
        IndexAddFolder(IndexAddFolder) = id::INDEX_ADD_FOLDER,
        /// `0x0FA4` remove a folder (§12.4).
        IndexRemoveFolder(IndexRemoveFolder) = id::INDEX_REMOVE_FOLDER,
        /// `0x1389` whois (§9.1).
        Whois(Whois) = id::WHOIS,
        /// `0x13EC` send PM (§10.1).
        SendPm(SendPm) = id::SEND_PM,
        /// `0x144F` PM acknowledge (§10.3).
        PmAck(PmAck) = id::PM_ACK,
        /// `0x1771` keyword search (§8.1).
        KeywordSearch(KeywordSearch) = id::KEYWORD_SEARCH,
        /// `0x1772` hash search (§8.2).
        HashSearch(HashSearch) = id::HASH_SEARCH,
        /// `0x1775` stop search (§8.6).
        StopSearch(StopSearch) = id::STOP_SEARCH,
        /// `0x1B59` browse request (§11.1).
        BrowseRequest(BrowseRequest) = id::BROWSE_REQUEST,
        /// `0x1B5A` browse end (§11.4).
        BrowseEnd(BrowseEnd) = id::BROWSE_END,
        /// `0xFDE8` keepalive (§7.7).
        Keepalive(Keepalive) = id::KEEPALIVE,
    }
}

message_enum! {
    /// A message sent by a primary (P→S), as a secondary decodes it.
    PrimaryMessage {
        /// `0x0460` client ID (§7.3).
        ClientId(ClientId) = id::CLIENT_ID,
        /// `0x039D` primary renamed (§7.5).
        PrimaryRenamed(PrimaryRenamed) = id::PRIMARY_RENAMED,
        /// `0x03A1` alternative primaries (§7.8).
        AltPrimaries(AltPrimaries) = id::ALT_PRIMARIES,
        /// `0x138A` whois reply (§9.2).
        WhoisReply(WhoisReply) = id::WHOIS_REPLY,
        /// `0x138B` whois failure (§9.3).
        WhoisFailed(WhoisFailed) = id::WHOIS_FAILED,
        /// `0x13ED` PM status (§10.4).
        PmStatus(PmStatus) = id::PM_STATUS,
        /// `0x13F6` PM delivery (§10.2).
        PmDelivery(PmDelivery) = id::PM_DELIVERY,
        /// `0x177A` search result (§8.5).
        SearchResult(SearchResult) = id::SEARCH_RESULT,
        /// `0x1BBC` browse entry (§11.2).
        BrowseEntry(BrowseEntry) = id::BROWSE_ENTRY,
        /// `0x1BC6` browse finished (§11.3).
        BrowseFinished(BrowseDone) = id::BROWSE_FINISHED,
        /// `0x1BD0` browse finished, alternative ID (§11.3).
        BrowseFinishedAlt(BrowseDone) = id::BROWSE_FINISHED_ALT,
        /// `0xFDE8` keepalive (§7.7).
        Keepalive(Keepalive) = id::KEEPALIVE,
    }
}
