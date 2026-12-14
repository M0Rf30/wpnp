//! The messages of a secondary session as one pair of enums.
//!
//! A secondary ↔ primary TCP session carries three message families on one stream: the
//! secondary protocol ([`crate::secondary`], 03-secondary), the transfer signalling
//! `0x1F40`–`0x1FFF` ([`crate::transfer::signal`], 05-transfer §2) and the channel-list
//! messages `0x238D`/`0x238E` ([`crate::chat::ListRequest`], [`crate::chat::ListEntry`],
//! 06-chat §10). [`ToPrimary`] decodes everything a primary receives from a secondary (S→P) and
//! [`FromPrimary`] everything a secondary receives (P→S), each with one `from_frame`, so a session
//! never has to route by ID range itself.
//!
//! The chat host connection (client ↔ host, 06-chat) is a different stream and has its own
//! [`HostMessage`](crate::chat::HostMessage) / [`ClientMessage`](crate::chat::ClientMessage);
//! note that `0x13ED` is [`FromPrimary::PmStatus`] here and the new-client marker there.
//!
//! ```
//! use wpnp_proto::session::{FromPrimary, ToPrimary};
//! use wpnp_proto::secondary::Keepalive;
//!
//! let frame = ToPrimary::Keepalive(Keepalive).to_frame()?;
//! assert_eq!(frame.id, 0xFDE8);
//! // Both directions decode a keepalive; an ID nobody defines is kept as `Unknown`.
//! assert!(matches!(FromPrimary::from_frame(&frame)?, FromPrimary::Keepalive(_)));
//! # Ok::<(), wpnp_proto::Error>(())
//! ```

use crate::Payload;
use crate::chat::{ListEntry, ListRequest};
use crate::error::Result;
use crate::frame::Frame;
use crate::secondary::{
    AltPrimaries, AnnounceName, BrowseDone, BrowseEnd, BrowseEntry, BrowseRequest, ClientId,
    HashSearch, IndexAddFile, IndexAddFolder, IndexRemoveFile, IndexRemoveFolder, Keepalive,
    KeywordSearch, Login, PmAck, PmDelivery, PmStatus, PrimaryRenamed, RenameQueued, SearchResult,
    SecondaryWhoisReply, SendPm, SetQueueStatus, StopSearch, Whois, WhoisFailed, id as sid,
};
use crate::transfer::{
    QueuePosition, RequestFile, RequestPush, StartTransfer, TransferFailure, UploadCancelled,
    UploadQueued, UploadReady, UploadRefused, UploadRequest, id as tid,
};

macro_rules! message_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $var:ident($ty:ty) = $id:path, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $var($ty), )*
            /// A message ID this enum does not define; receivers ignore these (03-secondary §3).
            Unknown(Frame),
        }

        impl $name {
            /// Decode a frame by its ID. IDs this enum does not define yield
            /// [`Self::Unknown`]; a known ID with a malformed payload is an error (the caller
            /// ignores the packet or closes the connection, as the spec says per message).
            pub fn from_frame(frame: &Frame) -> Result<Self> {
                match frame.id {
                    $( $id => Ok(Self::$var(<$ty as Payload>::decode_bytes(&frame.payload)?)), )*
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
                            return Err(crate::Error::PayloadTooLong {
                                len: payload.len(),
                                max: crate::frame::MAX_PAYLOAD,
                            });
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
    /// A message a secondary (or local client) sends to its primary (S→P), as the primary
    /// decodes it.
    ToPrimary {
        /// `0x03E9` login (03-secondary §7.2).
        Login(Login) = sid::LOGIN,
        /// `0x0384` queue status (§7.4).
        QueueStatus(SetQueueStatus) = sid::QUEUE_STATUS,
        /// `0x038D` name announcement (§7.6).
        AnnounceName(AnnounceName) = sid::ANNOUNCE_NAME,
        /// `0x038E` rename while queued (§7.6).
        RenameQueued(RenameQueued) = sid::RENAME_QUEUED,
        /// `0x0FA1` add one file (§12.1).
        IndexAddFile(IndexAddFile) = sid::INDEX_ADD_FILE,
        /// `0x0FA2` remove one file (§12.2).
        IndexRemoveFile(IndexRemoveFile) = sid::INDEX_REMOVE_FILE,
        /// `0x0FA3` add a folder (§12.3).
        IndexAddFolder(IndexAddFolder) = sid::INDEX_ADD_FOLDER,
        /// `0x0FA4` remove a folder (§12.4).
        IndexRemoveFolder(IndexRemoveFolder) = sid::INDEX_REMOVE_FOLDER,
        /// `0x1389` whois (§9.1).
        Whois(Whois) = sid::WHOIS,
        /// `0x13EC` send PM (§10.1).
        SendPm(SendPm) = sid::SEND_PM,
        /// `0x144F` PM acknowledge (§10.3).
        PmAck(PmAck) = sid::PM_ACK,
        /// `0x1771` keyword search (§8.1).
        KeywordSearch(KeywordSearch) = sid::KEYWORD_SEARCH,
        /// `0x1772` hash search (§8.2).
        HashSearch(HashSearch) = sid::HASH_SEARCH,
        /// `0x1775` stop search (§8.6).
        StopSearch(StopSearch) = sid::STOP_SEARCH,
        /// `0x1B59` browse request (§11.1).
        BrowseRequest(BrowseRequest) = sid::BROWSE_REQUEST,
        /// `0x1B5A` browse end (§11.4).
        BrowseEnd(BrowseEnd) = sid::BROWSE_END,
        /// `0xFDE8` keepalive (§7.7).
        Keepalive(Keepalive) = sid::KEEPALIVE,
        /// `0x1F41` request a file (05-transfer §2.1).
        RequestFile(RequestFile) = tid::REQUEST_FILE,
        /// `0x1F4A` request an incoming push (05-transfer §2.2).
        RequestPush(RequestPush) = tid::REQUEST_PUSH,
        /// `0x1F54` upload refused (05-transfer §2.3).
        UploadRefused(UploadRefused) = tid::UPLOAD_REFUSED,
        /// `0x1F5E` upload queued (05-transfer §2.4).
        UploadQueued(UploadQueued) = tid::UPLOAD_QUEUED,
        /// `0x1F68` upload ready (05-transfer §2, layout **UNVERIFIED**).
        UploadReady(UploadReady) = tid::UPLOAD_READY,
        /// `0x238D` channel list request (06-chat §10.1).
        ListRequest(ListRequest) = crate::chat::id::LIST_REQUEST,
    }
}

message_enum! {
    /// A message a primary sends to a secondary (P→S), as the secondary decodes it.
    FromPrimary {
        /// `0x0460` client ID (03-secondary §7.3).
        ClientId(ClientId) = sid::CLIENT_ID,
        /// `0x039D` primary renamed (§7.5).
        PrimaryRenamed(PrimaryRenamed) = sid::PRIMARY_RENAMED,
        /// `0x03A1` alternative primaries (§7.8).
        AltPrimaries(AltPrimaries) = sid::ALT_PRIMARIES,
        /// `0x138A` whois reply (§9.2).
        WhoisReply(SecondaryWhoisReply) = sid::WHOIS_REPLY,
        /// `0x138B` whois failure (§9.3).
        WhoisFailed(WhoisFailed) = sid::WHOIS_FAILED,
        /// `0x13ED` PM status (§10.4).
        PmStatus(PmStatus) = sid::PM_STATUS,
        /// `0x13F6` PM delivery (§10.2).
        PmDelivery(PmDelivery) = sid::PM_DELIVERY,
        /// `0x177A` search result (§8.5).
        SearchResult(SearchResult) = sid::SEARCH_RESULT,
        /// `0x1BBC` browse entry (§11.2).
        BrowseEntry(BrowseEntry) = sid::BROWSE_ENTRY,
        /// `0x1BC6` browse finished (§11.3).
        BrowseFinished(BrowseDone) = sid::BROWSE_FINISHED,
        /// `0x1BD0` browse finished, alternative ID (§11.3).
        BrowseFinishedAlt(BrowseDone) = sid::BROWSE_FINISHED_ALT,
        /// `0xFDE8` keepalive (§7.7).
        Keepalive(Keepalive) = sid::KEEPALIVE,
        /// `0x1FA4` failure or busy text (05-transfer §2.5).
        TransferFailure(TransferFailure) = tid::FAILURE,
        /// `0x1FAE` upload cancelled (05-transfer §2.6).
        UploadCancelled(UploadCancelled) = tid::UPLOAD_CANCELLED,
        /// `0x1FB8` upload request (05-transfer §2.7).
        UploadRequest(UploadRequest) = tid::UPLOAD_REQUEST,
        /// `0x1FC2` start download (05-transfer §2.8).
        StartDownload(StartTransfer) = tid::START_DOWNLOAD,
        /// `0x1FCC` queue position (05-transfer §2.9).
        QueuePosition(QueuePosition) = tid::QUEUE_POSITION,
        /// `0x1FD6` start upload (05-transfer §2.8).
        StartUpload(StartTransfer) = tid::START_UPLOAD,
        /// `0x238E` channel list entry (06-chat §10.2).
        ListEntry(ListEntry) = crate::chat::id::LIST_ENTRY,
    }
}
