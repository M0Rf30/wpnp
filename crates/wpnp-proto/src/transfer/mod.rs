//! Transfer signalling and the direct transfer connection (05-transfer).
//!
//! * [`signal`] — the S↔P messages `0x1F41 … 0x1FD6` (05-transfer §2) and the status texts they
//!   carry.
//! * [`relay`] — the UDP `M` exchange with which primaries carry those messages to each other
//!   (05-transfer §3): packet forms and the five subtype bodies.
//! * [`direct`] — the request and response texts of the plain-text direct connection and the
//!   range records (05-transfer §4).
//!
//! Everything here is pure data: no sockets, no timers, no randomness. The timer values of
//! §3.2 are exported as constants in [`relay`] for the code that runs the state machines.

pub mod direct;
pub mod relay;
pub mod signal;

pub use signal::{
    FailureKind, QueuePosition, RefusalStatus, RequestFile, RequestPush, StartTransfer,
    TransferFailure, UploadCancelled, UploadQueued, UploadReady, UploadRefused, UploadRequest,
};

use crate::Payload;
use crate::error::Result;
use crate::frame::Frame;

/// Message IDs of the transfer family (05-transfer §2).
pub mod id {
    /// `0x1F41` request a file, D→PD.
    pub const REQUEST_FILE: u16 = 0x1F41;
    /// `0x1F4A` request an incoming push, D→PD.
    pub const REQUEST_PUSH: u16 = 0x1F4A;
    /// `0x1F54` upload refused / busy, U→PU.
    pub const UPLOAD_REFUSED: u16 = 0x1F54;
    /// `0x1F5E` queue status, U→PU.
    pub const UPLOAD_QUEUED: u16 = 0x1F5E;
    /// `0x1F68` upload ready, U→PU.
    pub const UPLOAD_READY: u16 = 0x1F68;
    /// `0x1FA4` failure / busy text, P→D.
    pub const FAILURE: u16 = 0x1FA4;
    /// `0x1FAE` upload cancelled, P→U.
    pub const UPLOAD_CANCELLED: u16 = 0x1FAE;
    /// `0x1FB8` upload request, P→U.
    pub const UPLOAD_REQUEST: u16 = 0x1FB8;
    /// `0x1FC2` start download, P→D.
    pub const START_DOWNLOAD: u16 = 0x1FC2;
    /// `0x1FCC` queue position, P→D.
    pub const QUEUE_POSITION: u16 = 0x1FCC;
    /// `0x1FD6` start upload, P→U.
    pub const START_UPLOAD: u16 = 0x1FD6;

    /// First ID of the transfer range.
    pub const FIRST: u16 = 0x1F40;
    /// Last ID of the transfer range.
    pub const LAST: u16 = 0x1FFF;

    /// Whether `id` lies in the transfer range `0x1F40..=0x1FFF`.
    #[must_use]
    pub fn is_transfer(id: u16) -> bool {
        (FIRST..=LAST).contains(&id)
    }
}

/// Length limits of strings in the transfer messages (05-transfer §1, §2). A primary closes the
/// secondary connection when an S→P message exceeds them; a secondary drops the message.
pub mod limits {
    /// A node id string.
    pub const NODE: usize = 63;
    /// A user name.
    pub const NAME: usize = 61;
    /// A path.
    pub const PATH: usize = 900;
    /// The status text of `0x1FA4`.
    pub const STATUS: usize = 256;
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
        }

        impl $name {
            /// Decode a frame by its ID; `Ok(None)` for IDs this enum does not define. A known ID
            /// with a malformed payload is an error.
            pub fn from_frame(frame: &Frame) -> Result<Option<Self>> {
                match frame.id {
                    $( $id => Ok(Some(Self::$var(<$ty as Payload>::decode(&frame.payload)?))), )*
                    _ => Ok(None),
                }
            }

            /// The message ID.
            #[must_use]
            pub fn id(&self) -> u16 {
                match self {
                    $( Self::$var(_) => $id, )*
                }
            }

            /// Encode into a frame. Fails on limit violations and when the payload does not fit.
            pub fn to_frame(&self) -> Result<Frame> {
                match self {
                    $( Self::$var(m) => {
                        let payload = m.to_bytes()?;
                        if payload.len() > crate::frame::MAX_PAYLOAD {
                            return Err(crate::Error::PayloadTooLong { len: payload.len() });
                        }
                        Ok(Frame::new($id, payload))
                    } )*
                }
            }
        }
    };
}

message_enum! {
    /// A transfer message sent by a secondary or local client (S→P), as a primary decodes it.
    ClientMessage {
        /// `0x1F41` (§2.1).
        RequestFile(RequestFile) = id::REQUEST_FILE,
        /// `0x1F4A` (§2.2).
        RequestPush(RequestPush) = id::REQUEST_PUSH,
        /// `0x1F54` (§2.3).
        Refused(UploadRefused) = id::UPLOAD_REFUSED,
        /// `0x1F5E` (§2.4).
        Queued(UploadQueued) = id::UPLOAD_QUEUED,
        /// `0x1F68` (§2, layout **UNVERIFIED**, see [`UploadReady`]).
        Ready(UploadReady) = id::UPLOAD_READY,
    }
}

message_enum! {
    /// A transfer message sent by a primary (P→S), as a secondary decodes it.
    PrimaryMessage {
        /// `0x1FA4` (§2.5).
        Failure(TransferFailure) = id::FAILURE,
        /// `0x1FAE` (§2.6).
        Cancelled(UploadCancelled) = id::UPLOAD_CANCELLED,
        /// `0x1FB8` (§2.7).
        UploadRequest(UploadRequest) = id::UPLOAD_REQUEST,
        /// `0x1FC2` (§2.8).
        StartDownload(StartTransfer) = id::START_DOWNLOAD,
        /// `0x1FCC` (§2.9).
        QueuePosition(QueuePosition) = id::QUEUE_POSITION,
        /// `0x1FD6` (§2.8).
        StartUpload(StartTransfer) = id::START_UPLOAD,
    }
}
