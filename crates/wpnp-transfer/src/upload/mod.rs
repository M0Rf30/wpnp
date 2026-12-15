//! The upload server (05-transfer §2, §4, §5): slots, queue, S↔P notifications and the data
//! connections of GET and push.

mod hub;
mod policy;
mod sched;

use std::sync::Arc;
use std::time::Duration;

use wpnp_proto::types::{PeerId, RawString, UserName};

pub(crate) use hub::UploadHub;
pub use policy::{Admission, UploadPolicy};

/// Where an upload stands in the scheduler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UploadState {
    /// Waiting for a slot at this 1-based position.
    Queued {
        /// Position in the queue.
        position: u32,
    },
    /// A slot is reserved; waiting for the downloader to connect or for a push request.
    Ready,
    /// Data is flowing.
    Active,
}

/// One upload of the scheduler, as returned by
/// [`TransferManager::uploads`](crate::TransferManager::uploads).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UploadInfo {
    /// The id used in the events of this upload.
    pub id: u64,
    /// The remote user.
    pub user: UserName,
    /// The downloader's primary node (its address, from the request; `PeerId::addr` may be
    /// `None`).
    pub node: PeerId,
    /// The shared path.
    pub path: RawString,
    /// File size.
    pub size: u64,
    /// Where it stands.
    pub state: UploadState,
    /// Bytes sent so far (0 until data flows).
    pub sent: u64,
}

/// The limits of the upload server that can change while it runs, as returned by
/// [`TransferManager::upload_limits`](crate::TransferManager::upload_limits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UploadLimits {
    /// [`UploadConfig::slots`].
    pub slots: usize,
    /// [`UploadConfig::per_user_max`].
    pub per_user_max: usize,
    /// [`UploadConfig::max_queue`].
    pub max_queue: usize,
}

/// Limits and timers of the upload server.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct UploadConfig {
    /// Simultaneous uploads (also the slot count announced in the queue status text).
    pub slots: usize,
    /// Simultaneous uploads (including reserved slots) per remote user.
    pub per_user_max: usize,
    /// Running and reserved transfers one remote node (primary address) may hold, whatever user
    /// names it uses.
    pub per_node_max: usize,
    /// Reserved transfers of one remote node that nobody has connected for yet.
    pub per_node_ready_max: usize,
    /// Queue entries one remote node may hold.
    pub per_node_queue_max: usize,
    /// Requests that may wait in the queue.
    pub max_queue: usize,
    /// Files below this size may use twice the slots, so a small file does not wait behind big
    /// ones.
    pub small_file_limit: u64,
    /// A reserved slot nobody claims is released after this long (05-transfer §5).
    pub ready_timeout: Duration,
    /// A connection that moves no data for this long is closed.
    pub idle_timeout: Duration,
    /// Time to read the request line after `GET`/`SEND`.
    pub request_timeout: Duration,
    /// Time to open the connection of a push.
    pub connect_timeout: Duration,
    /// Time to wait for the greeting digit of a push connection.
    pub greeting_timeout: Duration,
    /// Decides which requests are served; `None` serves every request for a shared file by the
    /// scheduler's rules. Replaceable later with
    /// [`TransferManager::set_upload_policy`](crate::TransferManager::set_upload_policy).
    pub policy: Option<Arc<dyn UploadPolicy>>,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            slots: 4,
            per_user_max: 2,
            per_node_max: 3,
            per_node_ready_max: 2,
            per_node_queue_max: 10,
            max_queue: 100,
            small_file_limit: 32 * 1024,
            ready_timeout: Duration::from_mins(12),
            idle_timeout: Duration::from_secs(150),
            request_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
            greeting_timeout: Duration::from_secs(8),
            policy: None,
        }
    }
}
