//! The upload server (05-transfer §2, §4, §5): slots, queue, S↔P notifications and the data
//! connections of GET and push.

mod hub;
mod sched;
pub(crate) mod serve;

use std::time::Duration;

pub(crate) use hub::UploadHub;

/// Limits and timers of the upload server.
#[derive(Clone, Debug)]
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
        }
    }
}
