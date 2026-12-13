//! Configuration of a secondary client.

use std::time::Duration;

use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::types::{LineType, QueueStatus, RawString};

use crate::conn::HandshakeOptions;

/// One file of the shared-file index uploaded at login (`0x0FA1`, 03-secondary §12.1).
pub type ShareEntry = IndexAddFile;

/// Parameters of a secondary session. Every timer defaults to the value of the spec.
#[derive(Clone, Debug)]
pub struct SecondaryConfig {
    /// Base user name sent in `0x03E9` (03-secondary §4). The primary appends `_<client ID>`.
    /// A name that is shorter than 5 bytes or does not end in three digits gets random digits
    /// appended by the client (not the primary), so that the assigned name is known.
    pub name: RawString,
    /// Connection speed announced at login.
    pub line_type: LineType,
    /// TCP port that accepts incoming transfers; `0` when firewalled.
    pub port: u16,
    /// Initial `0x0384` queue status text.
    pub queue_status: QueueStatus,
    /// Send `0x038D` with the assigned name after login. The primary only keeps the text for a
    /// later [`rename_queued`](super::Secondary::rename_queued) (`0x038E`) notice and never
    /// shows it (03-secondary §7.6), so leave this off unless you intend to rename.
    pub announce_name: bool,
    /// The files to upload to the primary's index after login.
    pub share: Vec<ShareEntry>,
    /// Handshake and TCP connect limits.
    pub handshake: HandshakeOptions,
    /// Time from sending `0x03E9` to receiving `0x0460`.
    pub login_timeout: Duration,
    /// Send `0xFDE8` after this much sending silence (03-secondary §7.7: 60 s).
    pub keepalive_interval: Duration,
    /// Drop the connection after this much receiving silence (the original client: 360 s).
    pub idle_timeout: Duration,
    /// Limit for writing one frame to the socket.
    pub write_timeout: Duration,
    /// Index entries sent per tick of the index upload.
    pub index_batch: usize,
    /// Time between index upload ticks (03-secondary §3: the upload is low priority).
    pub index_interval: Duration,
    /// How long `whois` and `send_pm` wait for the primary's answer.
    pub request_timeout: Duration,
    /// Overall deadline of one browse, from the request to the end marker. A primary that keeps
    /// sending entries cannot extend it.
    pub browse_timeout: Duration,
    /// Most entries one browse collects; more fails it with [`Error::TooLarge`](crate::Error).
    pub max_browse_entries: usize,
    /// Searches allowed per 60 s window; the primary drops more than 50 (03-secondary §8.1).
    pub max_searches_per_minute: usize,
    /// Identical queries allowed per 60 s window; the primary drops more than 4.
    pub max_identical_searches_per_minute: usize,
    /// Searches that may run at the same time. The primary tracks only 8 per connection and a
    /// ninth wipes its table, so starting one more halts the oldest.
    pub max_active_searches: usize,
    /// Nodes tried by [`Secondary::connect_nodes`](super::Secondary::connect_nodes) before it
    /// gives up.
    pub max_attempts: usize,
}

impl SecondaryConfig {
    /// A configuration for a firewalled client named `name` with an empty share.
    #[must_use]
    pub fn new(name: RawString) -> Self {
        Self {
            name,
            line_type: LineType::Dsl,
            port: 0,
            queue_status: QueueStatus::available(1, 1),
            announce_name: false,
            share: Vec::new(),
            handshake: HandshakeOptions::default(),
            login_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(360),
            write_timeout: Duration::from_secs(30),
            index_batch: 64,
            index_interval: Duration::from_millis(100),
            request_timeout: Duration::from_secs(15),
            browse_timeout: Duration::from_secs(120),
            max_browse_entries: 100_000,
            max_searches_per_minute: 50,
            max_identical_searches_per_minute: 4,
            max_active_searches: 8,
            max_attempts: 16,
        }
    }
}
