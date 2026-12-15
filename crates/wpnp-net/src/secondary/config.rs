//! Configuration of a secondary client.

use std::time::Duration;

use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::types::{LineType, QueueStatus, RawString};

use crate::conn::HandshakeOptions;

/// One file of the shared-file index uploaded at login (`0x0FA1`, 03-secondary §12.1).
pub type ShareEntry = IndexAddFile;

/// Parameters of a secondary session. Every timer defaults to the value of the spec.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SecondaryConfig {
    /// Base user name sent in `0x03E9` (03-secondary §4). The primary appends `_<client ID>`.
    ///
    /// The client shapes the name first, so that the assigned name is known: it keeps at most
    /// the first 40 bytes; a name that is shorter than 5 bytes or does not end in three digits
    /// is cut to at most 37 bytes, padded with `x` to at least 2 bytes and given three random
    /// digits (105–956). `"bob"` becomes `"bobNNN"`, a 40-byte name without digits loses its last
    /// three bytes, and `"alice123"` is sent as it is. Read the result from
    /// [`SecondarySessionInfo::base_name`](super::SecondarySessionInfo) and `user_name`.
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
    /// Most entries one browse collects; more fails it with [`Error::TooLarge`](crate::Error::TooLarge).
    pub max_browse_entries: usize,
    /// Most bytes of file paths one browse collects (default 64 MiB); more fails it with
    /// [`Error::TooLarge`](crate::Error::TooLarge). Real paths are at most 900 bytes, so the
    /// entry cap alone would let a hostile peer fill memory with long paths.
    pub max_browse_bytes: usize,
    /// Searches allowed per 60 s window (default 10). A primary keeps 10 search slots per
    /// connection (04-primary §10.2); 03-secondary §8.1 says 50, see `docs/spec/QUESTIONS.md`,
    /// so the lower figure is used and a client never gets searches dropped.
    pub max_searches_per_minute: usize,
    /// Identical queries allowed per 60 s window; the primary drops more than 4.
    pub max_identical_searches_per_minute: usize,
    /// Searches that may run at the same time. The primary tracks only 8 per connection and a
    /// ninth wipes its table, so starting one more halts the oldest.
    pub max_active_searches: usize,
    /// Nodes tried by [`Secondary::connect_nodes`](super::Secondary::connect_nodes) before it
    /// gives up.
    pub max_attempts: usize,
    /// Total time [`Secondary::connect_nodes`](super::Secondary::connect_nodes) (and so
    /// `connect_via_caches`) may take over all its attempts (default 60 s).
    pub connect_deadline: Duration,
    /// Acknowledge private messages with `SENT` as soon as they arrive (default `true`). Turn it
    /// off to decide per message, with [`Secondary::ack_pm`](super::Secondary::ack_pm).
    pub auto_ack_pm: bool,
    /// Events buffered for the application (default 1024); beyond it the newest are dropped and
    /// reported as [`SecondaryEvent::Lagged`](super::SecondaryEvent::Lagged).
    pub event_queue: usize,
    /// Results buffered per search or browse (default 1024). A search drops further results
    /// ([`SearchStream::dropped`](super::SecondarySearchStream::dropped) counts them); a browse
    /// that overflows ends with [`Error::QueueFull`](crate::Error::QueueFull).
    pub result_queue: usize,
    /// Requests queued towards the session task (default 4096); beyond it requests fail with
    /// [`Error::QueueFull`](crate::Error::QueueFull).
    pub command_queue: usize,
    /// Index entries that may wait for the throttled upload (default 100 000);
    /// [`index_add`](super::Secondary::index_add) fails with
    /// [`Error::QueueFull`](crate::Error::QueueFull) beyond it. The entries of [`share`](Self::share)
    /// count until sent.
    pub index_queue: usize,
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
            max_browse_bytes: 64 << 20,
            max_searches_per_minute: 10,
            max_identical_searches_per_minute: 4,
            max_active_searches: 8,
            max_attempts: 16,
            connect_deadline: Duration::from_secs(60),
            auto_ack_pm: true,
            event_queue: 1024,
            result_queue: 1024,
            command_queue: 4096,
            index_queue: 100_000,
        }
    }
}
