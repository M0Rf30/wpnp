//! Configuration of a chat client.

use std::net::Ipv4Addr;
use std::time::Duration;

use wpnp_net::conn::HandshakeOptions;
use wpnp_proto::types::{LineType, UserName};

/// Parameters of a chat client. Every timer defaults to the value of the spec.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ChatClientConfig {
    /// The full WPN user name, `<nick>DDD_DDDDD` (06-chat §3.4): what the primary assigned.
    pub user_name: UserName,
    /// Connection speed announced in the login.
    pub line_type: LineType,
    /// The client's IPv4 as known to its primary; zeros when unknown (06-chat §3.3).
    pub ip: Ipv4Addr,
    /// The client's WPN/TCP port.
    pub port: u16,
    /// Number of files shared.
    pub files: u32,
    /// Handshake and TCP connect limits.
    pub handshake: HandshakeOptions,
    /// Time from the start of the connection to the host's confirmation of the join (the
    /// client's own `0x71`).
    pub join_timeout: Duration,
    /// Send `0xFDE8` after this much sending silence (06-chat §2.2: 300 s).
    pub keepalive_interval: Duration,
    /// Drop the connection after this much receiving silence (06-chat §2.2: about 360 s).
    pub idle_timeout: Duration,
    /// Give up on a write that makes no progress for this long and close the connection (a
    /// host that stopped reading).
    pub write_timeout: Duration,
    /// Redirects followed by [`ChatClient::connect`](super::ChatClient::connect) while joining.
    pub max_redirects: usize,
    /// Size of the event queue of [`ChatEvents`](super::ChatEvents). The user list of the
    /// channel arrives as events before the join completes, so it must be larger than the
    /// number of users a channel can have; see there for what happens when it is full.
    pub event_capacity: usize,
    /// Size of the queue of frames [`ChatClient`](super::ChatClient) has accepted but not yet
    /// written; a full queue makes the send methods fail with [`Error::QueueFull`](crate::Error::QueueFull).
    pub send_capacity: usize,
    /// MOTD lines [`ChatClient::motd`](super::ChatClient::motd) keeps; when a host sends more
    /// (or sends the MOTD again) the oldest lines are dropped.
    pub max_motd_lines: usize,
}

impl ChatClientConfig {
    /// A configuration for the user `user_name` with unknown address and no shared files.
    #[must_use]
    pub fn new(user_name: UserName) -> Self {
        Self {
            user_name,
            line_type: LineType::Dsl,
            ip: Ipv4Addr::UNSPECIFIED,
            port: 0,
            files: 0,
            handshake: HandshakeOptions::default(),
            join_timeout: Duration::from_secs(20),
            keepalive_interval: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(360),
            write_timeout: Duration::from_secs(30),
            max_redirects: 3,
            event_capacity: 4096,
            send_capacity: 256,
            max_motd_lines: 128,
        }
    }
}
