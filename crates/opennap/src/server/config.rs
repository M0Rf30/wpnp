//! Server configuration, link peers and the `810` variable table.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use super::error::ControlError;
use crate::proto::Level;

/// A channel that exists without members (07 §7: the `channels` file).
///
/// Build one with [`ChannelDef::new`] and assign the fields you need.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ChannelDef {
    /// Name, including the `#`/`&` prefix.
    pub name: String,
    /// Minimum level to join.
    pub level: Level,
    /// Member limit (0: none).
    pub limit: u32,
    /// Topic.
    pub topic: String,
}

impl ChannelDef {
    /// A channel open to everybody, without a limit.
    #[must_use]
    pub fn new(name: impl Into<String>, topic: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            level: Level::User,
            limit: 0,
            topic: topic.into(),
        }
    }

    /// Parse `#NAME` or `#NAME:TOPIC` (the channel name starts with `#` or `&`).
    ///
    /// # Errors
    /// The spec does not look like that.
    pub fn from_spec(spec: &str) -> Result<Self, super::file::ConfigError> {
        let (name, topic) = spec.split_once(':').unwrap_or((spec, ""));
        if !name.starts_with(['#', '&']) || name.len() < 2 {
            return Err(super::file::ConfigError::InvalidChannel(spec.to_owned()));
        }
        Ok(Self::new(name, topic))
    }
}

/// A server this one may link with (07 §12.1: one line of the `servers` file).
///
/// A peer link sends the plaintext passwords of logging-in users to the peer (the link login
/// of 07 §12.2 carries them): run links only over a network you trust.
#[derive(Clone)]
#[non_exhaustive]
pub struct PeerConfig {
    /// The peer's server name.
    pub name: String,
    /// Where to connect (`host:port`) and, with `verify_ip`, where the peer must connect from.
    pub addr: String,
    /// The password the peer must prove (second field of the file).
    pub password_in: String,
    /// The password this server proves to the peer (third field).
    pub password_out: String,
    /// Optional alias the peer may announce instead of its name.
    pub alias: Option<String>,
    /// Compare the connecting address with the resolved `addr` (07 §12.1).
    pub verify_ip: bool,
    /// Connect at start and reconnect after a drop.
    pub auto_link: bool,
}

impl std::fmt::Debug for PeerConfig {
    /// The secret fields are not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConfig")
            .field("name", &self.name)
            .field("addr", &self.addr)
            .field("password_in", &"<redacted>")
            .field("password_out", &"<redacted>")
            .field("alias", &self.alias)
            .field("verify_ip", &self.verify_ip)
            .field("auto_link", &self.auto_link)
            .finish_non_exhaustive()
    }
}

impl PeerConfig {
    /// A peer with symmetric `password` (verified and proved), IP check on, no auto link.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        addr: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        let password = password.into();
        Self {
            name: name.into(),
            addr: addr.into(),
            password_in: password.clone(),
            password_out: password,
            alias: None,
            verify_ip: true,
            auto_link: false,
        }
    }

    /// Parse `NAME@HOST:PORT[:PASSWORD]`. The password is proven both ways; without one in the
    /// spec, `default_password` is used. A password never appears in an error.
    ///
    /// # Errors
    /// The spec is malformed or no password is available.
    pub fn from_spec(
        spec: &str,
        default_password: Option<&str>,
    ) -> Result<Self, super::file::ConfigError> {
        use super::file::ConfigError;
        // NAME@HOST:PORT only; without an `@` the first colon may already start the password
        let shown = if spec.contains('@') {
            spec.split(':').take(2).collect::<Vec<_>>().join(":")
        } else {
            spec.split(':').next().unwrap_or_default().to_owned()
        };
        let bad =
            || ConfigError::InvalidPeer(format!("`{shown}` is not NAME@HOST:PORT[:PASSWORD]"));
        let (name, rest) = spec.split_once('@').ok_or_else(bad)?;
        let mut parts = rest.splitn(3, ':');
        let host = parts.next().filter(|h| !h.is_empty()).ok_or_else(bad)?;
        let port: u16 = parts.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        let password = parts
            .next()
            .or(default_password)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| ConfigError::InvalidPeer(format!("link `{shown}` names no password")))?;
        if name.is_empty() {
            return Err(bad());
        }
        Ok(Self::new(name, format!("{host}:{port}"), password))
    }

    /// Parse one line of the peer file (07 §12.1): `<peer> <password-to-verify>
    /// <password-to-authenticate> <port> [<alias>]`.
    ///
    /// # Errors
    /// The line does not have those fields or the port is not a number.
    pub fn from_servers_line(line: &str) -> Result<Self, super::file::ConfigError> {
        use super::file::ConfigError;
        let bad = || {
            ConfigError::InvalidPeer(
                "a peer line is <peer> <verify> <auth> <port> [<alias>]".into(),
            )
        };
        let mut f = line.split_whitespace();
        let (Some(name), Some(verify), Some(auth), Some(port)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            return Err(bad());
        };
        let port: u16 = port.parse().map_err(|_| bad())?;
        let mut peer = Self::new(name, format!("{name}:{port}"), verify);
        auth.clone_into(&mut peer.password_out);
        peer.alias = f.next().map(str::to_owned);
        if f.next().is_some() {
            return Err(bad());
        }
        Ok(peer)
    }
}

/// Everything configurable about a server. Defaults follow 07 §11.5 where the spec gives one.
///
/// Start from [`ServerConfig::default`] and assign the fields you change; the struct grows with
/// the protocol, so it cannot be built by a literal outside this crate.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ServerConfig {
    /// Server name (`SERVER` MOTD line, `anon@<name>`, link handshake).
    pub name: String,
    /// Version string for the `VERSION` MOTD line and `801`.
    pub version: String,
    /// Listen address; the spec's default port is 8888. IPv4 only: the protocol numbers
    /// addresses with 32 bits (07 §1.3), so clients on IPv6 are refused.
    pub bind: SocketAddrV4,
    /// MOTD lines (empty: `No MOTD set.`).
    pub motd: Vec<String>,

    /// Users online (local and linked).
    pub max_users: usize,
    /// Simultaneous connections per source address (clones).
    pub max_clones: usize,
    /// Simultaneous connections in total, logged in or not.
    pub max_connections: usize,
    /// Minimum time between two logins from one address.
    pub login_interval: Duration,
    /// Failed password attempts per address and minute before logins are refused.
    pub max_bad_logins: usize,
    /// Idle time before login completes.
    pub login_timeout: Duration,
    /// Idle time after which the server pings a client.
    pub ping_interval: Duration,
    /// Time a pinged client has to answer before it is dropped.
    pub ping_timeout: Duration,
    /// Seconds between `214` statistics broadcasts.
    pub stats_interval: Duration,
    /// Writes that make no progress for this long drop the connection.
    pub write_timeout: Duration,

    /// Largest payload received.
    pub max_payload: usize,
    /// Frames queued for one connection before it is dropped as a slow consumer.
    pub send_queue: usize,
    /// Commands per `flood_time` (0: no limit); sharing commands are exempt.
    pub flood_commands: u32,
    /// The flood window.
    pub flood_time: Duration,

    /// Maximum nick length.
    pub max_nick_length: usize,
    /// Maximum channel name length.
    pub max_channel_length: usize,
    /// Maximum topic length.
    pub max_topic: usize,
    /// Maximum reason length.
    pub max_reason: usize,
    /// Maximum client string length.
    pub max_client_string: usize,

    /// Shared files per user.
    pub max_shared: usize,
    /// Index budget per user (bytes).
    pub max_index_bytes: usize,
    /// Index budget over all users (bytes).
    pub max_total_index_bytes: usize,
    /// Smallest file accepted.
    pub min_share_size: u64,
    /// Path components indexed.
    pub index_path_depth: usize,
    /// Strip the suffix before indexing.
    pub index_ignore_suffix: bool,
    /// Files per word before it becomes a stop word.
    pub file_count_threshold: usize,
    /// Initial stop words.
    pub stop_words: Vec<String>,
    /// Lower-case substrings of file names that are never indexed.
    pub blocked_names: Vec<String>,

    /// Hotlist entries per user.
    pub max_hotlist: usize,
    /// Ignore entries per user.
    pub max_ignore: usize,
    /// Channels per user.
    pub max_user_channels: usize,
    /// Result cap per search.
    pub max_results: usize,
    /// Searches in flight per user (matters when linked).
    pub max_searches: usize,
    /// Searches per minute once the grace period is over (0: no limit).
    pub searches_per_minute: usize,
    /// Searches allowed before the rate limit applies.
    pub search_grace_count: usize,
    /// Seconds online before the rate limit applies.
    pub search_grace_secs: u64,
    /// Entries a non-moderator may browse.
    pub max_browse_result: usize,
    /// Characters of a private message.
    pub max_pm_length: usize,
    /// Characters of a public message.
    pub max_public_length: usize,
    /// Time to wait for linked servers' results.
    pub search_timeout: Duration,
    /// Channels must start with `#` or `&`.
    pub irc_channels: bool,
    /// Predefined channels.
    pub channels: Vec<ChannelDef>,

    /// Register unknown nicks on first login.
    pub auto_register: bool,
    /// Refuse every registration (`6` and automatic).
    pub restrict_registration: bool,
    /// Only registered nicks may log in.
    pub registered_only: bool,
    /// Accounts the store may hold (0: unlimited).
    pub max_accounts: usize,
    /// Minimum time between registrations from one address.
    pub register_interval: Duration,
    /// Accounts one address may create while it stays active (0: unlimited). Past the cap,
    /// automatic registration falls back to a transient login.
    pub max_accounts_per_ip: usize,
    /// Level of a newly registered nick.
    pub default_level: Level,
    /// A second login replaces the first when the address or the password matches.
    pub ghost_kill: bool,
    /// Days of inactivity after which an account expires (0: never).
    pub nick_expire_days: u64,
    /// Silently drop `//WantQueue` private messages.
    pub break_mx_queue: bool,
    /// Demote senders of `//WantQueue` to leech.
    pub block_winmx: bool,
    /// Level needed to set user flags.
    pub level_to_set_flags: Level,
    /// Departed users remembered for `10121`.
    pub whowas_size: usize,

    /// Servers this one may link to or accept links from.
    pub peers: Vec<PeerConfig>,
    /// Port announced to peers (0: the bound port).
    pub link_port: u16,
    /// Handshake time limit.
    pub link_handshake_timeout: Duration,
    /// Zlib level offered to peers, 0–9; the smaller of both sides' values is used (07 §12.2).
    pub link_compression: u8,
    /// Seconds between link keepalives.
    pub link_ping_interval: Duration,
    /// Retry delay for `auto_link` peers.
    pub link_retry: Duration,
    /// Links allowed at once.
    pub max_links: usize,
    /// Adopt account records of peers (`10014`) that create or raise a `Moderator`/`Admin`/
    /// `Elite` account, or change the password or level of one (07 §12.8 has the older record
    /// win, whatever its level, so the default follows it). Switch it off when a peer's
    /// operators are not trusted with your staff accounts: such records are then ignored, and
    /// staff accounts only change on the server they are administered on.
    pub link_adopt_staff: bool,
    /// A peer whose clock (`10023`) differs by more than this is reported to moderators
    /// (07 §12.4; 0: no report). Default 30 s.
    pub warn_time_delta: Duration,
    /// A peer whose clock differs by more than this is dropped (07 §12.4; 0: no check).
    /// Default 90 s.
    pub max_time_delta: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "opennap.local".into(),
            version: concat!("wpnp-opennap ", env!("CARGO_PKG_VERSION")).into(),
            bind: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8888),
            motd: Vec::new(),
            max_users: 1000,
            max_clones: 5,
            max_connections: 2000,
            login_interval: Duration::from_secs(1),
            max_bad_logins: 5,
            login_timeout: Duration::from_secs(60),
            ping_interval: Duration::from_secs(600),
            ping_timeout: Duration::from_secs(120),
            stats_interval: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            max_payload: 2048,
            send_queue: 4096,
            flood_commands: 0,
            flood_time: Duration::from_secs(10),
            max_nick_length: 19,
            max_channel_length: 32,
            max_topic: 64,
            max_reason: 96,
            max_client_string: 32,
            max_shared: 5000,
            max_index_bytes: 4 * 1024 * 1024,
            max_total_index_bytes: 512 * 1024 * 1024,
            min_share_size: 0,
            index_path_depth: 2,
            index_ignore_suffix: true,
            file_count_threshold: 5000,
            stop_words: Vec::new(),
            blocked_names: Vec::new(),
            max_hotlist: 32,
            max_ignore: 32,
            max_user_channels: 5,
            max_results: 100,
            max_searches: 3,
            searches_per_minute: 2,
            search_grace_count: 100,
            search_grace_secs: 120,
            max_browse_result: 500,
            max_pm_length: 180,
            max_public_length: 1024,
            search_timeout: Duration::from_secs(180),
            irc_channels: true,
            channels: Vec::new(),
            auto_register: true,
            restrict_registration: false,
            registered_only: false,
            max_accounts: 100_000,
            register_interval: Duration::from_secs(5),
            max_accounts_per_ip: 20,
            default_level: Level::User,
            ghost_kill: true,
            nick_expire_days: 31,
            break_mx_queue: false,
            block_winmx: false,
            level_to_set_flags: Level::Moderator,
            whowas_size: 256,
            peers: Vec::new(),
            link_port: 0,
            link_handshake_timeout: Duration::from_secs(30),
            link_compression: 1,
            link_ping_interval: Duration::from_secs(60),
            link_retry: Duration::from_secs(30),
            max_links: 16,
            link_adopt_staff: true,
            warn_time_delta: Duration::from_secs(30),
            max_time_delta: Duration::from_secs(90),
        }
    }
}

/// The longest timer `810` and `[variables]` accept: ten years, in seconds.
const MAX_SECS: u64 = 10 * 365 * 86400;

type Setter = fn(&mut ServerConfig, &str) -> bool;
type Getter = fn(&ServerConfig) -> String;

fn parse_bool(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

macro_rules! vars {
    ($( $name:literal => $field:ident : $kind:ident ),* $(,)?) => {
        /// `(name, getter, setter)` of every variable `810` can read and write.
        pub(crate) fn variables() -> Vec<(&'static str, Getter, Setter)> {
            vec![$((
                $name,
                (|c: &ServerConfig| var_get!($kind, c.$field)) as Getter,
                (|c: &mut ServerConfig, v: &str| var_set!($kind, c.$field, v)) as Setter,
            )),*]
        }
    };
}

macro_rules! var_get {
    (num, $e:expr) => {
        $e.to_string()
    };
    (bool, $e:expr) => {
        (if $e { "1" } else { "0" }).to_string()
    };
    (secs, $e:expr) => {
        $e.as_secs().to_string()
    };
    (level, $e:expr) => {
        $e.name().to_string()
    };
}

macro_rules! var_set {
    (num, $e:expr, $v:expr) => {
        match $v.parse() {
            Ok(n) => {
                $e = n;
                true
            }
            Err(_) => false,
        }
    };
    (bool, $e:expr, $v:expr) => {
        match parse_bool($v) {
            Some(b) => {
                $e = b;
                true
            }
            None => false,
        }
    };
    (secs, $e:expr, $v:expr) => {
        match $v.parse::<u64>() {
            // a timer longer than this is a typo, and would overflow the clock sums
            Ok(n) if n <= MAX_SECS => {
                $e = Duration::from_secs(n);
                true
            }
            _ => false,
        }
    };
    (level, $e:expr, $v:expr) => {
        match Level::from_name($v.as_bytes()) {
            Some(l) => {
                $e = l;
                true
            }
            None => false,
        }
    };
}

vars! {
    "max_users" => max_users: num,
    "max_clones" => max_clones: num,
    "max_accounts_per_ip" => max_accounts_per_ip: num,
    "max_connections" => max_connections: num,
    "login_interval" => login_interval: secs,
    "max_bad_logins" => max_bad_logins: num,
    "login_timeout" => login_timeout: secs,
    "ping_interval" => ping_interval: secs,
    "ping_timeout" => ping_timeout: secs,
    "stats_interval" => stats_interval: secs,
    "flood_commands" => flood_commands: num,
    "flood_time" => flood_time: secs,
    "max_nick_length" => max_nick_length: num,
    "max_channel_length" => max_channel_length: num,
    "max_topic" => max_topic: num,
    "max_reason" => max_reason: num,
    "max_shared" => max_shared: num,
    "max_index_bytes" => max_index_bytes: num,
    "min_share_size" => min_share_size: num,
    "max_hotlist" => max_hotlist: num,
    "max_ignore" => max_ignore: num,
    "max_user_channels" => max_user_channels: num,
    "max_results" => max_results: num,
    "max_searches" => max_searches: num,
    "searches_per_minute" => searches_per_minute: num,
    "max_browse_result" => max_browse_result: num,
    "max_pm_length" => max_pm_length: num,
    "search_timeout" => search_timeout: secs,
    "irc_channels" => irc_channels: bool,
    "auto_register" => auto_register: bool,
    "restrict_registration" => restrict_registration: bool,
    "registered_only" => registered_only: bool,
    "ghost_kill" => ghost_kill: bool,
    "nick_expire_days" => nick_expire_days: num,
    "break_mx_queue" => break_mx_queue: bool,
    "block_winmx" => block_winmx: bool,
    "link_adopt_staff" => link_adopt_staff: bool,
    "default_level" => default_level: level,
    "level_to_set_flags" => level_to_set_flags: level,
    "warn_time_delta" => warn_time_delta: secs,
    "max_time_delta" => max_time_delta: secs,
}

impl ServerConfig {
    /// Names of the variables `810` knows.
    #[must_use]
    pub fn variable_names() -> Vec<&'static str> {
        variables().into_iter().map(|(n, _, _)| n).collect()
    }

    /// The value of a variable, by name.
    #[must_use]
    pub fn get_var(&self, name: &str) -> Option<String> {
        variables()
            .into_iter()
            .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, g, _)| g(self))
    }

    /// Set a variable.
    ///
    /// # Errors
    /// The variable does not exist, or the value does not parse as its type.
    pub fn set_var(&mut self, name: &str, value: &str) -> Result<(), ControlError> {
        let (_, _, set) = variables()
            .into_iter()
            .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
            .ok_or_else(|| ControlError::UnknownVariable(name.to_owned()))?;
        if set(self, value) {
            Ok(())
        } else {
            Err(ControlError::InvalidValue(name.to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variables_roundtrip() {
        let mut c = ServerConfig::default();
        assert_eq!(c.get_var("MAX_SHARED").as_deref(), Some("5000"));
        c.set_var("max_shared", "7").unwrap();
        assert_eq!(c.max_shared, 7);
        c.set_var("ghost_kill", "off").unwrap();
        assert!(!c.ghost_kill);
        c.set_var("login_timeout", "5").unwrap();
        assert_eq!(c.login_timeout, Duration::from_secs(5));
        assert!(c.set_var("max_shared", "x").is_err());
        // a timer that would overflow the clock is refused and leaves the value alone
        assert!(c.set_var("login_timeout", &u64::MAX.to_string()).is_err());
        assert_eq!(c.login_timeout, Duration::from_secs(5));
        assert!(c.set_var("nope", "1").is_err());
        c.set_var("default_level", "leech").unwrap();
        assert_eq!(c.default_level, Level::Leech);
    }
}
