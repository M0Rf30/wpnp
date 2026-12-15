//! Settings of a channel host (06-chat §9.1–§9.4).

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use wpnp_net::conn::HandshakeOptions;
use wpnp_proto::chat::{MAX_BASE_RENAME, MAX_USERS, NameRules};
use wpnp_proto::types::RawString;

use crate::error::{Error, Result};

/// A login account of the host: `/login <name> <password>` raises the issuer to `level`
/// (06-chat §9.2: `/login`, `/mklogin`).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChatAccount {
    /// Account name.
    pub name: RawString,
    /// Password, compared bytewise unless the host has a [`PasswordCheck`], in which case it is
    /// whatever that check expects (a digest, say). Never shown by `Debug`.
    pub password: RawString,
    /// Access level granted (5–230).
    pub level: u8,
}

impl ChatAccount {
    /// An account `name` with `password` that grants `level`.
    #[must_use]
    pub fn new(name: RawString, password: RawString, level: u8) -> Self {
        Self {
            name,
            password,
            level,
        }
    }
}

impl fmt::Debug for ChatAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatAccount")
            .field("name", &self.name)
            .field("password", &"***")
            .field("level", &self.level)
            .finish()
    }
}

/// How `/login` compares the password typed with the one a [`ChatAccount`] holds. Without it the two
/// are compared bytewise; with it the account may hold a digest, and the function says whether
/// the typed password matches the stored value (`stored`, `typed`).
///
/// The comparison of a digest is usually slow on purpose. `/login` runs it outside the host's
/// lock (on a blocking thread), once per attempt, so a slow check delays only the user who
/// typed the command. A check that has a [`hash`](Self::hash) hook (see
/// [`with_hash`](Self::with_hash)) also tells `/mklogin` how to turn the typed password into
/// the stored value; without a hook `/mklogin` stores the typed password as it is, which a check
/// that expects digests will never match.
#[derive(Clone)]
pub struct PasswordCheck {
    check: Arc<CheckFn>,
    hash: Option<Arc<HashFn>>,
}

/// `check(stored, typed)`.
type CheckFn = dyn Fn(&[u8], &[u8]) -> bool + Send + Sync;

/// `hash(typed)`: the value to store, or `None` when the password cannot be stored.
type HashFn = dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync;

impl PasswordCheck {
    /// Wraps the comparison `check(stored, typed)`.
    pub fn new(check: impl Fn(&[u8], &[u8]) -> bool + Send + Sync + 'static) -> Self {
        Self {
            check: Arc::new(check),
            hash: None,
        }
    }

    /// Wraps the comparison `check(stored, typed)` and the function `hash(typed)` that makes the
    /// value an account stores from a password typed in `/mklogin`, so that the channel never
    /// keeps a clear password next to digests. `hash` returns `None` for a password it cannot
    /// store (`/mklogin` then creates nothing). It runs under the host's lock, once per
    /// `/mklogin`, a command only users with the `logins` level can run.
    pub fn with_hash(
        check: impl Fn(&[u8], &[u8]) -> bool + Send + Sync + 'static,
        hash: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            check: Arc::new(check),
            hash: Some(Arc::new(hash)),
        }
    }

    /// Whether this check has a hash hook.
    #[must_use]
    pub fn hashes(&self) -> bool {
        self.hash.is_some()
    }

    /// The value to store for the typed password `typed`: what the hash hook returns, or `None`
    /// when there is no hook, the hook declines, or the result is not a valid protocol string.
    #[must_use]
    pub fn hash(&self, typed: &[u8]) -> Option<RawString> {
        let h = self.hash.as_ref()?;
        RawString::new(h(typed)?).ok()
    }

    pub(crate) fn matches(&self, stored: &[u8], typed: &[u8]) -> bool {
        (self.check)(stored, typed)
    }
}

impl fmt::Debug for PasswordCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordCheck")
    }
}

/// The access level each command needs (06-chat §9.2): a user whose level is at least the value
/// may run the command. The first block is the original host's table; the second holds the
/// thresholds the spec leaves open.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct CommandLevels {
    /// `/topic` (110).
    pub topic: u8,
    /// `/setmotd` (120).
    pub setmotd: u8,
    /// `/opmsg`, sending (130).
    pub opmsg_send: u8,
    /// `/opmsg`, receiving (130).
    pub opmsg_view: u8,
    /// `/kick` (140).
    pub kick: u8,
    /// `/ban`, `/kickban` (150).
    pub ban: u8,
    /// `/banip`, `/unban` (155).
    pub banip: u8,
    /// `/listbans` (160).
    pub listbans: u8,
    /// `/clearbans` (170).
    pub clearbans: u8,
    /// `/setlimit`, `/limit` (190).
    pub setlimit: u8,
    /// `/kickall` (200).
    pub kickall: u8,
    /// `/watchcmds` (200).
    pub watchcmds: u8,
    /// `/redirect`, `/allowincomingredirect` (210); users below it are redirected.
    pub redirect: u8,
    /// `/setchannelname` (215).
    pub setchannelname: u8,
    /// `/setchannelvisible` (220).
    pub setchannelvisible: u8,
    /// `/clearlogins` (225).
    pub clearlogins: u8,
    /// `/muzzle`, `/unmuzzle` (140; not in the spec's table).
    pub muzzle: u8,
    /// `/setuserlevel` (200; not in the spec's table).
    pub setuserlevel: u8,
    /// `/setvoicelevel`, `/setdeflevel`, `/setdefbanmin` (200; not in the spec's table).
    pub settings: u8,
    /// `/mklogin`, `/rmlogin`, `/lslogin` (225; not in the spec's table).
    pub logins: u8,
}

impl Default for CommandLevels {
    fn default() -> Self {
        Self {
            topic: 110,
            setmotd: 120,
            opmsg_send: 130,
            opmsg_view: 130,
            kick: 140,
            ban: 150,
            banip: 155,
            listbans: 160,
            clearbans: 170,
            setlimit: 190,
            kickall: 200,
            watchcmds: 200,
            redirect: 210,
            setchannelname: 215,
            setchannelvisible: 220,
            clearlogins: 225,
            muzzle: 140,
            setuserlevel: 200,
            settings: 200,
            logins: 225,
        }
    }
}

/// Parameters of a channel host. The fields that the commands of 06-chat §9.2 change (topic,
/// MOTD, limits, levels, visibility, base name) are the initial values.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HostConfig {
    /// Base channel name without address suffix; [`Host::new`](super::Host::new) cuts it to 40
    /// bytes and replaces control bytes (06-chat §9.3). Must not be empty.
    pub base: RawString,
    /// The public address of the node that listens for chat connections: the address in the
    /// channel name (06-chat §1). Its IP may be replaced later with
    /// [`Host::set_public_ip`](super::Host::set_public_ip).
    pub public_addr: SocketAddrV4,
    /// Initial topic (at most 400 bytes).
    pub topic: RawString,
    /// MOTD lines sent after the user list (06-chat §4 step 5).
    pub motd: Vec<RawString>,
    /// User limit, at most 600 (06-chat §9.1).
    pub max_users: usize,
    /// User-name settings (06-chat §3.4).
    pub names: NameRules,
    /// Level of a new connection (default 65).
    pub default_level: u8,
    /// Level a user needs to talk; below it the host answers "You don't have a voice." (50).
    /// Actions need this plus 10.
    pub talk_level: u8,
    /// Users with a level above this get the operator flag in user entries (120).
    pub op_level: u8,
    /// Users with a level above this, and not above `op_level`, get the voice flag in user
    /// entries (120: never by default).
    pub voice_flag_level: u8,
    /// The level each command needs.
    pub levels: CommandLevels,
    /// Chat lines of senders at or above this level carry the flag byte (140).
    pub flag_sender_level: u8,
    /// Only recipients at or above this level get the flag byte (40).
    pub flag_viewer_level: u8,
    /// Recipients above this level get the sender's full user name instead of the display name
    /// (255: nobody).
    pub long_name_level: u8,
    /// Users with a level above this are exempt from flood control (190).
    pub flood_level: u8,
    /// Users with a level above this see real IPs (`0x75`, `/whois`) (120).
    pub view_ip_level: u8,
    /// Connections from the loopback address get level 255 (the original host's owner), which
    /// no command can take away. Off by default: behind a local forwarder (`ssh -L`, `socat`, a
    /// reverse proxy, a container port mapping) every remote user connects from `127.0.0.1` and
    /// would be the owner. Turn it on only when the listener is not reachable through one.
    pub loopback_owner: bool,
    /// Connections one remote address may hold in the channel at the same time (3-digit
    /// look-alike names from one address would otherwise fill [`max_users`](Self::max_users));
    /// a further one is closed with [`RejectReason::TooManyFromAddress`](super::RejectReason).
    /// Loopback addresses are exempt.
    pub max_per_ip: usize,
    /// Connections that have not finished logging in (handshake and login frames) at the same
    /// time; a further one is closed at once with [`RejectReason::TooManyPending`](super::RejectReason).
    pub max_pending: usize,
    /// The same limit for one remote address; loopback addresses are exempt.
    pub max_pending_per_ip: usize,
    /// Size of the queue of [`HostEvents`](super::HostEvents); see there for what happens when
    /// it is full.
    pub event_capacity: usize,
    /// Accept clients that arrive through a redirect (`0x13EE`).
    pub allow_incoming_redirects: bool,
    /// List the channel in announcements (06-chat §11).
    pub visible: bool,
    /// Redirect every joining client below the `/redirect` level to this channel instead of
    /// admitting it (06-chat §8). A full channel name.
    pub join_redirect: Option<RawString>,
    /// Login accounts.
    pub accounts: Vec<ChatAccount>,
    /// How `/login` compares passwords; `None` compares them bytewise.
    pub password_check: Option<PasswordCheck>,
    /// Minutes a `/ban` lasts when the command gives none; 0 is permanent.
    pub default_ban_minutes: u32,
    /// Handshake limits (the digit and the optional fixed block are used as given).
    pub handshake: HandshakeOptions,
    /// Time from the end of the handshake to the login.
    pub login_timeout: Duration,
    /// A connection silent for this long is closed (06-chat §2.2: 360 s).
    pub idle_timeout: Duration,
    /// The host sends `0xFDE8` this often (live hosts: 30–60 s).
    pub keepalive_interval: Duration,
    /// Messages one connection's send queue holds before the connection is closed (600).
    pub send_queue: usize,
    /// Flood control: more than this many chat lines, actions, commands or `0x65` info updates within `flood_window` from a
    /// user at or below `flood_level` close the connection (thresholds UNVERIFIED).
    pub flood_max: usize,
    /// The flood-control window.
    pub flood_window: Duration,
    /// Failed `/login` attempts from one address within `login_window` before further attempts
    /// are refused without being checked.
    pub login_attempts: u32,
    /// The window of `login_attempts`.
    pub login_window: Duration,
}

impl HostConfig {
    /// Defaults of the original host for a channel `base` reachable at `public_addr`.
    #[must_use]
    pub fn new(base: RawString, public_addr: SocketAddrV4) -> Self {
        Self {
            base,
            public_addr,
            topic: RawString::EMPTY,
            motd: Vec::new(),
            max_users: 500,
            names: NameRules::default(),
            default_level: 65,
            talk_level: 50,
            op_level: 120,
            voice_flag_level: 120,
            levels: CommandLevels::default(),
            flag_sender_level: 140,
            flag_viewer_level: 40,
            long_name_level: 255,
            flood_level: 190,
            view_ip_level: 120,
            loopback_owner: false,
            max_per_ip: 5,
            max_pending: 512,
            max_pending_per_ip: 16,
            event_capacity: 1024,
            allow_incoming_redirects: true,
            visible: true,
            join_redirect: None,
            accounts: Vec::new(),
            password_check: None,
            default_ban_minutes: 30,
            handshake: HandshakeOptions::default(),
            login_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(360),
            keepalive_interval: Duration::from_secs(60),
            send_queue: 600,
            flood_max: 20,
            flood_window: Duration::from_secs(10),
            login_attempts: 5,
            login_window: Duration::from_secs(300),
        }
    }

    /// A configuration for a channel on this loopback port, for tests and local use.
    #[must_use]
    pub fn local(base: RawString, port: u16) -> Self {
        Self::new(base, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.base.is_empty() {
            return Err(Error::InvalidConfig("base name is empty"));
        }
        if self.max_users == 0 || self.max_users > MAX_USERS as usize {
            return Err(Error::InvalidConfig("max_users must be 1..=600"));
        }
        if self.max_per_ip == 0 {
            return Err(Error::InvalidConfig("max_per_ip must be at least 1"));
        }
        if self.max_pending == 0 || self.max_pending_per_ip == 0 {
            return Err(Error::InvalidConfig(
                "max_pending limits must be at least 1",
            ));
        }
        if self.event_capacity == 0 {
            return Err(Error::InvalidConfig("event_capacity must be at least 1"));
        }
        if self.send_queue == 0 {
            return Err(Error::InvalidConfig("send_queue must be at least 1"));
        }
        if self.topic.len() > wpnp_proto::chat::MAX_TOPIC {
            return Err(Error::InvalidConfig("topic is longer than 400 bytes"));
        }
        Ok(())
    }
}

/// A host's own base name (06-chat §9.3): at most 40 bytes (the rest is cut), bytes below
/// `0x20` replaced by spaces. The result may be empty.
#[must_use]
pub fn normalize_base(base: &[u8]) -> RawString {
    let v: Vec<u8> = base
        .iter()
        .take(MAX_BASE_RENAME)
        .map(|&b| if b < 0x20 { b' ' } else { b })
        .collect();
    crate::raw(&v)
}
