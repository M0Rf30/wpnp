//! Command-line definition.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{ArgAction, Args, Parser, Subcommand};
use opennap::proto::{Cmp, MediaType};
use wpnp_proto::search::MediaCode;
use wpnp_proto::types::LineType;

use crate::util::{parse_digest, parse_duration};

/// A command-line client for the WinMX peer network (WPNP).
#[derive(Parser, Debug)]
#[command(name = "wpnp", version, about, propagate_version = true)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

/// Options every subcommand understands. Each overrides the same key of the config file.
#[derive(Args, Debug, Default)]
pub struct Global {
    /// Base nick; three digits are appended when it does not end in them
    #[arg(long, global = true, value_name = "NICK")]
    pub name: Option<String>,
    /// Connection speed announced to the network (name such as `dsl`, `cable`, `t1`, or 0-10)
    #[arg(long, global = true, value_name = "TYPE", value_parser = parse_line_type)]
    pub line_type: Option<LineType>,
    /// TCP port for incoming transfers, chat and primary links (0 = firewalled / pick a free
    /// port); the default is 6699 where a command listens and 0 elsewhere
    #[arg(long, global = true, value_name = "PORT")]
    pub port: Option<u16>,
    /// UDP port of a primary node (default 6257)
    #[arg(long, global = true, value_name = "PORT")]
    pub udp_port: Option<u16>,
    /// Log in to this primary instead of asking the peer caches
    #[arg(long, global = true, value_name = "HOST:PORT")]
    pub primary: Option<String>,
    /// UDP port of the `--primary` node, used to address users on it (default 6257)
    #[arg(long, global = true, value_name = "PORT")]
    pub primary_udp: Option<u16>,
    /// Ask this peer cache instead of the community caches (repeatable)
    #[arg(long, global = true, value_name = "HOST[:PORT]")]
    pub cache: Vec<String>,
    /// Shortest wait before reconnecting after a lost session; it doubles per failed attempt
    #[arg(long, global = true, value_name = "DURATION", value_parser = parse_duration)]
    pub retry_min: Option<Duration>,
    /// Longest wait before reconnecting (default 5m)
    #[arg(long, global = true, value_name = "DURATION", value_parser = parse_duration)]
    pub retry_max: Option<Duration>,
    /// TOML file with the same keys (name, line_type, port, udp_port, primary, primary_udp,
    /// cache, share, download_dir); default `~/.config/wpnp/config.toml` when it exists
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// More logging (repeat for more: info, debug, trace)
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub verbose: u8,
    /// Less logging (twice: nothing but errors of the command itself)
    #[arg(short, long, global = true, action = ArgAction::Count)]
    pub quiet: u8,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Query the peer caches and print the ranked node list
    Caches(CachesArgs),
    /// Search the network
    Search(SearchArgs),
    /// List the files a user shares
    Browse(BrowseArgs),
    /// Show details of a user
    Whois(WhoisArgs),
    /// Send a private message, or print incoming ones
    Pm(PmArgs),
    /// Download a file
    Get(GetArgs),
    /// Share folders and serve uploads until interrupted
    Share(ShareArgs),
    /// Chat rooms
    #[command(subcommand)]
    Chat(ChatCmd),
    /// Run a primary node
    Primary(PrimaryArgs),
    /// Run a peer cache server
    CacheServe(CacheServeArgs),
    /// Use an OpenNap (Napster protocol) server
    Nap(NapArgs),
    /// Run an OpenNap server, optionally linked to others
    NapServer(NapServerArgs),
}

#[derive(Args, Debug)]
pub struct CachesArgs {
    /// Also download and print the community blocklist
    #[arg(long)]
    pub blocklist: bool,
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SearchArgs {
    /// Search terms (up to 8 are used)
    #[arg(required_unless_present = "hash")]
    pub terms: Vec<String>,
    /// Kind of file: any, notmp3, mp3, video, picture, html, text, audio, wsx, clr, mp3ogg,
    /// archive, ogg, or a media code 0-255
    #[arg(short = 't', long = "type", value_name = "KIND", default_value = "any", value_parser = parse_media)]
    pub media: MediaCode,
    /// Keep only results with at least this bitrate (kbit/s); files without metadata are dropped
    #[arg(long, value_name = "KBPS")]
    pub min_bitrate: Option<u16>,
    /// Keep only users with at least this line type
    #[arg(long, value_name = "TYPE", value_parser = parse_line_type)]
    pub min_line_type: Option<LineType>,
    /// Search for a file digest (32 hex digits) instead of keywords
    #[arg(long, value_name = "HEX", value_parser = parse_digest, conflicts_with = "terms")]
    pub hash: Option<[u8; 16]>,
    /// How long to collect results
    #[arg(long, default_value = "20s", value_name = "DURATION", value_parser = parse_duration)]
    pub timeout: Duration,
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct BrowseArgs {
    /// `NAME[@IP[:UDP]]`: the full user name; the primary address is needed for users on other
    /// primaries (shown by `wpnp search`)
    pub user: String,
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct WhoisArgs {
    /// `NAME[@IP[:UDP]]`
    pub user: String,
}

#[derive(Args, Debug)]
pub struct PmArgs {
    /// `NAME[@IP[:UDP]]`
    #[arg(required_unless_present = "listen")]
    pub user: Option<String>,
    /// Message text
    #[arg(required_unless_present = "listen")]
    pub text: Vec<String>,
    /// Stay logged in and print private messages until interrupted
    #[arg(long, conflicts_with_all = ["user", "text"])]
    pub listen: bool,
}

#[derive(Args, Debug)]
pub struct GetArgs {
    /// `NAME[@IP[:UDP]]` of the uploader
    #[arg(required_unless_present = "from_search")]
    pub user: Option<String>,
    /// The uploader's path of the file (`\` separated, as listed by `wpnp browse`)
    #[arg(required_unless_present = "from_search")]
    pub path: Option<String>,
    /// File size in bytes; looked up by browsing the user when omitted
    #[arg(long, value_name = "BYTES", conflicts_with = "from_search")]
    pub size: Option<u32>,
    /// Expected digest (32 hex digits); taken from the browse listing when omitted
    #[arg(long, value_name = "HEX", value_parser = parse_digest, conflicts_with = "from_search")]
    pub hash: Option<[u8; 16]>,
    /// Folder for the finished file
    #[arg(short = 'o', long, alias = "output", value_name = "DIR")]
    pub output_dir: Option<PathBuf>,
    /// Search for these terms and download one of the results
    #[arg(long, value_name = "TERMS", conflicts_with_all = ["user", "path"])]
    pub from_search: Option<String>,
    /// Which result to take (1-based, in arrival order)
    #[arg(long, value_name = "N", requires = "from_search")]
    pub pick: Option<usize>,
    /// How long `--from-search` collects results
    #[arg(long, default_value = "20s", value_name = "DURATION", value_parser = parse_duration)]
    pub timeout: Duration,
}

#[derive(Args, Debug)]
pub struct ShareArgs {
    /// Folders to share (in addition to `share` of the config file)
    pub dirs: Vec<PathBuf>,
    /// Where downloads started from stdin (`get USER PATH`) go
    #[arg(long, value_name = "DIR")]
    pub download_dir: Option<PathBuf>,
    /// Simultaneous uploads
    #[arg(long, value_name = "N")]
    pub slots: Option<usize>,
    /// Rescan the folders this often (`0` = never)
    #[arg(long, default_value = "30m", value_name = "DURATION", value_parser = parse_duration)]
    pub rescan: Duration,
    /// Keep the file hashes in this file between runs
    #[arg(long, value_name = "FILE")]
    pub hash_cache: Option<PathBuf>,
    /// Also share files and folders whose name starts with a dot
    #[arg(long)]
    pub include_hidden: bool,
}

#[derive(Subcommand, Debug)]
pub enum ChatCmd {
    /// List the channels the network announces
    List(ChatListArgs),
    /// Join a channel by its full name
    Join(ChatJoinArgs),
    /// Host a channel
    Host(ChatHostArgs),
}

#[derive(Args, Debug)]
pub struct ChatListArgs {
    /// How long to collect entries (the primary spreads them over about 40 s)
    #[arg(long, default_value = "45s", value_name = "DURATION", value_parser = parse_duration)]
    pub wait: Duration,
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ChatJoinArgs {
    /// Full channel name, base plus address suffix, e.g. `Lobby_0100007F2B1A`
    pub channel: String,
}

#[derive(Args, Debug)]
pub struct ChatHostArgs {
    /// Channel base name (1-40 bytes)
    pub room: String,
    /// Initial topic
    #[arg(long)]
    pub topic: Option<String>,
    /// Message of the day line (repeatable)
    #[arg(long)]
    pub motd: Vec<String>,
    /// User limit (1-600)
    #[arg(long, value_name = "N", default_value_t = 500)]
    pub limit: usize,
    /// Create an administrator account `op` with this password (`/login op <password>`). A
    /// password on the command line is visible to every user of the machine (`ps`); prefer
    /// `--op-password-file` or the variable `WPNP_CHAT_OP_PASSWORD`
    #[arg(long, value_name = "PASSWORD")]
    pub op_password: Option<String>,
    /// Read the `op` password from the first line of this file
    #[arg(long, value_name = "FILE", conflicts_with = "op_password")]
    pub op_password_file: Option<PathBuf>,
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0", value_name = "IP")]
    pub bind: Ipv4Addr,
    /// Address written into the channel name (default: the bind address, or this host's
    /// outgoing address)
    #[arg(long, value_name = "IP")]
    pub advertise: Option<Ipv4Addr>,
}

#[derive(Args, Debug)]
pub struct PrimaryArgs {
    /// Address to listen on (TCP and UDP)
    #[arg(long, default_value = "0.0.0.0", value_name = "IP")]
    pub bind: Ipv4Addr,
    /// Address other nodes reach this one at, when it differs from the bound one
    #[arg(long, value_name = "IP")]
    pub advertise: Option<Ipv4Addr>,
    /// Bandwidth setting in bytes/s; selects the slot limits
    #[arg(long, value_name = "BYTES_PER_SEC")]
    pub bandwidth: Option<u32>,
    /// Most secondaries accepted at once
    #[arg(long, value_name = "N")]
    pub max_secondaries: Option<u16>,
    /// Do not ask the peer caches for nodes (only `--primary` peers are used)
    #[arg(long)]
    pub no_caches: bool,
    /// Host a chat room on the node's TCP port and announce it (base name)
    #[arg(long, value_name = "NAME")]
    pub host_room: Option<String>,
    /// Topic of the hosted room
    #[arg(long, requires = "host_room")]
    pub topic: Option<String>,
    /// Print the status line this often (`0` = never)
    #[arg(long, default_value = "30s", value_name = "DURATION", value_parser = parse_duration)]
    pub status_interval: Duration,
}

#[derive(Args, Debug)]
pub struct CacheServeArgs {
    /// Serve the nodes listed in this file (`IP[:TCP[:UDP]]` per line, `#` comments)
    #[arg(long, value_name = "FILE", required_unless_present = "from_caches")]
    pub nodes: Option<PathBuf>,
    /// Serve nodes fetched from the peer caches (`--cache` or the community ones)
    #[arg(long)]
    pub from_caches: bool,
    /// Refetch interval for `--from-caches`
    #[arg(long, default_value = "10m", value_name = "DURATION", value_parser = parse_duration)]
    pub refresh: Duration,
    /// Address to listen on
    #[arg(long, default_value = "0.0.0.0", value_name = "IP")]
    pub bind: Ipv4Addr,
    /// Nodes per session
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub records: usize,
    /// UDP ports of the seed exchange original primaries need (`'5'`/`'3'` answers)
    #[arg(
        long,
        value_delimiter = ',',
        default_values_t = [7940, 7941],
        value_name = "PORT[,PORT]",
        conflicts_with = "no_udp"
    )]
    pub udp_ports: Vec<u16>,
    /// Serve the TCP node list only, without the UDP seed exchange
    #[arg(long)]
    pub no_udp: bool,
}

#[derive(Args, Debug)]
pub struct NapArgs {
    /// The OpenNap server, `HOST[:PORT]` (port 8888 when omitted)
    pub server: String,
    #[command(flatten)]
    pub opts: NapOpts,
    #[command(subcommand)]
    pub command: NapCmd,
}

/// How `wpnp nap` logs in. Each overrides the same key of the `[nap]` table of the config file.
#[derive(Args, Debug, Default)]
pub struct NapOpts {
    /// Nick to log in with (default: `--name` with three random digits)
    #[arg(long = "user", global = true, value_name = "NICK")]
    pub nick: Option<String>,
    /// Password of the nick (visible in `ps`; see `--password-file` and `WPNP_NAP_PASSWORD`);
    /// without one the client invents a password, which registers the
    /// nick on servers that register automatically, and only this run can log in as it again
    #[arg(long, global = true, value_name = "PASSWORD")]
    pub password: Option<String>,
    /// Read the password from this file (first line)
    #[arg(long, global = true, value_name = "FILE", conflicts_with = "password")]
    pub password_file: Option<PathBuf>,
    /// Register the nick first (needs a password)
    #[arg(long, global = true)]
    pub new_user: bool,
    /// E-mail address given when registering
    #[arg(long, global = true, value_name = "ADDRESS")]
    pub email: Option<String>,
    /// TCP port for incoming transfers (0 = firewalled); the default is 6699 for `share` and
    /// `get`, and 0 for the other commands
    #[arg(long, global = true, value_name = "PORT")]
    pub data_port: Option<u16>,
}

#[derive(Subcommand, Debug)]
pub enum NapCmd {
    /// Search the server
    Search(NapSearchArgs),
    /// List the files a user shares
    Browse(NapBrowseArgs),
    /// Show details of a user
    Whois(NapWhoisArgs),
    /// Send a private message, or print incoming ones
    Pm(NapPmArgs),
    /// Download a file
    Get(NapGetArgs),
    /// Share folders and serve uploads until interrupted
    Share(NapShareArgs),
    /// Channels
    #[command(subcommand)]
    Chat(NapChatCmd),
    /// Print the message of the day
    Motd,
    /// Print the server's user, file and size totals
    Stats,
}

#[derive(Args, Debug)]
pub struct NapSearchArgs {
    /// Words the file name must contain
    #[arg(required = true)]
    pub terms: Vec<String>,
    /// Words the file name must not contain (repeatable)
    #[arg(long, value_name = "WORD")]
    pub exclude: Vec<String>,
    /// Kind of file: any, audio, video, application, image, text, mp3
    #[arg(short = 't', long = "type", value_name = "KIND", default_value = "any", value_parser = parse_nap_media)]
    pub media: MediaType,
    /// At most this many results
    #[arg(long, value_name = "N")]
    pub max_results: Option<u32>,
    /// Line speed of the owner: `>=cable`, `<=dsl`, `=t1`; a bare value means at least
    #[arg(long, value_name = "CMP SPEED", value_parser = parse_speed_constraint, allow_hyphen_values = true)]
    pub linespeed: Option<(Cmp, u64)>,
    /// Bitrate in kbit/s: `>=128`, `<=192`, `=160`; a bare number means at least
    #[arg(long, value_name = "CMP KBPS", value_parser = parse_constraint, allow_hyphen_values = true)]
    pub bitrate: Option<(Cmp, u64)>,
    /// Sampling frequency in Hz: `>=44100`
    #[arg(long, value_name = "CMP HZ", value_parser = parse_constraint, allow_hyphen_values = true)]
    pub freq: Option<(Cmp, u64)>,
    /// File size in bytes (suffix k, m or g allowed): `>=1m`, `<=700m`
    #[arg(long, value_name = "CMP BYTES", value_parser = parse_constraint, allow_hyphen_values = true)]
    pub size: Option<(Cmp, u64)>,
    /// Duration in seconds: `>=60`
    #[arg(long, value_name = "CMP SECONDS", value_parser = parse_constraint, allow_hyphen_values = true)]
    pub duration: Option<(Cmp, u64)>,
    /// Only files of users on this server, not on linked ones
    #[arg(long)]
    pub local_only: bool,
    /// How long to collect results
    #[arg(long, default_value = "20s", value_name = "DURATION", value_parser = parse_duration)]
    pub timeout: Duration,
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct NapBrowseArgs {
    /// Nick of the user
    pub user: String,
    /// Ask the user's client for the list instead of the server
    #[arg(long)]
    pub direct: bool,
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct NapWhoisArgs {
    /// Nick of the user
    pub user: String,
}

#[derive(Args, Debug)]
pub struct NapPmArgs {
    /// Nick of the receiver
    #[arg(required_unless_present = "listen")]
    pub user: Option<String>,
    /// Message text
    #[arg(required_unless_present = "listen")]
    pub text: Vec<String>,
    /// Stay logged in and print private messages until interrupted
    #[arg(long, conflicts_with_all = ["user", "text"])]
    pub listen: bool,
}

#[derive(Args, Debug)]
pub struct NapGetArgs {
    /// Nick of the uploader
    #[arg(required_unless_present = "from_search")]
    pub user: Option<String>,
    /// The uploader's path of the file, as listed by `wpnp nap browse`
    #[arg(required_unless_present = "from_search")]
    pub path: Option<String>,
    /// File size in bytes; looked up by browsing the user when omitted
    #[arg(long, value_name = "BYTES", conflicts_with = "from_search")]
    pub size: Option<u64>,
    /// Folder for the finished file
    #[arg(short = 'o', long, alias = "output", value_name = "DIR")]
    pub output_dir: Option<PathBuf>,
    /// Search for these words and download one of the results
    #[arg(long, value_name = "WORDS", conflicts_with_all = ["user", "path"])]
    pub from_search: Option<String>,
    /// Which result to take (1-based, in arrival order)
    #[arg(long, value_name = "N", requires = "from_search")]
    pub pick: Option<usize>,
    /// How long `--from-search` collects results
    #[arg(long, default_value = "20s", value_name = "DURATION", value_parser = parse_duration)]
    pub timeout: Duration,
    /// Start over instead of continuing a partial download
    #[arg(long)]
    pub no_resume: bool,
}

#[derive(Args, Debug)]
pub struct NapShareArgs {
    /// Folders to share (in addition to `share` of the config file)
    pub dirs: Vec<PathBuf>,
    /// Where downloads started from stdin (`get USER PATH`) go
    #[arg(long, value_name = "DIR")]
    pub download_dir: Option<PathBuf>,
    /// Rescan the folders this often (`0` = never)
    #[arg(long, default_value = "30m", value_name = "DURATION", value_parser = parse_duration)]
    pub rescan: Duration,
    /// Keep the file hashes in this file between runs (shared with `wpnp share` by default)
    #[arg(long, value_name = "FILE")]
    pub hash_cache: Option<PathBuf>,
    /// Also share files and folders whose name starts with a dot
    #[arg(long)]
    pub include_hidden: bool,
}

#[derive(Subcommand, Debug)]
pub enum NapChatCmd {
    /// List the channels of the server
    List(NapChatListArgs),
    /// Join a channel and talk
    Join(NapChatJoinArgs),
}

#[derive(Args, Debug)]
pub struct NapChatListArgs {
    /// One JSON object per line
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct NapChatJoinArgs {
    /// Channel name, with its `#` or `&`
    pub channel: String,
}

#[derive(Args, Debug)]
pub struct NapServerArgs {
    /// Address and port to listen on [default: 0.0.0.0:8888]
    #[arg(long, value_name = "ADDR:PORT")]
    pub bind: Option<std::net::SocketAddrV4>,
    /// File with the message of the day, one line per line
    #[arg(long, value_name = "FILE")]
    pub motd: Option<PathBuf>,
    /// Keep the registered users in this file (otherwise they are lost at exit)
    #[arg(long, value_name = "FILE")]
    pub users: Option<PathBuf>,
    /// Create (or reset) an administrator account: `NICK:PASSWORD`, or just `NICK` with the
    /// password in the environment variable `WPNP_NAP_ADMIN_PASSWORD`. A password on the command
    /// line is visible to every user of the machine (`ps`); prefer the variable or `--admin-file`
    #[arg(long, value_name = "NICK[:PASSWORD]")]
    pub admin: Vec<String>,
    /// File with one `NICK:PASSWORD` administrator account per line (`#` starts a comment)
    #[arg(long, value_name = "FILE")]
    pub admin_file: Option<PathBuf>,
    /// A server to link with: `NAME@HOST:PORT[:PASSWORD]` (repeatable); linked in both
    /// directions, so the other server needs this one's name and password too
    #[arg(long, value_name = "NAME@HOST:PORT[:PASSWORD]")]
    pub link: Vec<String>,
    /// Password of the `--link` entries that name none (visible in `ps`; see
    /// `--link-password-file` and `WPNP_NAP_LINK_PASSWORD`)
    #[arg(long, value_name = "PASSWORD")]
    pub link_password: Option<String>,
    /// Read the password of the `--link` entries that name none from this file
    #[arg(long, value_name = "FILE", conflicts_with = "link_password")]
    pub link_password_file: Option<PathBuf>,
    /// Minimum time between two logins from one address (`0` = no limit) [default: 1s, or the
    /// config file's `login_interval`]
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub login_interval: Option<Duration>,
    /// Accounts one address may create while the server runs (`0` = no limit) [default: 20, or
    /// the config file's `max_accounts_per_ip`]
    #[arg(long, value_name = "N")]
    pub max_accounts_per_ip: Option<usize>,
    /// Minimum time between two registrations from one address (`0` = no limit)
    #[arg(long, default_value = "30s", value_name = "DURATION", value_parser = parse_duration)]
    pub register_interval: Duration,
    /// Zlib level (0-9) offered to linked servers; the lower of both sides' levels is used
    /// (default 1)
    #[arg(long, value_name = "0-9", value_parser = clap::value_parser!(u8).range(0..=9))]
    pub link_compression: Option<u8>,
    /// Accept links from the `--link` servers but do not connect to them
    #[arg(long)]
    pub no_auto_link: bool,
    /// Pause before connecting to a `--link` server again [default: 30s]
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub link_retry: Option<Duration>,
    /// Users online, local and linked
    #[arg(long, value_name = "N")]
    pub max_users: Option<usize>,
    /// Connections per address
    #[arg(long, value_name = "N")]
    pub max_clones: Option<usize>,
    /// Let only registered nicks log in (overrides the config file's `registered_only`)
    #[arg(long)]
    pub registered_only: bool,
    /// Do not register unknown nicks at their first login (overrides the config file's
    /// `auto_register`)
    #[arg(long)]
    pub no_auto_register: bool,
    /// A channel that exists without members: `#NAME` or `#NAME:TOPIC` (repeatable)
    #[arg(long, value_name = "#NAME[:TOPIC]")]
    pub channel: Vec<String>,
    /// Print the status line this often (`0` = never)
    #[arg(long, default_value = "30s", value_name = "DURATION", value_parser = parse_duration)]
    pub status_interval: Duration,
}

/// A media kind of the OpenNap search.
pub fn parse_nap_media(s: &str) -> Result<MediaType, String> {
    MediaType::from_keyword(s.as_bytes()).ok_or_else(|| {
        format!("unknown kind `{s}` (any, audio, video, application, image, text, mp3)")
    })
}

/// `>=N`, `<=N`, `=N` or a bare `N` (at least), the number read by `value`.
fn parse_cmp(s: &str, value: impl Fn(&str) -> Result<u64, String>) -> Result<(Cmp, u64), String> {
    let s = s.trim();
    let (cmp, rest) = if let Some(r) = s.strip_prefix(">=") {
        (Cmp::AtLeast, r)
    } else if let Some(r) = s.strip_prefix("<=") {
        (Cmp::AtBest, r)
    } else if let Some(r) = s.strip_prefix('=') {
        (Cmp::EqualTo, r)
    } else {
        (Cmp::AtLeast, s)
    };
    Ok((cmp, value(rest.trim())?))
}

/// A constraint on a number; sizes may carry the suffix `k`, `m` or `g` (powers of 1024).
pub fn parse_constraint(s: &str) -> Result<(Cmp, u64), String> {
    parse_cmp(s, |v| {
        let lower = v.to_ascii_lowercase();
        let (digits, mult) = match lower.chars().last() {
            Some('k') => (&lower[..lower.len() - 1], 1u64 << 10),
            Some('m') => (&lower[..lower.len() - 1], 1 << 20),
            Some('g') => (&lower[..lower.len() - 1], 1 << 30),
            _ => (lower.as_str(), 1),
        };
        digits
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(mult))
            .ok_or_else(|| format!("`{v}` is not a number (use `>=128`, `<=192` or `=160`)"))
    })
}

/// A constraint on the line speed, by name or number 0-10.
pub fn parse_speed_constraint(s: &str) -> Result<(Cmp, u64), String> {
    parse_cmp(s, |v| parse_line_type(v).map(|lt| u64::from(lt.to_u8())))
}

/// A line type by name or number.
pub fn parse_line_type(s: &str) -> Result<LineType, String> {
    if let Ok(n) = s.parse::<u8>() {
        return if n <= 10 {
            Ok(LineType::from_u8(n))
        } else {
            Err("line types are 0-10".to_owned())
        };
    }
    let key: String = s
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    Ok(match key.as_str() {
        "unknown" => LineType::Unknown,
        "14k4" | "144k" | "modem14k4" => LineType::Modem14k4,
        "28k8" | "288k" | "modem28k8" => LineType::Modem28k8,
        "33k6" | "336k" | "modem33k6" => LineType::Modem33k6,
        "56k" | "modem56k" | "modem" => LineType::Modem56k,
        "64k" | "isdn64k" | "isdn" => LineType::Isdn64k,
        "128k" | "isdn128k" => LineType::Isdn128k,
        "cable" => LineType::Cable,
        "dsl" => LineType::Dsl,
        "t1" => LineType::T1,
        "t3" => LineType::T3,
        _ => {
            return Err(format!(
                "unknown line type `{s}` (unknown, 14k4, 28k8, 33k6, 56k, isdn64k, isdn128k, cable, dsl, t1, t3 or 0-10)"
            ));
        }
    })
}

/// A media selection by name or code.
pub fn parse_media(s: &str) -> Result<MediaCode, String> {
    if let Ok(n) = s.parse::<u8>() {
        return Ok(MediaCode::from_u8(n));
    }
    Ok(match s.to_ascii_lowercase().as_str() {
        "any" | "all" => MediaCode::Any,
        "notmp3" => MediaCode::NotMp3,
        "mp3" => MediaCode::Mp3,
        "video" => MediaCode::Video,
        "picture" | "image" | "pictures" => MediaCode::Picture,
        "html" => MediaCode::Html,
        "text" | "document" => MediaCode::Text,
        "audio" => MediaCode::Audio,
        "wsx" => MediaCode::Wsx,
        "clr" => MediaCode::Clr,
        "mp3ogg" | "mp3-ogg" => MediaCode::Mp3OrOgg,
        "archive" | "archives" => MediaCode::Archive,
        "ogg" => MediaCode::Ogg,
        _ => {
            return Err(format!(
                "unknown kind `{s}` (any, notmp3, mp3, video, picture, html, text, audio, wsx, clr, mp3ogg, archive, ogg or 0-255)"
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn nap_constraints() {
        assert_eq!(parse_constraint(">=128").unwrap(), (Cmp::AtLeast, 128));
        assert_eq!(parse_constraint("192").unwrap(), (Cmp::AtLeast, 192));
        assert_eq!(parse_constraint("<= 2m").unwrap(), (Cmp::AtBest, 2 << 20));
        assert_eq!(parse_constraint("=1K").unwrap(), (Cmp::EqualTo, 1024));
        assert!(parse_constraint(">=").is_err());
        assert!(parse_constraint("lots").is_err());
        assert_eq!(parse_speed_constraint(">=dsl").unwrap().0, Cmp::AtLeast);
    }

    #[test]
    fn line_types() {
        assert_eq!(parse_line_type("DSL").unwrap(), LineType::Dsl);
        assert_eq!(parse_line_type("56k").unwrap(), LineType::Modem56k);
        assert_eq!(parse_line_type("10").unwrap(), LineType::T3);
        assert!(parse_line_type("11").is_err());
        assert!(parse_line_type("fast").is_err());
    }

    #[test]
    fn media() {
        assert_eq!(parse_media("video").unwrap(), MediaCode::Video);
        assert_eq!(parse_media("12").unwrap(), MediaCode::Audio);
    }
}
