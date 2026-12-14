//! The server's configuration file (TOML) and the helpers that turn its entries into a
//! [`ServerConfig`].

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::SocketAddrV4;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::config::{ChannelDef, PeerConfig, ServerConfig};
use super::error::ControlError;
use super::store::{NapAccount, StoreError, UserStore, hash_password, verify_password};
use crate::proto::Level;

/// Why a configuration file or one of its entries was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A file could not be read.
    #[error("cannot read {}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// The TOML does not parse or has an unknown key.
    #[error("invalid configuration: {0}")]
    Parse(String),
    /// A `link` entry (it never carries the password).
    #[error("{0}")]
    InvalidPeer(String),
    /// A `channel` entry.
    #[error("channel `{0}` must look like #NAME or #NAME:TOPIC")]
    InvalidChannel(String),
    /// `link_compression` is above 9.
    #[error("link_compression must be 0-9, not {0}")]
    InvalidCompression(u8),
    /// An entry of `[variables]`.
    #[error("variable `{name}`: {source}")]
    Variable {
        /// The variable.
        name: String,
        /// Unknown or bad value.
        #[source]
        source: ControlError,
    },
    /// An administrator whose nick cannot be used (the password never appears here).
    #[error("`{0}` is not a usable nick for an administrator")]
    InvalidAdmin(String),
    /// The store refused the administrator.
    #[error("cannot create the administrator {nick}: {source}")]
    Store {
        /// The nick.
        nick: String,
        /// Why.
        #[source]
        source: StoreError,
    },
}

/// The value of an entry of `[variables]`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
#[non_exhaustive]
pub enum VarValue {
    /// `true` / `false`.
    Bool(bool),
    /// A number (seconds for timers).
    Number(u64),
    /// A word (a level name).
    Text(String),
}

impl fmt::Display for VarValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{}", u8::from(*b)),
            Self::Number(n) => write!(f, "{n}"),
            Self::Text(t) => f.write_str(t),
        }
    }
}

/// The contents of a server configuration file. Every key is optional.
///
/// ```toml
/// name = "opennap.example.org"
/// bind = "0.0.0.0:8888"
/// motd = "motd.txt"
/// users = "users.db"
/// admin = ["root:change-me"]                    # NICK:PASSWORD
/// link = ["hub.example.net@hub.example.net:8888:link-secret"]  # NAME@HOST:PORT[:PASSWORD]
/// link_password = "link-secret"                 # for link entries without one
/// link_compression = 1                          # zlib level 0-9
/// max_users = 500
/// channel = ["#lobby:Welcome"]                  # #NAME[:TOPIC]
///
/// [variables]                                   # the `810` variables
/// max_shared = 3000
/// ghost_kill = false
/// ```
///
///
/// The file holds secrets (`admin`, `link`, `link_password`): keep it readable by the server's
/// user only.
///
/// Relative paths (`motd`, `users`) are kept as written by [`ServerFile::from_toml`] and are
/// resolved against the file's directory by [`ServerFile::load`].
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ServerFile {
    /// Listen address.
    pub bind: Option<SocketAddrV4>,
    /// The server's name.
    pub name: Option<String>,
    /// File with the MOTD lines.
    pub motd: Option<PathBuf>,
    /// The account file ([`FileStore`](super::FileStore)); without it accounts stay in memory.
    pub users: Option<PathBuf>,
    /// Administrators: `NICK:PASSWORD` (see [`ensure_admin`]).
    #[serde(default)]
    pub admin: Vec<String>,
    /// Peers: `NAME@HOST:PORT[:PASSWORD]` (see [`PeerConfig::from_spec`]).
    #[serde(default)]
    pub link: Vec<String>,
    /// The password of the `link` entries that have none.
    pub link_password: Option<String>,
    /// Zlib level offered to linked servers, 0-9.
    pub link_compression: Option<u8>,
    /// Users online at most.
    pub max_users: Option<usize>,
    /// Predefined channels: `#NAME[:TOPIC]`.
    #[serde(default)]
    pub channel: Vec<String>,
    /// The `810` variables (see [`ServerConfig::variable_names`]).
    #[serde(default)]
    pub variables: BTreeMap<String, VarValue>,
}

impl fmt::Debug for ServerFile {
    /// Secrets (`admin`, `link`, `link_password`) are not printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerFile")
            .field("bind", &self.bind)
            .field("name", &self.name)
            .field("motd", &self.motd)
            .field("users", &self.users)
            .field("admin", &self.admin.len())
            .field("link", &self.link.len())
            .field("link_compression", &self.link_compression)
            .field("max_users", &self.max_users)
            .field("channel", &self.channel)
            .field("variables", &self.variables)
            .finish_non_exhaustive()
    }
}

impl ServerFile {
    /// Parse the TOML text of a configuration file.
    ///
    /// # Errors
    /// The text is not valid TOML or has a key this version does not know.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Read and parse a configuration file; relative `motd` and `users` paths are taken
    /// relative to the file's directory.
    ///
    /// # Errors
    /// The file cannot be read or does not parse.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        let mut file = Self::from_toml(&text)?;
        if let Some(dir) = path.parent() {
            for p in [&mut file.motd, &mut file.users].into_iter().flatten() {
                if p.is_relative() {
                    *p = dir.join(&*p);
                }
            }
        }
        Ok(file)
    }

    /// The [`ServerConfig`] this file describes (defaults for everything it does not name):
    /// reads the MOTD file, parses `link` and `channel` entries and applies `[variables]`.
    ///
    /// # Errors
    /// An entry is malformed or a file cannot be read.
    pub fn config(&self) -> Result<ServerConfig, ConfigError> {
        self.config_with_link_password(None)
    }

    /// Like [`ServerFile::config`], with `link_password` (when given) as the password of
    /// `link` entries that have none, ahead of the file's own `link_password`.
    ///
    /// # Errors
    /// An entry is malformed or a file cannot be read.
    pub fn config_with_link_password(
        &self,
        link_password: Option<&str>,
    ) -> Result<ServerConfig, ConfigError> {
        let mut cfg = ServerConfig::default();
        if let Some(n) = &self.name {
            cfg.name.clone_from(n);
        }
        if let Some(b) = self.bind {
            cfg.bind = b;
        }
        if let Some(n) = self.max_users {
            cfg.max_users = n;
        }
        if let Some(level) = self.link_compression {
            if level > 9 {
                return Err(ConfigError::InvalidCompression(level));
            }
            cfg.link_compression = level;
        }
        if let Some(path) = &self.motd {
            cfg.motd = read_motd(path)?;
        }
        let password = link_password.or(self.link_password.as_deref());
        for spec in &self.link {
            cfg.peers.push(PeerConfig::from_spec(spec, password)?);
        }
        for spec in &self.channel {
            cfg.channels.push(ChannelDef::from_spec(spec)?);
        }
        for (name, value) in &self.variables {
            cfg.set_var(name, &value.to_string())
                .map_err(|source| ConfigError::Variable {
                    name: name.clone(),
                    source,
                })?;
        }
        Ok(cfg)
    }
}

/// The lines of a MOTD file.
///
/// # Errors
/// The file cannot be read.
pub fn read_motd(path: &Path) -> Result<Vec<String>, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_owned(),
        source,
    })?;
    Ok(text.lines().map(str::to_owned).collect())
}

/// Make `nick` an administrator with `password` in `store`: a new account, or the existing one
/// raised to `Admin` with the password reset. Do it before the server listens, so that nobody
/// can log in as the nick first. `max_nick` is [`ServerConfig::max_nick_length`].
///
/// Hashing takes tens of milliseconds: call it before `Server::start`, not from a task that
/// serves clients.
///
/// # Errors
/// The nick is empty, too long or not printable ASCII, or the store refuses the account.
pub fn ensure_admin(
    store: &mut dyn UserStore,
    nick: &str,
    password: &str,
    max_nick: usize,
) -> Result<(), ConfigError> {
    if nick.is_empty() || nick.len() > max_nick || !nick.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ConfigError::InvalidAdmin(nick.to_owned()));
    }
    let store_err = |source| ConfigError::Store {
        nick: nick.to_owned(),
        source,
    };
    match store.get(nick) {
        Some(acc)
            if acc.level == Level::Admin
                && verify_password(password.as_bytes(), &acc.pass_hash) =>
        {
            Ok(())
        }
        Some(mut acc) => {
            acc.pass_hash = hash_password(password.as_bytes());
            acc.level = Level::Admin;
            if store.update(acc) {
                Ok(())
            } else {
                Err(store_err(StoreError::Invalid("account")))
            }
        }
        None => {
            let acct = NapAccount {
                level: Level::Admin,
                ..NapAccount::new(nick, hash_password(password.as_bytes()))
            };
            store.insert(acct).map_err(store_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::server::MemoryStore;

    #[test]
    fn a_file_becomes_a_config() {
        let f = ServerFile::from_toml(
            r##"
            name = "a.example"
            bind = "127.0.0.1:9999"
            max_users = 7
            link = ["b.example@10.0.0.2:8888:pw", "c.example@c.example:8889"]
            link_password = "shared"
            link_compression = 3
            channel = ["#lobby:Welcome", "&ops"]
            [variables]
            max_shared = 12
            ghost_kill = false
            default_level = "leech"
            login_timeout = 9
            "##,
        )
        .unwrap();
        let cfg = f.config().unwrap();
        assert_eq!(cfg.name, "a.example");
        assert_eq!(cfg.bind, "127.0.0.1:9999".parse().unwrap());
        assert_eq!(cfg.max_users, 7);
        assert_eq!(cfg.link_compression, 3);
        assert_eq!(cfg.peers.len(), 2);
        assert_eq!(cfg.peers[0].password_in, "pw");
        assert_eq!(cfg.peers[1].password_out, "shared");
        assert_eq!(cfg.peers[1].addr, "c.example:8889");
        assert_eq!(cfg.channels.len(), 2);
        assert_eq!(cfg.channels[0].topic, "Welcome");
        assert_eq!(cfg.max_shared, 12);
        assert!(!cfg.ghost_kill);
        assert_eq!(cfg.default_level, Level::Leech);
        assert_eq!(cfg.login_timeout, Duration::from_secs(9));
        let over = f.config_with_link_password(Some("override")).unwrap();
        assert_eq!(over.peers[1].password_in, "override");
        assert_eq!(over.peers[0].password_in, "pw");
    }

    #[test]
    fn bad_files_and_entries_are_refused_without_leaking_passwords() {
        assert!(matches!(
            ServerFile::from_toml("nope = 1"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            ServerFile::from_toml(r#"bind = "[::1]:8888""#),
            Err(ConfigError::Parse(_))
        ));
        let bad_link = ServerFile::from_toml(r#"link = ["noat:secretpw"]"#).unwrap();
        let e = bad_link.config().unwrap_err().to_string();
        assert!(!e.contains("secretpw"), "{e}");
        let no_pw = ServerFile::from_toml(r#"link = ["x@h:8888"]"#).unwrap();
        assert!(matches!(no_pw.config(), Err(ConfigError::InvalidPeer(_))));
        let f = ServerFile::from_toml("link_compression = 10").unwrap();
        assert!(matches!(
            f.config(),
            Err(ConfigError::InvalidCompression(10))
        ));
        let f = ServerFile::from_toml("[variables]\nnope = 1").unwrap();
        assert!(matches!(f.config(), Err(ConfigError::Variable { .. })));
        let f = ServerFile::from_toml("channel = [\"lobby\"]").unwrap();
        assert!(matches!(f.config(), Err(ConfigError::InvalidChannel(_))));
        let dbg = format!(
            "{:?}",
            ServerFile::from_toml("admin = [\"root:hunter2\"]\nlink_password = \"hunter3\"")
                .unwrap()
        );
        assert!(!dbg.contains("hunter"), "{dbg}");
    }

    #[test]
    fn load_resolves_paths_against_the_file() {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().to_owned();
        std::fs::write(dir.join("motd.txt"), "hello\nworld\n").unwrap();
        std::fs::write(
            dir.join("server.toml"),
            "motd = \"motd.txt\"\nusers = \"u.db\"\n",
        )
        .unwrap();
        let f = ServerFile::load(dir.join("server.toml")).unwrap();
        assert_eq!(f.users.as_deref(), Some(dir.join("u.db").as_path()));
        assert_eq!(f.config().unwrap().motd, ["hello", "world"]);
        assert!(matches!(
            ServerFile::load(dir.join("missing.toml")),
            Err(ConfigError::Io { .. })
        ));
    }

    #[test]
    fn servers_file_lines() {
        let p = PeerConfig::from_servers_line("B.example passB2A passA2B 8888 bee").unwrap();
        assert_eq!(p.name, "B.example");
        assert_eq!(p.addr, "B.example:8888");
        assert_eq!(p.password_in, "passB2A");
        assert_eq!(p.password_out, "passA2B");
        assert_eq!(p.alias.as_deref(), Some("bee"));
        assert!(PeerConfig::from_servers_line("B pw").is_err());
        assert!(PeerConfig::from_servers_line("B a b notaport").is_err());
    }

    #[test]
    fn ensure_admin_creates_raises_and_is_idempotent() {
        let mut s = MemoryStore::new(0);
        ensure_admin(&mut s, "root", "pw", 32).unwrap();
        let a = s.get("root").unwrap();
        assert_eq!(a.level, Level::Admin);
        assert!(verify_password(b"pw", &a.pass_hash));
        ensure_admin(&mut s, "root", "pw", 32).unwrap();
        assert_eq!(s.get("root").unwrap().pass_hash, a.pass_hash, "unchanged");
        ensure_admin(&mut s, "root", "new", 32).unwrap();
        assert!(verify_password(b"new", &s.get("root").unwrap().pass_hash));
        assert!(matches!(
            ensure_admin(&mut s, "bad nick", "pw", 32),
            Err(ConfigError::InvalidAdmin(_))
        ));
        let mut user = NapAccount::new("bob", hash_password(b"x"));
        user.level = Level::User;
        s.insert(user).unwrap();
        ensure_admin(&mut s, "bob", "x", 32).unwrap();
        assert_eq!(s.get("bob").unwrap().level, Level::Admin);
    }
}
