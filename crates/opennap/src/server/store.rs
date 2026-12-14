//! Registered accounts: the pluggable [`UserStore`], an in-memory store and a file-backed store.
//!
//! Passwords are never stored or logged in clear: an account keeps a salted argon2id digest
//! ([`hash_password`] / [`verify_password`]).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

use rand::RngExt;

use crate::proto::Level;

/// Account flag: muzzled (may not speak in channels).
pub const FLAG_MUZZLED: u32 = 1;
/// Account flag: "friend" (bypasses several limits).
pub const FLAG_FRIEND: u32 = 2;
/// Account flag: "criminal" (shown in whois, no other effect).
pub const FLAG_CRIMINAL: u32 = 4;
/// Account flag: cloaked moderator.
pub const FLAG_CLOAKED: u32 = 8;

/// A registered nick.
///
/// Build one with [`NapAccount::new`] and the struct-update syntax; the struct grows with the
/// protocol.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NapAccount {
    /// Nick in the case it was registered with.
    pub nick: String,
    /// `argon2id$<m>$<t>$<p>$<salt hex>$<digest hex>` (see [`hash_password`]).
    pub pass_hash: String,
    /// Contact address returned by `3`.
    pub email: String,
    /// Access level.
    pub level: Level,
    /// Registration time, Unix seconds.
    pub created: u64,
    /// Last login or logout, Unix seconds.
    pub last_seen: u64,
    /// `FLAG_*` bits.
    pub flags: u32,
}

impl std::fmt::Debug for NapAccount {
    /// The secret fields are not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NapAccount")
            .field("nick", &self.nick)
            .field("pass_hash", &"<redacted>")
            .field("email", &self.email)
            .field("level", &self.level)
            .field("created", &self.created)
            .field("last_seen", &self.last_seen)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

impl NapAccount {
    /// An account of level `User` created now, with an empty address and no flags.
    #[must_use]
    pub fn new(nick: impl Into<String>, pass_hash: impl Into<String>) -> Self {
        let now = super::core::unix_now();
        Self {
            nick: nick.into(),
            pass_hash: pass_hash.into(),
            email: String::new(),
            level: Level::User,
            created: now,
            last_seen: now,
            flags: 0,
        }
    }
}

/// Store failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// The store holds as many accounts as it is allowed to.
    #[error("account table full")]
    Full,
    /// The nick is registered already.
    #[error("nick already registered")]
    Exists,
    /// A field cannot be stored (control characters would corrupt the record).
    #[error("invalid account field: {0}")]
    Invalid(&'static str),
    /// The backing medium failed.
    #[error("store i/o: {0}")]
    Io(#[from] io::Error),
}

/// A deferred, thread-safe persistence action produced by [`UserStore::take_dirty`].
pub type Persist = Box<dyn FnOnce() -> io::Result<()> + Send>;

/// Where accounts live. Keys are ASCII-lowercased nicks. Calls happen under the server's state
/// lock and must not block: persistence is deferred through [`UserStore::take_dirty`].
pub trait UserStore: Send + 'static {
    /// The account for `nick` (case-insensitive).
    fn get(&self, nick: &str) -> Option<NapAccount>;
    /// Create an account; [`StoreError::Exists`] when the nick is taken.
    fn insert(&mut self, account: NapAccount) -> Result<(), StoreError>;
    /// Replace an existing account; `false` when absent.
    fn update(&mut self, account: NapAccount) -> bool;
    /// Delete an account; `true` when it existed.
    fn remove(&mut self, nick: &str) -> bool;
    /// Number of accounts.
    fn len(&self) -> usize;
    /// Every account, in no particular order. A store that cannot enumerate its accounts keeps
    /// the default, an empty list; [`Server::accounts`](super::Server::accounts) then shows none.
    fn accounts(&self) -> Vec<NapAccount> {
        Vec::new()
    }
    /// `true` without accounts.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Drop accounts below `Admin` last seen before `before` (Unix seconds); returns how many.
    fn expire(&mut self, before: u64) -> usize;
    /// When the content changed since the last call, an action that persists a snapshot of it.
    /// The server runs it off the state lock. In-memory stores return `None`.
    fn take_dirty(&mut self) -> Option<Persist> {
        None
    }
}

impl UserStore for Box<dyn UserStore> {
    fn get(&self, nick: &str) -> Option<NapAccount> {
        (**self).get(nick)
    }
    fn insert(&mut self, account: NapAccount) -> Result<(), StoreError> {
        (**self).insert(account)
    }
    fn update(&mut self, account: NapAccount) -> bool {
        (**self).update(account)
    }
    fn remove(&mut self, nick: &str) -> bool {
        (**self).remove(nick)
    }
    fn len(&self) -> usize {
        (**self).len()
    }
    fn accounts(&self) -> Vec<NapAccount> {
        (**self).accounts()
    }
    fn is_empty(&self) -> bool {
        (**self).is_empty()
    }
    fn expire(&mut self, before: u64) -> usize {
        (**self).expire(before)
    }
    fn take_dirty(&mut self) -> Option<Persist> {
        (**self).take_dirty()
    }
}

fn key(nick: &str) -> String {
    nick.to_ascii_lowercase()
}

/// Accounts in memory only.
#[derive(Debug, Default)]
pub struct MemoryStore {
    accounts: HashMap<String, NapAccount>,
    capacity: usize,
}

impl MemoryStore {
    /// An empty store holding at most `capacity` accounts (0: unlimited).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            accounts: HashMap::new(),
            capacity,
        }
    }
}

impl UserStore for MemoryStore {
    fn get(&self, nick: &str) -> Option<NapAccount> {
        self.accounts.get(&key(nick)).cloned()
    }

    fn insert(&mut self, account: NapAccount) -> Result<(), StoreError> {
        let k = key(&account.nick);
        if self.accounts.contains_key(&k) {
            return Err(StoreError::Exists);
        }
        if self.capacity != 0 && self.accounts.len() >= self.capacity {
            return Err(StoreError::Full);
        }
        self.accounts.insert(k, account);
        Ok(())
    }

    fn update(&mut self, account: NapAccount) -> bool {
        match self.accounts.get_mut(&key(&account.nick)) {
            Some(slot) => {
                *slot = account;
                true
            }
            None => false,
        }
    }

    fn remove(&mut self, nick: &str) -> bool {
        self.accounts.remove(&key(nick)).is_some()
    }

    fn len(&self) -> usize {
        self.accounts.len()
    }

    fn accounts(&self) -> Vec<NapAccount> {
        self.accounts.values().cloned().collect()
    }

    fn expire(&mut self, before: u64) -> usize {
        let n = self.accounts.len();
        self.accounts
            .retain(|_, a| a.last_seen >= before || a.level >= Level::Admin);
        n - self.accounts.len()
    }
}

/// Accounts in memory, persisted to one text file (`nick`, level, created, last seen, flags,
/// password hash, e-mail, tab-separated) with an atomic replace. The file is read once at
/// start; writes are deferred to [`UserStore::take_dirty`].
#[derive(Debug)]
pub struct FileStore {
    inner: MemoryStore,
    path: PathBuf,
    dirty: bool,
}

impl FileStore {
    /// Open (or start) the store at `path`. A missing file is an empty store; unreadable lines
    /// are skipped.
    pub fn open(path: impl Into<PathBuf>, capacity: usize) -> io::Result<Self> {
        let path = path.into();
        let mut inner = MemoryStore::new(capacity);
        match std::fs::read(&path) {
            Ok(data) => {
                for line in String::from_utf8_lossy(&data).lines() {
                    if let Some(a) = parse_line(line) {
                        let _ = inner.insert(a);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(Self {
            inner,
            path,
            dirty: false,
        })
    }

    fn serialize(&self) -> String {
        let mut accounts: Vec<&NapAccount> = self.inner.accounts.values().collect();
        accounts.sort_by(|a, b| a.nick.cmp(&b.nick));
        let mut s = String::new();
        for a in accounts {
            let _ = writeln!(
                s,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                a.nick,
                a.level.as_u8(),
                a.created,
                a.last_seen,
                a.flags,
                a.pass_hash,
                a.email
            );
        }
        s
    }
}

/// The file holds one record per line with tab-separated fields: a control character in any
/// field would split or forge records.
fn check_fields(a: &NapAccount) -> Result<(), StoreError> {
    let bad = |s: &str| s.chars().any(char::is_control);
    if a.nick.is_empty() || bad(&a.nick) {
        return Err(StoreError::Invalid("nick"));
    }
    if bad(&a.pass_hash) {
        return Err(StoreError::Invalid("password hash"));
    }
    if bad(&a.email) {
        return Err(StoreError::Invalid("email"));
    }
    Ok(())
}

fn parse_line(line: &str) -> Option<NapAccount> {
    let mut it = line.splitn(7, '\t');
    let nick = it.next()?.to_owned();
    let level = Level::from_u8(it.next()?.parse().ok()?)?;
    let created = it.next()?.parse().ok()?;
    let last_seen = it.next()?.parse().ok()?;
    let flags = it.next()?.parse().ok()?;
    let pass_hash = it.next()?.to_owned();
    let email = it.next().unwrap_or("").to_owned();
    if nick.is_empty() {
        return None;
    }
    Some(NapAccount {
        nick,
        pass_hash,
        email,
        level,
        created,
        last_seen,
        flags,
    })
}

impl UserStore for FileStore {
    fn get(&self, nick: &str) -> Option<NapAccount> {
        self.inner.get(nick)
    }

    fn insert(&mut self, account: NapAccount) -> Result<(), StoreError> {
        check_fields(&account)?;
        self.inner.insert(account)?;
        self.dirty = true;
        Ok(())
    }

    fn update(&mut self, account: NapAccount) -> bool {
        if check_fields(&account).is_err() {
            return false;
        }
        let ok = self.inner.update(account);
        self.dirty |= ok;
        ok
    }

    fn remove(&mut self, nick: &str) -> bool {
        let ok = self.inner.remove(nick);
        self.dirty |= ok;
        ok
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn accounts(&self) -> Vec<NapAccount> {
        self.inner.accounts()
    }

    fn expire(&mut self, before: u64) -> usize {
        let n = self.inner.expire(before);
        self.dirty |= n > 0;
        n
    }

    fn take_dirty(&mut self) -> Option<Persist> {
        if !self.dirty {
            return None;
        }
        self.dirty = false;
        let data = self.serialize();
        let path = self.path.clone();
        Some(Box::new(move || {
            use std::io::Write as _;
            let mut tmp = path.clone().into_os_string();
            tmp.push(format!(".{:016x}.tmp", rand::rng().random::<u64>()));
            let tmp = PathBuf::from(tmp);
            let written = (|| {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(data.as_bytes())?;
                f.sync_all()?;
                std::fs::rename(&tmp, &path)
            })();
            if written.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            written
        }))
    }
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Argon2id cost: memory in KiB, passes, lanes.
const ARGON_M: u32 = 19 * 1024;
const ARGON_T: u32 = 2;
const ARGON_P: u32 = 1;

fn argon(m: u32, t: u32, p: u32, salt: &[u8], password: &[u8]) -> Option<[u8; 32]> {
    let params = argon2::Params::new(m, t, p, Some(32)).ok()?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(password, salt, &mut out).ok()?;
    Some(out)
}

/// Hash a password with a fresh random salt (argon2id). Takes tens of milliseconds and
/// 19 MiB of memory: call it off the async threads.
///
/// # Panics
///
/// Never in practice: the cost parameters are constants the hasher accepts.
#[must_use]
pub fn hash_password(password: &[u8]) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill(&mut salt);
    let d = argon(ARGON_M, ARGON_T, ARGON_P, &salt, password)
        .expect("the argon2id cost parameters are constants the hasher accepts");
    format!(
        "argon2id${ARGON_M}${ARGON_T}${ARGON_P}${}${}",
        to_hex(&salt),
        to_hex(&d)
    )
}

pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Is `stored` a hash [`verify_password`] can check (the format of [`hash_password`], with
/// cost parameters it accepts)?
pub(super) fn is_native_hash(stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    let ["argon2id", m, t, p, salt, want] = parts.as_slice() else {
        return false;
    };
    matches!(
        (m.parse::<u32>(), t.parse::<u32>(), p.parse::<u32>(), from_hex(salt), from_hex(want)),
        (Ok(m), Ok(t), Ok(p), Some(_), Some(w))
            if (1..=256 * 1024).contains(&m) && (1..=16).contains(&t) && (1..=8).contains(&p) && w.len() == 32
    )
}

/// Check a password against [`hash_password`] output (constant-time comparison).
#[must_use]
pub fn verify_password(password: &[u8], stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    match parts.as_slice() {
        ["argon2id", m, t, p, salt, want] => {
            let (Ok(m), Ok(t), Ok(p), Some(salt), Some(want)) = (
                m.parse::<u32>(),
                t.parse::<u32>(),
                p.parse::<u32>(),
                from_hex(salt),
                from_hex(want),
            ) else {
                return false;
            };
            if m == 0 || m > 256 * 1024 || t == 0 || t > 16 || p == 0 || p > 8 || want.len() != 32 {
                return false;
            }
            argon(m, t, p, &salt, password).is_some_and(|got| ct_eq(&got, &want))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(nick: &str, level: Level, last_seen: u64) -> NapAccount {
        NapAccount {
            nick: nick.into(),
            pass_hash: hash_password(b"pw"),
            email: "a@b.c".into(),
            level,
            created: 1,
            last_seen,
            flags: 0,
        }
    }

    #[test]
    fn new_hashes_are_argon2id_and_cost_parameters_are_bounded() {
        assert!(hash_password(b"x").starts_with("argon2id$"));
        let salt = [7u8; 16];
        // the retired sha256 format no longer verifies
        assert!(!verify_password(
            b"old",
            &format!("sha256$4096${}${}", to_hex(&salt), "00".repeat(32))
        ));
        // absurd cost parameters are refused instead of being run
        assert!(!verify_password(
            b"x",
            &format!(
                "argon2id$4000000000$2$1${}${}",
                to_hex(&salt),
                "00".repeat(32)
            )
        ));
    }

    #[test]
    fn password_roundtrip_and_salting() {
        let a = hash_password(b"secret");
        let b = hash_password(b"secret");
        assert_ne!(a, b, "salted");
        assert!(!a.contains("secret"));
        assert!(verify_password(b"secret", &a));
        assert!(!verify_password(b"Secret", &a));
        assert!(!verify_password(b"secret", "garbage"));
    }

    #[test]
    fn memory_store_rules() {
        let mut s = MemoryStore::new(2);
        s.insert(acct("Bob", Level::User, 10)).unwrap();
        assert!(matches!(
            s.insert(acct("bob", Level::User, 10)),
            Err(StoreError::Exists)
        ));
        s.insert(acct("root", Level::Admin, 10)).unwrap();
        assert!(matches!(
            s.insert(acct("x", Level::User, 10)),
            Err(StoreError::Full)
        ));
        assert_eq!(s.get("BOB").unwrap().nick, "Bob");
        assert_eq!(s.expire(100), 1, "admins never expire");
        assert!(s.get("bob").is_none());
        assert!(s.get("root").is_some());
    }

    #[test]
    fn file_store_refuses_fields_that_would_forge_records() {
        let dir = std::env::temp_dir().join(format!("opennap-store-inj-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.db");
        let mut s = FileStore::open(&path, 0).unwrap();
        let evil = NapAccount {
            email: "a@b.c\nmallory\t0\t0\t0\t0\tx\ty".into(),
            ..acct("eve", Level::User, 1)
        };
        assert!(matches!(s.insert(evil), Err(StoreError::Invalid("email"))));
        let tabbed = NapAccount {
            nick: "ev\te".into(),
            ..acct("x", Level::User, 1)
        };
        assert!(matches!(s.insert(tabbed), Err(StoreError::Invalid("nick"))));
        s.insert(acct("eve", Level::User, 1)).unwrap();
        let bad_update = NapAccount {
            email: "x\ty".into(),
            ..acct("eve", Level::User, 1)
        };
        assert!(!s.update(bad_update));
        assert_eq!(s.get("eve").unwrap().email, "a@b.c");
        s.take_dirty().unwrap()().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "no temporary file stays behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_store_persists() {
        let dir = std::env::temp_dir().join(format!("opennap-store-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.db");
        let _ = std::fs::remove_file(&path);
        let mut s = FileStore::open(&path, 0).unwrap();
        assert!(s.take_dirty().is_none());
        s.insert(acct("alice", Level::Moderator, 5)).unwrap();
        s.take_dirty().unwrap()().unwrap();
        let s2 = FileStore::open(&path, 0).unwrap();
        let a = s2.get("ALICE").unwrap();
        assert_eq!(a.level, Level::Moderator);
        assert!(verify_password(b"pw", &a.pass_hash));
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("\tpw"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
