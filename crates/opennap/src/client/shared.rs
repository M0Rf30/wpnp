//! State shared by the client handle, the session task and the transfer tasks.

use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;
use wpnp_share::share::Snapshot;

use super::config::NapClientConfig;
use super::events::{EventTx, NapEvent};
use super::session::Cmd;
use super::transfer::Transfers;
use crate::proto::{ClientMsg, NapText, Stats};

/// What the server told about itself since login.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerInfo {
    /// The e-mail address of the `3` answer.
    pub email: NapText,
    /// The `VERSION <name> <version>` MOTD line, without the keyword.
    pub version: Option<NapText>,
    /// The `SERVER <name>` MOTD line, without the keyword.
    pub name: Option<NapText>,
    /// MOTD lines received so far.
    pub motd: Vec<NapText>,
    /// The latest `214`.
    pub stats: Option<Stats>,
}

/// Most MOTD lines kept in [`ServerInfo`].
pub(crate) const MAX_MOTD_LINES: usize = 200;

/// The current session as the transfers see it.
struct Uplink {
    generation: u64,
    cmd: UnboundedSender<Cmd>,
    events: EventTx,
}

/// What the data port and the transfers need. It outlives a session: transfers keep running
/// when the session ends and talk to whichever session is attached when they report something
/// (07 §9; see [`DataServer`](super::DataServer)).
pub(crate) struct Data {
    /// The configuration the data side runs with (share index, limits, data timeouts).
    pub cfg: NapClientConfig,
    /// The nick the list greeting carries.
    pub nick: NapText,
    /// The data port announced at login (0 = firewalled).
    pub port: u16,
    pub transfers: Arc<Transfers>,
    /// [`NapClientConfig::max_uploads`], changeable at run time.
    pub max_uploads: AtomicUsize,
    /// [`NapClientConfig::max_uploads_per_user`], changeable at run time.
    pub max_uploads_per_user: AtomicU32,
    /// Cancelled when the data side shuts down: stops the listener and every transfer.
    pub token: CancellationToken,
    pub next_id: AtomicU64,
    /// Bounds the tasks that push the share list to a back-connect address.
    pub push_slots: Arc<tokio::sync::Semaphore>,
    uplink: Mutex<Option<Uplink>>,
    generations: AtomicU64,
}

impl Data {
    pub fn new(cfg: NapClientConfig, port: u16) -> Self {
        let max_pushes = cfg.max_data_connections.max(1);
        let (max_uploads, max_per_user) = (cfg.max_uploads, cfg.max_uploads_per_user);
        let transfers = Arc::new(Transfers::new(cfg.max_upload_rate, cfg.max_download_rate));
        Self {
            nick: cfg.nick.clone(),
            cfg,
            port,
            transfers,
            max_uploads: AtomicUsize::new(max_uploads),
            max_uploads_per_user: AtomicU32::new(max_per_user),
            token: CancellationToken::new(),
            next_id: AtomicU64::new(1),
            push_slots: Arc::new(tokio::sync::Semaphore::new(max_pushes)),
            uplink: Mutex::new(None),
            generations: AtomicU64::new(0),
        }
    }

    fn uplink(&self) -> MutexGuard<'_, Option<Uplink>> {
        self.uplink.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make a session the one that hears from the transfers; returns its generation.
    pub fn attach(&self, cmd: UnboundedSender<Cmd>, events: EventTx) -> u64 {
        let generation = self.generations.fetch_add(1, Ordering::Relaxed) + 1;
        *self.uplink() = Some(Uplink {
            generation,
            cmd,
            events,
        });
        generation
    }

    /// The session of `generation` is over (a newer one stays attached).
    pub fn detach(&self, generation: u64) {
        let mut u = self.uplink();
        if u.as_ref().is_some_and(|u| u.generation == generation) {
            *u = None;
        }
    }

    /// The generation of the attached session; 0 without one.
    pub fn generation(&self) -> u64 {
        self.uplink().as_ref().map_or(0, |u| u.generation)
    }

    /// Tell the attached session's events (dropped without a session).
    pub fn emit(&self, e: NapEvent) {
        if let Some(u) = self.uplink().as_ref() {
            u.events.emit(e);
        }
    }

    /// Send to the server through the attached session (dropped without one).
    pub fn send(&self, m: ClientMsg) {
        if let Some(u) = self.uplink().as_ref() {
            let _ = u.cmd.send(Cmd::Send(m));
        }
    }

    /// Like [`Data::send`] but only while the session of `generation` is still the attached one:
    /// the server of another session never saw the `UploadBegin` this would close.
    pub fn send_in(&self, generation: u64, m: ClientMsg) {
        if let Some(u) = self.uplink().as_ref()
            && u.generation == generation
        {
            let _ = u.cmd.send(Cmd::Send(m));
        }
    }

    pub fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// The files currently shared; empty without an index.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.cfg
            .share
            .as_ref()
            .map(wpnp_share::share::ShareIndex::snapshot)
            .unwrap_or_default()
    }

    pub fn firewalled(&self) -> bool {
        self.port == 0
    }
}

pub(crate) struct Shared {
    pub cfg: NapClientConfig,
    /// The nick sent at login.
    pub nick: NapText,
    /// The password the client invented because the configuration had none.
    pub generated_password: Option<NapText>,
    pub info: Mutex<ServerInfo>,
    /// The data side this session is attached to.
    pub data: Arc<Data>,
    /// `true` when ending the session also ends the data side (the one-shot API).
    pub owns_data: bool,
    /// Which attachment of `data` this session is.
    pub generation: u64,
    pub cmd: UnboundedSender<Cmd>,
    pub events: EventTx,
    /// The session's own lifetime.
    pub token: CancellationToken,
    /// Becomes true when the session task has finished.
    pub ended: tokio::sync::watch::Sender<bool>,
    /// The snapshot the server currently knows from our announcements.
    pub announced: Mutex<Arc<Snapshot>>,
}

impl std::ops::Deref for Shared {
    type Target = Data;

    fn deref(&self) -> &Data {
        &self.data
    }
}

impl Shared {
    pub fn lock_info(&self) -> MutexGuard<'_, ServerInfo> {
        self.info.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn emit(&self, e: NapEvent) {
        self.events.emit(e);
    }
}
