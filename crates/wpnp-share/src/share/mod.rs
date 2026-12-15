//! The share index: which local files are offered, with hash and media fields.
//!
//! * [`ShareConfig`] names the shared folders and the hash cache file.
//! * [`ShareIndex::rescan`] walks the folders (off the async threads), reuses cached hashes for
//!   files whose (path, size, mtime) did not change, and returns a [`ScanDiff`].
//! * A [`Snapshot`] is the immutable result: it yields `0x0FA1` entries for the login upload,
//!   resolves request paths for the upload server and answers keyword searches and browses
//!   (03-secondary §8, §11, §12; 05-transfer §5.1, §7).
//!
//! A file's *virtual path* is `<folder name>\<sub folders>\<file name>` with `\` separators and
//! Windows-1252 bytes. Only files in the snapshot can ever be served, and a request path is
//! compared byte for byte against virtual paths, never joined to a directory, so a request cannot
//! name anything outside the shares.

mod cache;
mod query;
mod scan;

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};

use tokio::sync::Mutex;
use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::types::{FileHash, FileInfo, MediaInfo, RawString, SharedFile};

use crate::error::{Error, Result};

pub use query::ShareQuery;

/// Largest file that is shared: below 2 GiB (05-transfer §5.1, §7.2).
pub const MAX_FILE_SIZE: u64 = 1 << 31;
/// A partial file smaller than this is not announced (05-transfer §7.2).
pub const MIN_PARTIAL_SIZE: u64 = 262_144;
/// Longest virtual path a requester can name (05-transfer §1).
pub const MAX_VIRTUAL_PATH: usize = 900;
/// Suffix of partial downloads; such files are never shared.
pub const PART_SUFFIX: &str = ".wpnp-part";
/// Results of a local search are capped like the primary's (04-primary §10.2).
pub const MAX_SEARCH_RESULTS: usize = 40;

/// One shared folder. Build it with [`new`](Self::new) or [`from_dir`](Self::from_dir).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ShareRoot {
    /// First component of the virtual paths below this folder. No `\`, no `"`, not empty.
    pub name: String,
    /// The folder on disk.
    pub dir: PathBuf,
}

impl ShareRoot {
    /// Share `dir` under `name`. The name is checked when the root is given to a
    /// [`ShareIndex`].
    #[must_use]
    pub fn new(name: impl Into<String>, dir: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            dir: dir.into(),
        }
    }

    /// Share `dir` under the name of its last component.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let Some(name) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            return Err(Error::NoFolderName { dir });
        };
        Ok(Self { name, dir })
    }
}

/// Configuration of a [`ShareIndex`]: start from [`ShareConfig::new`] and assign the fields to
/// change (the struct is `#[non_exhaustive]`, so it cannot be built by a literal).
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ShareConfig {
    /// The shared folders.
    pub roots: Vec<ShareRoot>,
    /// Where to keep the hash cache between runs; `None` keeps hashes in memory only. The file
    /// (and its `.tmp` sibling) is never shared, even when it lies inside a shared folder.
    pub cache_file: Option<PathBuf>,
    /// Share files and folders whose name starts with `.`.
    pub include_hidden: bool,
}

impl ShareConfig {
    /// Share `roots`, with no hash cache file and without hidden files.
    #[must_use]
    pub fn new(roots: Vec<ShareRoot>) -> Self {
        Self {
            roots,
            ..Self::default()
        }
    }
}

/// A shared file. Build one with [`ShareFile::new`] or [`ShareFile::try_new`]; fields may be
/// added.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ShareFile {
    /// Virtual path, the string used in `0x0FA1`, search results and transfer requests.
    pub path: RawString,
    /// The canonical path on disk.
    pub real: PathBuf,
    /// The canonical shared folder the file lives in; the file must resolve below it.
    pub root: PathBuf,
    /// Size in bytes (complete files only: total = available).
    pub size: u64,
    /// Digest and size (05-transfer §6).
    pub hash: FileHash,
    /// Bitrate, frequency and duration, or the defaults of 05-transfer §7.2.
    pub media: MediaInfo,
}

impl ShareFile {
    /// A shared file from its parts.
    #[must_use]
    pub fn new(
        path: RawString,
        real: PathBuf,
        root: PathBuf,
        size: u64,
        hash: FileHash,
        media: MediaInfo,
    ) -> Self {
        Self {
            path,
            real,
            root,
            size,
            hash,
            media,
        }
    }

    /// Like [`ShareFile::new`], but refuses a file the protocol cannot list: `size` is the
    /// 32-bit size of every wire message, and files of [`MAX_FILE_SIZE`] bytes or more are not
    /// shared (05-transfer §7.2). The error is [`SkipReason::TooLarge`].
    pub fn try_new(
        path: RawString,
        real: PathBuf,
        root: PathBuf,
        size: u64,
        hash: FileHash,
        media: MediaInfo,
    ) -> std::result::Result<Self, SkipReason> {
        if size >= MAX_FILE_SIZE {
            return Err(SkipReason::TooLarge);
        }
        Ok(Self::new(path, real, root, size, hash, media))
    }

    /// The size as the wire messages carry it: a size that does not fit saturates at
    /// `u32::MAX` rather than wrapping to a small number. [`Snapshot`] holds no such file.
    fn wire_size(&self) -> u32 {
        u32::try_from(self.size).unwrap_or(u32::MAX)
    }

    /// The `0x0FA1` entry for this file.
    #[must_use]
    pub fn index_entry(&self) -> IndexAddFile {
        IndexAddFile {
            path: self.path.clone(),
            info: FileInfo {
                hash: self.hash,
                size: self.wire_size(),
                media: self.media,
            },
        }
    }

    /// The file as listed in browse entries: media metadata is omitted when it equals the
    /// defaults (03-secondary §12.1).
    #[must_use]
    pub fn shared_file(&self) -> SharedFile {
        SharedFile {
            path: self.path.clone(),
            hash: self.hash,
            size: self.wire_size(),
            media: (self.media != MediaInfo::NONE).then_some(self.media),
        }
    }
}

/// Whether a file may be announced (05-transfer §7.2): neither size is 0, a partial file
/// (`available < total`) has at least 256 KiB, the total is below 2 GiB and the digest is not all
/// zero.
#[must_use]
pub fn eligible(total: u64, available: u64, digest: &[u8; 16]) -> bool {
    total != 0
        && available != 0
        && !(available < total && available < MIN_PARTIAL_SIZE)
        && total < MAX_FILE_SIZE
        && digest.iter().any(|&b| b != 0)
}

/// An immutable view of the shared files.
#[derive(Debug, Default)]
pub struct Snapshot {
    files: Vec<Arc<ShareFile>>,
    by_path: HashMap<Vec<u8>, usize>,
    by_digest: HashMap<[u8; 16], Vec<usize>>,
}

impl Snapshot {
    /// Build from a list of files. Later duplicates of a virtual path are dropped, and so are
    /// files of [`MAX_FILE_SIZE`] bytes or more (see [`ShareFile::try_new`]): their size does
    /// not fit the protocol, and a wrapped size would announce a different file.
    #[must_use]
    pub fn from_files(files: impl IntoIterator<Item = ShareFile>) -> Self {
        Self::from_arcs(files.into_iter().map(Arc::new))
    }

    fn from_arcs(files: impl IntoIterator<Item = Arc<ShareFile>>) -> Self {
        let mut s = Self::default();
        for f in files {
            if f.size >= MAX_FILE_SIZE || s.by_path.contains_key(f.path.as_bytes()) {
                continue;
            }
            let i = s.files.len();
            s.by_path.insert(f.path.as_bytes().to_vec(), i);
            s.by_digest.entry(f.hash.digest).or_default().push(i);
            s.files.push(f);
        }
        s
    }

    /// All files in scan order.
    #[must_use]
    pub fn files(&self) -> &[Arc<ShareFile>] {
        &self.files
    }

    /// Number of shared files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// True when nothing is shared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The file with exactly this virtual path (byte for byte, case-sensitive, 05-transfer §7.4).
    #[must_use]
    pub fn get(&self, path: &[u8]) -> Option<&Arc<ShareFile>> {
        self.by_path.get(path).map(|&i| &self.files[i])
    }

    /// Files with this 16-byte digest (a hash search, 03-secondary §8.2).
    pub fn by_digest(&self, digest: &[u8; 16]) -> impl Iterator<Item = &Arc<ShareFile>> {
        self.by_digest
            .get(digest)
            .into_iter()
            .flatten()
            .map(|&i| &self.files[i])
    }

    /// The files matching `query`, at most `limit`. The cost is linear in the number of shared
    /// files: every path is matched against the keywords.
    #[must_use]
    pub fn search(&self, query: &ShareQuery, limit: usize) -> Vec<Arc<ShareFile>> {
        self.files
            .iter()
            .filter(|f| query.matches(f))
            .take(limit)
            .cloned()
            .collect()
    }

    /// The `0x0FA1` entries of every file, for the login upload.
    #[must_use]
    pub fn index_entries(&self) -> Vec<IndexAddFile> {
        self.files.iter().map(|f| f.index_entry()).collect()
    }

    /// Every file as a browse listing.
    #[must_use]
    pub fn browse(&self) -> Vec<SharedFile> {
        self.files.iter().map(|f| f.shared_file()).collect()
    }
}

/// Why a file was left out of the share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// The file name is not valid UTF-8.
    NameNotUtf8,
    /// The file name has a character that Windows-1252 cannot encode (CJK, Cyrillic, Greek,
    /// emoji, ...), so the name cannot be sent faithfully.
    NameNotEncodable,
    /// The file name contains `\` or `"`, which the protocol uses as delimiters.
    NameReserved,
    /// The virtual path is longer than [`MAX_VIRTUAL_PATH`] bytes.
    PathTooLong,
    /// The file is empty.
    Empty,
    /// The file is [`MAX_FILE_SIZE`] bytes or larger.
    TooLarge,
    /// The file or its metadata could not be read.
    Unreadable(io::ErrorKind),
    /// A symbolic link that does not lead to a regular file inside the shared folder.
    BadLink,
    /// The folder lies deeper than 64 levels.
    TooDeep,
    /// The hash of the file is all zero, which the protocol reserves for "no hash".
    ZeroDigest,
}

/// A file or folder that a scan left out, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Skipped {
    /// The entry on disk.
    pub path: PathBuf,
    /// Why it is not shared.
    pub reason: SkipReason,
}

/// A shared folder (or a folder below one) that could not be listed during a scan. The files
/// the previous snapshot held below it stay shared.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FailedDir {
    /// The folder on disk.
    pub dir: PathBuf,
    /// What failed.
    pub kind: io::ErrorKind,
}

/// What a rescan changed.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ScanDiff {
    /// Files that were not shared before.
    pub added: Vec<Arc<ShareFile>>,
    /// Files whose size, modification time or content changed; the entry must be replaced.
    pub changed: Vec<Arc<ShareFile>>,
    /// Virtual paths that are no longer shared.
    pub removed: Vec<RawString>,
    /// Files that were skipped, with the reason. At most 10 000 are listed; see
    /// [`skipped_count`](Self::skipped_count) for the total.
    pub skipped: Vec<Skipped>,
    /// Skipped files beyond the ones listed in [`skipped`](Self::skipped).
    pub skipped_unlisted: usize,
    /// Folders that could not be read. Nothing below them was un-shared: their previous entries
    /// are still in the snapshot.
    pub failed_dirs: Vec<FailedDir>,
    /// Files whose hash was taken from the cache.
    pub cache_hits: usize,
}

impl ScanDiff {
    /// True when the set of shared entries is unchanged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }

    /// Number of files skipped, listed or not.
    #[must_use]
    pub fn skipped_count(&self) -> usize {
        self.skipped.len() + self.skipped_unlisted
    }
}

fn validate(cfg: &ShareConfig) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for r in &cfg.roots {
        if r.name.is_empty() || r.name.contains(['\\', '"']) {
            return Err(Error::BadShareName {
                name: r.name.clone(),
            });
        }
        if !seen.insert(r.name.clone()) {
            return Err(Error::DuplicateShareName {
                name: r.name.clone(),
            });
        }
    }
    Ok(())
}

struct Inner {
    cfg: RwLock<ShareConfig>,
    snapshot: RwLock<Arc<Snapshot>>,
    /// Held by the blocking scan task itself, so a scan whose future was dropped still keeps the
    /// next one waiting until it has really stopped.
    scan_lock: Arc<Mutex<()>>,
    /// The stop flag of the scan in progress (or of the last one).
    cancel: StdMutex<Arc<AtomicBool>>,
}

impl Inner {
    fn new(cfg: ShareConfig, snapshot: Snapshot) -> Self {
        Self {
            cfg: RwLock::new(cfg),
            snapshot: RwLock::new(Arc::new(snapshot)),
            scan_lock: Arc::new(Mutex::new(())),
            cancel: StdMutex::new(Arc::new(AtomicBool::new(false))),
        }
    }
}

/// Sets the stop flag of a scan when the [`ShareIndex::rescan`] future is dropped.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The set of shared files. A cheap handle: clones share the same index.
#[derive(Clone)]
pub struct ShareIndex {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ShareIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareIndex")
            .field("roots", &self.config().roots)
            .field("files", &self.snapshot().len())
            .finish()
    }
}

impl ShareIndex {
    /// Create an empty index; call [`rescan`](Self::rescan) to fill it. Fails when a folder name
    /// is empty, contains `\` or `"`, or two folders share a name.
    pub fn new(cfg: ShareConfig) -> Result<Self> {
        validate(&cfg)?;
        Ok(Self {
            inner: Arc::new(Inner::new(cfg, Snapshot::default())),
        })
    }

    /// An index with a fixed set of files and no folders (nothing to rescan).
    #[must_use]
    pub fn from_files(files: impl IntoIterator<Item = ShareFile>) -> Self {
        Self {
            inner: Arc::new(Inner::new(
                ShareConfig::default(),
                Snapshot::from_files(files),
            )),
        }
    }

    /// The configuration in force.
    #[must_use]
    pub fn config(&self) -> ShareConfig {
        self.inner
            .cfg
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replace the configuration (folders, hash cache file, hidden files) of a live index; every
    /// handle sees it. Nothing is scanned here: the snapshot keeps serving what it holds until the
    /// next [`rescan`](Self::rescan), whose diff then reports the files the new folders add and
    /// remove. Fails like [`new`](Self::new) and leaves the old configuration in place.
    pub fn set_config(&self, cfg: ShareConfig) -> Result<()> {
        validate(&cfg)?;
        *self
            .inner
            .cfg
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cfg;
        Ok(())
    }

    /// The current snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(
            &self
                .inner
                .snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Walk the folders, hash what changed and publish the new snapshot.
    ///
    /// Scans never overlap: a second call waits until the first has stopped. The walk runs on a
    /// blocking thread and checks a stop flag before every entry and every hashed block; the
    /// flag is set when this future is dropped and by [`cancel_scan`](Self::cancel_scan), and a
    /// stopped scan changes nothing (neither the snapshot nor the hash cache file).
    ///
    /// A folder that cannot be listed (an unmounted drive, a permission error) does not un-share
    /// what the previous snapshot held below it: those entries stay, and the folder is reported
    /// in [`ScanDiff::failed_dirs`].
    ///
    /// # Errors
    ///
    /// [`Error::Cancelled`] when the scan was stopped by [`cancel_scan`](Self::cancel_scan).
    pub async fn rescan(&self) -> Result<ScanDiff> {
        let guard = Arc::clone(&self.inner.scan_lock).lock_owned().await;
        let cancel = Arc::new(AtomicBool::new(false));
        *self
            .inner
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&cancel);
        let _stop = StopOnDrop(Arc::clone(&cancel));
        let old = self.snapshot();
        let cfg = self.config();
        let scanned = tokio::task::spawn_blocking(move || {
            let r = scan::scan(&cfg, &cancel);
            // The lock is released only when the thread is done with the file system.
            drop(guard);
            r
        })
        .await?
        .map_err(|scan::Cancelled| Error::Cancelled)?;

        // Entries below a folder that could not be read stay as they were.
        let retained = old.files().iter().filter(|f| {
            scanned
                .failed
                .iter()
                .any(|d| is_below(f.path.as_bytes(), &d.virt))
        });
        let new = Arc::new(Snapshot::from_arcs(
            scanned
                .files
                .into_iter()
                .map(Arc::new)
                .chain(retained.cloned()),
        ));

        let mut diff = ScanDiff {
            skipped: scanned.skipped,
            skipped_unlisted: scanned.skipped_unlisted,
            failed_dirs: scanned
                .failed
                .into_iter()
                .map(|d| FailedDir {
                    dir: d.dir,
                    kind: d.kind,
                })
                .collect(),
            cache_hits: scanned.hits,
            ..ScanDiff::default()
        };
        for f in new.files() {
            match old.get(f.path.as_bytes()) {
                None => diff.added.push(Arc::clone(f)),
                Some(o) if **o != **f => diff.changed.push(Arc::clone(f)),
                Some(_) => {}
            }
        }
        for f in old.files() {
            if new.get(f.path.as_bytes()).is_none() {
                diff.removed.push(f.path.clone());
            }
        }
        *self
            .inner
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = new;
        Ok(diff)
    }

    /// Ask the scan in progress, if any, to stop; its [`rescan`](Self::rescan) then returns
    /// [`Error::Cancelled`]. Does nothing when no scan runs.
    pub fn cancel_scan(&self) {
        self.inner
            .cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .store(true, Ordering::Relaxed);
    }
}

/// Whether the virtual path `path` lies below the folder `dir` (`dir\...`).
fn is_below(path: &[u8], dir: &[u8]) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path[dir.len()] == b'\\'
}
