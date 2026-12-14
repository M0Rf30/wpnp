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
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use tokio::sync::Mutex;
use wpnp_proto::secondary::IndexAddFile;
use wpnp_proto::types::{FileHash, FileInfo, MediaInfo, RawString, SharedFile};

use crate::error::{Error, Result};

pub use query::Query;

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

/// One shared folder.
#[derive(Clone, Debug)]
pub struct ShareRoot {
    /// First component of the virtual paths below this folder. No `\`, no `"`, not empty.
    pub name: String,
    /// The folder on disk.
    pub dir: PathBuf,
}

impl ShareRoot {
    /// Share `dir` under the name of its last component.
    pub fn from_dir(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .ok_or_else(|| Error::Config(format!("{} has no usable folder name", dir.display())))?;
        Ok(Self { name, dir })
    }
}

/// Configuration of a [`ShareIndex`].
#[derive(Clone, Debug, Default)]
pub struct ShareConfig {
    /// The shared folders.
    pub roots: Vec<ShareRoot>,
    /// Where to keep the hash cache between runs; `None` keeps hashes in memory only.
    pub cache_file: Option<PathBuf>,
    /// Share files and folders whose name starts with `.`.
    pub include_hidden: bool,
}

/// A shared file.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// The `0x0FA1` entry for this file.
    #[must_use]
    pub fn index_entry(&self) -> IndexAddFile {
        IndexAddFile {
            path: self.path.clone(),
            info: FileInfo {
                hash: self.hash,
                size: self.size as u32,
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
            size: self.size as u32,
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
    /// Build from a list of files. Later duplicates of a virtual path are dropped.
    #[must_use]
    pub fn from_files(files: impl IntoIterator<Item = ShareFile>) -> Self {
        let mut s = Self::default();
        for f in files {
            if s.by_path.contains_key(f.path.as_bytes()) {
                continue;
            }
            let i = s.files.len();
            s.by_path.insert(f.path.as_bytes().to_vec(), i);
            s.by_digest.entry(f.hash.digest).or_default().push(i);
            s.files.push(Arc::new(f));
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

    /// The files matching `query`, at most `limit`.
    #[must_use]
    pub fn search(&self, query: &Query, limit: usize) -> Vec<Arc<ShareFile>> {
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

/// What a rescan changed.
#[derive(Debug, Default)]
pub struct ScanDiff {
    /// Files that were not shared before.
    pub added: Vec<Arc<ShareFile>>,
    /// Files whose size, modification time or content changed; the entry must be replaced.
    pub changed: Vec<Arc<ShareFile>>,
    /// Virtual paths that are no longer shared.
    pub removed: Vec<RawString>,
    /// Files that were skipped (ineligible, unreadable, unrepresentable name).
    pub skipped: usize,
    /// Files whose hash was taken from the cache.
    pub cache_hits: usize,
}

impl ScanDiff {
    /// True when the set of shared entries is unchanged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

fn validate(cfg: &ShareConfig) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for r in &cfg.roots {
        if r.name.is_empty() || r.name.contains(['\\', '"']) {
            return Err(Error::Config(format!("bad share name {:?}", r.name)));
        }
        if !seen.insert(r.name.clone()) {
            return Err(Error::Config(format!("duplicate share name {:?}", r.name)));
        }
    }
    Ok(())
}

struct Inner {
    cfg: RwLock<ShareConfig>,
    snapshot: RwLock<Arc<Snapshot>>,
    scan_lock: Mutex<()>,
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
            inner: Arc::new(Inner {
                cfg: RwLock::new(cfg),
                snapshot: RwLock::new(Arc::new(Snapshot::default())),
                scan_lock: Mutex::new(()),
            }),
        })
    }

    /// An index with a fixed set of files and no folders (nothing to rescan).
    #[must_use]
    pub fn from_files(files: impl IntoIterator<Item = ShareFile>) -> Self {
        Self {
            inner: Arc::new(Inner {
                cfg: RwLock::new(ShareConfig::default()),
                snapshot: RwLock::new(Arc::new(Snapshot::from_files(files))),
                scan_lock: Mutex::new(()),
            }),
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

    /// Walk the folders, hash what changed and publish the new snapshot. Scans do not overlap: a
    /// second call waits for the first.
    pub async fn rescan(&self) -> Result<ScanDiff> {
        let _guard = self.inner.scan_lock.lock().await;
        let old = self.snapshot();
        let cfg = self.config();
        let (files, skipped, cache_hits) = tokio::task::spawn_blocking(move || scan::scan(&cfg))
            .await
            .map_err(|e| Error::Task(e.to_string()))?;
        let new = Arc::new(Snapshot::from_files(files));

        let mut diff = ScanDiff {
            skipped,
            cache_hits,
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
}
