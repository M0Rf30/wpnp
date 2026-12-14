//! Walking the shared folders (blocking; runs on a blocking thread).

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use wpnp_proto::types::{FileHash, MediaInfo, RawString};

use super::cache::{CacheEntry, HashCache, mtime_of};
use super::{
    MAX_FILE_SIZE, MAX_VIRTUAL_PATH, PART_SUFFIX, ShareConfig, ShareFile, ShareRoot, SkipReason,
    Skipped, eligible,
};
use crate::hash::hash_file_until;
use crate::mp3;
use crate::names::{encode_cp1252, extension};

const MAX_DEPTH: usize = 64;
/// Skipped files kept with their path and reason; the rest are only counted.
pub(super) const MAX_LISTED_SKIPS: usize = 10_000;

/// A folder that could not be listed completely.
pub(super) struct FailedDir {
    /// Virtual path of the folder: the files below it keep their previous entries.
    pub virt: Vec<u8>,
    /// The folder on disk.
    pub dir: PathBuf,
    pub kind: io::ErrorKind,
}

/// What a scan found.
pub(super) struct Scanned {
    pub files: Vec<ShareFile>,
    pub skipped: Vec<Skipped>,
    /// Skipped files beyond [`MAX_LISTED_SKIPS`].
    pub skipped_unlisted: usize,
    pub failed: Vec<FailedDir>,
    pub hits: usize,
}

/// The scan was stopped by its cancel flag.
pub(super) struct Cancelled;

struct Walk<'a> {
    cfg: &'a ShareConfig,
    cancel: &'a AtomicBool,
    cache: &'a HashCache,
    fresh: HashCache,
    /// The hash cache file and its temporary sibling, which are never shared.
    excluded: Vec<PathBuf>,
    out: Scanned,
}

/// The paths of the cache file and its `.tmp` sibling as the walk will see them: the parent
/// directory canonicalised (the file itself may not exist yet).
fn cache_paths(cache_file: &Path) -> Vec<PathBuf> {
    let name = cache_file.file_name().map(Path::new);
    let parent = cache_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let (Some(name), Ok(parent)) = (name, fs::canonicalize(parent)) else {
        return vec![cache_file.to_path_buf()];
    };
    let mut tmp = name.as_os_str().to_owned();
    tmp.push(".tmp");
    vec![
        parent.join(name),
        parent.join(tmp),
        cache_file.to_path_buf(),
    ]
}

/// Scan every root. Fails only when `cancel` was set; nothing is written then.
pub(super) fn scan(cfg: &ShareConfig, cancel: &AtomicBool) -> Result<Scanned, Cancelled> {
    let cache = cfg
        .cache_file
        .as_deref()
        .map(HashCache::load)
        .unwrap_or_default();
    let mut w = Walk {
        cfg,
        cancel,
        cache: &cache,
        fresh: HashCache::default(),
        excluded: cfg
            .cache_file
            .as_deref()
            .map(cache_paths)
            .unwrap_or_default(),
        out: Scanned {
            files: Vec::new(),
            skipped: Vec::new(),
            skipped_unlisted: 0,
            failed: Vec::new(),
            hits: 0,
        },
    };
    for root in &cfg.roots {
        w.scan_root(root);
        if w.stopped() {
            return Err(Cancelled);
        }
    }
    // What lies below a folder that could not be read keeps its cached hashes.
    // Cache keys are canonical paths, but a folder that could not be read may not canonicalize
    // (on Windows, `\\?\` prefixes and 8.3 short names differ), so resolve it through its
    // nearest existing ancestor.
    for f in &w.out.failed {
        let dir = canonical_through_ancestor(&f.dir);
        for (k, v) in &cache.entries {
            if (k.starts_with(&dir) || k.starts_with(&f.dir)) && !w.fresh.entries.contains_key(k) {
                w.fresh.entries.insert(k.clone(), *v);
            }
        }
    }
    if let Some(path) = &cfg.cache_file {
        let dirty = w.fresh.entries.len() != cache.entries.len()
            || w.fresh
                .entries
                .iter()
                .any(|(k, v)| cache.entries.get(k) != Some(v));
        if dirty && let Err(e) = w.fresh.save(path) {
            tracing::warn!(file = %path.display(), error = %e, "cannot write the hash cache");
        }
    }
    Ok(w.out)
}

impl Walk<'_> {
    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn skip(&mut self, path: &Path, reason: SkipReason) {
        if self.out.skipped.len() < MAX_LISTED_SKIPS {
            self.out.skipped.push(Skipped {
                path: path.to_path_buf(),
                reason,
            });
        } else {
            self.out.skipped_unlisted += 1;
        }
    }

    fn fail(&mut self, virt: &[u8], dir: &Path, kind: io::ErrorKind) {
        tracing::warn!(dir = %dir.display(), ?kind, "shared folder unreadable");
        self.out.failed.push(FailedDir {
            virt: virt.to_vec(),
            dir: dir.to_path_buf(),
            kind,
        });
    }

    fn scan_root(&mut self, root: &ShareRoot) {
        let Some(prefix) = encode_cp1252(&root.name) else {
            tracing::warn!(name = %root.name, "share name cannot be encoded as Windows-1252");
            self.skip(&root.dir, SkipReason::NameNotEncodable);
            return;
        };
        let canon = match fs::canonicalize(&root.dir) {
            Ok(c) if c.is_dir() => c,
            Ok(_) => {
                self.fail(&prefix, &root.dir, io::ErrorKind::NotADirectory);
                return;
            }
            Err(e) => {
                self.fail(&prefix, &root.dir, e.kind());
                return;
            }
        };
        self.walk(&canon, &canon, &prefix, 0);
    }

    fn walk(&mut self, root: &Path, dir: &Path, virt: &[u8], depth: usize) {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.fail(virt, dir, e.kind());
                return;
            }
        };
        let mut entries = Vec::new();
        for e in rd {
            match e {
                Ok(e) => entries.push(e),
                // A partial listing: what was not listed keeps its previous entry.
                Err(e) => self.fail(virt, dir, e.kind()),
            }
        }
        entries.sort_by_cached_key(fs::DirEntry::file_name);
        for entry in entries {
            if self.stopped() {
                return;
            }
            let name = entry.file_name();
            let path = entry.path();
            let Some(name_str) = name.to_str() else {
                self.skip(&path, SkipReason::NameNotUtf8);
                continue;
            };
            if (!self.cfg.include_hidden && name_str.starts_with('.'))
                || name_str.ends_with(PART_SUFFIX)
            {
                continue;
            }
            let Some(name_bytes) = encode_cp1252(name_str) else {
                self.skip(&path, SkipReason::NameNotEncodable);
                continue;
            };
            if name_bytes.iter().any(|&b| b == b'\\' || b == b'"') {
                self.skip(&path, SkipReason::NameReserved);
                continue;
            }
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) => {
                    self.skip(&path, SkipReason::Unreadable(e.kind()));
                    continue;
                }
            };
            let mut child = virt.to_owned();
            child.push(b'\\');
            child.extend_from_slice(&name_bytes);
            if ft.is_dir() {
                if depth < MAX_DEPTH {
                    self.walk(root, &path, &child, depth + 1);
                } else {
                    self.skip(&path, SkipReason::TooDeep);
                }
            } else if ft.is_file() {
                self.file(root, &path, &child);
            } else if ft.is_symlink() {
                // Follow a link to a regular file only when the target stays inside the share.
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(root) && target.is_file() => {
                        self.file(root, &target, &child);
                    }
                    _ => self.skip(&path, SkipReason::BadLink),
                }
            }
        }
    }

    fn file(&mut self, root: &Path, real: &Path, virt: &[u8]) {
        if self.excluded.iter().any(|e| e == real) {
            return;
        }
        if virt.len() > MAX_VIRTUAL_PATH {
            self.skip(real, SkipReason::PathTooLong);
            return;
        }
        let meta = match fs::metadata(real) {
            Ok(m) => m,
            Err(e) => {
                self.skip(real, SkipReason::Unreadable(e.kind()));
                return;
            }
        };
        let size = meta.len();
        if size == 0 {
            self.skip(real, SkipReason::Empty);
            return;
        }
        if size >= MAX_FILE_SIZE {
            self.skip(real, SkipReason::TooLarge);
            return;
        }
        let mtime = meta.modified().map_or((0, 0), mtime_of);
        let cached = self
            .cache
            .entries
            .get(real)
            .filter(|c| c.size == size && c.mtime == mtime);
        let (digest, media) = if let Some(c) = cached {
            self.out.hits += 1;
            (c.digest, c.media)
        } else {
            match compute(real, size, virt, self.cancel) {
                Ok(v) => v,
                // Cancelled: the walk notices the flag and ends the scan.
                Err(e) if e.kind() == io::ErrorKind::Interrupted && self.stopped() => return,
                Err(e) => {
                    tracing::debug!(file = %real.display(), error = %e, "cannot hash file");
                    self.skip(real, SkipReason::Unreadable(e.kind()));
                    return;
                }
            }
        };
        if !eligible(size, size, &digest) {
            self.skip(real, SkipReason::ZeroDigest);
            return;
        }
        self.fresh.entries.insert(
            real.to_path_buf(),
            CacheEntry {
                size,
                mtime,
                digest,
                media,
            },
        );
        let Ok(path) = RawString::new(virt) else {
            self.skip(real, SkipReason::NameReserved);
            return;
        };
        self.out.files.push(ShareFile {
            path,
            real: PathBuf::from(real),
            root: root.to_path_buf(),
            size,
            hash: FileHash {
                digest,
                size: size as u32,
            },
            media,
        });
    }
}

/// Hash a file and, for MP3, analyse its header (05-transfer §6, §7.3).
fn compute(
    real: &Path,
    size: u64,
    virt: &[u8],
    cancel: &AtomicBool,
) -> io::Result<([u8; 16], MediaInfo)> {
    let hash = hash_file_until(real, size, cancel)?;
    let analysis = if extension(virt) == b"mp3" {
        let mut buf = Vec::with_capacity(mp3::ANALYSIS_WINDOW.min(size as usize));
        fs::File::open(real)?
            .take(mp3::ANALYSIS_WINDOW as u64)
            .read_to_end(&mut buf)?;
        mp3::analyze(&buf, size)
    } else {
        None
    };
    Ok((hash.digest, mp3::media_or_default(analysis)))
}

/// `p` canonicalized through its nearest ancestor that exists, with the missing components
/// appended unchanged; `p` itself when no ancestor resolves.
fn canonical_through_ancestor(p: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(mut base) = fs::canonicalize(cur) {
            for part in missing.iter().rev() {
                base.push(part);
            }
            return base;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name);
                cur = parent;
            }
            _ => return p.to_path_buf(),
        }
    }
}
