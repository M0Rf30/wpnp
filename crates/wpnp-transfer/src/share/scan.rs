//! Walking the shared folders (blocking; runs on a blocking thread).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use wpnp_proto::types::{FileHash, MediaInfo, RawString};

use super::cache::{CacheEntry, HashCache, mtime_of};
use super::{
    MAX_FILE_SIZE, MAX_VIRTUAL_PATH, PART_SUFFIX, ShareConfig, ShareFile, ShareRoot, eligible,
};
use crate::hash::hash_file;
use crate::mp3;
use crate::names::{encode_cp1252, extension};

const MAX_DEPTH: usize = 64;

struct Walk<'a> {
    cfg: &'a ShareConfig,
    cache: &'a HashCache,
    fresh: HashCache,
    files: Vec<ShareFile>,
    skipped: usize,
    hits: usize,
}

/// Scan every root. Returns the files, the number skipped and the number of cache hits.
pub(super) fn scan(cfg: &ShareConfig) -> (Vec<ShareFile>, usize, usize) {
    let cache = cfg
        .cache_file
        .as_deref()
        .map(HashCache::load)
        .unwrap_or_default();
    let mut w = Walk {
        cfg,
        cache: &cache,
        fresh: HashCache::default(),
        files: Vec::new(),
        skipped: 0,
        hits: 0,
    };
    for root in &cfg.roots {
        w.scan_root(root);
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
    (w.files, w.skipped, w.hits)
}

impl Walk<'_> {
    fn scan_root(&mut self, root: &ShareRoot) {
        let canon = match fs::canonicalize(&root.dir) {
            Ok(c) if c.is_dir() => c,
            Ok(_) => {
                tracing::warn!(dir = %root.dir.display(), "shared folder is not a directory");
                return;
            }
            Err(e) => {
                tracing::warn!(dir = %root.dir.display(), error = %e, "shared folder unreadable");
                return;
            }
        };
        let Some(prefix) = encode_cp1252(&root.name) else {
            tracing::warn!(name = %root.name, "share name cannot be encoded as Windows-1252");
            return;
        };
        self.walk(&canon, &canon, &prefix, 0);
    }

    fn walk(&mut self, root: &Path, dir: &Path, virt: &[u8], depth: usize) {
        let Ok(rd) = fs::read_dir(dir) else {
            self.skipped += 1;
            return;
        };
        let mut entries: Vec<_> = rd.filter_map(Result::ok).collect();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                self.skipped += 1;
                continue;
            };
            if (!self.cfg.include_hidden && name_str.starts_with('.'))
                || name_str.ends_with(PART_SUFFIX)
            {
                continue;
            }
            let Some(name_bytes) = encode_cp1252(name_str) else {
                self.skipped += 1;
                continue;
            };
            if name_bytes.iter().any(|&b| b == b'\\' || b == b'"') {
                self.skipped += 1;
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                self.skipped += 1;
                continue;
            };
            let path = entry.path();
            let mut child = virt.to_owned();
            child.push(b'\\');
            child.extend_from_slice(&name_bytes);
            if ft.is_dir() {
                if depth < MAX_DEPTH {
                    self.walk(root, &path, &child, depth + 1);
                }
            } else if ft.is_file() {
                self.file(root, &path, &child);
            } else if ft.is_symlink() {
                // Follow a link to a regular file only when the target stays inside the share.
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(root) && target.is_file() => {
                        self.file(root, &target, &child);
                    }
                    _ => self.skipped += 1,
                }
            }
        }
    }

    fn file(&mut self, root: &Path, real: &Path, virt: &[u8]) {
        if virt.len() > MAX_VIRTUAL_PATH {
            self.skipped += 1;
            return;
        }
        let Ok(meta) = fs::metadata(real) else {
            self.skipped += 1;
            return;
        };
        let size = meta.len();
        if size == 0 || size >= MAX_FILE_SIZE {
            self.skipped += 1;
            return;
        }
        let mtime = meta.modified().map_or((0, 0), mtime_of);
        let cached = self
            .cache
            .entries
            .get(real)
            .filter(|c| c.size == size && c.mtime == mtime);
        let (digest, media) = if let Some(c) = cached {
            self.hits += 1;
            (c.digest, c.media)
        } else {
            match compute(real, size, virt) {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(file = %real.display(), error = %e, "cannot hash file");
                    self.skipped += 1;
                    return;
                }
            }
        };
        if !eligible(size, size, &digest) {
            self.skipped += 1;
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
            self.skipped += 1;
            return;
        };
        self.files.push(ShareFile {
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
fn compute(real: &Path, size: u64, virt: &[u8]) -> std::io::Result<([u8; 16], MediaInfo)> {
    let hash = hash_file(real, size)?;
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
