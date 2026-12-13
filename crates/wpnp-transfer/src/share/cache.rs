//! The on-disk hash cache: remembers digest and media fields per file, keyed by
//! (path, size, modification time), so that a rescan only hashes files that changed.
//!
//! Format (all integers little-endian): magic `WPNPIDX1`, `u32` entry count, then per entry
//! `u32` path length, path bytes, `u64` size, `i64` mtime seconds, `u32` mtime nanoseconds,
//! 16 digest bytes, `u8` has-media flag, `u16` bitrate, `u32` frequency, `u32` duration.
//! A missing, truncated or foreign file is treated as an empty cache.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use wpnp_proto::types::MediaInfo;

const MAGIC: &[u8; 8] = b"WPNPIDX1";

/// Modification time as (seconds, nanoseconds) since the Unix epoch; negative seconds before it.
pub(crate) type Mtime = (i64, u32);

#[allow(clippy::cast_possible_wrap)]
pub(crate) fn mtime_of(t: SystemTime) -> Mtime {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => (
            -(e.duration().as_secs() as i64),
            e.duration().subsec_nanos(),
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CacheEntry {
    pub size: u64,
    pub mtime: Mtime,
    pub digest: [u8; 16],
    pub media: MediaInfo,
}

#[derive(Default, Debug)]
pub(crate) struct HashCache {
    pub entries: HashMap<PathBuf, CacheEntry>,
}

#[cfg(unix)]
fn path_bytes(p: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().to_vec()
}

#[cfg(unix)]
fn path_from(b: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(b))
}

#[cfg(not(unix))]
fn path_bytes(p: &Path) -> Vec<u8> {
    p.to_string_lossy().into_owned().into_bytes()
}

#[cfg(not(unix))]
fn path_from(b: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(b).into_owned())
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    }
}

impl HashCache {
    /// Read the cache file; any problem yields an empty cache.
    pub(crate) fn load(path: &Path) -> Self {
        match std::fs::read(path) {
            Ok(data) => Self::parse(&data).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    #[allow(clippy::cast_possible_wrap)]
    fn parse(data: &[u8]) -> Option<Self> {
        let mut c = Cursor(data);
        if c.take(8)? != MAGIC {
            return None;
        }
        let count = c.u32()? as usize;
        let mut entries = HashMap::with_capacity(count.min(1 << 20));
        for _ in 0..count {
            let plen = c.u32()? as usize;
            let path = path_from(c.take(plen)?);
            let size = c.u64()?;
            let secs = c.u64()? as i64;
            let nanos = c.u32()?;
            let digest: [u8; 16] = c.take(16)?.try_into().ok()?;
            let has_media = c.u8()? != 0;
            let bitrate = c.u16()?;
            let frequency = c.u32()?;
            let duration = c.u32()?;
            let media = if has_media {
                MediaInfo {
                    bitrate,
                    frequency,
                    duration,
                }
            } else {
                MediaInfo::NONE
            };
            entries.insert(
                path,
                CacheEntry {
                    size,
                    mtime: (secs, nanos),
                    digest,
                    media,
                },
            );
        }
        Some(Self { entries })
    }

    /// Write the cache atomically (temporary file in the same directory, then rename).
    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        let mut out = Vec::with_capacity(12 + self.entries.len() * 96);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        let mut keys: Vec<_> = self.entries.keys().collect();
        keys.sort();
        for k in keys {
            let e = &self.entries[k];
            let pb = path_bytes(k);
            out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            out.extend_from_slice(&pb);
            out.extend_from_slice(&e.size.to_le_bytes());
            out.extend_from_slice(&e.mtime.0.to_le_bytes());
            out.extend_from_slice(&e.mtime.1.to_le_bytes());
            out.extend_from_slice(&e.digest);
            let has_media = e.media != MediaInfo::NONE;
            out.push(u8::from(has_media));
            out.extend_from_slice(&e.media.bitrate.to_le_bytes());
            out.extend_from_slice(&e.media.frequency.to_le_bytes());
            out.extend_from_slice(&e.media.duration.to_le_bytes());
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&out)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }
}
