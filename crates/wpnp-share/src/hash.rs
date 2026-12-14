//! The file hash (05-transfer §6).
//!
//! The file is cut into blocks of 131 072 bytes; only every `step`-th block takes part, where
//! `step = max(5, floor(size / 131072) / 10)`. Each participating block is folded into a 16-byte
//! state by [`block_step`]; the state after the last block is the digest. Nothing is finalised.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wpnp_proto::types::FileHash;

/// Size of a hash block.
pub const BLOCK_SIZE: u64 = 131_072;

/// Fold one block into the state (05-transfer §6.2).
///
/// A block of 16 bytes or fewer contributes nothing; when its length is a multiple of 16 the last
/// full group is skipped as well (the loop condition is `16·(k+1) < n`).
pub fn block_step(state: &mut [u8; 16], data: &[u8]) {
    let n = data.len();
    let mut c: u8 = 0xC9;
    let mut k = 0usize;
    while 16 * (k + 1) < n {
        let group = &data[16 * k..16 * k + 16];
        let mut prev = c;
        for (s, &d) in state.iter_mut().zip(group) {
            *s = s.wrapping_add(d) ^ prev;
            prev = *s;
        }
        c = ((k as u32 + u32::from(state[15])) & 0xFF) as u8;
        c = c.rotate_left(1);
        k += 1;
    }
}

/// Distance between participating block indices for a file of `size` bytes.
#[must_use]
pub fn block_step_size(size: u64) -> u64 {
    (size / BLOCK_SIZE / 10).max(5)
}

/// Indices of the blocks that take part in the hash of a file of `size` bytes, ascending.
pub fn sampled_blocks(size: u64) -> impl Iterator<Item = u64> {
    let blocks = size.div_ceil(BLOCK_SIZE);
    (0..blocks).step_by(usize::try_from(block_step_size(size)).unwrap_or(usize::MAX))
}

/// The 16-byte content hash of the first `size` bytes of `r`.
///
/// Fails with `UnexpectedEof` when the reader has fewer than `size` bytes (a file that shrank).
pub fn hash_reader<R: Read + Seek>(r: &mut R, size: u64) -> io::Result<[u8; 16]> {
    hash_reader_until(r, size, &AtomicBool::new(false))
}

/// [`hash_reader`] that stops with [`io::ErrorKind::Interrupted`] as soon as `cancel` is set,
/// checked before each sampled block.
pub fn hash_reader_until<R: Read + Seek>(
    r: &mut R,
    size: u64,
    cancel: &AtomicBool,
) -> io::Result<[u8; 16]> {
    let mut state = [0u8; 16];
    let mut buf = vec![0u8; BLOCK_SIZE as usize];
    for idx in sampled_blocks(size) {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "hashing cancelled",
            ));
        }
        let start = idx * BLOCK_SIZE;
        let len = (size - start).min(BLOCK_SIZE) as usize;
        r.seek(SeekFrom::Start(start))?;
        r.read_exact(&mut buf[..len])?;
        block_step(&mut state, &buf[..len]);
    }
    Ok(state)
}

/// The 20-byte hash field (digest and size) of the file at `path` of length `size`.
///
/// Fails with `InvalidInput` for sizes that do not fit the `u32` of the hash field. This blocks;
/// call [`file_hash`] from async code.
pub fn hash_file(path: &Path, size: u64) -> io::Result<FileHash> {
    hash_file_until(path, size, &AtomicBool::new(false))
}

/// [`hash_file`] that stops with [`io::ErrorKind::Interrupted`] once `cancel` is set.
pub fn hash_file_until(path: &Path, size: u64, cancel: &AtomicBool) -> io::Result<FileHash> {
    let size32 = u32::try_from(size).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "file size does not fit the 32-bit size field of the hash",
        )
    })?;
    let mut f = File::open(path)?;
    let digest = hash_reader_until(&mut f, size, cancel)?;
    Ok(FileHash {
        digest,
        size: size32,
    })
}

/// Stops the blocking hash when the future that waits for it is dropped.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// [`hash_file`] on a blocking thread. Dropping the future (a `select!` branch that lost, an
/// aborted task) stops the hashing at the next sampled block instead of letting it run on.
pub async fn file_hash(path: impl Into<PathBuf>, size: u64) -> io::Result<FileHash> {
    let path = path.into();
    let cancel = Arc::new(AtomicBool::new(false));
    let _stop = StopOnDrop(Arc::clone(&cancel));
    tokio::task::spawn_blocking(move || hash_file_until(&path, size, &cancel))
        .await
        .map_err(io::Error::other)?
}
