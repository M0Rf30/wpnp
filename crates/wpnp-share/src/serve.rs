//! Sending file data over an established connection: offset mode and range mode (05-transfer
//! §4.2, §5).

use std::collections::VecDeque;
use std::io::{self, SeekFrom};
use std::path::Path;
use std::time::Duration;

use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use wpnp_proto::transfer::direct::{MAX_OUTSTANDING_RANGES, RangeAction, RangeRecord};

use crate::rate::Flow;
use crate::share::{MAX_FILE_SIZE, ShareFile};
use crate::stream::{timed_out, try_read_now};

const CHUNK: usize = 32 * 1024;

/// Open a shared file for sending. The path is resolved again and must still lie inside the share
/// folder it was indexed under (a symlink swapped in after the scan cannot lead out of it), and
/// the file must be a regular file of a size that can be shared.
///
/// The check is made twice, around the `open`: the path is resolved, the file opened, and the
/// path resolved again. The file that was opened must be the one the path names after the open
/// (same device and inode on Unix) and still lie inside the share, so a path component swapped
/// for a link between the check and the `open` cannot lead out of the share.
pub async fn open_shared(file: &ShareFile) -> io::Result<(File, u64)> {
    let real = tokio::fs::canonicalize(&file.real).await?;
    inside(&real, &file.root)?;
    let (f, len) = open_regular(&real).await?;
    let after = tokio::fs::canonicalize(&real).await?;
    inside(&after, &file.root)?;
    if !same_file(&f, &after).await? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file changed while it was opened",
        ));
    }
    Ok((f, len))
}

fn inside(real: &Path, root: &Path) -> io::Result<()> {
    if real.starts_with(root) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file is outside its share",
        ))
    }
}

#[cfg(unix)]
async fn same_file(f: &File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (f.metadata().await?, tokio::fs::metadata(path).await?);
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

// std has no stable file identity outside unix, so the swap check is skipped there.
#[cfg(not(unix))]
#[allow(clippy::unused_async)]
async fn same_file(_f: &File, _path: &Path) -> io::Result<bool> {
    Ok(true)
}

async fn open_regular(path: &Path) -> io::Result<(File, u64)> {
    let f = File::open(path).await?;
    let meta = f.metadata().await?;
    if !meta.is_file() || meta.len() == 0 || meta.len() >= MAX_FILE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a shareable file",
        ));
    }
    let len = meta.len();
    Ok((f, len))
}

async fn write_idle<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    idle: Duration,
) -> io::Result<()> {
    timeout(idle, w.write_all(data))
        .await
        .map_err(|_| timed_out("write"))?
}

/// Send `file[from..len]`. Returns the bytes sent. `on_bytes` is told after each chunk.
async fn send_span<W: AsyncWrite + Unpin>(
    w: &mut W,
    file: &mut File,
    buf: &mut [u8],
    span: std::ops::Range<u64>,
    idle: Duration,
    flow: &Flow,
    on_bytes: &mut impl FnMut(u64),
) -> io::Result<()> {
    file.seek(SeekFrom::Start(span.start)).await?;
    let mut left = span.end.saturating_sub(span.start);
    while left > 0 {
        let want = left.min(flow.chunk(CHUNK) as u64) as usize;
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        write_idle(w, &buf[..n], idle).await?;
        left -= n as u64;
        on_bytes(n as u64);
        flow.pass(n).await;
    }
    Ok(())
}

/// Offset mode: the data from `offset` to the end of the file, nothing else.
pub async fn send_from_offset<W: AsyncWrite + Unpin>(
    w: &mut W,
    file: &mut File,
    offset: u64,
    len: u64,
    idle: Duration,
    flow: &Flow,
    mut on_bytes: impl FnMut(u64),
) -> io::Result<u64> {
    if offset > len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "offset is past the end of the file",
        ));
    }
    let mut buf = vec![0u8; CHUNK];
    send_span(w, file, &mut buf, offset..len, idle, flow, &mut on_bytes).await?;
    w.flush().await?;
    Ok(len - offset)
}

/// Range mode: answer each requested range with its 8-byte header and the bytes, in the order
/// requested, until the downloader closes the connection or goes quiet for `idle`.
///
/// `end` of a request is clamped to the file length; a range that starts at or beyond the end of
/// the file ends the transfer, as the original does (05-transfer §5.3: "if `start` ≥ length U
/// closes"), and a range that is empty after clamping is skipped; a clear record empties the not-yet-started
/// requests; the ignore marker is dropped; at most 512 requests wait at a time
/// (05-transfer §5.3).
pub async fn send_ranges<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    file: &mut File,
    len: u64,
    idle: Duration,
    flow: &Flow,
    mut on_bytes: impl FnMut(u64),
) -> io::Result<u64> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut inbox: Vec<u8> = Vec::new();
    let mut queue: VecDeque<RangeRecord> = VecDeque::new();
    let mut tmp = [0u8; 512];
    let mut sent = 0u64;
    let mut eof = false;
    let mut buf = vec![0u8; CHUNK];

    loop {
        // Everything that has arrived is read before the next range starts, so a clear record
        // takes effect before the data it was meant to stop.
        loop {
            let n = if queue.is_empty() && !eof {
                // Nothing to do: wait for the downloader.
                match timeout(idle, rd.read(&mut tmp)).await {
                    Ok(r) => Some(r?),
                    Err(_) => return Err(timed_out("waiting for range requests")),
                }
            } else if eof {
                Some(0)
            } else {
                try_read_now(&mut rd, &mut tmp).await?
            };
            match n {
                None => break,
                Some(0) => {
                    eof = true;
                    break;
                }
                Some(n) => {
                    inbox.extend_from_slice(&tmp[..n]);
                    while inbox.len() >= RangeRecord::LEN {
                        let rec = RangeRecord::from_bytes(
                            inbox[..RangeRecord::LEN].try_into().unwrap_or_default(),
                        );
                        inbox.drain(..RangeRecord::LEN);
                        match rec.action() {
                            RangeAction::Clear => queue.clear(),
                            RangeAction::Request if queue.len() < MAX_OUTSTANDING_RANGES => {
                                queue.push_back(rec);
                            }
                            // `Ignore`, a request beyond the limit, and any action a later revision adds.
                            _ => {}
                        }
                    }
                    if !queue.is_empty() {
                        break;
                    }
                }
            }
        }
        let Some(rec) = queue.pop_front() else {
            // Closed and nothing left to answer.
            wr.flush().await?;
            return Ok(sent);
        };
        let start = u64::from(rec.start);
        let end = u64::from(rec.end).min(len);
        if start >= len {
            wr.flush().await?;
            return Ok(sent);
        }
        if start >= end {
            continue;
        }
        let header = RangeRecord {
            start: rec.start,
            end: end as u32,
        };
        write_idle(&mut wr, &header.to_bytes(), idle).await?;
        send_span(&mut wr, file, &mut buf, start..end, idle, flow, &mut |n| {
            sent += n;
            on_bytes(n);
        })
        .await?;
    }
}
