//! Downloads (GET and received pushes), the resume overlap check and the direct browse lists.

use super::{
    Arc, AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, Browse, BufReader, ClientMsg,
    Conn, Data, DownloadOutcome, Duration, Error, Flow, INVALID_REQUEST, IpAddr, MAX_REQUEST,
    MAX_SIZE_DIGITS, NapDownloadRequest, NapEvent, NapProgress, NapShareFile, NapText,
    NapTransferEvent, PendingDownload, PushConn, Result, SizeReply, SocketAddr, Source, dial,
    parse_size_reply, part_path, proto_file, timed_out, trim_end, watch,
};

/// Run a download whose source is known and report the result to its handle.
pub(crate) async fn run_download(sh: Arc<Data>, job: PendingDownload, source: Source) {
    let PendingDownload {
        id,
        req,
        reply,
        progress,
        cancel,
        flow,
        ..
    } = job;
    let r = tokio::select! {
        r = download_inner(&sh, id, &req, source, &progress, &flow) => r,
        () = cancel.cancelled() => Err(Error::Cancelled),
        () = sh.token.cancelled() => Err(Error::Closed),
    };
    sh.emit(NapEvent::Transfer(match &r {
        Ok(_) => NapTransferEvent::DownloadDone {
            id,
            nick: req.nick.clone(),
            path: req.path.clone(),
            dest: req.dest.clone(),
        },
        Err(e) => NapTransferEvent::DownloadFailed {
            id,
            nick: req.nick.clone(),
            path: req.path.clone(),
            reason: e.to_string(),
        },
    }));
    let _ = reply.send(r);
}

pub(super) async fn download_inner(
    sh: &Arc<Data>,
    id: u64,
    req: &NapDownloadRequest,
    source: Source,
    progress: &watch::Sender<NapProgress>,
    flow: &Flow,
) -> Result<DownloadOutcome> {
    let part = part_path(&req.dest);
    let idle = sh.cfg.data_idle_timeout;
    if let Some(dir) = req.dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(dir).await?;
    }
    let have = match tokio::fs::metadata(&part).await {
        Ok(m) if req.resume => m.len(),
        Ok(_) => {
            tokio::fs::remove_file(&part).await?;
            0
        }
        Err(_) => 0,
    };

    // WinMX re-reads the last bytes it has and compares them with the first it receives (07
    // §9.4): the offset asked for lies `RESUME_OVERLAP` bytes before the end of the part file.
    let offset = have - have.min(RESUME_OVERLAP);

    if let Some(size) = req.size.filter(|&s| s == have) {
        // the part file is already complete: an uploader would answer `INVALID REQUEST` to an
        // offset at the end, so there is nothing to ask for
        return finish_complete(req, &part, size, progress).await;
    }

    let (mut conn, size) = match source {
        Source::Direct(addr) => {
            let limit = sh.cfg.data_connect_timeout;
            let stream = match dial(addr, limit).await {
                Ok(s) => s,
                Err(e) => {
                    sh.send(ClientMsg::CantConnect(req.nick.clone()));
                    return Err(e.into());
                }
            };
            let _ = stream.set_nodelay(true);
            let mut conn = BufReader::new(stream);
            let mut line = Vec::with_capacity(req.path.len() + sh.nick.len() + 32);
            line.extend_from_slice(b"GET");
            line.extend_from_slice(&sh.nick);
            line.extend_from_slice(b" \"");
            line.extend_from_slice(&req.path);
            line.extend_from_slice(b"\" ");
            line.extend_from_slice(offset.to_string().as_bytes());
            conn.write_all(&line).await?;
            conn.flush().await?;
            let size = read_size(&mut conn, req.size, idle).await?;
            (conn, size)
        }
        Source::Push(mut wait) => {
            let pc = tokio::time::timeout(sh.cfg.push_timeout, &mut wait.rx)
                .await
                .map_err(|_| timed_out("push from the uploader"))?
                .map_err(|_| Error::Closed)?
                .map_err(Error::Refused)?;
            let PushConn { mut conn, size } = pc;
            if req.size.is_some_and(|e| e != size) {
                let _ = conn.write_all(INVALID_REQUEST).await;
                return Err(Error::Transfer(format!(
                    "the uploader announced {size} bytes, expected {}",
                    req.size.unwrap_or_default()
                )));
            }
            if have > size {
                let _ = conn.write_all(INVALID_REQUEST).await;
            } else {
                conn.write_all(offset.to_string().as_bytes()).await?;
                conn.flush().await?;
            }
            (conn, size)
        }
    };
    if have > size {
        set_aside(&part).await;
        return Err(Error::Transfer(
            "the partial file is larger than the file; it was renamed to .bad".into(),
        ));
    }
    let _ = progress.send(NapProgress {
        done: have,
        total: size,
    });
    let generation = sh.generation();
    sh.send(ClientMsg::DownloadBegin);
    let end_guard = DownloadEndGuard { sh, generation };
    sh.emit(NapEvent::Transfer(NapTransferEvent::DownloadStarted {
        id,
        nick: req.nick.clone(),
        path: req.path.clone(),
        size,
        offset: have,
    }));
    let r = receive(&mut conn, &part, offset, have, size, idle, progress, flow).await;
    drop(end_guard);
    r?;
    let _ = tokio::fs::remove_file(&req.dest).await;
    tokio::fs::rename(&part, &req.dest).await?;
    Ok(DownloadOutcome {
        path: req.dest.clone(),
        size,
        resumed_from: have,
    })
}

/// Sends `DownloadEnd` when dropped, so a download cancelled mid-transfer still balances the
/// `DownloadBegin`.
struct DownloadEndGuard<'a> {
    sh: &'a Data,
    generation: u64,
}

impl Drop for DownloadEndGuard<'_> {
    fn drop(&mut self) {
        self.sh.send_in(self.generation, ClientMsg::DownloadEnd);
    }
}

/// Move a part file that does not match the uploader's file aside instead of deleting it: the
/// peer is not authenticated, so one bad answer must not destroy a large partial download.
async fn set_aside(part: &std::path::Path) {
    let mut bad = part.as_os_str().to_owned();
    bad.push(".bad");
    let _ = tokio::fs::rename(part, bad).await;
}

/// Turn a part file that already holds the whole file into the result.
pub(super) async fn finish_complete(
    req: &NapDownloadRequest,
    part: &std::path::Path,
    size: u64,
    progress: &watch::Sender<NapProgress>,
) -> Result<DownloadOutcome> {
    tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(part)
        .await?;
    let _ = tokio::fs::remove_file(&req.dest).await;
    tokio::fs::rename(part, &req.dest).await?;
    let _ = progress.send(NapProgress {
        done: size,
        total: size,
    });
    Ok(DownloadOutcome {
        path: req.dest.clone(),
        size,
        resumed_from: size,
    })
}

/// How many bytes of the part file a resume asks for again to check that the uploader's file is
/// the one the part came from (07 §9.4).
pub(super) const RESUME_OVERLAP: u64 = 4096;

/// Append the data to the partial file until `size` bytes are there. The data starts at
/// `offset <= have`: the bytes from `offset` to `have` must equal what the part file holds there,
/// otherwise the uploader's file is not the one that was started and the part file is removed.
#[allow(clippy::too_many_arguments)]
pub(super) async fn receive(
    conn: &mut Conn,
    part: &std::path::Path,
    offset: u64,
    have: u64,
    size: u64,
    idle: Duration,
    progress: &watch::Sender<NapProgress>,
    flow: &Flow,
) -> Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).read(true).write(true);
    if have == 0 {
        opts.truncate(true);
    }
    let mut out = opts.open(part).await?;
    if have > offset {
        // at most RESUME_OVERLAP bytes
        let n = usize::try_from(have - offset).unwrap_or(0);
        let mut old = vec![0u8; n];
        out.seek(std::io::SeekFrom::Start(offset)).await?;
        out.read_exact(&mut old).await?;
        let mut new = vec![0u8; n];
        tokio::time::timeout(idle, conn.read_exact(&mut new))
            .await
            .map_err(|_| timed_out("data"))??;
        if old != new {
            drop(out);
            set_aside(part).await;
            return Err(Error::Transfer(
                "the data differs from the partial file; the partial file was renamed to .bad"
                    .into(),
            ));
        }
    }
    out.seek(std::io::SeekFrom::Start(have)).await?;
    let mut done = have;
    let mut buf = vec![0u8; 32 * 1024];
    while done < size {
        let want = usize::try_from(size - done)
            .map_or(buf.len(), |w| w.min(buf.len()))
            .min(flow.chunk(buf.len()));
        let n = tokio::time::timeout(idle, conn.read(&mut buf[..want]))
            .await
            .map_err(|_| timed_out("data"))??;
        if n == 0 {
            out.flush().await?;
            return Err(Error::Transfer(format!(
                "connection closed after {done} of {size} bytes"
            )));
        }
        out.write_all(&buf[..n]).await?;
        done += n as u64;
        let _ = progress.send(NapProgress { done, total: size });
        flow.pass(n).await;
    }
    out.flush().await?;
    Ok(())
}

/// Read the size the uploader announces in answer to `GET` (07 §9.4): decimal digits with no
/// terminator, directly followed by the data. A reply that does not start with a digit is the
/// uploader's refusal in words.
///
/// With the size known from the search result exactly as many digits as it has are read (07 §18
/// Q1), so data that starts with a digit is not mistaken for more size; otherwise the digits are
/// read greedily, which is wrong only when the first data byte is a digit.
pub(super) async fn read_size(
    conn: &mut Conn,
    expected: Option<u64>,
    idle: Duration,
) -> Result<u64> {
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let buf = tokio::time::timeout(idle, conn.fill_buf())
            .await
            .map_err(|_| timed_out("size reply"))??;
        if buf.is_empty() {
            return Err(Error::Transfer(if pending.is_empty() {
                "the uploader closed without answering".into()
            } else {
                "the uploader closed inside the size reply".into()
            }));
        }
        let take = buf.len().min(MAX_SIZE_DIGITS + 1);
        let mut head = pending.clone();
        head.extend_from_slice(&buf[..take]);
        match parse_size_reply(&head, expected) {
            SizeReply::Size { total, digits } => {
                conn.consume(digits - pending.len());
                return Ok(total);
            }
            SizeReply::NeedMore => {
                conn.consume(take);
                pending = head;
            }
            SizeReply::NotSize => {
                let mut text = buf.to_vec();
                text.truncate(64);
                let n = text.len();
                conn.consume(n);
                return Err(Error::Refused(NapText::from(trim_end(&text).to_vec())));
            }
            SizeReply::Mismatch => {
                return Err(Error::Transfer(
                    "the announced size differs from the one in the search result".into(),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// direct browse
// ---------------------------------------------------------------------------------------------

/// Answer `GETLIST` / push the list after `SENDLIST` (07 §5.2): the nick and a line feed in one
/// write, one share line and line feed per file, a final line feed.
pub(super) async fn write_list(sh: &Data, conn: &mut Conn) -> Result<()> {
    let snapshot = sh.snapshot();
    let mut out = Vec::with_capacity(sh.nick.len() + 2 + snapshot.len() * 96);
    out.extend_from_slice(&sh.nick);
    out.push(b'\n');
    for f in snapshot.files() {
        out.extend_from_slice(&proto_file(f).to_list_line());
        out.push(b'\n');
    }
    out.push(b'\n');
    let idle = sh.cfg.data_idle_timeout;
    tokio::time::timeout(idle, async {
        conn.write_all(&out).await?;
        conn.flush().await?;
        let _ = conn.shutdown().await;
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| timed_out("share list"))?
}

pub(super) async fn serve_list(sh: &Arc<Data>, mut conn: Conn) -> Result<()> {
    if sh.cfg.serve_browse {
        write_list(sh, &mut conn).await?;
    }
    Ok(())
}

/// The browser asked the server to let it browse us (`640`) and we are firewalled: connect to
/// its data port and push the list.
pub(crate) fn push_list(sh: &Arc<Data>, ip: std::net::Ipv4Addr, port: u16) {
    let Ok(slot) = Arc::clone(&sh.push_slots).try_acquire_owned() else {
        tracing::debug!("too many share list pushes; ignoring the request");
        return;
    };
    let sh = Arc::clone(sh);
    tokio::spawn(async move {
        let _slot = slot;
        let limit = sh.cfg.data_connect_timeout;
        let r = async {
            let stream = dial(SocketAddr::new(IpAddr::V4(ip), port), limit).await?;
            let mut conn = BufReader::new(stream);
            let mut hello = b"SENDLIST ".to_vec();
            hello.extend_from_slice(&sh.nick);
            hello.push(b'\n');
            conn.write_all(&hello).await?;
            write_list(&sh, &mut conn).await
        };
        let r: Result<()> = tokio::select! {
            r = r => r,
            () = sh.token.cancelled() => Err(Error::Closed),
        };
        if let Err(e) = r {
            tracing::debug!("pushing the share list failed: {e}");
        }
    });
}

/// One line (at most twice the request limit) of a share list into `line`; 0 at end of stream.
pub(super) async fn read_list_line(
    conn: &mut Conn,
    line: &mut Vec<u8>,
    idle: Duration,
) -> Result<usize> {
    line.clear();
    let n = tokio::time::timeout(
        idle,
        conn.take(MAX_REQUEST as u64 * 2).read_until(b'\n', line),
    )
    .await
    .map_err(|_| timed_out("share list"))??;
    Ok(n)
}

/// Read a share list from a connection that is about to send it: the sender's nick, share lines,
/// an empty line or end of stream. Each file goes to `sink`, at most `max` of them; returns the
/// sender's nick.
pub(crate) async fn read_list_into(
    mut conn: Conn,
    expected_nick: NapText,
    max: usize,
    max_bytes: usize,
    idle: Duration,
    mut sink: impl FnMut(NapShareFile),
) -> Result<NapText> {
    let mut line = Vec::new();
    let n = read_list_line(&mut conn, &mut line, idle).await?;
    let nick = if n == 0 {
        expected_nick.clone()
    } else {
        NapText::copy(trim_end(&line))
    };
    let mut count = 0;
    let mut bytes = 0usize;
    loop {
        let n = read_list_line(&mut conn, &mut line, idle).await?;
        let l = trim_end(&line);
        if n == 0 || l.is_empty() {
            break;
        }
        bytes = bytes.saturating_add(n);
        if let Ok(f) = NapShareFile::parse_list_line(l) {
            sink(f);
            count += 1;
            if count >= max || bytes >= max_bytes {
                break;
            }
        }
    }
    Ok(if nick.is_empty() { expected_nick } else { nick })
}

/// [`read_list_into`] collected into a [`Browse`].
pub(crate) async fn read_list(
    conn: Conn,
    expected_nick: NapText,
    max: usize,
    max_bytes: usize,
    idle: Duration,
) -> Result<Browse> {
    let mut files: Vec<NapShareFile> = Vec::new();
    let nick = read_list_into(conn, expected_nick, max, max_bytes, idle, |f| files.push(f)).await?;
    Ok(Browse {
        nick,
        files,
        ip: None,
        online: true,
    })
}
