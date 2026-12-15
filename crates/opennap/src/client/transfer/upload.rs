//! Serving data connections: the request reader, GET and SEND uploads, pushes and the offers answered by the session.

use super::{
    ActiveGuard, Arc, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, AtomicU64, BufReader,
    CancellationToken, ClientMsg, Conn, Data, Duration, Error, FileOffer, INVALID_REQUEST, Instant,
    IpAddr, LocalFile, MAX_REQUEST, NapEvent, NapText, NapTransferEvent, NickPath, Ordering,
    PushConn, Refusal, Result, SETTLE, SocketAddr, TcpListener, TcpStream, connect_greeted,
    open_shared, parse_u64, send_from_offset_paced, serve_list, timed_out, virtual_path,
};

/// The bytes available on the connection, consumed. Empty at end of stream.
pub(super) async fn take_available(conn: &mut Conn, limit: Duration) -> Result<Vec<u8>> {
    let buf = tokio::time::timeout(limit, conn.fill_buf())
        .await
        .map_err(|_| timed_out("data connection"))??;
    let v = buf.to_vec();
    conn.consume(v.len());
    Ok(v)
}

pub(super) fn trim_end(mut b: &[u8]) -> &[u8] {
    while let [rest @ .., b'\r' | b'\n' | 0 | b' '] = b {
        b = rest;
    }
    b
}

/// `<nick> "<path>" <number>`; `None` while incomplete or malformed.
pub(super) fn parse_line(buf: &[u8]) -> Option<(NapText, NapText, u64)> {
    let mut a = crate::proto::Args::new(trim_end(buf));
    let nick = a.word()?;
    let path = a.quoted()?;
    let n = a.number()?;
    a.is_empty()
        .then(|| (NapText::copy(nick), NapText::copy(path), n))
}

/// Read a request line that has no terminator: parse what arrived, and keep reading while it
/// does not parse or the number may continue.
pub(super) async fn read_request(
    conn: &mut Conn,
    mut buf: Vec<u8>,
    limit: Duration,
) -> Result<Option<(NapText, NapText, u64)>> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let limit = deadline.saturating_duration_since(tokio::time::Instant::now());
        if limit.is_zero() {
            return Err(timed_out("request line"));
        }
        if buf.len() > MAX_REQUEST {
            return Ok(None);
        }
        if let Some(t) = parse_line(&buf) {
            match tokio::time::timeout(SETTLE, take_available(conn, SETTLE)).await {
                Ok(Ok(more)) if !more.is_empty() => {
                    buf.extend_from_slice(&more);
                    continue;
                }
                _ => return Ok(Some(t)),
            }
        }
        let more = take_available(conn, limit).await?;
        if more.is_empty() {
            return Ok(None);
        }
        buf.extend_from_slice(&more);
    }
}

// ---------------------------------------------------------------------------------------------
// the acceptor
// ---------------------------------------------------------------------------------------------

/// Accept data connections until the session ends.
/// Whether a server-supplied data address is worth dialling: a real unicast host and a port.
pub(super) fn sane_peer(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => !v4.is_broadcast(),
            IpAddr::V6(_) => true,
        }
}

/// Open a data connection to an address the server (or another user) supplied and wait for the
/// greeting. Refuses addresses that cannot be a peer (`0.0.0.0`, broadcast, multicast, port 0).
pub(crate) async fn dial(addr: SocketAddr, limit: Duration) -> std::io::Result<TcpStream> {
    if !sane_peer(addr) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a usable peer address: {addr}"),
        ));
    }
    let IpAddr::V4(ip) = addr.ip() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not an IPv4 peer address: {addr}"),
        ));
    };
    connect_greeted(std::net::SocketAddrV4::new(ip, addr.port()), limit, limit).await
}

pub(crate) async fn accept_loop(sh: Arc<Data>, listener: TcpListener) {
    let slots = Arc::new(tokio::sync::Semaphore::new(
        sh.cfg.max_data_connections.max(1),
    ));
    loop {
        tokio::select! {
            () = sh.token.cancelled() => break,
            r = listener.accept() => match r {
                Ok((stream, peer)) => {
                    let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                        tracing::debug!(%peer, "too many data connections; closing");
                        continue;
                    };
                    let sh = Arc::clone(&sh);
                    tokio::spawn(async move {
                        let _slot = slot;
                        if let Err(e) = serve_conn(&sh, stream).await {
                            tracing::debug!(%peer, "data connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

pub(super) async fn serve_conn(sh: &Arc<Data>, stream: TcpStream) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let limit = sh.cfg.data_connect_timeout;
    let mut conn = BufReader::new(stream);
    conn.write_all(b"1").await?;
    conn.flush().await?;
    let mut kw = [0u8; 3];
    tokio::time::timeout(limit, conn.read_exact(&mut kw))
        .await
        .map_err(|_| timed_out("request keyword"))??;
    match &kw {
        b"GET" => serve_get(sh, conn).await,
        b"SEN" => {
            let mut d = [0u8; 1];
            tokio::time::timeout(limit, conn.read_exact(&mut d))
                .await
                .map_err(|_| timed_out("request keyword"))??;
            if d[0] == b'D' {
                serve_send(sh, conn).await
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

/// How long to wait for the rest of the line when only `LIST` has arrived after `GET`.
pub(super) const LIST_GRACE: Duration = Duration::from_millis(250);

/// After `GET`: `LIST` (the rest of `GETLIST`, nothing may follow it) or a download request. A
/// nick called `LIST` is followed by a space (07 §18 Q8). Without a reservation the connection is
/// closed without a word, as WinMX does (07 §18 Q3).
pub(super) async fn serve_get(sh: &Arc<Data>, mut conn: Conn) -> Result<()> {
    let limit = sh.cfg.data_connect_timeout;
    let mut first = tokio::time::timeout(limit, conn.fill_buf())
        .await
        .map_err(|_| timed_out("request line"))??
        .to_vec();
    conn.consume(first.len());
    if first == b"LIST"
        && let Ok(Ok(more)) = tokio::time::timeout(LIST_GRACE, conn.fill_buf()).await
    {
        let more = more.to_vec();
        conn.consume(more.len());
        first.extend_from_slice(&more);
    }
    if first
        .strip_prefix(b"LIST")
        .is_some_and(|rest| rest.iter().all(|b| matches!(b, b'\r' | b'\n' | 0 | b' ')))
    {
        if !sh.transfers.take_list_grant() {
            return Ok(());
        }
        return serve_list(sh, conn).await;
    }
    let Some((nick, path, offset)) = read_request(&mut conn, first, limit).await? else {
        conn.write_all(INVALID_REQUEST).await?;
        return Ok(());
    };
    let Some((file, guard)) = sh.transfers.take_reservation(&nick, &path) else {
        return Ok(());
    };
    upload_get(sh, conn, nick, path, offset, &file, guard).await
}

/// After `SEND`: `LIST <nick>` (a firewalled browse target) or a push of a file to a download.
pub(super) async fn serve_send(sh: &Arc<Data>, mut conn: Conn) -> Result<()> {
    let limit = sh.cfg.data_connect_timeout;
    let first = tokio::time::timeout(limit, conn.fill_buf())
        .await
        .map_err(|_| timed_out("request line"))??
        .to_vec();
    if first.starts_with(b"LIST ") && first.get(5) != Some(&b'"') {
        conn.consume(5);
        let mut line = Vec::new();
        tokio::time::timeout(
            limit,
            (&mut conn)
                .take(MAX_REQUEST as u64)
                .read_until(b'\n', &mut line),
        )
        .await
        .map_err(|_| timed_out("request line"))??;
        let nick = trim_end(&line).to_vec();
        if let Some(tx) = sh.transfers.take_list(&nick) {
            let _ = tx.send(conn);
        }
        return Ok(());
    }
    conn.consume(first.len());
    let Some((nick, path, size)) = read_request(&mut conn, first, limit).await? else {
        conn.write_all(INVALID_REQUEST).await?;
        return Ok(());
    };
    match sh.transfers.take_push(&nick, &path) {
        Some(tx) => {
            let _ = tx.send(Ok(PushConn { conn, size }));
        }
        None => conn.write_all(INVALID_REQUEST).await?,
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// uploads
// ---------------------------------------------------------------------------------------------

/// Run a transfer future until it ends, the user cancels it or the data side is shut down.
pub(super) async fn interruptible<T>(
    token: &CancellationToken,
    cancel: &CancellationToken,
    f: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        r = f => r,
        () = cancel.cancelled() => Err(Error::Cancelled),
        () = token.cancelled() => Err(Error::Closed),
    }
}

/// Send the file as an upload: paced by the upload limits, reporting progress.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_file(
    sh: &Data,
    conn: &mut Conn,
    f: &mut tokio::fs::File,
    guard: &ActiveGuard,
    nick: &NapText,
    path: &NapText,
    offset: u64,
    size: u64,
) -> Result<u64> {
    let ctl = &guard.ctl;
    ctl.start(offset, size);
    let every = sh.cfg.progress_interval;
    let mut last = Instant::now();
    let n = send_from_offset_paced(
        conn,
        f,
        offset,
        size,
        sh.cfg.data_idle_timeout,
        &ctl.flow,
        |_| {
            if !every.is_zero() && last.elapsed() >= every {
                last = Instant::now();
                sh.emit(NapEvent::Transfer(NapTransferEvent::UploadProgress {
                    id: guard.id,
                    nick: nick.clone(),
                    path: path.clone(),
                    sent: ctl.sent(),
                    size,
                }));
            }
        },
    )
    .await?;
    let _ = conn.shutdown().await;
    Ok(n)
}

pub(super) fn upload_end(
    sh: &Data,
    generation: u64,
    id: u64,
    nick: NapText,
    path: NapText,
    r: &Result<u64>,
) {
    sh.send_in(generation, ClientMsg::UploadEnd);
    sh.emit(NapEvent::Transfer(match r {
        Ok(bytes) => NapTransferEvent::UploadDone {
            id,
            nick,
            path,
            bytes: *bytes,
        },
        Err(e) => NapTransferEvent::UploadFailed {
            id,
            nick,
            path,
            reason: e.to_string(),
        },
    }));
}

/// Serve a downloader that connected to us.
pub(super) async fn upload_get(
    sh: &Arc<Data>,
    mut conn: Conn,
    nick: NapText,
    path: NapText,
    offset: u64,
    file: &LocalFile,
    guard: ActiveGuard,
) -> Result<()> {
    let id = guard.id;
    let (mut f, size) = match open_shared(file).await {
        Ok(x) => x,
        Err(e) => {
            conn.write_all(b"FILE NOT FOUND").await?;
            sh.emit(NapEvent::Transfer(NapTransferEvent::UploadFailed {
                id,
                nick,
                path,
                reason: e.to_string(),
            }));
            return Ok(());
        }
    };
    // `size` is the total; a resume offset must lie inside it (07 §18 Q2).
    if offset > size || (offset == size && size > 0) {
        conn.write_all(INVALID_REQUEST).await?;
        return Ok(());
    }
    conn.write_all(size.to_string().as_bytes()).await?;
    let generation = sh.generation();
    sh.send(ClientMsg::UploadBegin);
    sh.emit(NapEvent::Transfer(NapTransferEvent::UploadStarted {
        id,
        nick: nick.clone(),
        path: path.clone(),
        size,
        offset,
    }));
    let r = interruptible(
        &sh.token,
        &guard.ctl.token,
        send_file(sh, &mut conn, &mut f, &guard, &nick, &path, offset, size),
    )
    .await;
    upload_end(sh, generation, id, nick, path, &r);
    Ok(())
}

/// Connect to the downloader of a `501` and push the file (07 §9.5).
pub(crate) async fn push_upload(
    sh: Arc<Data>,
    offer: FileOffer,
    file: Arc<LocalFile>,
    guard: ActiveGuard,
) {
    let id = guard.id;
    let (nick, path) = (offer.nick.clone(), offer.path.clone());
    // 0 until the upload starts, then the attached session's generation + 1
    let started = Arc::new(AtomicU64::new(0));
    let r = interruptible(
        &sh.token,
        &guard.ctl.token,
        push_inner(&sh, &guard, &offer, &file, Arc::clone(&started)),
    )
    .await;
    let began = started.load(Ordering::Relaxed);
    if began > 0 {
        upload_end(&sh, began - 1, id, nick, path, &r);
    } else if let Err(e) = r {
        sh.emit(NapEvent::Transfer(NapTransferEvent::UploadFailed {
            id,
            nick,
            path,
            reason: e.to_string(),
        }));
    }
}

pub(super) async fn push_inner(
    sh: &Arc<Data>,
    guard: &ActiveGuard,
    offer: &FileOffer,
    file: &LocalFile,
    started: Arc<AtomicU64>,
) -> Result<u64> {
    if offer.port == 0 {
        return Err(Error::Transfer(
            "the downloader announced no data port".into(),
        ));
    }
    let limit = sh.cfg.data_connect_timeout;
    let addr = SocketAddr::new(IpAddr::V4(offer.ip), offer.port);
    let stream = match dial(addr, limit).await {
        Ok(s) => s,
        Err(e) => {
            sh.send(ClientMsg::CantConnect(offer.nick.clone()));
            return Err(e.into());
        }
    };
    let _ = stream.set_nodelay(true);
    let mut conn = BufReader::new(stream);
    let (mut f, size) = open_shared(file).await?;
    let mut line = Vec::with_capacity(offer.path.len() + sh.nick.len() + 32);
    line.extend_from_slice(b"SEND");
    line.extend_from_slice(&sh.nick);
    line.extend_from_slice(b" \"");
    line.extend_from_slice(&offer.path);
    line.extend_from_slice(b"\" ");
    line.extend_from_slice(size.to_string().as_bytes());
    conn.write_all(&line).await?;
    conn.flush().await?;
    let reply = take_available(&mut conn, sh.cfg.data_idle_timeout).await?;
    let offset = parse_u64(trim_end(&reply))
        .filter(|&o| o <= size)
        .ok_or_else(|| Error::Transfer("the downloader did not answer with an offset".into()))?;
    started.store(sh.generation() + 1, Ordering::Relaxed);
    sh.send(ClientMsg::UploadBegin);
    sh.emit(NapEvent::Transfer(NapTransferEvent::UploadStarted {
        id: guard.id,
        nick: offer.nick.clone(),
        path: offer.path.clone(),
        size,
        offset,
    }));
    send_file(
        sh,
        &mut conn,
        &mut f,
        guard,
        &offer.nick,
        &offer.path,
        offset,
        size,
    )
    .await
}

/// Decide a `607`: reserve a slot and tell the server (`608`), or decline (`609`/`619`).
pub(crate) fn answer_upload_request(sh: &Data, req: &NickPath) {
    let snapshot = sh.snapshot();
    let verdict = match snapshot.get(virtual_path(&req.path)) {
        None => Err(Refusal::NotShared),
        Some(file) => sh.transfers.reserve(
            sh.id(),
            &req.nick,
            &req.path,
            Arc::clone(file),
            sh.cfg.reservation_timeout,
            sh.max_uploads.load(Ordering::Relaxed),
            sh.max_uploads_per_user.load(Ordering::Relaxed),
        ),
    };
    match verdict {
        Ok(id) => {
            sh.send(ClientMsg::UploadAccept(req.clone()));
            sh.emit(NapEvent::Transfer(NapTransferEvent::UploadAccepted {
                id,
                nick: req.nick.clone(),
                path: req.path.clone(),
            }));
        }
        Err(why) => {
            let (msg, reason) = match why {
                Refusal::NotShared => (ClientMsg::AcceptFailed(req.clone()), "not shared"),
                Refusal::Busy => (ClientMsg::AcceptFailed(req.clone()), "no free upload slot"),
                Refusal::UserLimit(limit) => (
                    ClientMsg::LimitReached {
                        nick: req.nick.clone(),
                        path: req.path.clone(),
                        limit,
                    },
                    "per-user limit",
                ),
            };
            sh.send(msg);
            sh.emit(NapEvent::Transfer(NapTransferEvent::UploadRefused {
                nick: req.nick.clone(),
                path: req.path.clone(),
                reason,
            }));
        }
    }
}

/// A `501`: connect to the downloader and push the file we accepted earlier.
pub(crate) fn start_push(sh: &Arc<Data>, offer: FileOffer) {
    let Some((file, guard)) = sh.transfers.take_reservation(&offer.nick, &offer.path) else {
        tracing::debug!(nick = %offer.nick, "501 without an accepted request");
        return;
    };
    tokio::spawn(push_upload(Arc::clone(sh), offer, file, guard));
}

// ---------------------------------------------------------------------------------------------
// downloads
// ---------------------------------------------------------------------------------------------
