//! The accept loop, client connections and link connections (including the `10010`/`10011`
//! handshake of 07 §12.2).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rand::RngExt;
use tokio::io::AsyncWrite;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, SemaphorePermit, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};
use tokio_util::codec::{FramedRead, FramedWrite};
use zeroize::Zeroizing;

use super::config::PeerConfig;
use super::core::{DialRequest, after};
use super::login::{LoginReq, Settled};
use super::store::{hash_password, verify_password};
use super::zlib::{ZlibReader, ZlibWriter};
use super::{ServerEvent, Shared, UserId};
use crate::Error;
use crate::proto::{ClientMsg, LinkMsg, NapCodec, NapFrame, NapText, link_digest, ty};

type Reader = FramedRead<OwnedReadHalf, NapCodec>;
type Writer = FramedWrite<OwnedWriteHalf, NapCodec>;

/// Releases the per-address connection slot when a connection ends.
struct Slot {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut core = self.shared.lock();
        core.conns = core.conns.saturating_sub(1);
        if let Some(s) = core.ips.get_mut(&self.ip) {
            s.conns = s.conns.saturating_sub(1);
        }
    }
}

fn error_frame(text: &str) -> NapFrame {
    NapFrame::new(ty::ERROR, bytes::Bytes::copy_from_slice(text.as_bytes()))
}

/// Write one frame; oversized frames are skipped, I/O failures end the connection.
async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut FramedWrite<W, NapCodec>,
    f: NapFrame,
    limit: Duration,
) -> bool {
    matches!(
        timeout(limit, w.send(f)).await,
        Ok(Ok(()) | Err(Error::FrameTooLong(_)))
    )
}

/// Password hashing needs a lot of memory each: only a few run at once, in the whole process.
static HASHING: Semaphore = Semaphore::const_new(4);

/// Of those, the slots a hash for a *new* account may take: the rest stay free for checking
/// the password of existing accounts (staff included), which unauthenticated clients cannot
/// crowd out by logging in under fresh nicks.
static REGISTERING: Semaphore = Semaphore::const_new(2);

/// Checks of the passwords that peers relay: a netsplit burst can carry thousands of users,
/// and neither starves the clients' logins nor is starved by them.
static LINK_HASHING: Semaphore = Semaphore::const_new(2);

/// Logins from one address that may be in the middle of their (slow) password check.
pub(super) const LOGINS_IN_FLIGHT_PER_IP: usize = 2;

async fn acquire(
    sem: &'static Semaphore,
    wait: Option<Duration>,
) -> Option<SemaphorePermit<'static>> {
    match wait {
        Some(w) => timeout(w, sem.acquire()).await.ok()?.ok(),
        None => sem.acquire().await.ok(),
    }
}

/// Run a password hash or check on a blocking thread, outside the state lock and under the
/// process-wide [`HASHING`] limit. `None` when no slot came free within `wait` or the job
/// panicked.
async fn hashed<T: Send + 'static>(
    wait: Duration,
    job: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let _slot = acquire(&HASHING, Some(wait)).await?;
    tokio::task::spawn_blocking(job).await.ok()
}

/// Like [`hashed`], for the hash of a new account: it also needs one of the few
/// [`REGISTERING`] slots.
async fn hashed_new_account<T: Send + 'static>(
    wait: Duration,
    job: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let _slots = timeout(wait, async {
        let reg = REGISTERING.acquire().await.ok()?;
        let all = HASHING.acquire().await.ok()?;
        Some((reg, all))
    })
    .await
    .ok()??;
    tokio::task::spawn_blocking(job).await.ok()
}

/// Run the check or hash a peer's frame needs. The link waits for its turn as long as it
/// takes (a slow check is not a failed one); `None` only when the job panicked.
async fn hashed_for_link<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let _slot = acquire(&LINK_HASHING, None).await?;
    tokio::task::spawn_blocking(job).await.ok()
}

/// A login of `ip` between its precheck and its end; releases the per-address count.
struct InFlight {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut core = self.shared.lock();
        if let Some(s) = core.ips.get_mut(&self.ip) {
            s.hashing = s.hashing.saturating_sub(1);
        }
    }
}

/// The hash a `701`, `753` or `10200` of `id` needs, computed before the state lock is taken.
async fn prehash(shared: &Arc<Shared>, id: UserId, f: &NapFrame) -> Option<String> {
    let (password, wait) = {
        let core = shared.lock();
        (core.password_to_hash(id, f)?, core.cfg.login_timeout)
    };
    hashed(wait, move || hash_password(&password)).await
}

/// The check a link `LOGIN` needs, computed before the state lock is taken: the account hash
/// it was checked against and the verdict. `None` when no check is needed, or when it could
/// not run.
async fn link_verdict(shared: &Arc<Shared>, f: &NapFrame) -> Option<(String, bool)> {
    let (password, hash) = shared.lock().link_login_check(f)?;
    let stored = hash.clone();
    let ok = hashed_for_link(move || verify_password(&password, &stored)).await?;
    Some((hash, ok))
}

/// The hash of a `701` flooded by a peer, computed before the state lock is taken.
async fn link_prehash(shared: &Arc<Shared>, f: &NapFrame) -> Option<String> {
    let password = shared.lock().link_password_to_hash(f)?;
    hashed_for_link(move || hash_password(&password)).await
}

fn nonce() -> String {
    let n: u64 = rand::rng().random();
    format!("{n:016X}")
}

/// Accept connections until shutdown.
pub(super) async fn run(
    shared: Arc<Shared>,
    listener: TcpListener,
    mut dial_rx: mpsc::Receiver<DialRequest>,
    mut stop: watch::Receiver<bool>,
) {
    let mut conns: JoinSet<()> = JoinSet::new();
    let mut persister = Persister::new();
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => accept(&shared, &mut conns, stream, peer, &stop),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            Some(req) = dial_rx.recv() => {
                conns.spawn(dial(shared.clone(), req.peer, stop.clone()));
            }
            _ = tick.tick() => {
                let stop_now = {
                    let mut core = shared.lock();
                    core.tick();
                    core.stop_requested
                };
                persister.step(&shared).await;
                if stop_now {
                    break;
                }
            }
            Some(_) = conns.join_next() => {}
        }
    }
    let grace = {
        let mut core = shared.lock();
        core.start_shutdown();
        core.cfg.write_timeout
    };
    drop(listener);
    persister.flush(&shared).await;
    let drain = async { while conns.join_next().await.is_some() {} };
    if timeout(grace + Duration::from_secs(1), drain)
        .await
        .is_err()
    {
        conns.abort_all();
    }
}

/// Writes of the account store: one at a time, a few seconds apart, and never awaited by the
/// accept loop, so a slow disk delays neither new connections nor the keep-alive.
struct Persister {
    running: Option<JoinHandle<io::Result<()>>>,
    last: Instant,
}

impl Persister {
    const EVERY: Duration = Duration::from_secs(2);

    fn new() -> Self {
        Self {
            running: None,
            last: Instant::now()
                .checked_sub(Self::EVERY)
                .unwrap_or_else(Instant::now),
        }
    }

    /// Settle the write that finished, and start the next one when the store changed.
    async fn step(&mut self, shared: &Arc<Shared>) {
        if self.running.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(done) = self.running.take()
        {
            Self::settle(shared, done.await);
        }
        if self.running.is_some() || self.last.elapsed() < Self::EVERY {
            return;
        }
        let action = shared.lock().store.take_dirty();
        if let Some(p) = action {
            self.last = Instant::now();
            self.running = Some(tokio::task::spawn_blocking(p));
        }
    }

    /// Wait for the write in flight and write what is left.
    async fn flush(&mut self, shared: &Arc<Shared>) {
        if let Some(h) = self.running.take() {
            Self::settle(shared, h.await);
        }
        let action = shared.lock().store.take_dirty();
        if let Some(p) = action {
            Self::settle(shared, tokio::task::spawn_blocking(p).await);
        }
    }

    /// A failed write leaves the store dirty (the next [`Persister::step`] retries it) and is
    /// reported once, until a write succeeds again.
    fn settle(shared: &Arc<Shared>, done: Result<io::Result<()>, tokio::task::JoinError>) {
        let error = match done {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(format!("the write panicked: {e}")),
        };
        let mut core = shared.lock();
        match error {
            None => core.persist_failing = false,
            Some(error) => {
                core.store.persist_failed();
                if !std::mem::replace(&mut core.persist_failing, true) {
                    core.event(ServerEvent::StoreFailed { error });
                }
            }
        }
    }
}

fn accept(
    shared: &Arc<Shared>,
    conns: &mut JoinSet<()>,
    stream: TcpStream,
    peer: SocketAddr,
    stop: &watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let ip = peer.ip().to_canonical();
    shared
        .metrics
        .connections
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let verdict = {
        let mut core = shared.lock();
        let now = super::core::unix_now();
        core.bans.expire(now);
        let max_clones = core.cfg.max_clones;
        let max_conns = core.cfg.max_connections;
        let total = core.conns;
        let per_ip = core.ips.get(&ip).map_or(0, |s| s.conns);
        if core.shutting_down {
            Err("server is shutting down".to_owned())
        } else if ip.is_ipv6() {
            // the protocol numbers addresses with 32 bits (07 §1.3)
            Err("Only IPv4 clients are supported".to_owned())
        } else if let Some(b) = core.bans.ip_banned(&ip, now) {
            Err(if b.reason.is_empty() {
                "You are banned from this server".to_owned()
            } else {
                format!("You are banned from this server: {}", b.reason)
            })
        } else if total >= max_conns || per_ip >= max_clones {
            Err("Too many connections".to_owned())
        } else {
            Ok(())
        }
        .inspect(|()| {
            core.conns += 1;
            core.ips.entry(ip).or_default().conns += 1;
        })
    };
    let shared = shared.clone();
    let stop = stop.clone();
    conns.spawn(async move {
        match verdict {
            Ok(()) => {
                let _slot = Slot {
                    shared: shared.clone(),
                    ip,
                };
                connection(shared, stream, ip, stop).await;
            }
            Err(text) => {
                let limit = shared.lock().cfg.write_timeout;
                let (_r, w) = stream.into_split();
                let mut w = FramedWrite::new(w, NapCodec::default());
                let _ = write_frame(&mut w, error_frame(&text), limit).await;
                let _ = w.close().await;
            }
        }
    });
}

/// One accepted connection: login, then the session; or the server side of a link.
async fn connection(
    shared: Arc<Shared>,
    stream: TcpStream,
    ip: IpAddr,
    mut stop: watch::Receiver<bool>,
) {
    let src_port = stream.peer_addr().map_or(0, |a| a.port());
    let (rd, wr) = stream.into_split();
    let (max_payload, login_timeout, write_timeout) = {
        let core = shared.lock();
        (
            core.cfg.max_payload,
            core.cfg.login_timeout,
            core.cfg.write_timeout,
        )
    };
    let mut reader: Reader = FramedRead::new(rd, NapCodec::with_max_payload(max_payload));
    let mut writer: Writer = FramedWrite::new(wr, NapCodec::default());
    let deadline = after(Instant::now(), login_timeout);
    let mut pre_login_frames = 0u32;
    let session = loop {
        let read = tokio::select! {
            r = tokio::time::timeout_at(deadline, reader.next()) => r,
            _ = stop.changed() => return,
        };
        let Ok(Some(Ok(next))) = read else {
            let _ = writer.close().await;
            return;
        };
        pre_login_frames += 1;
        if pre_login_frames > 64 {
            // nick checks and the like are only for a short exchange before logging in
            let _ = writer.close().await;
            return;
        }
        match next.ty {
            ty::LOGIN | ty::NEW_USER_LOGIN => match login(&shared, &next, ip, src_port).await {
                Ok(s) => break s,
                Err(frames) => {
                    for f in frames {
                        if !write_frame(&mut writer, f, write_timeout).await {
                            break;
                        }
                    }
                    let _ = writer.close().await;
                    return;
                }
            },
            ty::NICK_CHECK => {
                let reply = shared.lock().nick_check(&next.payload);
                if !write_frame(&mut writer, reply, write_timeout).await {
                    return;
                }
            }
            ty::VERSION_CHECK => {
                if !write_frame(
                    &mut writer,
                    NapFrame::empty(ty::VERSION_CHECK),
                    write_timeout,
                )
                .await
                {
                    return;
                }
            }
            ty::LINK_HELLO => {
                accept_link(shared, reader, writer, next, ip, stop).await;
                return;
            }
            _ => {}
        }
    };
    session_loop(shared, reader, writer, session, stop).await;
}

struct Session {
    id: UserId,
    rx: mpsc::Receiver<NapFrame>,
}

/// Run the two checks around the (slow) password hash outside the state lock.
async fn login(
    shared: &Arc<Shared>,
    f: &NapFrame,
    ip: IpAddr,
    src_port: u16,
) -> Result<Session, Vec<NapFrame>> {
    let (login, email) = match ClientMsg::decode(f.ty, &f.payload) {
        Ok(ClientMsg::Login(l)) => (l, None),
        Ok(ClientMsg::NewUser(n)) => (n.login, Some(n.email.to_string_lossy().into_owned())),
        Err(Error::InvalidSpeed(n)) => {
            return Err(vec![error_frame(&format!("{n}: invalid speed"))]);
        }
        _ => return Err(vec![error_frame("invalid login parameters")]),
    };
    let email = email.map(|e| {
        e.chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .take(64)
            .collect::<String>()
    });
    let req = LoginReq {
        nick: login.nick.to_string_lossy().into_owned(),
        password: Zeroizing::new(login.password.to_vec()),
        port: login.port,
        client: login.client,
        speed: login.speed.as_u8(),
        email,
        peer: ip,
        src_port,
    };
    let (account, wait) = {
        let mut core = shared.lock();
        (core.login_precheck(&req)?, core.cfg.login_timeout)
    };
    // the precheck counted this login against its address
    let _in_flight = InFlight {
        shared: shared.clone(),
        ip,
    };
    let busy = || vec![error_frame("server busy, try again")];
    let settled = match account {
        Some(acc) => {
            let pw = req.password.clone();
            let ok = hashed(wait, move || verify_password(&pw, &acc.pass_hash))
                .await
                .ok_or_else(busy)?;
            if !ok {
                shared.lock().note_bad_login(ip);
                return Err(vec![error_frame("Invalid Password")]);
            }
            Settled::Existing
        }
        None if shared.lock().may_register(&req) => {
            let pw = req.password.clone();
            let hash = hashed_new_account(wait, move || hash_password(&pw))
                .await
                .ok_or_else(busy)?;
            Settled::Register(hash)
        }
        None => Settled::Transient,
    };
    let mut core = shared.lock();
    let (tx, rx) = mpsc::channel(core.cfg.send_queue);
    let id = core.login_finish(req, settled, tx)?;
    core.flush_doomed();
    Ok(Session { id, rx })
}

/// The logged-in phase: commands in, queued frames out.
async fn session_loop(
    shared: Arc<Shared>,
    mut reader: Reader,
    mut writer: Writer,
    mut s: Session,
    mut stop: watch::Receiver<bool>,
) {
    let write_timeout = shared.lock().cfg.write_timeout;
    let mut paused: Option<Instant> = None;
    loop {
        tokio::select! {
            biased;
            out = s.rx.recv() => match out {
                Some(f) => {
                    if !write_frame(&mut writer, f, write_timeout).await {
                        break;
                    }
                }
                None => break, // the server removed the user; everything queued has been written
            },
            () = async {
                match paused {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => paused = None,
            inbound = reader.next(), if paused.is_none() => match inbound {
                Some(Ok(f)) => {
                    // argon2 runs off the lock: other users keep being served meanwhile
                    let hash = prehash(&shared, s.id, &f).await;
                    let mut core = shared.lock();
                    core.prehashed = hash;
                    core.client_frame(s.id, f);
                    core.prehashed = None;
                    paused = core.take_flood_pause(s.id);
                }
                _ => break,
            },
            _ = stop.changed() => {}
        }
    }
    {
        let mut core = shared.lock();
        if core
            .users
            .get(&s.id)
            .is_some_and(super::core::User::is_local)
        {
            core.remove_user(s.id, true);
        }
    }
    let _ = writer.close().await;
}

// ---- links ----

/// Port number at the end of a `host:port` string.
fn port_of(addr: &str) -> u16 {
    addr.rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or(0)
}

async fn resolve_matches(addr: &str, ip: IpAddr) -> bool {
    match tokio::net::lookup_host(addr).await {
        Ok(mut it) => it.any(|a| a.ip().to_canonical() == ip),
        Err(_) => false,
    }
}

async fn read_frame(r: &mut Reader, limit: Duration) -> Option<NapFrame> {
    match timeout(limit, r.next()).await {
        Ok(Some(Ok(f))) => Some(f),
        _ => None,
    }
}

async fn fail_link<W: AsyncWrite + Unpin>(
    w: &mut FramedWrite<W, NapCodec>,
    text: &str,
    limit: Duration,
) {
    let quoted = format!("\"{text}\"");
    let _ = write_frame(w, error_frame(&quoted), limit).await;
    let _ = w.close().await;
}

/// The acceptor's half of the handshake, then the link session.
async fn accept_link(
    shared: Arc<Shared>,
    mut reader: Reader,
    mut writer: Writer,
    hello: NapFrame,
    ip: IpAddr,
    stop: watch::Receiver<bool>,
) {
    let limit = shared.lock().cfg.link_handshake_timeout;
    let Ok(LinkMsg::Hello {
        name,
        nonce: their_nonce,
        compression: their_level,
    }) = LinkMsg::decode(hello.ty, &hello.payload)
    else {
        fail_link(&mut writer, "link failed: bad hello", limit).await;
        return;
    };
    let name = name.to_string_lossy().into_owned();
    let check = shared.lock().link_accept_check(&name);
    let peer = match check {
        Ok(p) => p,
        Err(e) => {
            fail_link(&mut writer, &e, limit).await;
            return;
        }
    };
    if peer.verify_ip && !resolve_matches(&peer.addr, ip).await {
        fail_link(&mut writer, "link failed: address does not match", limit).await;
        return;
    }
    let (my_name, my_level, mine) = {
        let core = shared.lock();
        (core.cfg.name.clone(), core.cfg.link_compression, nonce())
    };
    let level = my_level.min(their_level);
    let digest = link_digest(
        their_nonce.as_bytes(),
        mine.as_bytes(),
        peer.password_out.as_bytes(),
    );
    let out = [
        LinkMsg::Hello {
            name: NapText::from(my_name.as_str()),
            nonce: NapText::from(mine.as_str()),
            compression: my_level,
        }
        .encode(),
        LinkMsg::Digest(NapText::from(digest)).encode(),
    ];
    for f in out {
        if !write_frame(&mut writer, f, limit).await {
            return;
        }
    }
    let want = link_digest(
        mine.as_bytes(),
        their_nonce.as_bytes(),
        peer.password_in.as_bytes(),
    );
    let ok = matches!(
        read_frame(&mut reader, limit).await.map(|f| LinkMsg::decode(f.ty, &f.payload)),
        Some(Ok(LinkMsg::Digest(d))) if super::store::ct_eq(d.as_bytes(), want.as_bytes())
    );
    if !ok {
        fail_link(&mut writer, "link failed: bad password", limit).await;
        return;
    }
    run_link(
        shared,
        reader,
        writer,
        &name,
        port_of(&peer.addr),
        level,
        stop,
    )
    .await;
}

/// The initiator's half of the handshake.
async fn dial(shared: Arc<Shared>, peer: PeerConfig, stop: watch::Receiver<bool>) {
    let limit = {
        let core = shared.lock();
        if core.link_dial_check(&peer).is_err() {
            return;
        }
        core.cfg.link_handshake_timeout
    };
    let Ok(Ok(stream)) = timeout(limit, TcpStream::connect(peer.addr.as_str())).await else {
        return;
    };
    let _ = stream.set_nodelay(true);
    let (rd, wr) = stream.into_split();
    let max_payload = shared.lock().cfg.max_payload;
    let mut reader: Reader = FramedRead::new(rd, NapCodec::with_max_payload(max_payload));
    let mut writer: Writer = FramedWrite::new(wr, NapCodec::default());
    let (my_name, my_level, mine) = {
        let core = shared.lock();
        (core.cfg.name.clone(), core.cfg.link_compression, nonce())
    };
    let hello = LinkMsg::Hello {
        name: NapText::from(my_name.as_str()),
        nonce: NapText::from(mine.as_str()),
        compression: my_level,
    }
    .encode();
    if !write_frame(&mut writer, hello, limit).await {
        return;
    }
    let Some(f) = read_frame(&mut reader, limit).await else {
        return;
    };
    let Ok(LinkMsg::Hello {
        name,
        nonce: theirs,
        compression: their_level,
    }) = LinkMsg::decode(f.ty, &f.payload)
    else {
        return;
    };
    let name = name.to_string_lossy().into_owned();
    let expected = peer.alias.as_deref().unwrap_or(&peer.name);
    if !name.eq_ignore_ascii_case(&peer.name) && !name.eq_ignore_ascii_case(expected) {
        fail_link(&mut writer, "link failed: unexpected server name", limit).await;
        return;
    }
    let want = link_digest(
        mine.as_bytes(),
        theirs.as_bytes(),
        peer.password_in.as_bytes(),
    );
    let ok = matches!(
        read_frame(&mut reader, limit).await.map(|f| LinkMsg::decode(f.ty, &f.payload)),
        Some(Ok(LinkMsg::Digest(d))) if super::store::ct_eq(d.as_bytes(), want.as_bytes())
    );
    if !ok {
        fail_link(&mut writer, "link failed: bad password", limit).await;
        return;
    }
    let digest = link_digest(
        theirs.as_bytes(),
        mine.as_bytes(),
        peer.password_out.as_bytes(),
    );
    if !write_frame(
        &mut writer,
        LinkMsg::Digest(NapText::from(digest)).encode(),
        limit,
    )
    .await
    {
        return;
    }
    run_link(
        shared,
        reader,
        writer,
        &name,
        port_of(&peer.addr),
        my_level.min(their_level),
        stop,
    )
    .await;
}

type Registered = (super::LinkId, mpsc::Receiver<NapFrame>, Duration);

fn register_link(
    shared: &Arc<Shared>,
    name: &str,
    port: u16,
) -> Result<Registered, (String, Duration)> {
    let mut core = shared.lock();
    let limit = core.cfg.write_timeout;
    match core.link_register(name, port) {
        Ok((id, rx)) => Ok((id, rx, limit)),
        Err(e) => Err((e, limit)),
    }
}

/// An authenticated link: register it, then pump frames until it closes.
async fn run_link(
    shared: Arc<Shared>,
    reader: Reader,
    writer: Writer,
    name: &str,
    port: u16,
    level: u8,
    mut stop: watch::Receiver<bool>,
) {
    // from here on each direction is one zlib stream (07 §12.3)
    let max_payload = shared.lock().cfg.max_payload;
    let leftover = reader.read_buffer().clone();
    let mut reader = FramedRead::new(
        ZlibReader::new(reader.into_inner(), leftover),
        NapCodec::with_max_payload(max_payload),
    );
    let mut writer = FramedWrite::new(
        ZlibWriter::new(writer.into_inner(), u32::from(level)),
        NapCodec::default(),
    );
    let registered = register_link(&shared, name, port);
    let (id, mut rx, write_timeout) = match registered {
        Ok(r) => r,
        Err((e, limit)) => {
            fail_link(&mut writer, &e, limit).await;
            return;
        }
    };
    let mut reason = "connection closed";
    loop {
        tokio::select! {
            biased;
            out = rx.recv() => match out {
                Some(f) => {
                    // everything queued so far goes out under one flush point
                    let ok = timeout(write_timeout, async {
                        writer.feed(f).await?;
                        while let Ok(more) = rx.try_recv() {
                            writer.feed(more).await?;
                        }
                        writer.flush().await
                    })
                    .await;
                    if !matches!(ok, Ok(Ok(()) | Err(Error::FrameTooLong(_)))) {
                        reason = "write failed";
                        break;
                    }
                }
                None => break,
            },
            inbound = reader.next() => match inbound {
                Some(Ok(f)) => {
                    let verdict = link_verdict(&shared, &f).await;
                    let hash = link_prehash(&shared, &f).await;
                    let mut core = shared.lock();
                    core.link_verdict = verdict;
                    core.prehashed = hash;
                    core.link_frame(id, f);
                    core.link_verdict = None;
                    core.prehashed = None;
                    core.flush_doomed();
                }
                Some(Err(_)) => {
                    reason = "protocol error";
                    break;
                }
                None => break,
            },
            _ = stop.changed() => {}
        }
    }
    shared.lock().drop_link(id, reason);
    let _ = writer.close().await;
}
