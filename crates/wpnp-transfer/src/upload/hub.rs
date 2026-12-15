//! The upload hub: connects the scheduler to the primary session (S→P `0x1F54`, `0x1F5E`,
//! `0x1F68`; P→S `0x1FB8`, `0x1FAE`, `0x1FD6`) and to data connections (05-transfer §4, §5).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};
use wpnp_net::listener::Prefixed;
use wpnp_proto::transfer::direct::{
    GetRequest, Mode, PushReply, RANGE_MODE, RangeRecord, SendRequest, size_text, size_text_len,
};
use wpnp_proto::transfer::{StartTransfer, UploadCancelled, UploadRequest};
use wpnp_proto::types::{QueueStatus, RawString, UserName};
use wpnp_share::rate::Flows;
use wpnp_share::serve::{open_shared, send_from_offset, send_ranges};
use wpnp_share::share::ShareIndex;
use wpnp_share::stream::{LineError, connect_and_greet, read_line_prefix, timed_out};

use super::sched::{Claim, Out, Scheduler};
use super::{Admission, UploadConfig, UploadInfo, UploadLimits, UploadPolicy};
use crate::event::{EventSink, UploadEvent};
use crate::manager::Signal;

/// Progress events are sent after this many bytes.
const PROGRESS_STEP: u64 = 64 * 1024;
/// A push reply made of digits is given this long between two segments.
const REPLY_SETTLE: Duration = Duration::from_millis(100);
/// A decimal offset is never longer than this (a `u64` has 20 digits).
const DIGITS_MAX: usize = 32;

pub(crate) struct UploadHub {
    cfg: UploadConfig,
    sched: Mutex<Scheduler>,
    policy: RwLock<Option<Arc<dyn UploadPolicy>>>,
    signal: Arc<dyn Signal>,
    events: EventSink,
    share: ShareIndex,
    local: Mutex<UserName>,
    last_slots: Mutex<Option<(usize, usize)>>,
    flows: Flows,
    /// Stop switches of the uploads that are sending.
    aborts: Mutex<HashMap<u64, Arc<Notify>>>,
}

impl UploadHub {
    pub(crate) fn new(
        cfg: UploadConfig,
        signal: Arc<dyn Signal>,
        events: EventSink,
        share: ShareIndex,
        local: UserName,
    ) -> Arc<Self> {
        Arc::new(Self {
            sched: Mutex::new(Scheduler::new(cfg.clone())),
            policy: RwLock::new(cfg.policy.clone()),
            cfg,
            signal,
            events,
            share,
            local: Mutex::new(local),
            last_slots: Mutex::new(None),
            flows: Flows::new(),
            aborts: Mutex::new(HashMap::new()),
        })
    }

    fn apply<R>(&self, f: impl FnOnce(&mut Scheduler, &mut Vec<Out>) -> R) -> R {
        let mut out = Vec::new();
        // The lock is held while the outputs are sent (all of it is non-blocking: queues and
        // channels), so two callers cannot emit their messages, events and slot text out of
        // order.
        let mut sched = self.sched.lock().unwrap_or_else(PoisonError::into_inner);
        let r = f(&mut sched, &mut out);
        let slots = sched.slots();
        for o in out {
            match o {
                Out::Msg(msg) => match msg.to_frame() {
                    Ok(frame) => {
                        if let Err(e) = self.signal.send_frame(frame) {
                            tracing::debug!(error = %e, "cannot send transfer message");
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "cannot encode transfer message"),
                },
                Out::Event {
                    id,
                    user,
                    path,
                    event,
                } => {
                    // A record that ends before it sends keeps no rate limit.
                    if matches!(event, UploadEvent::Cancelled | UploadEvent::Expired) {
                        self.flows.remove(id);
                    }
                    self.events.upload(id, &user, &path, event);
                }
                Out::Stop(id) => self.abort(id),
            }
        }
        self.publish_slots(slots, false);
        r
    }

    /// Publish the slot text (`0x0384`) when it changed, or always with `force`.
    pub(crate) fn publish_slots(&self, slots: (usize, usize), force: bool) {
        {
            let mut last = self
                .last_slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !force && *last == Some(slots) {
                return;
            }
            *last = Some(slots);
        }
        let n = |v: usize| u16::try_from(v).unwrap_or(u16::MAX);
        if let Err(e) = self
            .signal
            .set_queue_status(QueueStatus::available(n(slots.0), n(slots.1)))
        {
            tracing::debug!(error = %e, "cannot publish queue status");
        }
    }

    /// Publish the current slot text unconditionally.
    pub(crate) fn publish_current(&self) {
        let s = self.sched.lock().unwrap_or_else(PoisonError::into_inner);
        self.publish_slots(s.slots(), true);
    }

    /// `0x1FB8`: a downloader asks for one of our files.
    pub(crate) fn on_request(&self, req: &UploadRequest) {
        let file = self.share.snapshot().get(req.path.as_bytes()).cloned();
        let now = Instant::now();
        let policy = self
            .policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let admission = match (&policy, &file) {
            (Some(p), Some(f)) => p.admit(req, f),
            _ => Admission::Allow,
        };
        match admission {
            Admission::Allow => self.apply(|s, out| s.request(now, req, file, false, out)),
            Admission::Queue => self.apply(|s, out| s.request(now, req, file, true, out)),
            Admission::NotShared => self.apply(|s, out| s.reject(req, true, out)),
            // `Busy`, and any decision a later version adds that this one cannot honour: the
            // safe answer is a refusal.
            _ => self.apply(|s, out| s.reject(req, false, out)),
        }
    }

    /// Replace the upload policy.
    pub(crate) fn set_policy(&self, policy: Option<Arc<dyn UploadPolicy>>) {
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = policy;
    }

    /// `0x1FAE`: the downloader withdrew.
    pub(crate) fn on_cancel(&self, c: &UploadCancelled) {
        let now = Instant::now();
        self.apply(|s, out| {
            s.cancel(&c.user, &c.path, now, out);
        });
    }

    /// Periodic housekeeping: expire unclaimed slots.
    pub(crate) fn tick(&self) {
        let now = Instant::now();
        self.apply(|s, out| s.tick(now, out));
    }

    /// The user name pushes are announced under (the new session's after a re-attach).
    pub(crate) fn set_local(&self, local: UserName) {
        *self.local.lock().unwrap_or_else(PoisonError::into_inner) = local;
    }

    /// The session changed: requests that came through the old one are void.
    pub(crate) fn reset_session(&self) {
        self.apply(Scheduler::drop_pending);
    }

    pub(crate) fn flows(&self) -> &Flows {
        &self.flows
    }

    pub(crate) fn held(&self) -> bool {
        self.sched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .held()
    }

    pub(crate) fn limits(&self) -> UploadLimits {
        self.sched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .limits()
    }

    /// Change one or more limits (`f` edits a copy of the current ones); the slot text is
    /// published when the slot count changed.
    pub(crate) fn update_limits(&self, f: impl FnOnce(&mut UploadLimits)) {
        let now = Instant::now();
        self.apply(|s, out| {
            let mut limits = s.limits();
            f(&mut limits);
            s.set_limits(limits, now, out);
        });
    }

    pub(crate) fn set_held(&self, held: bool) {
        let now = Instant::now();
        self.apply(|s, out| s.set_held(held, now, out));
    }

    pub(crate) fn infos(&self) -> Vec<UploadInfo> {
        let mut v = self
            .sched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .infos();
        for i in &mut v {
            i.sent = self.flows.bytes(i.id).unwrap_or(0);
        }
        v
    }

    /// Cancel upload `id`: drop it from the queue or stop its connection. `false` when there is
    /// no such upload.
    pub(crate) fn cancel(&self, id: u64) -> bool {
        let now = Instant::now();
        match self.apply(|s, out| s.cancel_id(id, now, out)) {
            None => false,
            Some(false) => true,
            Some(true) => {
                self.abort(id);
                true
            }
        }
    }

    /// Limit the speed of upload `id`; `false` when there is no such upload. The scheduler is
    /// locked so the upload cannot end (and drop its flow) between the check and the change.
    pub(crate) fn set_rate(&self, id: u64, rate: Option<u64>) -> bool {
        let s = self.sched.lock().unwrap_or_else(PoisonError::into_inner);
        if !s.knows(id) {
            return false;
        }
        self.flows.set_rate(id, rate);
        true
    }

    /// Stop the data connection of upload `id`. The switch exists from the claim to the end of
    /// the connection, so a connection that has not started sending yet stops as soon as it
    /// does (`notify_one` keeps the permit); one that has ended is not touched.
    fn abort(&self, id: u64) {
        if let Some(n) = self
            .aborts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
        {
            n.notify_one();
        }
    }

    /// The stop switch of the claimed upload `id`.
    fn stop_for(&self, id: u64) -> Arc<Notify> {
        Arc::clone(
            self.aborts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(id)
                .or_default(),
        )
    }

    /// Requests waiting for a slot.
    pub(crate) fn queue_len(&self) -> usize {
        self.sched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .queue_size()
    }

    fn finish(&self, claim: &Claim, user: &UserName, path: &RawString, result: io::Result<u64>) {
        let event = match result {
            Ok(bytes) => UploadEvent::Completed { bytes },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => UploadEvent::Cancelled,
            Err(e) => UploadEvent::Failed {
                reason: e.to_string(),
            },
        };
        self.aborts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&claim.id);
        self.events.upload(claim.id, user, path, event);
        let now = Instant::now();
        self.apply(|s, out| s.release(claim.id, now, out));
        // After the release: `set_rate` only acts on records of the scheduler, so nothing can
        // create the flow again.
        self.flows.remove(claim.id);
    }

    /// Claim the reserved slot of `user`/`path` and register its stop switch in the same step,
    /// so a cancel that finds the record sending always finds the switch.
    fn claim(&self, user: &UserName, path: &RawString) -> Option<Claim> {
        let now = Instant::now();
        self.apply(|s, _| {
            let claim = s.claim(user, path, now)?;
            self.aborts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(claim.id, Arc::default());
            Some(claim)
        })
    }

    /// A connection that started with `GET`: serve it (05-transfer §4.2). Any refusal is the
    /// 15 bytes `INVALID REQUEST`.
    pub(crate) async fn serve_get<S>(self: &Arc<Self>, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (req, early) =
            match read_line_prefix(&mut stream, self.cfg.request_timeout, parse_get).await {
                Ok(r) => r,
                Err(LineError::Io(e)) => {
                    tracing::debug!(error = %e, "GET: no request line");
                    return;
                }
                // `Invalid`, and any failure a later version adds.
                Err(_) => {
                    invalid_request(&mut stream).await;
                    return;
                }
            };
        // Range records that came in the same read as the line are the start of the record
        // stream (05-transfer §4.2).
        let mut stream = Prefixed::new(Bytes::from(early), stream);
        let Some(claim) = self.claim(&req.name, &req.path) else {
            tracing::debug!(user = %req.name, path = %req.path, "GET without a reserved slot");
            invalid_request(&mut stream).await;
            return;
        };
        let opened = open_shared(&claim.file).await;
        let (file, size) = match opened {
            Ok((f, size)) if !matches!(req.mode, Mode::Offset(o) if o >= size) => (f, size),
            other => {
                if let Err(e) = &other {
                    tracing::debug!(error = %e, "GET: cannot open the file");
                }
                invalid_request(&mut stream).await;
                self.finish(
                    &claim,
                    &req.name,
                    &req.path,
                    Err(io::Error::other("request refused")),
                );
                return;
            }
        };
        let head = size_text(size);
        let result = match write_timed(&mut stream, head.as_bytes(), self.cfg.idle_timeout).await {
            Ok(()) => {
                self.run(stream, file, size, req.mode, &claim, &req.name, &req.path)
                    .await
            }
            Err(e) => Err(e),
        };
        self.finish(&claim, &req.name, &req.path, result);
    }

    /// `0x1FD6`: connect to the downloader and push the file (05-transfer §4.3).
    pub(crate) fn on_start_upload(self: &Arc<Self>, st: StartTransfer) {
        let Some(claim) = self.claim(&st.user, &st.path) else {
            tracing::debug!(user = %st.user, "start upload without a reserved slot");
            return;
        };
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let result = this.push(&claim, &st).await;
            this.finish(&claim, &st.user, &st.path, result);
        });
    }

    async fn push(&self, claim: &Claim, st: &StartTransfer) -> io::Result<u64> {
        if st.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "downloader is not reachable",
            ));
        }
        let (file, size) = open_shared(&claim.file).await?;
        let addr = SocketAddrV4::new(st.ip, st.port);
        let mut stream =
            connect_and_greet(addr, self.cfg.connect_timeout, self.cfg.greeting_timeout).await?;
        let local = self
            .local
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let line = SendRequest {
            name: local,
            path: st.path.clone(),
            size,
        }
        .to_wire()
        .map_err(io::Error::other)?;
        write_timed(&mut stream, &line, self.cfg.idle_timeout).await?;
        let (mode, early) = read_push_reply(&mut stream, self.cfg.request_timeout, size).await?;
        // Range requests may follow the `M` in the same segment; they are not lost.
        let stream = Prefixed::new(early, stream);
        if matches!(mode, Mode::Offset(o) if o >= size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "downloader asked for an offset beyond the end",
            ));
        }
        self.run(stream, file, size, mode, claim, &st.user, &st.path)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run<S>(
        &self,
        mut stream: S,
        mut file: tokio::fs::File,
        size: u64,
        mode: Mode,
        claim: &Claim,
        user: &UserName,
        path: &RawString,
    ) -> io::Result<u64>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let offset = match mode {
            Mode::Offset(o) => o,
            _ => 0,
        };
        self.events
            .upload(claim.id, user, path, UploadEvent::Started { offset, size });
        let mut sent = 0u64;
        let mut reported = 0u64;
        let events = &self.events;
        let id = claim.id;
        let on_bytes = |n: u64| {
            sent += n;
            if sent - reported >= PROGRESS_STEP {
                reported = sent;
                events.upload(id, user, path, UploadEvent::Progress { sent, size });
            }
        };
        let idle = self.cfg.idle_timeout;
        let flow = self.flows.flow(id);
        let stop = self.stop_for(id);
        let sending = async {
            match mode {
                Mode::Offset(o) => {
                    send_from_offset(&mut stream, &mut file, o, size, idle, &flow, on_bytes).await
                }
                // `Ranges`: the only other mode the protocol has.
                _ => send_ranges(stream, &mut file, size, idle, &flow, on_bytes).await,
            }
        };
        tokio::select! {
            r = sending => r,
            () = stop.notified() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
        }
    }
}

async fn write_timed<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    limit: Duration,
) -> io::Result<()> {
    timeout(limit, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| timed_out("write"))?
}

async fn invalid_request<W: AsyncWrite + Unpin>(w: &mut W) {
    let _ = w
        .write_all(wpnp_proto::transfer::direct::INVALID_REQUEST)
        .await;
    let _ = w.flush().await;
}

/// Parse the line after `GET`, and find where it ends: in range mode the first records may follow
/// the `M` in the same read, and the plain parser would take them for part of the token.
fn parse_get(buf: &[u8]) -> wpnp_proto::Result<(GetRequest, usize)> {
    if let Some(end) = range_line_end(buf) {
        return GetRequest::parse(&buf[..end]).map(|r| (r, end));
    }
    GetRequest::parse(buf).map(|r| (r, buf.len()))
}

/// The length of a `NAME "PATH" M` line that has bytes after the `M`, or `None` when the buffer
/// is anything else (offset mode, an unfinished line, an `M` followed only by padding of the
/// kind [`GetRequest::parse`] ignores: shorter than one 8-byte record and made of space, CR, LF
/// or NUL).
fn range_line_end(buf: &[u8]) -> Option<usize> {
    let sp = buf.iter().position(|&b| b == b' ')?;
    let rest = buf[sp + 1..].strip_prefix(b"\"")?;
    let quote = rest.iter().position(|&b| b == b'"')?;
    let token = rest[quote + 1..].strip_prefix(b" ")?;
    let (&mode, extra) = token.split_first()?;
    let padding = extra.len() < RangeRecord::LEN
        && extra.iter().all(|b| matches!(b, b' ' | b'\r' | b'\n' | 0));
    (mode == RANGE_MODE && !extra.is_empty() && !padding).then(|| buf.len() - extra.len())
}

/// Read the downloader's answer to a `SEND` of a file of `size` bytes: the start offset as decimal
/// digits, or `M`. Bytes that arrive after the `M` (the first range requests) are returned for the
/// caller to process.
///
/// The digits have no terminator and may arrive in any number of segments: they are complete once
/// the longest offset the file can have (the digits of `size`) is there, a padding byte follows
/// them, or the sender stays quiet for [`REPLY_SETTLE`].
async fn read_push_reply<S: AsyncRead + Unpin>(
    stream: &mut S,
    limit: Duration,
    size: u64,
) -> io::Result<(Mode, Bytes)> {
    let mut buf = [0u8; 512];
    let mut n = timeout(limit, stream.read(&mut buf))
        .await
        .map_err(|_| timed_out("push reply"))??;
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if buf[0] == RANGE_MODE {
        return Ok((Mode::Ranges, Bytes::copy_from_slice(&buf[1..n])));
    }
    let longest = size_text_len(size);
    while buf[0].is_ascii_digit() && n < DIGITS_MAX {
        let digits = buf[..n].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits >= longest || digits < n {
            break;
        }
        match timeout(REPLY_SETTLE, stream.read(&mut buf[n..DIGITS_MAX])).await {
            Ok(Ok(more)) if more > 0 => n += more,
            _ => break,
        }
    }
    PushReply::parse(&buf[..n])
        .map(|r| (r.0, Bytes::new()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    /// Write each part as its own segment, with a pause between them, then keep the stream open.
    fn segments(parts: &'static [&'static [u8]]) -> tokio::io::DuplexStream {
        let (mut a, b) = duplex(64);
        tokio::spawn(async move {
            for part in parts {
                a.write_all(part).await.unwrap();
                a.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        b
    }

    #[tokio::test]
    async fn an_offset_split_into_single_digits_is_read_whole() {
        // The size has three digits: the offset is complete after the third.
        let mut s = segments(&[b"1", b"2", b"3"]);
        let (mode, early) = read_push_reply(&mut s, Duration::from_secs(5), 999)
            .await
            .unwrap();
        assert_eq!(mode, Mode::Offset(123));
        assert!(early.is_empty());
    }

    #[tokio::test]
    async fn a_short_offset_ends_at_the_quiet_period() {
        let mut s = segments(&[b"4", b"2"]);
        let (mode, _) = read_push_reply(&mut s, Duration::from_secs(5), 1_000_000)
            .await
            .unwrap();
        assert_eq!(mode, Mode::Offset(42));
    }

    #[tokio::test]
    async fn range_mode_keeps_the_records_that_follow_the_letter() {
        let mut s = segments(&[b"M\x00\x00\x00\x00\x00\x00\x00\x10"]);
        let (mode, early) = read_push_reply(&mut s, Duration::from_secs(5), 999)
            .await
            .unwrap();
        assert_eq!(mode, Mode::Ranges);
        assert_eq!(early.len(), 8);
    }
}
