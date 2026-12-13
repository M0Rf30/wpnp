//! The upload hub: connects the scheduler to the primary session (S→P `0x1F54`, `0x1F5E`,
//! `0x1F68`; P→S `0x1FB8`, `0x1FAE`, `0x1FD6`) and to data connections (05-transfer §4, §5).

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout};
use wpnp_net::listener::Prefixed;
use wpnp_proto::transfer::direct::{
    GetRequest, Mode, PushReply, RANGE_MODE, SendRequest, size_text,
};
use wpnp_proto::transfer::{StartTransfer, UploadCancelled, UploadRequest};
use wpnp_proto::types::{QueueStatus, RawString, UserName};

use super::UploadConfig;
use super::sched::{Claim, Out, Scheduler};
use super::serve::{open_shared, send_from_offset, send_ranges};
use crate::event::{EventSink, UploadEvent};
use crate::manager::Signal;
use crate::share::ShareIndex;
use crate::stream::{LineError, connect_and_greet, read_line, timed_out};

/// Progress events are sent after this many bytes.
const PROGRESS_STEP: u64 = 64 * 1024;
/// A push reply made of digits is given this long to arrive completely.
const REPLY_SETTLE: Duration = Duration::from_millis(100);

pub(crate) struct UploadHub {
    cfg: UploadConfig,
    sched: Mutex<Scheduler>,
    signal: Arc<dyn Signal>,
    events: EventSink,
    share: ShareIndex,
    local: UserName,
    last_slots: Mutex<Option<(usize, usize)>>,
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
            cfg,
            signal,
            events,
            share,
            local,
            last_slots: Mutex::new(None),
        })
    }

    fn apply<R>(&self, f: impl FnOnce(&mut Scheduler, &mut Vec<Out>) -> R) -> R {
        let mut out = Vec::new();
        let (r, slots) = {
            let mut s = self.sched.lock().unwrap_or_else(PoisonError::into_inner);
            let r = f(&mut s, &mut out);
            (r, s.slots())
        };
        for o in out {
            match o {
                Out::Msg(m) => match m.to_frame() {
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
                } => self.events.upload(id, &user, &path, event),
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
        let slots = self
            .sched
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .slots();
        self.publish_slots(slots, true);
    }

    /// `0x1FB8`: a downloader asks for one of our files.
    pub(crate) fn on_request(&self, req: &UploadRequest) {
        let file = self.share.snapshot().get(req.path.as_bytes()).cloned();
        let now = Instant::now();
        self.apply(|s, out| s.request(now, req, file, out));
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
            Err(e) => UploadEvent::Failed {
                reason: e.to_string(),
            },
        };
        self.events.upload(claim.id, user, path, event);
        let now = Instant::now();
        self.apply(|s, out| s.release(claim.id, now, out));
    }

    /// A connection that started with `GET`: serve it (05-transfer §4.2). Any refusal is the
    /// 15 bytes `INVALID REQUEST`.
    pub(crate) async fn serve_get<S>(self: &Arc<Self>, mut stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let req = match read_line(&mut stream, self.cfg.request_timeout, GetRequest::parse).await {
            Ok(r) => r,
            Err(LineError::Invalid) => {
                invalid_request(&mut stream).await;
                return;
            }
            Err(LineError::Io(e)) => {
                tracing::debug!(error = %e, "GET: no request line");
                return;
            }
        };
        let Some(claim) = self.apply(|s, _| s.claim(&req.name, &req.path)) else {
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
        let Some(claim) = self.apply(|s, _| s.claim(&st.user, &st.path)) else {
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
        let addr = SocketAddr::from((st.ip, st.port));
        let mut stream =
            connect_and_greet(addr, self.cfg.connect_timeout, self.cfg.greeting_timeout).await?;
        let line = SendRequest {
            name: self.local.clone(),
            path: st.path.clone(),
            size,
        }
        .to_wire()
        .map_err(io::Error::other)?;
        write_timed(&mut stream, &line, self.cfg.idle_timeout).await?;
        let (mode, early) = read_push_reply(&mut stream, self.cfg.request_timeout).await?;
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
            Mode::Ranges => 0,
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
        match mode {
            Mode::Offset(o) => {
                send_from_offset(&mut stream, &mut file, o, size, idle, on_bytes).await
            }
            Mode::Ranges => send_ranges(stream, &mut file, size, idle, on_bytes).await,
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

/// Read the downloader's answer to a `SEND`: the start offset as decimal digits, or `M`. Bytes that
/// arrive after the `M` (the first range requests) are returned for the caller to process.
async fn read_push_reply<S: AsyncRead + Unpin>(
    stream: &mut S,
    limit: Duration,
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
    if buf[0].is_ascii_digit()
        && n < 32
        && let Ok(Ok(more)) = timeout(REPLY_SETTLE, stream.read(&mut buf[n..32])).await
    {
        n += more;
    }
    PushReply::parse(&buf[..n])
        .map(|r| (r.0, Bytes::new()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
