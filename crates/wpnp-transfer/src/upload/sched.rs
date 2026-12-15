//! Upload slots and queue (05-transfer §2, §5): a synchronous state machine driven by the hub.
//!
//! A request becomes `Queued` (waiting for a slot, with a 1-based position) or `Ready` (a slot is
//! reserved and `0x1F68` was sent; the downloader's primary answers with `0x1FD6` or the
//! downloader connects, which makes the record `Active`). Ending a record frees the slot and
//! promotes the head of the queue.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use wpnp_proto::session::ToPrimary;
use wpnp_proto::transfer::{
    RefusalStatus, UploadQueued, UploadReady, UploadRefused, UploadRequest,
};
use wpnp_proto::types::{PeerId, RawString, UserName};
use wpnp_share::share::ShareFile;

use super::{UploadConfig, UploadInfo, UploadLimits, UploadState};
use crate::event::UploadEvent;

/// A request for a file that is already sending replaces the sending record only when that one
/// started at least this long ago: a datagram the downloader's primary sent twice, arriving just
/// after the connection was claimed, must not end a healthy transfer.
const RESTART_GRACE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Queued,
    Ready,
    Active,
}

#[derive(Debug)]
struct Record {
    id: u64,
    user: UserName,
    node: PeerId,
    path: RawString,
    file: Arc<ShareFile>,
    state: State,
    since: Instant,
    pos_sent: u32,
}

impl Record {
    fn same(&self, user: &UserName, path: &RawString) -> bool {
        self.user == *user && self.path == *path
    }

    /// The remote node's address: the one thing a requester cannot choose per request.
    fn ip(&self) -> Option<Ipv4Addr> {
        node_ip(&self.node)
    }
}

fn node_ip(node: &PeerId) -> Option<Ipv4Addr> {
    node.addr().map(|a| *a.ip())
}

/// Something the hub must do after a scheduler call.
#[derive(Debug)]
pub(crate) enum Out {
    Msg(ToPrimary),
    Event {
        id: u64,
        user: UserName,
        path: RawString,
        event: UploadEvent,
    },
    /// Stop the data connection of upload `id` (a newer request for the same file replaced it).
    Stop(u64),
}

/// A claimed slot.
#[derive(Debug)]
pub(crate) struct Claim {
    pub id: u64,
    pub file: Arc<ShareFile>,
}

#[derive(Debug)]
pub(crate) struct Scheduler {
    cfg: UploadConfig,
    records: Vec<Record>,
    next_id: u64,
    /// While set, nothing starts: requests queue and the queue is not promoted.
    held: bool,
}

impl Scheduler {
    pub(crate) fn new(cfg: UploadConfig) -> Self {
        Self {
            cfg,
            records: Vec::new(),
            next_id: 1,
            held: false,
        }
    }

    pub(crate) fn held(&self) -> bool {
        self.held
    }

    pub(crate) fn limits(&self) -> UploadLimits {
        UploadLimits {
            slots: self.cfg.slots,
            per_user_max: self.cfg.per_user_max,
            max_queue: self.cfg.max_queue,
        }
    }

    /// Change the limits. Only admissions are affected: a record that runs, or holds a reserved
    /// slot, or waits in the queue stays, even when the new limit is below what is in use (the
    /// excess drains as uploads end). More room promotes the queue.
    pub(crate) fn set_limits(&mut self, limits: UploadLimits, now: Instant, out: &mut Vec<Out>) {
        self.cfg.slots = limits.slots;
        self.cfg.per_user_max = limits.per_user_max;
        self.cfg.max_queue = limits.max_queue;
        if !self.held {
            self.promote(now, out);
        }
    }

    /// Hold or release the queue. Releasing promotes whatever can start.
    pub(crate) fn set_held(&mut self, held: bool, now: Instant, out: &mut Vec<Out>) {
        if self.held == held {
            return;
        }
        self.held = held;
        if !held {
            self.promote(now, out);
        }
    }

    /// The records, queued ones in queue order.
    pub(crate) fn infos(&self) -> Vec<UploadInfo> {
        let mut pos = 0;
        self.records
            .iter()
            .map(|r| UploadInfo {
                id: r.id,
                user: r.user.clone(),
                node: r.node.clone(),
                path: r.path.clone(),
                size: r.file.size,
                state: match r.state {
                    State::Queued => {
                        pos += 1;
                        UploadState::Queued { position: pos }
                    }
                    State::Ready => UploadState::Ready,
                    State::Active => UploadState::Active,
                },
                sent: 0,
            })
            .collect()
    }

    /// Whether `id` is a record of this scheduler.
    pub(crate) fn knows(&self, id: u64) -> bool {
        self.records.iter().any(|r| r.id == id)
    }

    /// Drop every record that has not started sending (the session that carried the requests is
    /// gone, nobody will connect for them).
    pub(crate) fn drop_pending(&mut self, out: &mut Vec<Out>) {
        self.records.retain(|r| {
            if r.state == State::Active {
                return true;
            }
            out.push(Self::event(r, UploadEvent::Cancelled));
            false
        });
    }

    /// Cancel the record `id` from our side. A queued or reserved one is dropped and its
    /// downloader told we are busy; `Some(true)` means the record is sending and the caller has
    /// to stop the connection; `None` means no such record.
    pub(crate) fn cancel_id(&mut self, id: u64, now: Instant, out: &mut Vec<Out>) -> Option<bool> {
        let i = self.records.iter().position(|r| r.id == id)?;
        if self.records[i].state == State::Active {
            return Some(true);
        }
        let rec = self.records.remove(i);
        let n = self.queue_len().min(usize::from(u16::MAX)) as u16;
        out.push(Out::Msg(ToPrimary::UploadRefused(UploadRefused {
            node: rec.node.clone(),
            user: rec.user.clone(),
            path: rec.path.clone(),
            status: RefusalStatus::busy(n),
        })));
        out.push(Self::event(&rec, UploadEvent::Cancelled));
        self.promote(now, out);
        Some(false)
    }

    fn used(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.state != State::Queued)
            .count()
    }

    fn user_used(&self, user: &UserName) -> usize {
        self.records
            .iter()
            .filter(|r| r.state != State::Queued && r.user == *user)
            .count()
    }

    /// Running or reserved records of one remote node (any user name).
    fn node_used(&self, ip: Option<Ipv4Addr>) -> usize {
        self.records
            .iter()
            .filter(|r| r.state != State::Queued && r.ip() == ip)
            .count()
    }

    /// Reserved records of one remote node that its downloaders have not claimed.
    fn node_unclaimed(&self, ip: Option<Ipv4Addr>) -> usize {
        self.records
            .iter()
            .filter(|r| r.state == State::Ready && r.ip() == ip)
            .count()
    }

    fn node_queued(&self, ip: Option<Ipv4Addr>) -> usize {
        self.records
            .iter()
            .filter(|r| r.state == State::Queued && r.ip() == ip)
            .count()
    }

    fn queue_len(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.state == State::Queued)
            .count()
    }

    fn limit_for(&self, size: u64) -> usize {
        if size < self.cfg.small_file_limit {
            self.cfg.slots * 2
        } else {
            self.cfg.slots
        }
    }

    /// A slot is free and neither the user name nor the remote node is over its share. The name
    /// is chosen by the requester, so the node address limits too: without it a node could hold
    /// every slot, unclaimed, by inventing names.
    fn can_start(&self, user: &UserName, node: &PeerId, size: u64) -> bool {
        let ip = node_ip(node);
        !self.held
            && self.used() < self.limit_for(size)
            && self.user_used(user) < self.cfg.per_user_max
            && self.node_used(ip) < self.cfg.per_node_max
            && self.node_unclaimed(ip) < self.cfg.per_node_ready_max
    }

    /// (free, total) normal slots, for the queue status text.
    pub(crate) fn slots(&self) -> (usize, usize) {
        if self.held {
            return (0, self.cfg.slots);
        }
        let used = self.used().min(self.cfg.slots);
        (self.cfg.slots - used, self.cfg.slots)
    }

    pub(crate) fn queue_size(&self) -> usize {
        self.queue_len()
    }

    fn event(rec: &Record, event: UploadEvent) -> Out {
        Out::Event {
            id: rec.id,
            user: rec.user.clone(),
            path: rec.path.clone(),
            event,
        }
    }

    fn ready_msg(rec: &Record) -> ToPrimary {
        ToPrimary::UploadReady(UploadReady {
            node: rec.node.clone(),
            user: rec.user.clone(),
            path: rec.path.clone(),
        })
    }

    fn queued_msg(rec: &Record, position: u32) -> ToPrimary {
        ToPrimary::UploadQueued(UploadQueued {
            node: rec.node.clone(),
            user: rec.user.clone(),
            path: rec.path.clone(),
            position,
        })
    }

    fn refuse(req: &UploadRequest, status: RefusalStatus, out: &mut Vec<Out>) {
        out.push(Out::Msg(ToPrimary::UploadRefused(UploadRefused {
            node: req.node.clone(),
            user: req.user.clone(),
            path: req.path.clone(),
            status,
        })));
        out.push(Out::Event {
            id: 0,
            user: req.user.clone(),
            path: req.path.clone(),
            event: UploadEvent::Refused(status),
        });
    }

    /// Answer a request with a refusal (the upload policy said no).
    pub(crate) fn reject(&self, req: &UploadRequest, not_shared: bool, out: &mut Vec<Out>) {
        let status = if not_shared {
            RefusalStatus::NOT_SHARED
        } else {
            RefusalStatus::busy(self.queue_len().min(usize::from(u16::MAX)) as u16)
        };
        Self::refuse(req, status, out);
    }

    /// Handle `0x1FB8`. `file` is the shared file the path resolved to (`None` = not shared).
    /// With `defer` the request is queued even when a slot is free.
    pub(crate) fn request(
        &mut self,
        now: Instant,
        req: &UploadRequest,
        file: Option<Arc<ShareFile>>,
        defer: bool,
        out: &mut Vec<Out>,
    ) {
        let Some(file) = file else {
            Self::refuse(req, RefusalStatus::NOT_SHARED, out);
            return;
        };
        if let Some(i) = self
            .records
            .iter()
            .position(|r| r.same(&req.user, &req.path))
        {
            let rec = &self.records[i];
            match rec.state {
                State::Ready => out.push(Out::Msg(Self::ready_msg(rec))),
                State::Queued if req.queue => {
                    out.push(Out::Msg(Self::queued_msg(rec, self.position(rec.id))));
                }
                State::Queued => {
                    let n = self.queue_len().min(usize::from(u16::MAX)) as u16;
                    Self::refuse(req, RefusalStatus::busy(n), out);
                }
                // The downloader asks again for what it is receiving: its earlier connection is
                // dead on its side (it fetches one file once at a time), but the connection may
                // linger until the idle timeout. Stop it and serve the new request, so the
                // downloader is not left waiting for an answer. A request from another node, or
                // one right after the claim, is a stray and is ignored.
                State::Active
                    if now.duration_since(rec.since) >= RESTART_GRACE
                        && node_ip(&req.node) == rec.ip() =>
                {
                    let old = self.records.remove(i);
                    out.push(Out::Stop(old.id));
                    // The freed slot goes to whoever waited longest, not to this request.
                    self.promote(now, out);
                    self.admit(now, req, &file, defer, out);
                }
                State::Active => {}
            }
            return;
        }
        self.admit(now, req, &file, defer, out);
    }

    /// Start, queue or refuse a request that matches no record.
    fn admit(
        &mut self,
        now: Instant,
        req: &UploadRequest,
        file: &Arc<ShareFile>,
        defer: bool,
        out: &mut Vec<Out>,
    ) {
        let id = self.next_id;
        let rec = Record {
            id,
            user: req.user.clone(),
            node: req.node.clone(),
            path: req.path.clone(),
            file: Arc::clone(file),
            state: State::Queued,
            since: now,
            pos_sent: 0,
        };
        // Queued records are promoted as soon as they can start, so a free slot means nobody is
        // being overtaken.
        if !defer && self.can_start(&req.user, &req.node, file.size) {
            self.next_id += 1;
            self.records.push(Record {
                state: State::Ready,
                ..rec
            });
            let rec = &self.records[self.records.len() - 1];
            out.push(Out::Msg(Self::ready_msg(rec)));
            out.push(Self::event(rec, UploadEvent::Ready));
        } else if req.queue
            && self.queue_len() < self.cfg.max_queue
            && self.node_queued(node_ip(&req.node)) < self.cfg.per_node_queue_max
        {
            self.next_id += 1;
            self.records.push(rec);
            self.renumber(out);
        } else {
            let n = self.queue_len().min(usize::from(u16::MAX)) as u16;
            Self::refuse(req, RefusalStatus::busy(n), out);
        }
    }

    fn position(&self, id: u64) -> u32 {
        self.records
            .iter()
            .filter(|r| r.state == State::Queued)
            .position(|r| r.id == id)
            .map_or(0, |i| i as u32 + 1)
    }

    /// Send position updates for queued records whose position changed.
    fn renumber(&mut self, out: &mut Vec<Out>) {
        let mut pos = 0u32;
        for rec in &mut self.records {
            if rec.state != State::Queued {
                continue;
            }
            pos += 1;
            if rec.pos_sent != pos {
                rec.pos_sent = pos;
                out.push(Out::Msg(Self::queued_msg(rec, pos)));
                out.push(Self::event(rec, UploadEvent::Queued { position: pos }));
            }
        }
    }

    /// Give free slots to the head of the queue, in order, skipping nobody that could start (a
    /// user at its own limit is passed over).
    fn promote(&mut self, now: Instant, out: &mut Vec<Out>) {
        loop {
            let pick = (0..self.records.len()).find(|&i| {
                let r = &self.records[i];
                r.state == State::Queued && self.can_start(&r.user, &r.node, r.file.size)
            });
            let Some(i) = pick else { break };
            let rec = &mut self.records[i];
            rec.state = State::Ready;
            rec.since = now;
            let rec = &self.records[i];
            out.push(Out::Msg(Self::ready_msg(rec)));
            out.push(Self::event(rec, UploadEvent::Ready));
        }
        self.renumber(out);
    }

    /// A downloader connected (or its primary sent `0x1FD6`): turn the matching `Ready` record
    /// into `Active`. The path and name must match byte for byte.
    pub(crate) fn claim(
        &mut self,
        user: &UserName,
        path: &RawString,
        now: Instant,
    ) -> Option<Claim> {
        let rec = self
            .records
            .iter_mut()
            .find(|r| r.state == State::Ready && r.same(user, path))?;
        rec.state = State::Active;
        rec.since = now;
        Some(Claim {
            id: rec.id,
            file: Arc::clone(&rec.file),
        })
    }

    /// End a record in any state and promote the queue.
    pub(crate) fn release(&mut self, id: u64, now: Instant, out: &mut Vec<Out>) {
        self.records.retain(|r| r.id != id);
        self.promote(now, out);
    }

    /// `0x1FAE`: the downloader gave up. Only queued or ready records are dropped; a running
    /// transfer ends by itself.
    pub(crate) fn cancel(
        &mut self,
        user: &UserName,
        path: &RawString,
        now: Instant,
        out: &mut Vec<Out>,
    ) -> bool {
        let Some(i) = self
            .records
            .iter()
            .position(|r| r.state != State::Active && r.same(user, path))
        else {
            return false;
        };
        let rec = self.records.remove(i);
        out.push(Self::event(&rec, UploadEvent::Cancelled));
        self.promote(now, out);
        true
    }

    /// Expire `Ready` records nobody claimed in time, and start queued records that can: a request
    /// the policy asked to queue (`Admission::Queue`) waits here although a slot was free.
    pub(crate) fn tick(&mut self, now: Instant, out: &mut Vec<Out>) {
        let ttl: Duration = self.cfg.ready_timeout;
        let mut expired = false;
        let mut i = 0;
        while i < self.records.len() {
            let r = &self.records[i];
            if r.state == State::Ready && now.duration_since(r.since) >= ttl {
                let rec = self.records.remove(i);
                out.push(Self::event(&rec, UploadEvent::Expired));
                expired = true;
            } else {
                i += 1;
            }
        }
        if expired || self.queue_len() > 0 {
            self.promote(now, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use wpnp_proto::types::{FileHash, LineType, MediaInfo};

    use super::*;

    fn raw(s: &str) -> RawString {
        RawString::try_from(s).unwrap()
    }

    fn user() -> UserName {
        UserName(raw("bob_2"))
    }

    fn request(ip: Ipv4Addr) -> UploadRequest {
        UploadRequest {
            node: PeerId::new(SocketAddrV4::new(ip, 7777)),
            user: user(),
            path: raw("S\\a.bin"),
            line_type: LineType::Dsl,
            queue: true,
        }
    }

    fn file() -> Arc<ShareFile> {
        Arc::new(ShareFile::new(
            raw("S\\a.bin"),
            "/nonexistent".into(),
            "/nonexistent".into(),
            1000,
            FileHash {
                digest: [3; 16],
                size: 1000,
            },
            MediaInfo::NONE,
        ))
    }

    fn has_stop(out: &[Out]) -> bool {
        out.iter().any(|o| matches!(o, Out::Stop(_)))
    }

    fn has_ready(out: &[Out]) -> bool {
        out.iter()
            .any(|o| matches!(o, Out::Msg(ToPrimary::UploadReady(_))))
    }

    /// An upload of `request(LOCALHOST)` that is sending since `t0`.
    fn sending(t0: Instant) -> Scheduler {
        let mut s = Scheduler::new(UploadConfig::default());
        let mut out = Vec::new();
        s.request(
            t0,
            &request(Ipv4Addr::LOCALHOST),
            Some(file()),
            false,
            &mut out,
        );
        assert!(has_ready(&out));
        assert!(s.claim(&user(), &raw("S\\a.bin"), t0).is_some());
        s
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_request_for_a_file_that_is_sending_replaces_the_old_connection() {
        let t0 = Instant::now();
        let mut s = sending(t0);
        let mut out = Vec::new();
        s.request(
            t0 + RESTART_GRACE,
            &request(Ipv4Addr::LOCALHOST),
            Some(file()),
            false,
            &mut out,
        );
        assert!(has_stop(&out), "the old connection is stopped");
        assert!(has_ready(&out), "the downloader gets its answer");
        assert_eq!(s.infos().len(), 1);
        assert_eq!(s.infos()[0].state, UploadState::Ready);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stray_request_for_a_file_that_is_sending_is_ignored() {
        let t0 = Instant::now();
        let mut s = sending(t0);
        // Right after the claim: a datagram sent twice.
        let mut out = Vec::new();
        s.request(
            t0 + Duration::from_secs(1),
            &request(Ipv4Addr::LOCALHOST),
            Some(file()),
            false,
            &mut out,
        );
        // Another node using the same name.
        s.request(
            t0 + RESTART_GRACE,
            &request(Ipv4Addr::new(192, 0, 2, 9)),
            Some(file()),
            false,
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(s.infos()[0].state, UploadState::Active);
    }

    #[tokio::test(start_paused = true)]
    async fn a_queued_request_starts_at_the_tick_when_a_slot_is_free() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(UploadConfig::default());
        let mut out = Vec::new();
        // What `Admission::Queue` does on an idle server.
        s.request(
            t0,
            &request(Ipv4Addr::LOCALHOST),
            Some(file()),
            true,
            &mut out,
        );
        assert!(!has_ready(&out));
        assert_eq!(s.infos()[0].state, UploadState::Queued { position: 1 });
        out.clear();
        s.tick(t0 + Duration::from_secs(1), &mut out);
        assert!(has_ready(&out));
        assert_eq!(s.infos()[0].state, UploadState::Ready);
    }

    /// A request of `who` (a user on its own node) for `path`, queueing when busy.
    fn req_of(who: u8, path: &str) -> UploadRequest {
        UploadRequest {
            node: PeerId::new(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, who), 7777)),
            user: UserName(raw(&format!("user{who}_2"))),
            path: raw(path),
            line_type: LineType::Dsl,
            queue: true,
        }
    }

    fn sched(slots: usize, per_user_max: usize, max_queue: usize) -> Scheduler {
        Scheduler::new(UploadConfig {
            slots,
            per_user_max,
            max_queue,
            // The test file is small; it must not get the extra slots of small files.
            small_file_limit: 0,
            ..UploadConfig::default()
        })
    }

    fn ask(s: &mut Scheduler, t0: Instant, who: u8, path: &str) -> Vec<Out> {
        let mut out = Vec::new();
        s.request(t0, &req_of(who, path), Some(file()), false, &mut out);
        out
    }

    fn states(s: &Scheduler) -> Vec<UploadState> {
        s.infos().iter().map(|i| i.state).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn more_slots_start_the_queue_at_once() {
        let t0 = Instant::now();
        let mut s = sched(1, 2, 10);
        ask(&mut s, t0, 1, "S\\a");
        ask(&mut s, t0, 2, "S\\b");
        ask(&mut s, t0, 3, "S\\c");
        assert_eq!(
            states(&s),
            [
                UploadState::Ready,
                UploadState::Queued { position: 1 },
                UploadState::Queued { position: 2 }
            ]
        );
        let mut limits = s.limits();
        limits.slots = 2;
        let mut out = Vec::new();
        s.set_limits(limits, t0, &mut out);
        assert!(has_ready(&out));
        assert_eq!(
            states(&s),
            [
                UploadState::Ready,
                UploadState::Ready,
                UploadState::Queued { position: 1 }
            ]
        );
        assert_eq!(s.slots(), (0, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn fewer_slots_cut_nothing_and_only_hold_back_new_uploads() {
        let t0 = Instant::now();
        let mut s = sched(2, 2, 10);
        ask(&mut s, t0, 1, "S\\a");
        ask(&mut s, t0, 2, "S\\b");
        let ids: Vec<u64> = s.infos().iter().map(|i| i.id).collect();
        let mut limits = s.limits();
        limits.slots = 1;
        let mut out = Vec::new();
        s.set_limits(limits, t0, &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(states(&s), [UploadState::Ready, UploadState::Ready]);
        assert_eq!(s.slots(), (0, 1));

        // A newcomer waits, and does not start while two are still using one slot.
        ask(&mut s, t0, 3, "S\\c");
        out.clear();
        s.release(ids[0], t0, &mut out);
        assert!(!has_ready(&out));
        assert_eq!(states(&s)[1], UploadState::Queued { position: 1 });
        s.release(ids[1], t0, &mut out);
        assert!(has_ready(&out));
        assert_eq!(states(&s), [UploadState::Ready]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_higher_per_user_limit_starts_that_users_waiting_request() {
        let t0 = Instant::now();
        let mut s = sched(4, 1, 10);
        ask(&mut s, t0, 1, "S\\a");
        ask(&mut s, t0, 1, "S\\b");
        assert_eq!(
            states(&s),
            [UploadState::Ready, UploadState::Queued { position: 1 }]
        );
        let mut limits = s.limits();
        limits.per_user_max = 2;
        let mut out = Vec::new();
        s.set_limits(limits, t0, &mut out);
        assert_eq!(states(&s), [UploadState::Ready, UploadState::Ready]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_smaller_queue_keeps_its_entries_and_refuses_new_ones() {
        let t0 = Instant::now();
        let mut s = sched(1, 2, 3);
        for who in 1..=3 {
            ask(&mut s, t0, who, "S\\a");
        }
        assert_eq!(s.queue_size(), 2);
        let mut limits = s.limits();
        limits.max_queue = 1;
        let mut out = Vec::new();
        s.set_limits(limits, t0, &mut out);
        assert_eq!(s.queue_size(), 2, "queued entries stay");
        let out = ask(&mut s, t0, 4, "S\\a");
        assert!(
            out.iter()
                .any(|o| matches!(o, Out::Msg(ToPrimary::UploadRefused(_)))),
            "{out:?}"
        );
        assert_eq!(s.queue_size(), 2);

        limits.max_queue = 10;
        s.set_limits(limits, t0, &mut Vec::new());
        ask(&mut s, t0, 4, "S\\a");
        assert_eq!(s.queue_size(), 3);
    }
}
