//! Channel list query through a secondary session (06-chat §10).
//!
//! The list is requested with `0x238D` on the primary link, at most once per 300 s, and the
//! primary answers with `0x238E` entries spread over about 40 s. The session of
//! `wpnp_net::secondary` hands the entries over as undecoded
//! `PrimaryMessage::Unknown` frames in its event stream.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};
use wpnp_net::secondary::{
    Secondary, SecondaryEvent as SessionEvent, SecondaryEvents as SessionEvents,
};
use wpnp_proto::Payload;
use wpnp_proto::chat::{ListEntry, ListRequest, id};
use wpnp_proto::frame::Frame;

use crate::error::{Error, Result};

/// Minimum time between two list requests (06-chat §10.1).
pub const MIN_REQUEST_INTERVAL: Duration = Duration::from_secs(300);

/// How long [`ChannelLister::collect`] callers typically wait: the primary spreads the entries
/// over about 40 s (06-chat §10.2).
pub const TYPICAL_COLLECT: Duration = Duration::from_secs(45);

/// Requests channel lists with the 300 s rate limit of the original client.
#[derive(Debug)]
pub struct ChannelLister {
    interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl Default for ChannelLister {
    fn default() -> Self {
        Self::new()
    }
}

impl ChannelLister {
    /// A lister that has not requested anything yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            interval: MIN_REQUEST_INTERVAL,
            last: Mutex::new(None),
        }
    }

    /// A lister with its own minimum time between requests. The spec's 300 s
    /// ([`MIN_REQUEST_INTERVAL`]) is the original client's policy and what [`new`](Self::new)
    /// uses; the primary may refuse a shorter one.
    #[must_use]
    pub fn with_interval(interval: Duration) -> Self {
        Self {
            interval,
            last: Mutex::new(None),
        }
    }

    /// Send `0x238D` on the session. Fails with [`Error::RateLimited`] when the previous request
    /// was less than 300 s ago.
    pub fn request(&self, session: &Secondary) -> Result<()> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if let Some(prev) = *last {
            let due = prev + self.interval;
            if now < due {
                return Err(Error::RateLimited {
                    retry_in: due - now,
                });
            }
        }
        session.send_frame(Frame::new(id::LIST_REQUEST, ListRequest.to_bytes()?))?;
        *last = Some(now);
        Ok(())
    }

    /// The list entry carried by a session event, if it is one. Malformed entries are skipped.
    #[must_use]
    pub fn entry_of(event: &SessionEvent) -> Option<ListEntry> {
        event.channel_entry()
    }

    /// Request the list and gather entries for `wait` (see [`TYPICAL_COLLECT`]) or until the
    /// session ends. Rooms that appear twice (name variants, 06-chat §10.2) are kept once per
    /// distinct full name. Events that are not list entries go to `other`.
    pub async fn collect(
        &self,
        session: &Secondary,
        events: &mut SessionEvents,
        wait: Duration,
        mut other: impl FnMut(SessionEvent),
    ) -> Result<Vec<ListEntry>> {
        self.request(session)?;
        let deadline = Instant::now() + wait;
        let mut out: Vec<ListEntry> = Vec::new();
        while let Ok(Some(ev)) = timeout_at(deadline, events.recv()).await {
            if let Some(e) = Self::entry_of(&ev) {
                match out.iter_mut().find(|o| o.name == e.name) {
                    Some(o) => *o = e,
                    None => out.push(e),
                }
            } else {
                let done = matches!(ev, SessionEvent::Disconnected(_));
                other(ev);
                if done {
                    break;
                }
            }
        }
        Ok(out)
    }
}
