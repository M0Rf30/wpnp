//! Control of live transfers: caller ids, pause and resume, limits, the upload hold, cancelling
//! uploads, re-attaching a manager to a new session, and changing the share folders at runtime.

use std::sync::Arc;
use std::time::{Duration, Instant};

use wpnp_proto::session::ToPrimary;
use wpnp_share::share::{ShareConfig, ShareIndex, ShareRoot};
use wpnp_transfer::event::{Direction, DownloadEvent, TransferEvent, UploadEvent};
use wpnp_transfer::manager::{Signal, TransferManager};
use wpnp_transfer::{DownloadError, DownloadRequest, UploadState};

mod common;
use common::{FakeSignal, Peer, Relay, TempDir, fast_config, name, pattern, share_of, wait_event};

const SIZE: usize = 300_000;

struct World {
    relay: Relay,
    _src: TempDir,
    data: Vec<u8>,
    share: ShareIndex,
}

impl World {
    async fn new() -> Self {
        let src = TempDir::new("ctl-src");
        let data = pattern(SIZE, 7);
        std::fs::write(src.join("song.bin"), &data).unwrap();
        let share = share_of(src.path(), "Music");
        share.rescan().await.unwrap();
        Self {
            relay: Relay::default(),
            _src: src,
            data,
            share,
        }
    }

    async fn pair(&self) -> (Peer, Peer) {
        let up = self
            .relay
            .peer("alice_1", 1, self.share.clone(), |_| {}, true)
            .await;
        let dn = self
            .relay
            .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
            .await;
        (up, dn)
    }

    fn request_for(
        &self,
        user: &wpnp_proto::types::UserName,
        dest: std::path::PathBuf,
    ) -> DownloadRequest {
        let f = self
            .share
            .snapshot()
            .get(b"Music\\song.bin")
            .unwrap()
            .clone();
        DownloadRequest::new(
            self.relay.peer_id(user),
            user.clone(),
            f.path.clone(),
            f.hash,
            dest,
        )
    }

    fn request(&self, up: &Peer, dest: std::path::PathBuf) -> DownloadRequest {
        let f = self
            .share
            .snapshot()
            .get(b"Music\\song.bin")
            .unwrap()
            .clone();
        DownloadRequest::new(
            self.relay.peer_id(&up.name),
            up.name.clone(),
            f.path.clone(),
            f.hash,
            dest,
        )
    }
}

fn dl(id: u64, e: &TransferEvent, f: impl Fn(&DownloadEvent) -> bool) -> bool {
    matches!(e, TransferEvent::Download { id: i, event, .. } if *i == id && f(event))
}

#[tokio::test]
async fn caller_ids_label_the_events_and_cannot_be_reused() {
    let w = World::new().await;
    let (up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    let h = dn
        .manager
        .download_with_id(900, w.request(&up, out.join("a.bin")))
        .unwrap();
    assert_eq!(h.id(), 900);
    let again = dn
        .manager
        .download_with_id(900, w.request(&up, out.join("b.bin")));
    assert!(again.is_err());
    h.wait().await.unwrap();
    wait_event(&mut dn.events, |e| {
        dl(900, e, |d| matches!(d, DownloadEvent::Completed { .. }))
    })
    .await;
    // Automatic ids never collide with the ones the caller chose.
    let h2 = dn
        .manager
        .download(w.request(&up, out.join("c.bin")))
        .unwrap();
    assert!(h2.id() > 900);
    h2.wait().await.unwrap();
}

#[tokio::test]
async fn pause_keeps_the_part_and_resume_finishes_under_the_same_id() {
    let w = World::new().await;
    let (up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    let dest = out.join("song.bin");
    let h = dn
        .manager
        .download_with_id(5, w.request(&up, dest.clone()))
        .unwrap();
    assert!(dn.manager.set_download_rate(5, Some(150_000)));
    wait_event(&mut dn.events, |e| {
        dl(5, e, |d| matches!(d, DownloadEvent::Progress { .. }))
    })
    .await;
    assert!(dn.manager.pause_download(5));
    assert_eq!(h.wait().await.unwrap_err(), DownloadError::Paused);
    wait_event(&mut dn.events, |e| {
        dl(5, e, |d| {
            matches!(d, DownloadEvent::Failed(DownloadError::Paused))
        })
    })
    .await;
    let part = out.join("song.bin.wpnp-part");
    let kept = std::fs::metadata(&part).unwrap().len();
    assert!(kept > 0 && kept < SIZE as u64);

    // Still known: the rate limit survives, a second pause is refused, a new id may not take it.
    assert!(!dn.manager.pause_download(5));
    assert!(dn.manager.set_download_rate(5, None));
    let h = dn.manager.resume_download(5).unwrap();
    assert_eq!(h.id(), 5);
    assert_eq!(h.wait().await.unwrap(), dest);
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);
    assert!(dn.manager.resume_download(5).is_err());
    assert!(!dn.manager.set_download_rate(5, None));
}

#[tokio::test]
async fn cancelling_a_paused_download_forgets_it() {
    let w = World::new().await;
    let (up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    let h = dn
        .manager
        .download_with_id(8, w.request(&up, out.join("song.bin")))
        .unwrap();
    dn.manager.set_download_rate(8, Some(100_000));
    wait_event(&mut dn.events, |e| {
        dl(8, e, |d| matches!(d, DownloadEvent::Progress { .. }))
    })
    .await;
    dn.manager.pause_download(8);
    h.wait().await.unwrap_err();
    assert!(dn.manager.cancel_download(8));
    wait_event(&mut dn.events, |e| {
        dl(8, e, |d| {
            matches!(d, DownloadEvent::Failed(DownloadError::Cancelled))
        })
    })
    .await;
    assert!(dn.manager.resume_download(8).is_err());
    assert!(!dn.manager.cancel_download(8));
}

#[tokio::test]
async fn the_global_limits_pace_both_directions_and_speeds_are_reported() {
    let w = World::new().await;
    let (mut up, dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    up.manager.set_upload_limit(Some(120_000));
    assert_eq!(up.manager.upload_limit(), Some(120_000));
    let started = Instant::now();
    dn.manager
        .download(w.request(&up, out.join("song.bin")))
        .unwrap()
        .wait()
        .await
        .unwrap();
    // 300 kB at 120 kB/s: the first chunk is free, the rest takes about 2.4 s.
    assert!(
        started.elapsed() >= Duration::from_millis(2000),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(std::fs::read(out.join("song.bin")).unwrap(), w.data);
    let rate = wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Rate {
                direction: Direction::Upload,
                ..
            }
        )
    })
    .await;
    let TransferEvent::Rate { bytes_per_sec, .. } = rate else {
        unreachable!()
    };
    assert!(
        (60_000..=170_000).contains(&bytes_per_sec),
        "reported {bytes_per_sec}"
    );

    while !up.manager.uploads().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    up.manager.set_upload_limit(None);
    dn.manager.set_download_limit(Some(300_000));
    assert_eq!(dn.manager.download_limit(), Some(300_000));
    let started = Instant::now();
    dn.manager
        .download(w.request(&up, out.join("again.bin")))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_per_upload_limit_applies_to_that_upload_only() {
    let w = World::new().await;
    let (up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    // Held in the queue, so the upload cannot finish before its limit is set.
    up.manager.hold_uploads(true);
    let h = dn
        .manager
        .download(w.request(&up, out.join("song.bin")))
        .unwrap();
    wait_event(&mut dn.events, |e| {
        matches!(
            e,
            TransferEvent::Download {
                event: DownloadEvent::Queued { .. },
                ..
            }
        )
    })
    .await;
    let id = up.manager.uploads()[0].id;
    assert!(!up.manager.set_upload_rate(id + 100, Some(1)));
    assert!(up.manager.set_upload_rate(id, Some(100_000)));
    let started = Instant::now();
    up.manager.hold_uploads(false);
    h.wait().await.unwrap();
    // The whole file goes at the limit: it cannot have taken less than a second.
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn the_hold_queues_requests_and_the_release_starts_them() {
    let w = World::new().await;
    let (up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    up.manager.hold_uploads(true);
    assert!(up.manager.uploads_held());
    let h = dn
        .manager
        .download(w.request(&up, out.join("song.bin")))
        .unwrap();
    wait_event(&mut dn.events, |e| {
        matches!(
            e,
            TransferEvent::Download {
                event: DownloadEvent::Queued { position: 1 },
                ..
            }
        )
    })
    .await;
    let list = up.manager.uploads();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].state, UploadState::Queued { position: 1 });
    assert_eq!(list[0].size, SIZE as u64);
    assert_eq!(list[0].user, dn.name);
    assert_eq!(list[0].node, w.relay.peer_id(&dn.name));
    let status = up.signal.status.lock().unwrap().last().cloned().unwrap();
    assert!(status.as_bytes().starts_with(b"9000 0 of 4"), "{status:?}");

    up.manager.hold_uploads(false);
    assert_eq!(h.wait().await.unwrap(), out.join("song.bin"));
    assert_eq!(up.manager.uploads().len(), 0);
}

#[tokio::test]
async fn cancelling_a_queued_upload_tells_the_downloader() {
    let w = World::new().await;
    let (mut up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    up.manager.hold_uploads(true);
    let h = dn
        .manager
        .download(w.request(&up, out.join("song.bin")))
        .unwrap();
    wait_event(&mut dn.events, |e| {
        matches!(
            e,
            TransferEvent::Download {
                event: DownloadEvent::Queued { .. },
                ..
            }
        )
    })
    .await;
    let id = up.manager.uploads()[0].id;
    assert!(up.manager.cancel_upload(id));
    wait_event(&mut up.events, |e| {
        matches!(e, TransferEvent::Upload { id: i, event: UploadEvent::Cancelled, .. } if *i == id)
    })
    .await;
    assert!(matches!(
        h.wait().await.unwrap_err(),
        DownloadError::Busy { .. }
    ));
    assert!(!up.manager.cancel_upload(id));
}

#[tokio::test]
async fn cancelling_a_running_upload_cuts_the_connection() {
    let w = World::new().await;
    let (mut up, dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    up.manager.set_upload_limit(Some(100_000));
    let h = dn
        .manager
        .download(w.request(&up, out.join("song.bin")))
        .unwrap();
    let ev = wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Progress { .. },
                ..
            }
        )
    })
    .await;
    let TransferEvent::Upload { id, .. } = ev else {
        unreachable!()
    };
    let info = up.manager.uploads();
    assert_eq!(info[0].state, UploadState::Active);
    assert!(info[0].sent > 0);
    assert!(up.manager.cancel_upload(id));
    wait_event(&mut up.events, |e| {
        matches!(e, TransferEvent::Upload { id: i, event: UploadEvent::Cancelled, .. } if *i == id)
    })
    .await;
    assert!(matches!(
        h.wait().await.unwrap_err(),
        DownloadError::Interrupted { .. }
    ));
}

#[tokio::test]
async fn a_manager_moves_to_a_new_session_and_keeps_its_listener() {
    let w = World::new().await;
    let (up, dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    let mut up_events = up.events;
    up.manager.hold_uploads(true);
    // A request queued through the old session ...
    let old = dn
        .manager
        .download(w.request_for(&up.name, out.join("song.bin")))
        .unwrap();
    while up.manager.uploads().is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // ... is void once the manager has a new session, and the new session gets the slot text.
    let (second, mut frames) = FakeSignal::new();
    up.manager
        .reattach(Arc::clone(&second) as Arc<dyn Signal>, name("alice_9"));
    wait_event(&mut up_events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Cancelled,
                ..
            }
        )
    })
    .await;
    assert_eq!(up.manager.uploads().len(), 0);
    assert!(!second.status.lock().unwrap().is_empty());

    // The listener and the share are the same: the next request is answered on the new session.
    old.cancel();
    old.wait().await.unwrap_err();
    up.manager.hold_uploads(false);
    let h = dn
        .manager
        .download(w.request_for(&up.name, out.join("again.bin")))
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), frames.recv())
        .await
        .unwrap()
        .unwrap();
    let msg = ToPrimary::from_frame(&frame).unwrap();
    assert!(matches!(msg, ToPrimary::UploadReady(_)), "{msg:?}");
    h.cancel();
}

#[tokio::test]
async fn a_detached_manager_refuses_downloads() {
    let (manager, _events): (TransferManager, _) =
        TransferManager::detached(fast_config(0), name("carol_3"), ShareIndex::from_files([]));
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let out = TempDir::new("ctl-out");
    assert!(manager.download(w.request(&up, out.join("x.bin"))).is_err());
    let (signal, _frames) = FakeSignal::new();
    manager.reattach(signal, name("carol_3"));
    assert!(manager.download(w.request(&up, out.join("x.bin"))).is_ok());
}

#[tokio::test]
async fn share_folders_change_on_a_live_index() {
    let a = TempDir::new("ctl-a");
    let b = TempDir::new("ctl-b");
    std::fs::write(a.join("one.bin"), pattern(5000, 1)).unwrap();
    std::fs::write(b.join("two.bin"), pattern(6000, 2)).unwrap();
    let index = share_of(a.path(), "A");
    let handle = index.clone();
    index.rescan().await.unwrap();
    assert!(index.snapshot().get(b"A\\one.bin").is_some());

    handle
        .set_config({
            let mut cfg = index.config();
            cfg.roots = vec![ShareRoot::new("B", b.path())];
            cfg
        })
        .unwrap();
    // Nothing changes until the next scan.
    assert!(index.snapshot().get(b"A\\one.bin").is_some());
    let diff = index.rescan().await.unwrap();
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.removed.len(), 1);
    assert!(index.snapshot().get(b"B\\two.bin").is_some());
    assert!(index.snapshot().get(b"A\\one.bin").is_none());

    // A bad configuration is refused and the good one stays.
    let bad = ShareConfig::new(vec![
        ShareRoot::new("X", a.path()),
        ShareRoot::new("X", b.path()),
    ]);
    assert!(index.set_config(bad).is_err());
    assert_eq!(index.config().roots[0].name, "B");
}

#[tokio::test]
async fn a_failed_resume_keeps_the_paused_request() {
    let w = World::new().await;
    let (up, mut dn) = w.pair().await;
    let out = TempDir::new("ctl-out");
    let h = dn
        .manager
        .download_with_id(5, w.request(&up, out.join("a.bin")))
        .unwrap();
    assert!(dn.manager.set_download_rate(5, Some(100_000)));
    wait_event(&mut dn.events, |e| {
        dl(5, e, |d| matches!(d, DownloadEvent::Progress { .. }))
    })
    .await;
    assert!(dn.manager.pause_download(5));
    h.wait().await.unwrap_err();

    // The same file from the same user is started again while the first one is paused.
    let second = dn
        .manager
        .download_with_id(6, w.request(&up, out.join("b.bin")))
        .unwrap();
    assert!(dn.manager.set_download_rate(6, Some(50_000)));

    // Resuming 5 cannot start: that does not make it forget the request.
    assert!(dn.manager.resume_download(5).is_err());
    assert!(
        dn.manager.resume_download(5).is_err(),
        "still known, still refused"
    );
    assert!(
        dn.manager.cancel_download(5),
        "the paused request is still there"
    );
    assert!(!dn.manager.cancel_download(5));
    second.cancel();
}
