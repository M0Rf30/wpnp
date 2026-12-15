//! End-to-end transfers over loopback sockets with a fake primary relaying the S↔P messages.

use std::time::Duration;

use wpnp_net::secondary::{SecondaryDisconnect as Disconnect, SecondaryEvent as Event};
use wpnp_proto::frame::Frame;
use wpnp_proto::session::FromPrimary as SecondaryReply;
use wpnp_share::share::ShareIndex;
use wpnp_transfer::event::{DownloadEvent, TransferEvent, UploadEvent};
use wpnp_transfer::{DownloadError, DownloadRequest, DownloadState, RangePolicy};

mod common;
use common::{
    FakeSignal, Peer, Relay, TempDir, drain, fast_config, name, pattern, raw, share_of, wait_event,
};

const SIZE: usize = 300_000;

struct World {
    relay: Relay,
    _src: TempDir,
    data: Vec<u8>,
    share: ShareIndex,
}

impl World {
    async fn new() -> Self {
        let src = TempDir::new("src");
        let data = pattern(SIZE, 42);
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

async fn eventually(mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition not reached");
}

fn last_status(p: &Peer) -> String {
    p.signal
        .status
        .lock()
        .unwrap()
        .last()
        .map(|s| String::from_utf8_lossy(s.as_bytes()).into_owned())
        .unwrap_or_default()
}

#[tokio::test]
async fn direct_download_completes_and_frees_the_slot() {
    let w = World::new().await;
    let mut up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");

    let got = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(got, dest);
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);
    assert!(!out.join("song.bin.wpnp-part").exists());

    let ev = wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Completed { .. },
                ..
            }
        )
    })
    .await;
    let TransferEvent::Upload {
        event: UploadEvent::Completed { bytes },
        user,
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(bytes, SIZE as u64);
    assert_eq!(user, name("bob_2"));
    // One slot was in use while it ran and all four are free again afterwards.
    eventually(|| last_status(&up) == "9004 4 of 4 available").await;
    assert!(
        up.signal
            .status
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.as_bytes().starts_with(b"9003 3 of 4"))
    );
}

#[tokio::test]
async fn resume_continues_a_part_file_and_re_checks_the_overlap() {
    let w = World::new().await;
    let mut up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let mut dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(out.join("song.bin.wpnp-part"), &w.data[..100_000]).unwrap();

    dn.manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);

    // The uploader was asked for the last 4096 bytes of the part file onwards.
    let ev = wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Started { .. },
                ..
            }
        )
    })
    .await;
    let TransferEvent::Upload {
        event: UploadEvent::Started { offset, size },
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!((offset, size), (100_000 - 4096, SIZE as u64));
    let ev = wait_event(&mut dn.events, |e| {
        matches!(
            e,
            TransferEvent::Download {
                event: DownloadEvent::Started { .. },
                ..
            }
        )
    })
    .await;
    let TransferEvent::Download {
        event: DownloadEvent::Started { offset, total },
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!((offset, total), (100_000, SIZE as u64));
}

#[tokio::test]
async fn a_part_file_that_does_not_match_is_discarded() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(out.join("song.bin.wpnp-part"), pattern(100_000, 7)).unwrap();

    let err = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap_err();
    assert_eq!(err, DownloadError::ResumeMismatch);
    assert!(!dest.exists());
    assert!(!out.join("song.bin.wpnp-part").exists());
}

#[tokio::test]
async fn corruption_before_the_overlap_is_caught_by_the_final_hash() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    let mut part = w.data[..100_000].to_vec();
    part[..50_000].fill(0xEE);
    std::fs::write(out.join("song.bin.wpnp-part"), part).unwrap();

    let err = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap_err();
    assert_eq!(err, DownloadError::HashMismatch);
    assert!(!dest.exists());
    assert!(!out.join("song.bin.wpnp-part").exists());
}

#[tokio::test]
async fn a_complete_part_file_is_verified_and_moved_without_the_network() {
    let w = World::new().await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(out.join("song.bin.wpnp-part"), &w.data).unwrap();
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    dn.manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);
    assert_eq!(
        up.signal.status.lock().unwrap().len(),
        1,
        "the uploader was never asked"
    );
}

#[tokio::test]
async fn range_mode_download_with_resume() {
    let w = World::new().await;
    let mut up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer(
            "bob_2",
            2,
            ShareIndex::from_files([]),
            |c| {
                c.download.ranges = RangePolicy::Always;
                c.download.range_step = 10_000;
                c.download.range_window = 3;
            },
            true,
        )
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(out.join("song.bin.wpnp-part"), &w.data[..70_000]).unwrap();

    dn.manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);
    let ev = wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Completed { .. },
                ..
            }
        )
    })
    .await;
    // Only the missing tail crossed the wire: the 4096-byte resume overlap, and every range
    // after the first repeats the last 32 bytes of the one before.
    let TransferEvent::Upload {
        event: UploadEvent::Completed { bytes },
        ..
    } = ev
    else {
        unreachable!()
    };
    let wanted = (SIZE - 70_000 + 4096) as u64;
    let ranges = wanted.div_ceil(10_000);
    assert_eq!(bytes, wanted + 32 * (ranges - 1));
}

#[tokio::test]
async fn firewalled_uploader_pushes_to_our_listener() {
    let w = World::new().await;
    // The primary reports port 0 for alice: bob cannot connect and asks for a push.
    let mut up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, false)
        .await;
    let mut dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");

    dn.manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);

    let evs = drain(&mut dn.events);
    assert!(evs.iter().any(|e| matches!(
        e,
        TransferEvent::Download {
            event: DownloadEvent::WaitingForPush,
            ..
        }
    )));
    assert!(!evs.iter().any(|e| matches!(
        e,
        TransferEvent::Download {
            event: DownloadEvent::Connecting,
            ..
        }
    )));
    wait_event(&mut up.events, |e| {
        matches!(
            e,
            TransferEvent::Upload {
                event: UploadEvent::Completed { .. },
                ..
            }
        )
    })
    .await;
}

#[tokio::test]
async fn push_resumes_and_uses_range_mode_too() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, false)
        .await;
    let dn = w
        .relay
        .peer(
            "bob_2",
            2,
            ShareIndex::from_files([]),
            |c| c.download.ranges = RangePolicy::Always,
            true,
        )
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(out.join("song.bin.wpnp-part"), &w.data[..123_456]).unwrap();
    dn.manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), w.data);
}

#[tokio::test]
async fn both_sides_firewalled_cannot_transfer() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, false)
        .await;
    let dn = w
        .relay
        .peer(
            "bob_2",
            2,
            ShareIndex::from_files([]),
            |c| c.port = 0,
            false,
        )
        .await;
    let out = TempDir::new("out");
    let err = dn
        .manager
        .download(w.request(&up, out.join("x")))
        .unwrap()
        .wait()
        .await
        .unwrap_err();
    assert_eq!(err, DownloadError::BothFirewalled);
}

#[tokio::test]
async fn push_that_never_comes_times_out() {
    // We accept connections (port set) but the uploader's side is unreachable and never pushes.
    let (sig, _rx) = FakeSignal::new();
    let mut cfg = fast_config(4242);
    cfg.download.push_timeout = Duration::from_millis(200);
    let (mgr, _ev) =
        wpnp_transfer::TransferManager::new(cfg, sig, name("bob_2"), ShareIndex::from_files([]));
    let out = TempDir::new("out");
    let user = name("alice_1");
    let path = raw("Music\\song.bin");
    let req = DownloadRequest::new(
        wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            1,
        )),
        user.clone(),
        path.clone(),
        wpnp_proto::types::FileHash {
            digest: [1; 16],
            size: 10,
        },
        out.join("x"),
    );
    let h = mgr.download(req).unwrap();
    let start =
        wpnp_proto::session::FromPrimary::StartDownload(wpnp_proto::transfer::StartTransfer {
            local: name("bob_2"),
            node: wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                1,
            )),
            user,
            path,
            ip: std::net::Ipv4Addr::LOCALHOST,
            port: 0,
        });
    mgr.handle_frame(&start.to_frame().unwrap()).unwrap();
    assert_eq!(h.wait().await.unwrap_err(), DownloadError::PushTimeout);
}

#[tokio::test]
async fn unshared_file_is_refused_with_the_status_text() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let mut req = w.request(&up, out.join("x"));
    req.path = raw("Music\\nothing.bin");
    let err = dn.manager.download(req).unwrap().wait().await.unwrap_err();
    assert_eq!(err, DownloadError::Refused(raw("File not shared")));
}

#[tokio::test]
async fn busy_uploader_fails_without_queue_and_queues_with_it() {
    let w = World::new().await;
    let up = w
        .relay
        .peer(
            "alice_1",
            1,
            w.share.clone(),
            |c| {
                c.upload.slots = 1;
                c.upload.per_user_max = 1;
            },
            true,
        )
        .await;
    let mut dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");

    // Another user holds the only slot (reserved, never connects).
    let hog =
        wpnp_proto::session::FromPrimary::UploadRequest(wpnp_proto::transfer::UploadRequest {
            node: w.relay.peer_id(&dn.name),
            user: name("hog_3"),
            path: raw("Music\\song.bin"),
            line_type: wpnp_proto::types::LineType::Dsl,
            queue: false,
        });
    up.manager.handle_frame(&hog.to_frame().unwrap()).unwrap();

    let mut req = w.request(&up, out.join("a"));
    req.queue = false;
    let err = dn.manager.download(req).unwrap().wait().await.unwrap_err();
    assert_eq!(err, DownloadError::Busy { queue: Some(0) });

    // With the queue option we are queued at position 1 and start when the slot frees.
    let handle = dn.manager.download(w.request(&up, out.join("b"))).unwrap();
    let ev = wait_event(&mut dn.events, |e| {
        matches!(
            e,
            TransferEvent::Download {
                event: DownloadEvent::Queued { .. },
                ..
            }
        )
    })
    .await;
    let TransferEvent::Download {
        event: DownloadEvent::Queued { position },
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(position, 1);
    assert_eq!(up.manager.upload_queue_len(), 1);

    let cancel =
        wpnp_proto::session::FromPrimary::UploadCancelled(wpnp_proto::transfer::UploadCancelled {
            node: w.relay.peer_id(&dn.name),
            user: name("hog_3"),
            path: raw("Music\\song.bin"),
        });
    up.manager
        .handle_frame(&cancel.to_frame().unwrap())
        .unwrap();
    handle.wait().await.unwrap();
    assert_eq!(std::fs::read(out.join("b")).unwrap(), w.data);
}

#[tokio::test]
async fn no_answer_from_the_primary_times_out() {
    let (sig, _rx) = FakeSignal::new();
    let mut cfg = fast_config(0);
    cfg.download.request_timeout = Duration::from_millis(150);
    let (mgr, _ev) =
        wpnp_transfer::TransferManager::new(cfg, sig, name("bob_2"), ShareIndex::from_files([]));
    let out = TempDir::new("out");
    let req = DownloadRequest::new(
        wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            1,
        )),
        name("alice_1"),
        raw("Music\\x"),
        wpnp_proto::types::FileHash {
            digest: [1; 16],
            size: 10,
        },
        out.join("x"),
    );
    assert_eq!(
        mgr.download(req).unwrap().wait().await.unwrap_err(),
        DownloadError::NoAnswer
    );
}

#[tokio::test]
async fn losing_the_session_fails_pending_downloads_and_passes_other_events_on() {
    let (sig, _rx) = FakeSignal::new();
    let (mgr, _ev) = wpnp_transfer::TransferManager::new(
        wpnp_transfer::TransferConfig::default(),
        sig,
        name("bob_2"),
        ShareIndex::from_files([]),
    );
    let out = TempDir::new("out");
    let req = DownloadRequest::new(
        wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            1,
        )),
        name("alice_1"),
        raw("Music\\x"),
        wpnp_proto::types::FileHash {
            digest: [1; 16],
            size: 10,
        },
        out.join("x"),
    );
    let h = mgr.download(req.clone()).unwrap();
    assert!(matches!(
        mgr.download(req).unwrap_err(),
        wpnp_transfer::Error::AlreadyDownloading
    ));

    // A frame that is not a transfer message is handed back; a transfer frame is consumed.
    let other = Event::Message(SecondaryReply::Unknown(Frame::new(0x238E, Vec::new())));
    assert!(mgr.handle_event(other).is_some());
    assert!(
        mgr.handle_event(Event::Disconnected(Disconnect::PeerClosed))
            .is_some()
    );
    assert_eq!(h.wait().await.unwrap_err(), DownloadError::SessionClosed);
}

#[tokio::test]
async fn downloads_lists_the_running_ones_with_their_state() {
    let w = World::new().await;
    let up = w
        .relay
        .peer(
            "alice_1",
            1,
            w.share.clone(),
            |c| {
                c.upload.slots = 1;
                c.upload.per_user_max = 1;
            },
            true,
        )
        .await;
    let mut dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    assert_eq!(dn.manager.downloads(), []);

    let hog =
        wpnp_proto::session::FromPrimary::UploadRequest(wpnp_proto::transfer::UploadRequest {
            node: w.relay.peer_id(&dn.name),
            user: name("hog_3"),
            path: raw("Music\\song.bin"),
            line_type: wpnp_proto::types::LineType::Dsl,
            queue: false,
        });
    up.manager.handle_frame(&hog.to_frame().unwrap()).unwrap();

    let req = w.request(&up, out.join("b"));
    let handle = dn.manager.download(req.clone()).unwrap();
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
    let listed = dn.manager.downloads();
    assert_eq!(listed.len(), 1);
    let d = &listed[0];
    assert_eq!(d.id, handle.id());
    assert_eq!(d.user, up.name);
    assert_eq!(d.path, req.path);
    assert_eq!(d.node, req.peer);
    assert_eq!((d.received, d.total), (0, SIZE as u64));
    assert_eq!(d.state, DownloadState::Queued { position: 1 });

    let cancel =
        wpnp_proto::session::FromPrimary::UploadCancelled(wpnp_proto::transfer::UploadCancelled {
            node: w.relay.peer_id(&dn.name),
            user: name("hog_3"),
            path: raw("Music\\song.bin"),
        });
    up.manager
        .handle_frame(&cancel.to_frame().unwrap())
        .unwrap();
    handle.wait().await.unwrap();
    assert_eq!(dn.manager.downloads(), []);
}

#[tokio::test]
async fn cancel_stops_a_download_and_keeps_nothing_half_registered() {
    let (sig, _rx) = FakeSignal::new();
    let (mgr, _ev) = wpnp_transfer::TransferManager::new(
        wpnp_transfer::TransferConfig::default(),
        sig,
        name("bob_2"),
        ShareIndex::from_files([]),
    );
    let out = TempDir::new("out");
    let req = DownloadRequest::new(
        wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            1,
        )),
        name("alice_1"),
        raw("Music\\x"),
        wpnp_proto::types::FileHash {
            digest: [1; 16],
            size: 10,
        },
        out.join("x"),
    );
    let h = mgr.download(req.clone()).unwrap();
    h.cancel();
    assert_eq!(h.wait().await.unwrap_err(), DownloadError::Cancelled);
    // The same file can be requested again.
    mgr.download(req).unwrap().cancel();
}

#[tokio::test]
async fn rescan_tells_the_primary_what_changed() {
    let src = TempDir::new("rescan");
    std::fs::write(src.join("a.bin"), pattern(1000, 1)).unwrap();
    let share = share_of(src.path(), "Music");
    let (sig, _rx) = FakeSignal::new();
    let (mgr, mut ev) = wpnp_transfer::TransferManager::new(
        wpnp_transfer::TransferConfig::default(),
        sig.clone(),
        name("bob_2"),
        share,
    );
    mgr.rescan().await.unwrap();
    assert_eq!(sig.added.lock().unwrap().len(), 1);
    std::fs::write(src.join("a.bin"), pattern(1200, 2)).unwrap();
    std::fs::write(src.join("b.bin"), pattern(100, 3)).unwrap();
    mgr.rescan().await.unwrap();
    // The changed file is removed and added again; the new one is added.
    assert_eq!(
        sig.removed.lock().unwrap().as_slice(),
        [raw("Music\\a.bin")]
    );
    assert_eq!(sig.added.lock().unwrap().len(), 3);
    let scans: Vec<_> = drain(&mut ev)
        .into_iter()
        .filter(|e| matches!(e, TransferEvent::Scan(_)))
        .collect();
    assert_eq!(scans.len(), 2);
}

#[tokio::test]
async fn an_existing_destination_is_never_replaced() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(&dest, b"PRECIOUS").unwrap();

    let first = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(first, out.join("song (1).bin"));
    assert_eq!(std::fs::read(&first).unwrap(), w.data);
    assert_eq!(std::fs::read(&dest).unwrap(), b"PRECIOUS");

    // Again: the next free name.
    let second = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(second, out.join("song (2).bin"));
    assert_eq!(std::fs::read(&dest).unwrap(), b"PRECIOUS");
    assert_eq!(std::fs::read(&first).unwrap(), w.data);
}

#[tokio::test]
async fn fail_policy_refuses_before_asking_and_keeps_the_file() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer(
            "bob_2",
            2,
            ShareIndex::from_files([]),
            |c| c.download.on_exists = wpnp_transfer::ExistsPolicy::Fail,
            true,
        )
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    std::fs::write(&dest, b"PRECIOUS").unwrap();
    let err = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap_err();
    assert_eq!(err, DownloadError::DestinationExists);
    assert_eq!(std::fs::read(&dest).unwrap(), b"PRECIOUS");
    assert_eq!(
        up.signal.status.lock().unwrap().len(),
        1,
        "the uploader was never asked"
    );
}

#[tokio::test]
async fn a_name_taken_while_downloading_is_not_overwritten_either() {
    // The destination appears after the request started: the check at the end still holds.
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let dest = out.join("song.bin");
    // A complete part file is finalized without the network.
    std::fs::write(out.join("song.bin.wpnp-part"), &w.data).unwrap();
    std::fs::write(&dest, b"PRECIOUS").unwrap();
    let got = dn
        .manager
        .download(w.request(&up, dest.clone()))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(got, out.join("song (1).bin"));
    assert_eq!(std::fs::read(&dest).unwrap(), b"PRECIOUS");
    assert_eq!(std::fs::read(&got).unwrap(), w.data);
}

#[cfg(unix)]
#[tokio::test]
async fn a_symlink_at_the_destination_is_not_followed() {
    let w = World::new().await;
    let up = w
        .relay
        .peer("alice_1", 1, w.share.clone(), |_| {}, true)
        .await;
    let dn = w
        .relay
        .peer("bob_2", 2, ShareIndex::from_files([]), |_| {}, true)
        .await;
    let out = TempDir::new("out");
    let elsewhere = out.join("target-of-link");
    std::os::unix::fs::symlink(&elsewhere, out.join("song.bin")).unwrap();
    let got = dn
        .manager
        .download(w.request(&up, out.join("song.bin")))
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(got, out.join("song (1).bin"));
    assert!(!elsewhere.exists(), "the link target must not be created");
}

#[tokio::test]
async fn a_queued_download_gives_up_after_the_queue_timeout() {
    let (sig, _rx) = FakeSignal::new();
    let mut cfg = fast_config(0);
    cfg.download.queue_timeout = Some(Duration::from_millis(200));
    let (mgr, _ev) =
        wpnp_transfer::TransferManager::new(cfg, sig, name("bob_2"), ShareIndex::from_files([]));
    let out = TempDir::new("out");
    let node = wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        1,
    ));
    let user = name("alice_1");
    let path = raw("Music\\x");
    let req = DownloadRequest::new(
        node.clone(),
        user.clone(),
        path.clone(),
        wpnp_proto::types::FileHash {
            digest: [1; 16],
            size: 10,
        },
        out.join("x"),
    );
    let h = mgr.download(req).unwrap();
    let queued =
        wpnp_proto::session::FromPrimary::QueuePosition(wpnp_proto::transfer::QueuePosition {
            node,
            user,
            path,
            position: 3,
        });
    mgr.handle_frame(&queued.to_frame().unwrap()).unwrap();
    // The request timeout of `fast_config` is 5 s: only the queue timeout can end this in time.
    let err = tokio::time::timeout(Duration::from_secs(3), h.wait())
        .await
        .expect("the queue timeout did not apply")
        .unwrap_err();
    assert_eq!(err, DownloadError::NoAnswer);
}

/// An uploader that serves range requests and corrupts the overlap of every record after the
/// first one.
async fn lying_uploader(listener: tokio::net::TcpListener, data: Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wpnp_proto::transfer::direct::RangeRecord;
    let Ok((mut s, _)) = listener.accept().await else {
        return;
    };
    if s.write_all(b"1").await.is_err() {
        return;
    }
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut in_records = false;
    loop {
        let n = s.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if !in_records {
            // `GET<user> "<path>" <mode>` and then the records.
            let Some(i) = buf.windows(2).position(|w| w == b"\" ") else {
                continue;
            };
            buf.drain(..i + 3);
            if s.write_all(data.len().to_string().as_bytes())
                .await
                .is_err()
            {
                return;
            }
            in_records = true;
        }
        while buf.len() >= 8 {
            let head: [u8; 8] = buf[..8].try_into().unwrap();
            buf.drain(..8);
            let r = RangeRecord::from_bytes(head);
            if r.end <= r.start || r.end as usize > data.len() {
                continue;
            }
            let mut body = data[r.start as usize..r.end as usize].to_vec();
            if r.start > 0 {
                for b in body.iter_mut().take(32) {
                    *b ^= 0xFF;
                }
            }
            if s.write_all(&head).await.is_err() || s.write_all(&body).await.is_err() {
                return;
            }
        }
    }
}

#[tokio::test]
async fn a_contradicting_range_overlap_interrupts_and_keeps_the_part_file() {
    let data = pattern(20_000, 3);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(lying_uploader(listener, data));

    let (sig, _rx) = FakeSignal::new();
    let mut cfg = fast_config(0);
    cfg.download.ranges = RangePolicy::Always;
    let (mgr, _ev) =
        wpnp_transfer::TransferManager::new(cfg, sig, name("bob_2"), ShareIndex::from_files([]));
    let out = TempDir::new("out");
    let node = wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        1,
    ));
    let user = name("alice_1");
    let path = raw("Music\\x");
    let req = DownloadRequest::new(
        node.clone(),
        user.clone(),
        path.clone(),
        wpnp_proto::types::FileHash {
            digest: [1; 16],
            size: 20_000,
        },
        out.join("x"),
    );
    let h = mgr.download(req).unwrap();
    let start =
        wpnp_proto::session::FromPrimary::StartDownload(wpnp_proto::transfer::StartTransfer {
            local: name("bob_2"),
            node,
            user,
            path,
            ip: std::net::Ipv4Addr::LOCALHOST,
            port,
        });
    mgr.handle_frame(&start.to_frame().unwrap()).unwrap();
    let err = h.wait().await.unwrap_err();
    assert!(
        matches!(&err, DownloadError::Interrupted { reason, .. } if reason.kind == std::io::ErrorKind::InvalidData),
        "{err:?}"
    );
    // The data on disk was never in question: it stays for a retry.
    let partial = out.join("x.wpnp-part");
    assert!(std::fs::metadata(&partial).unwrap().len() > 0);
    assert!(!out.join("x").exists());
}

#[tokio::test]
async fn a_rescan_that_could_not_reach_the_primary_is_sent_by_the_next_one() {
    let src = TempDir::new("rescan-retry");
    std::fs::write(src.join("a.bin"), pattern(1000, 1)).unwrap();
    let share = share_of(src.path(), "Music");
    let (sig, _rx) = FakeSignal::new();
    let (mgr, _ev) = wpnp_transfer::TransferManager::new(
        wpnp_transfer::TransferConfig::default(),
        sig.clone(),
        name("bob_2"),
        share,
    );
    sig.fail_index
        .store(true, std::sync::atomic::Ordering::SeqCst);
    mgr.rescan().await.unwrap_err();
    assert!(sig.added.lock().unwrap().is_empty());
    sig.fail_index
        .store(false, std::sync::atomic::Ordering::SeqCst);
    // The local index already has the file, so this scan finds nothing new, yet the primary is
    // told.
    let diff = mgr.rescan().await.unwrap();
    assert!(diff.is_empty());
    let added = sig.added.lock().unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].path, raw("Music\\a.bin"));
}

#[tokio::test]
async fn two_downloads_cannot_write_the_same_part_file() {
    let (sig, _rx) = FakeSignal::new();
    let (mgr, _ev) = wpnp_transfer::TransferManager::new(
        wpnp_transfer::TransferConfig::default(),
        sig,
        name("bob_2"),
        ShareIndex::from_files([]),
    );
    let out = TempDir::new("same-dest");
    let peer = wpnp_proto::types::PeerId::new(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        1,
    ));
    let hash = wpnp_proto::types::FileHash {
        digest: [1; 16],
        size: 10,
    };
    let first = DownloadRequest::new(
        peer.clone(),
        name("alice_1"),
        raw("Music\\x"),
        hash,
        out.join("x"),
    );
    // The same file from another user, to the same destination.
    let second = DownloadRequest::new(peer, name("carol_3"), raw("Music\\x"), hash, out.join("x"));
    let h = mgr.download(first).unwrap();
    assert!(matches!(
        mgr.download(second.clone()).unwrap_err(),
        wpnp_transfer::Error::DestinationInUse
    ));
    // A parked paused download keeps its destination too.
    h.pause();
    let _ = h.wait().await;
    assert!(matches!(
        mgr.download(second).unwrap_err(),
        wpnp_transfer::Error::DestinationInUse
    ));
}
