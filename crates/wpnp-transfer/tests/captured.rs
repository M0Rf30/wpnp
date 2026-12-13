//! The captured original-to-original transfer of `transfer.json` (05-transfer §2.10, §4.2),
//! replayed against both of our roles.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::unbounded_channel;
use wpnp_proto::Payload;
use wpnp_proto::frame::Frame;
use wpnp_proto::transfer::direct::RangeRecord;
use wpnp_proto::transfer::{ClientMessage, PrimaryMessage};
use wpnp_proto::types::FileHash;
use wpnp_transfer::event::{DownloadEvent, TransferEvent, UploadEvent};
use wpnp_transfer::hash::hash_file;
use wpnp_transfer::{DownloadRequest, RangePolicy, TransferConfig, TransferManager};

mod common;
use common::{FakeSignal, TempDir, fast_config, name, share_of, wait_event};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/spec/vectors/transfer-sample-200000.bin"
);

fn vectors() -> Vec<serde_json::Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/spec/vectors/transfer.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn vector(kind: &str) -> serde_json::Value {
    vectors().into_iter().find(|v| v["kind"] == kind).unwrap()
}

fn payload(m: &serde_json::Value) -> Vec<u8> {
    hex::decode(m["payload_hex"].as_str().unwrap()).unwrap()
}

fn frame(m: &serde_json::Value) -> Frame {
    let id =
        u16::from_str_radix(m["msg_id"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    Frame::new(id, payload(m))
}

fn ranges(v: &serde_json::Value) -> Vec<(u32, u32)> {
    v["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32))
        .collect()
}

const MARKER: [u8; 8] = [0xFE, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF];

#[test]
fn the_sample_file_has_the_captured_hash_index_entry_and_metadata() {
    let v = vector("file_hash_real");
    let size = v["size"].as_u64().unwrap();
    let digest = hash_file(std::path::Path::new(SAMPLE), size).unwrap();
    assert_eq!(hex::encode(digest.digest), v["hash16"].as_str().unwrap());
}

#[tokio::test]
async fn index_entry_of_the_sample_file_is_the_captured_one() {
    let v = vector("file_hash_real");
    let dir = TempDir::new("cap-index");
    std::fs::copy(SAMPLE, dir.join("wpnptest-sample.mp3")).unwrap();
    let share = share_of(dir.path(), "share");
    share.rescan().await.unwrap();
    let entries = share.snapshot().index_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].path.as_bytes(),
        v["fa1_path"].as_str().unwrap().as_bytes()
    );
    assert_eq!(
        hex::encode(entries[0].to_bytes().unwrap()),
        v["fa1_entry"].as_str().unwrap()
    );
}

#[test]
fn captured_messages_decode_and_re_encode_identically() {
    let v = vector("transfer_exchange");
    let msgs = v["messages"].as_array().unwrap();
    let f1 = frame(&msgs[0]);
    let ClientMessage::RequestFile(r) = ClientMessage::from_frame(&f1).unwrap().unwrap() else {
        panic!("0x1F41")
    };
    assert_eq!(r.user, name("echo105_32934"));
    assert_eq!(r.path.as_bytes(), b"share\\wpnptest-sample.mp3");
    assert_eq!(r.to_bytes().unwrap(), payload(&msgs[0]));

    let PrimaryMessage::UploadRequest(u) = PrimaryMessage::from_frame(&frame(&msgs[1]))
        .unwrap()
        .unwrap()
    else {
        panic!("0x1FB8")
    };
    assert_eq!(u.user, name("foxtrot106_56610"));
    assert_eq!(u.to_bytes().unwrap(), payload(&msgs[1]));

    let ClientMessage::Ready(rd) = ClientMessage::from_frame(&frame(&msgs[2]))
        .unwrap()
        .unwrap()
    else {
        panic!("0x1F68")
    };
    assert_eq!(rd.to_bytes().unwrap(), payload(&msgs[2]));

    let PrimaryMessage::StartDownload(s) = PrimaryMessage::from_frame(&frame(&msgs[3]))
        .unwrap()
        .unwrap()
    else {
        panic!("0x1FC2")
    };
    assert_eq!((s.ip, s.port), (Ipv4Addr::new(198, 18, 77, 15), 6699));
    assert_eq!(s.local, name("foxtrot106_56610"));
    assert_eq!(s.to_bytes().unwrap(), payload(&msgs[3]));
}

/// Our uploader, driven exactly like the original downloader drove the original uploader: the
/// keyword and the line in separate segments, the first record a second after the size, all
/// records in one burst, two end markers, then close.
#[tokio::test]
async fn our_uploader_serves_the_captured_exchange() {
    let v = vector("transfer_exchange");
    let msgs = v["messages"].as_array().unwrap();
    let dir = TempDir::new("cap-up");
    std::fs::copy(SAMPLE, dir.join("wpnptest-sample.mp3")).unwrap();
    let data = std::fs::read(SAMPLE).unwrap();
    let share = share_of(dir.path(), "share");
    share.rescan().await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (signal, mut out) = FakeSignal::new();
    let (mgr, mut events) = TransferManager::new(
        TransferConfig {
            port,
            ..fast_config(port)
        },
        signal,
        name("echo105_32934"),
        share,
    );
    let (other, _r) = unbounded_channel();
    mgr.serve(listener, other);

    // 0x1FB8 in, 0x1F68 out, byte for byte as captured.
    mgr.handle_frame(&frame(&msgs[1])).unwrap();
    let ready = out.recv().await.unwrap();
    assert_eq!(
        (ready.id, ready.payload.to_vec()),
        (0x1F68, payload(&msgs[2]))
    );

    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut one = [0u8; 1];
    s.read_exact(&mut one).await.unwrap();
    assert_eq!(one[0], b'1');
    s.write_all(b"GET").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.write_all(v["get_line"].as_str().unwrap().as_bytes())
        .await
        .unwrap();

    let mut size = [0u8; 6];
    s.read_exact(&mut size).await.unwrap();
    assert_eq!(&size, v["size_reply"].as_str().unwrap().as_bytes());
    // No data before the first request record.
    let mut probe = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(300), s.read(&mut probe))
            .await
            .is_err()
    );

    let want = ranges(&v);
    assert_eq!(want.len(), 99);
    let mut burst = Vec::new();
    for &(a, b) in &want {
        burst.extend_from_slice(&RangeRecord { start: a, end: b }.to_bytes());
    }
    burst.extend_from_slice(&MARKER);
    burst.extend_from_slice(&MARKER);
    s.write_all(&burst).await.unwrap();

    let mut total = 0usize;
    for &(a, b) in &want {
        let mut head = [0u8; 8];
        s.read_exact(&mut head).await.unwrap();
        assert_eq!(
            RangeRecord::from_bytes(head),
            RangeRecord { start: a, end: b }
        );
        let mut body = vec![0u8; (b - a) as usize];
        s.read_exact(&mut body).await.unwrap();
        assert_eq!(body, data[a as usize..b as usize]);
        total += 8 + body.len();
    }
    // 8-byte headers + 203 136 data bytes, as captured (the whole stream was 1 + 6 + this).
    assert_eq!(total, 99 * 8 + 203_136);
    s.shutdown().await.unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest.len(), 0, "nothing follows the last range");
    wait_event(&mut events, |e| {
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

/// Our downloader against a raw stand-in for the original uploader: it must ask in range mode
/// with exactly the captured request sequence and end with the two markers.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn our_downloader_asks_like_the_original() {
    let v = vector("transfer_exchange");
    let msgs = v["messages"].as_array().unwrap();
    let data = std::fs::read(SAMPLE).unwrap();
    let hash = hash_file(std::path::Path::new(SAMPLE), data.len() as u64).unwrap();

    let uploader = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uport = uploader.local_addr().unwrap().port();
    let (signal, mut out) = FakeSignal::new();
    let mut cfg = fast_config(0);
    cfg.download.ranges = RangePolicy::default();
    let (mgr, mut events) = TransferManager::new(
        cfg,
        signal,
        name("foxtrot106_56610"),
        wpnp_transfer::ShareIndex::from_files([]),
    );
    let ClientMessage::RequestFile(r) = ClientMessage::from_frame(&frame(&msgs[0]))
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    let dir = TempDir::new("cap-dl");
    let dest = dir.join("out.mp3");
    let req = DownloadRequest {
        peer: r.node.clone(),
        user: r.user.clone(),
        path: r.path.clone(),
        hash: FileHash {
            digest: hash.digest,
            size: data.len() as u32,
        },
        dest: dest.clone(),
        queue: false,
    };
    let handle = mgr.download(req).unwrap();
    let sent = out.recv().await.unwrap();
    assert_eq!(
        (sent.id, sent.payload.to_vec()),
        (0x1F41, payload(&msgs[0]))
    );

    let PrimaryMessage::StartDownload(mut start) = PrimaryMessage::from_frame(&frame(&msgs[3]))
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    start.ip = Ipv4Addr::LOCALHOST;
    start.port = uport;
    mgr.handle_frame(&PrimaryMessage::StartDownload(start).to_frame().unwrap())
        .unwrap();

    let fake = async {
        let (mut s, _) = uploader.accept().await.unwrap();
        s.write_all(b"1").await.unwrap();
        let mut kw = [0u8; 3];
        s.read_exact(&mut kw).await.unwrap();
        assert_eq!(&kw, b"GET");
        let line = v["get_line"].as_str().unwrap().as_bytes();
        let mut got = vec![0u8; line.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, line);
        s.write_all(v["size_reply"].as_str().unwrap().as_bytes())
            .await
            .unwrap();

        // Collect request records until the two markers; answer each as soon as it is read.
        let mut seen = Vec::new();
        let mut markers = 0;
        while markers < 2 {
            let mut rec = [0u8; 8];
            s.read_exact(&mut rec).await.unwrap();
            if rec == MARKER {
                markers += 1;
                continue;
            }
            assert_eq!(markers, 0, "a range after the end marker");
            let r = RangeRecord::from_bytes(rec);
            seen.push((r.start, r.end));
            s.write_all(&rec).await.unwrap();
            s.write_all(&data[r.start as usize..r.end as usize])
                .await
                .unwrap();
        }
        // The downloader closes the connection.
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest.len(), 0);
        seen
    };
    let seen = tokio::time::timeout(Duration::from_secs(10), fake)
        .await
        .unwrap();
    assert_eq!(seen, ranges(&v));
    handle.wait().await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), data);
    wait_event(&mut events, |e| {
        matches!(
            e,
            TransferEvent::Download {
                event: DownloadEvent::Completed { .. },
                ..
            }
        )
    })
    .await;
}
