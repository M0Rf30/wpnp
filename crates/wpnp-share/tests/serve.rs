//! Opening shared files and reading request lines.

use std::time::Duration;

use wpnp_proto::types::{FileHash, MediaInfo};
use wpnp_share::serve::open_shared;
use wpnp_share::share::ShareFile;
use wpnp_share::stream::{LineError, read_line_prefix};

mod common;
use common::{TempDir, pattern, raw};

fn shared(root: &TempDir, real: std::path::PathBuf, size: u64) -> ShareFile {
    ShareFile::new(
        raw("Share\\f.bin"),
        real,
        std::fs::canonicalize(root.path()).unwrap(),
        size,
        FileHash {
            digest: [1; 16],
            size: size as u32,
        },
        MediaInfo::NONE,
    )
}

#[tokio::test]
async fn a_file_inside_the_root_opens() {
    let d = TempDir::new("open-in");
    std::fs::write(d.join("f.bin"), pattern(100, 1)).unwrap();
    let real = std::fs::canonicalize(d.join("f.bin")).unwrap();
    let (_, len) = open_shared(&shared(&d, real, 100)).await.unwrap();
    assert_eq!(len, 100);
}

#[cfg(unix)]
#[tokio::test]
async fn a_path_that_now_leads_outside_the_root_is_refused() {
    // The index recorded `real` when the file was inside; afterwards the file was replaced by a
    // link to something outside the share.
    let d = TempDir::new("open-swap");
    let outside = TempDir::new("open-outside");
    std::fs::write(outside.join("secret"), pattern(50, 9)).unwrap();
    std::fs::write(d.join("f.bin"), pattern(100, 1)).unwrap();
    let real = std::fs::canonicalize(d.join("f.bin")).unwrap();
    let file = shared(&d, real.clone(), 100);
    std::fs::remove_file(&real).unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), &real).unwrap();
    let err = open_shared(&file).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
}

fn first_line(buf: &[u8]) -> wpnp_proto::Result<(Vec<u8>, usize)> {
    match buf.iter().position(|&b| b == b'\n') {
        Some(i) => Ok((buf[..i].to_vec(), i + 1)),
        None => Err(wpnp_proto::Error::Truncated {
            msg: "test",
            field: "line",
        }),
    }
}

#[tokio::test]
async fn bytes_after_the_line_in_the_same_read_are_returned() {
    let mut stream: &[u8] = b"GET x\nrecords";
    let (line, rest) = read_line_prefix(&mut stream, Duration::from_secs(1), first_line)
        .await
        .unwrap();
    assert_eq!(line, b"GET x");
    assert_eq!(rest, b"records");
}

#[tokio::test]
async fn a_line_that_never_ends_is_invalid_at_eof() {
    let mut stream: &[u8] = b"GET x";
    let err = read_line_prefix(&mut stream, Duration::from_secs(1), first_line)
        .await
        .unwrap_err();
    assert!(matches!(err, LineError::Invalid), "{err:?}");
}

#[tokio::test]
async fn offset_past_the_end_is_invalid_input_not_a_panic() {
    let d = TempDir::new("off-past");
    std::fs::write(d.join("f.bin"), pattern(100, 1)).unwrap();
    let mut f = tokio::fs::File::open(d.join("f.bin")).await.unwrap();
    let mut out = Vec::new();
    let err = wpnp_share::direct::send_from_offset(
        &mut out,
        &mut f,
        101,
        100,
        Duration::from_secs(1),
        |_| {},
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(out, Vec::<u8>::new());
}

#[tokio::test]
async fn a_range_starting_at_the_end_closes_the_transfer() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wpnp_proto::transfer::direct::RangeRecord;
    let d = TempDir::new("range-end");
    let data = pattern(100, 3);
    std::fs::write(d.join("f.bin"), &data).unwrap();
    let mut f = tokio::fs::File::open(d.join("f.bin")).await.unwrap();
    let (mut client, server) = tokio::io::duplex(4096);
    let flow = wpnp_share::rate::Flow::unlimited();
    let task = tokio::spawn(async move {
        wpnp_share::serve::send_ranges(server, &mut f, 100, Duration::from_secs(5), &flow, |_| {})
            .await
    });
    let mut req = Vec::new();
    req.extend_from_slice(&RangeRecord { start: 0, end: 10 }.to_bytes());
    req.extend_from_slice(
        &RangeRecord {
            start: 100,
            end: 120,
        }
        .to_bytes(),
    );
    req.extend_from_slice(&RangeRecord { start: 10, end: 20 }.to_bytes());
    client.write_all(&req).await.unwrap();
    // The server ends the transfer by itself (the client never closes) after the first range.
    let sent = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("closed at start >= length")
        .unwrap()
        .unwrap();
    assert_eq!(sent, 10);
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got.len(), 8 + 10);
    assert_eq!(&got[8..], &data[..10]);
}
