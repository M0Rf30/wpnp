//! MPEG audio analysis (05-transfer §7.3, §7.2).

use wpnp_proto::types::MediaInfo;
use wpnp_transfer::mp3::{Analysis, analyze, media_or_default};

/// An MPEG-1 Layer III stream of constant 128 kbit/s, 44.1 kHz frames (417 bytes).
fn cbr(frames: usize) -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 0..frames {
        let mut f = vec![0u8; 417];
        f[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        v.extend_from_slice(&f);
    }
    v
}

#[test]
fn cbr_uses_the_average_bitrate_and_the_file_size() {
    let buf = cbr(40);
    let total = 4_000_000u64;
    let a = analyze(&buf, total).unwrap();
    assert_eq!(a.bitrate, 128);
    assert_eq!(a.sample_rate, 44_100);
    assert_eq!(u64::from(a.duration), total / (128 * 125));
}

#[test]
fn id3_prefix_is_not_counted_in_the_duration() {
    let mut buf = vec![0u8; 1000];
    buf[..3].copy_from_slice(b"ID3");
    buf.extend_from_slice(&cbr(40));
    let total = 4_000_000u64;
    let a = analyze(&buf, total).unwrap();
    assert_eq!(u64::from(a.duration), (total - 1000) / (128 * 125));
}

#[test]
fn xing_header_gives_vbr_values_with_sample_rate_one() {
    let mut buf = cbr(40);
    // MPEG-1 stereo: the tag sits at offset 36 of the first frame.
    buf[36..40].copy_from_slice(b"Xing");
    buf[43] = 3;
    buf[44..48].copy_from_slice(&10_000u32.to_be_bytes());
    buf[48..52].copy_from_slice(&4_000_000u32.to_be_bytes());
    let a = analyze(&buf, 4_000_000).unwrap();
    // 1152 * 10000 / 44100 = 261 s; 4e6 bytes * 8 / 261 s = 122 kbit/s.
    assert_eq!(
        a,
        Analysis {
            bitrate: 122,
            sample_rate: 1,
            duration: 261
        }
    );
}

#[test]
fn xing_without_frame_count_fails_the_analysis() {
    let mut buf = cbr(40);
    buf[36..40].copy_from_slice(b"Xing");
    buf[43] = 1; // flags: frames only... but the tag carries no usable values
    buf[44..52].fill(0);
    assert_eq!(analyze(&buf, 4_000_000), None);
}

#[test]
fn garbage_and_short_buffers_have_no_metadata() {
    assert_eq!(analyze(&vec![0x55; 5000], 5000), None);
    assert_eq!(analyze(&cbr(5)[..1999], 1999), None);
}

#[test]
fn bitrate_is_clamped() {
    // 8 kbit/s in MPEG-2 (index 1, 22.05 kHz): row for version 2 layer 3 is row 3.
    let mut v = Vec::new();
    for _ in 0..60 {
        let mut f = vec![0u8; 40];
        f[..4].copy_from_slice(&[0xFF, 0xF3, 0x10, 0x00]);
        v.extend_from_slice(&f);
    }
    let a = analyze(&v, 1_000_000).unwrap();
    assert!(a.bitrate >= 8 && a.bitrate <= 448);
}

#[test]
fn defaults_apply_without_analysis_or_with_bitrate_zero() {
    assert_eq!(media_or_default(None), MediaInfo::NONE);
    assert_eq!(
        media_or_default(Some(Analysis {
            bitrate: 0,
            sample_rate: 44_100,
            duration: 0
        })),
        MediaInfo::NONE
    );
    assert_eq!(
        media_or_default(Some(Analysis {
            bitrate: 160,
            sample_rate: 48_000,
            duration: 200
        })),
        MediaInfo {
            bitrate: 160,
            frequency: 48_000,
            duration: 200
        }
    );
}
