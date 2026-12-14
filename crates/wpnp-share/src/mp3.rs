//! MPEG audio analysis for the bitrate / sample rate / duration of the file index
//! (05-transfer §7.3).
//!
//! The analyser reproduces the original's documented behaviour, quirks included: only the first
//! 131 072 bytes are looked at, MPEG-2.5 is not recognised, the frame skip is one byte short on
//! purpose, MPEG-2 frames are not halved, the VBR branch uses 1152 samples per frame for every
//! Layer II/III file and stores the sample rate `1`.

use wpnp_proto::types::MediaInfo;

/// Bitrates in kbit/s by `[3 * version_bit + 3 - layer][index]` (05-transfer §7.5).
const BITRATES: [[u32; 16]; 6] = [
    [
        32, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 256,
    ],
    [
        8, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 160,
    ],
    [
        8, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 160,
    ],
    [
        32, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 448,
    ],
    [
        32, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 384,
    ],
    [
        32, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 320,
    ],
];

/// How much of a file the analyser reads.
pub const ANALYSIS_WINDOW: usize = 131_072;
/// Buffers shorter than this are not analysed.
const MIN_BUFFER: usize = 2_000;
/// The scan stops when fewer than this many bytes remain after the candidate position.
const SCAN_MARGIN: usize = 0x834;

const SAMPLE_RATES: [u32; 8] = [
    22_050, 24_000, 16_000, 16_000, 44_100, 48_000, 32_000, 32_000,
];

/// Result of [`analyze`]. Fields may be zero (see [`Analysis::media`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Analysis {
    /// kbit/s.
    pub bitrate: u32,
    /// Hz (the constant 1 on the VBR path, a quirk of the original).
    pub sample_rate: u32,
    /// Seconds.
    pub duration: u32,
}

impl Analysis {
    /// An analysis result from its parts.
    #[must_use]
    pub fn new(bitrate: u32, sample_rate: u32, duration: u32) -> Self {
        Self {
            bitrate,
            sample_rate,
            duration,
        }
    }

    /// The values written to the file index: the defaults of 05-transfer §7.2 when the bitrate is
    /// 0, otherwise the analysed ones.
    #[must_use]
    pub fn media(self) -> MediaInfo {
        media_or_default(Some(self))
    }
}

/// Apply 05-transfer §7.2: without analysis, or with bitrate 0, the file gets 24 kbit/s, 16 000 Hz
/// and 600 s (a non-zero analysed duration is kept).
#[must_use]
pub fn media_or_default(a: Option<Analysis>) -> MediaInfo {
    match a {
        Some(a) if a.bitrate != 0 => MediaInfo {
            bitrate: a.bitrate.min(u32::from(u16::MAX)) as u16,
            frequency: a.sample_rate,
            duration: a.duration,
        },
        other => MediaInfo {
            duration: match other {
                Some(a) if a.duration != 0 => a.duration,
                _ => MediaInfo::NONE.duration,
            },
            ..MediaInfo::NONE
        },
    }
}

fn is_header(b: &[u8]) -> bool {
    b[0] == 0xFF
        && (b[1] & 0xF0) == 0xF0
        && (b[1] & 0x06) != 0
        && !matches!(b[2] & 0xF0, 0x00 | 0xF0)
        && (b[2] & 0x0C) != 0x0C
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Analyse `buf`, the first [`ANALYSIS_WINDOW`] bytes of a file of `total_size` bytes (or the whole
/// file when it is shorter). `None` means "no metadata".
#[must_use]
pub fn analyze(buf: &[u8], total_size: u64) -> Option<Analysis> {
    if buf.len() < MIN_BUFFER {
        return None;
    }
    let mut sum_bitrate: u64 = 0;
    let mut sum_rate: u64 = 0;
    let mut count: u64 = 0;
    let mut off0 = 0usize;
    let mut p = 0usize;
    while buf.len() - p >= SCAN_MARGIN {
        if !is_header(&buf[p..p + 4]) {
            p += 1;
            continue;
        }
        let vb = usize::from((buf[p + 1] >> 3) & 1);
        let layer = usize::from((buf[p + 1] >> 1) & 3);
        let bi = usize::from(buf[p + 2] >> 4);
        let si = usize::from((buf[p + 2] >> 2) & 3);
        let pad = u64::from((buf[p + 2] >> 1) & 1);
        let mono = (buf[p + 3] >> 6) == 3;
        let rate = SAMPLE_RATES[si + 4 * vb];
        let bitrate = BITRATES[3 * vb + 3 - layer][bi];

        if count == 0 {
            off0 = p;
            match xing(buf, p, vb, layer, mono, rate, total_size, off0) {
                Xing::NotPresent => {}
                Xing::Failed => return None,
                Xing::Done(a) => return Some(a),
            }
        }
        sum_bitrate += u64::from(bitrate);
        sum_rate += u64::from(rate);
        count += 1;

        let step = if layer == 3 {
            4 * (pad + u64::from(bitrate) * 12_000 / u64::from(rate))
        } else {
            u64::from(bitrate) * 144_000 / u64::from(rate) + pad
        };
        // The scan resumes one byte before the next frame on purpose (05-transfer §7.3).
        p += (step as usize).saturating_sub(1).max(1);
    }
    if count == 0 {
        return None;
    }
    let avg = (sum_bitrate / count).clamp(8, 448);
    let duration = total_size.saturating_sub(off0 as u64) / (avg * 125);
    Some(Analysis {
        bitrate: avg as u32,
        sample_rate: (sum_rate / count) as u32,
        duration: duration as u32,
    })
}

/// Outcome of the Xing/VBR branch.
enum Xing {
    /// No usable Xing tag: continue with the CBR path.
    NotPresent,
    /// A tag with unusable values: the analysis fails.
    Failed,
    /// The VBR result.
    Done(Analysis),
}

/// The Xing/VBR branch, evaluated on the first frame only.
#[allow(
    clippy::too_many_arguments,
    clippy::verbose_bit_mask,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn xing(
    buf: &[u8],
    p: usize,
    vb: usize,
    layer: usize,
    mono: bool,
    rate: u32,
    total_size: u64,
    off0: usize,
) -> Xing {
    let x = match (vb, mono) {
        (1, false) => 36,
        (1, true) | (0, false) => 21,
        _ => 13,
    };
    let at = &buf[p + x..];
    if &at[..4] != b"Xing" || (at[7] & 3) == 0 {
        return Xing::NotPresent;
    }
    let frames = u64::from(be32(&at[8..12]));
    let bytes = u64::from(be32(&at[12..16]));
    if rate == 0 || frames == 0 || bytes == 0 {
        return Xing::Failed;
    }
    let spf: u64 = if layer == 3 { 384 } else { 1152 };
    let t = spf * frames / u64::from(rate);
    let duration = (t as f64 * total_size.saturating_sub(off0 as u64) as f64 / bytes as f64) as u64;
    if duration == 0 {
        return Xing::Failed;
    }
    let bitrate = (total_size * 8 / duration / 1000).clamp(8, 448);
    Xing::Done(Analysis {
        bitrate: bitrate as u32,
        sample_rate: 1,
        duration: duration as u32,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::BITRATES;

    /// The table is `docs/spec/data/mpeg-bitrate-table.hex` (6 rows of 16 little-endian `u32`),
    /// checked when this is the repository checkout and not an unpacked crate.
    #[test]
    fn bitrates_equal_the_spec_data_when_present() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/spec/data/mpeg-bitrate-table.hex");
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let bytes: Vec<u8> = digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(bytes.len(), 6 * 16 * 4);
        for (row, expected) in BITRATES.iter().zip(bytes.chunks(64)) {
            for (v, w) in row.iter().zip(expected.chunks(4)) {
                assert_eq!(*v, u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            }
        }
    }
}
