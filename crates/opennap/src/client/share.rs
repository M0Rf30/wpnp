//! Turning the local share index into OpenNap share commands (07 §3).

use std::sync::Arc;

use wpnp_share::names::extension;
use wpnp_share::share::{ShareFile as LocalFile, Snapshot};

use super::config::ShareStyle;
use crate::proto::{
    AudioInfo, ClientMsg, DirFile, MAX_SEND_PAYLOAD, MediaType, NapFrame, NapShareFile, NapText,
    ShareDir, ShareTyped, winmx_hash_field,
};

/// The drive prefix WinMX puts in front of every virtual path (07 §3.2).
pub const DRIVE_PREFIX: &[u8] = b"C:\\";

/// The path of a local file as announced: `C:\` plus its virtual path.
#[must_use]
pub fn wire_path(f: &LocalFile) -> NapText {
    let mut p = Vec::with_capacity(DRIVE_PREFIX.len() + f.path.len());
    p.extend_from_slice(DRIVE_PREFIX);
    p.extend_from_slice(f.path.as_bytes());
    NapText::from(p)
}

/// The virtual path of an announced path: the inverse of [`wire_path`]. Paths without the drive
/// prefix are returned unchanged.
#[must_use]
pub fn virtual_path(wire: &[u8]) -> &[u8] {
    match wire.get(..DRIVE_PREFIX.len()) {
        Some(p) if p.eq_ignore_ascii_case(DRIVE_PREFIX) => &wire[DRIVE_PREFIX.len()..],
        _ => wire,
    }
}

fn audio(f: &LocalFile) -> AudioInfo {
    AudioInfo {
        bitrate: u32::from(f.media.bitrate),
        freq: f.media.frequency,
        duration: f.media.duration,
    }
}

/// The share line of a local file in WinMX style: `C:\` path, `<hash>-<size>` hash field.
#[must_use]
pub fn proto_file(f: &LocalFile) -> NapShareFile {
    NapShareFile {
        path: wire_path(f),
        md5: NapText::from(winmx_hash_field(&f.hash.digest, f.size)),
        size: f.size,
        audio: audio(f),
    }
}

/// The media class a file is announced with by [`ShareStyle::Typed10300`]; `None` for MP3, which
/// is announced with `100`.
fn typed_class(path: &[u8]) -> Option<MediaType> {
    match extension(path).as_slice() {
        b"mp3" => None,
        b"wma" | b"ogg" | b"wav" | b"flac" | b"m4a" | b"aac" | b"mpc" | b"mid" | b"mod" => {
            Some(MediaType::Audio)
        }
        b"avi" | b"mpg" | b"mpeg" | b"wmv" | b"mov" | b"mkv" | b"mp4" | b"asf" | b"divx" => {
            Some(MediaType::Video)
        }
        b"jpg" | b"jpeg" | b"gif" | b"png" | b"bmp" | b"tif" | b"tiff" => Some(MediaType::Image),
        b"txt" | b"doc" | b"pdf" | b"rtf" | b"htm" | b"html" | b"nfo" => Some(MediaType::Text),
        _ => Some(MediaType::Application),
    }
}

/// Whether a file can be announced: the quoted path of a share line has no escaping (07 §1.1),
/// so a name with `"` would end the field early and forge the fields after it.
fn announceable(f: &LocalFile) -> bool {
    !f.path.as_bytes().contains(&b'"')
}

/// The `100` / `870` / `10300` frames that announce `files`. Files whose path contains `"`
/// cannot be expressed on the wire and are skipped.
#[must_use]
pub fn announce_frames(files: &[Arc<LocalFile>], style: ShareStyle) -> Vec<NapFrame> {
    if files.iter().all(|f| announceable(f)) {
        return announce_all(files, style);
    }
    let ok: Vec<Arc<LocalFile>> = files.iter().filter(|f| announceable(f)).cloned().collect();
    announce_all(&ok, style)
}

fn announce_all(files: &[Arc<LocalFile>], style: ShareStyle) -> Vec<NapFrame> {
    match style {
        ShareStyle::Legacy100 => files
            .iter()
            .map(|f| ClientMsg::ShareAdd(proto_file(f)).encode())
            .filter(fits_frame)
            .collect(),
        ShareStyle::Typed10300 => files
            .iter()
            .map(|f| {
                let p = proto_file(f);
                match typed_class(f.path.as_bytes()) {
                    None => ClientMsg::ShareAdd(p),
                    Some(media) => ClientMsg::ShareAddTyped(ShareTyped {
                        path: p.path,
                        size: p.size,
                        md5: p.md5,
                        media,
                    }),
                }
                .encode()
            })
            .filter(fits_frame)
            .collect(),
        ShareStyle::Batched870 => batched(files),
    }
}

/// Whether a frame is within what servers accept; longer ones are dropped (or the connection
/// closed), so a file whose announcement cannot fit is skipped.
fn fits_frame(f: &NapFrame) -> bool {
    f.payload.len() <= MAX_SEND_PAYLOAD
}

/// `870` frames: consecutive files of one directory share a frame while it fits 2044 bytes.
fn batched(files: &[Arc<LocalFile>]) -> Vec<NapFrame> {
    let mut out = Vec::new();
    let mut cur: Option<ShareDir> = None;
    for f in files {
        let p = proto_file(f);
        let (dir, name) = match p.path.iter().rposition(|&b| b == b'\\') {
            Some(i) => (NapText::copy(&p.path[..i]), NapText::copy(&p.path[i + 1..])),
            None => (NapText::default(), p.path.clone()),
        };
        let entry = DirFile {
            name,
            md5: p.md5,
            size: p.size,
            audio: p.audio,
        };
        let alone = ShareDir {
            dir: dir.clone(),
            files: vec![entry.clone()],
        };
        if !fits_frame(&ClientMsg::ShareAddDir(alone).encode()) {
            continue;
        }
        let fits = match &mut cur {
            Some(c) if c.dir == dir => {
                c.files.push(entry.clone());
                let ok =
                    ClientMsg::ShareAddDir(c.clone()).encode().payload.len() <= MAX_SEND_PAYLOAD;
                if !ok {
                    c.files.pop();
                }
                ok
            }
            _ => false,
        };
        if fits {
            continue;
        }
        let next = ShareDir {
            dir,
            files: vec![entry],
        };
        if let Some(done) = cur.replace(next) {
            out.push(ClientMsg::ShareAddDir(done).encode());
        }
    }
    if let Some(c) = cur {
        out.push(ClientMsg::ShareAddDir(c).encode());
    }
    out
}

/// The frames that bring a server that knows `old` up to date with `new`: `102` for vanished
/// files and for files whose content changed (a repeated path is refused as a duplicate), then
/// the announcement of added and changed ones.
#[must_use]
pub fn diff_frames(old: &Snapshot, new: &Snapshot, style: ShareStyle) -> Vec<NapFrame> {
    let mut frames = Vec::new();
    let mut add = Vec::new();
    for o in old.files() {
        match new.get(o.path.as_bytes()) {
            None => {
                if announceable(o) {
                    frames.push(ClientMsg::ShareRemove(wire_path(o)).encode());
                }
            }
            Some(n) if **n != **o => {
                if announceable(o) {
                    frames.push(ClientMsg::ShareRemove(wire_path(o)).encode());
                }
                add.push(Arc::clone(n));
            }
            Some(_) => {}
        }
    }
    for n in new.files() {
        if old.get(n.path.as_bytes()).is_none() {
            add.push(Arc::clone(n));
        }
    }
    frames.extend(announce_frames(&add, style));
    frames
}
