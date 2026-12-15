//! Share scan, hash cache, eligibility and local keyword matching.

use std::path::PathBuf;

use wpnp_proto::search::MediaCode;
use wpnp_proto::types::{FileHash, MediaInfo, RawString};
use wpnp_share::share::{
    ShareConfig, ShareFile, ShareIndex, ShareQuery, ShareRoot, SkipReason, Snapshot, eligible,
};

mod common;
use common::{TempDir, pattern, raw};

fn config(dir: &TempDir, cache: Option<PathBuf>) -> ShareConfig {
    let mut cfg = ShareConfig::new(vec![ShareRoot::new("Share", dir.path())]);
    cfg.cache_file = cache;
    cfg
}

fn paths(snap: &Snapshot) -> Vec<String> {
    let mut v: Vec<_> = snap
        .files()
        .iter()
        .map(|f| wpnp_share::names::decode_cp1252(f.path.as_bytes()))
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn scan_builds_virtual_paths_and_skips_unshareable_files() {
    let d = TempDir::new("scan");
    std::fs::create_dir_all(d.join("music/live")).unwrap();
    std::fs::write(d.join("music/live/a.txt"), pattern(100, 1)).unwrap();
    std::fs::write(d.join("caf\u{e9}.txt"), pattern(50, 2)).unwrap();
    std::fs::write(d.join("empty.txt"), b"").unwrap();
    std::fs::write(d.join(".hidden"), pattern(10, 3)).unwrap();
    std::fs::write(d.join("movie.avi.wpnp-part"), pattern(10, 3)).unwrap();
    // Windows refuses `"` in file names.
    #[cfg(unix)]
    std::fs::write(d.join("quote\"d.txt"), pattern(10, 4)).unwrap();
    std::fs::write(d.join("\u{65e5}\u{672c}.txt"), pattern(10, 5)).unwrap();

    let idx = ShareIndex::new(config(&d, None)).unwrap();
    let diff = idx.rescan().await.unwrap();
    let snap = idx.snapshot();
    assert_eq!(
        paths(&snap),
        ["Share\\caf\u{e9}.txt", "Share\\music\\live\\a.txt"]
    );
    assert_eq!(diff.added.len(), 2);
    // Empty, not encodable, and (on unix) the quoted name.
    assert!(diff.skipped_count() >= if cfg!(unix) { 3 } else { 2 });
    let reason = |name: &str| {
        diff.skipped
            .iter()
            .find(|s| s.path.file_name().is_some_and(|n| n == name))
            .map(|s| s.reason)
    };
    assert_eq!(reason("empty.txt"), Some(SkipReason::Empty));
    #[cfg(unix)]
    assert_eq!(reason("quote\"d.txt"), Some(SkipReason::NameReserved));
    assert_eq!(
        reason("\u{65e5}\u{672c}.txt"),
        Some(SkipReason::NameNotEncodable)
    );
    // The café file is announced with a single Windows-1252 byte.
    assert!(snap.get(b"Share\\caf\xe9.txt").is_some());
    // Entries carry digest + size and the default media fields for non-MP3 files.
    let e = snap
        .get(b"Share\\music\\live\\a.txt")
        .unwrap()
        .index_entry();
    assert_eq!(e.info.size, 100);
    assert_eq!(e.info.hash.size, 100);
    assert_eq!(e.info.media, MediaInfo::NONE);
}

#[tokio::test]
async fn rescan_reports_added_changed_removed_and_reuses_hashes() {
    let d = TempDir::new("rescan");
    let cache_dir = TempDir::new("cache");
    std::fs::write(d.join("a.bin"), pattern(1000, 1)).unwrap();
    std::fs::write(d.join("b.bin"), pattern(2000, 2)).unwrap();
    let cache = cache_dir.join("hash.cache");
    let idx = ShareIndex::new(config(&d, Some(cache.clone()))).unwrap();
    let first = idx.rescan().await.unwrap();
    assert_eq!((first.added.len(), first.cache_hits), (2, 0));
    assert!(cache.exists());

    let again = idx.rescan().await.unwrap();
    assert!(again.is_empty());
    assert_eq!(again.cache_hits, 2);

    std::fs::write(d.join("a.bin"), pattern(1500, 9)).unwrap();
    std::fs::remove_file(d.join("b.bin")).unwrap();
    std::fs::write(d.join("c.bin"), pattern(300, 3)).unwrap();
    let diff = idx.rescan().await.unwrap();
    assert_eq!(diff.changed.len(), 1);
    assert_eq!(diff.changed[0].path.as_bytes(), b"Share\\a.bin");
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.removed, [raw("Share\\b.bin")]);

    // A fresh index (new process) starts from the cache file.
    let idx2 = ShareIndex::new(config(&d, Some(cache))).unwrap();
    let diff = idx2.rescan().await.unwrap();
    assert_eq!(diff.cache_hits, 2);
    assert_eq!(diff.added.len(), 2);
}

#[tokio::test]
async fn corrupt_cache_file_is_ignored() {
    let d = TempDir::new("badcache");
    let c = TempDir::new("badcache-file");
    std::fs::write(d.join("a.bin"), pattern(1000, 1)).unwrap();
    std::fs::write(c.join("cache"), b"WPNPIDX1\xff\xff\xff\xffgarbage").unwrap();
    let idx = ShareIndex::new(config(&d, Some(c.join("cache")))).unwrap();
    let diff = idx.rescan().await.unwrap();
    assert_eq!((diff.added.len(), diff.cache_hits), (1, 0));
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_leading_outside_the_share_are_not_shared() {
    let outside = TempDir::new("outside");
    std::fs::write(outside.join("secret.txt"), pattern(100, 1)).unwrap();
    std::fs::create_dir_all(outside.join("dir")).unwrap();
    std::fs::write(outside.join("dir/inner.txt"), pattern(100, 2)).unwrap();
    let d = TempDir::new("links");
    std::fs::write(d.join("real.txt"), pattern(100, 3)).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), d.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(outside.join("dir"), d.join("linkdir")).unwrap();
    std::os::unix::fs::symlink(d.join("real.txt"), d.join("inside.txt")).unwrap();

    let idx = ShareIndex::new(config(&d, None)).unwrap();
    idx.rescan().await.unwrap();
    assert_eq!(
        paths(&idx.snapshot()),
        ["Share\\inside.txt", "Share\\real.txt"]
    );
}

#[test]
fn eligibility_rules() {
    let h = [1u8; 16];
    assert!(eligible(1000, 1000, &h));
    assert!(!eligible(0, 0, &h));
    assert!(!eligible(1000, 0, &h));
    assert!(!eligible(1 << 31, 1 << 31, &h));
    assert!(eligible((1 << 31) - 1, (1 << 31) - 1, &h));
    assert!(!eligible(1000, 1000, &[0; 16]));
    // Partial files: only from 256 KiB on.
    assert!(!eligible(1_000_000, 262_143, &h));
    assert!(eligible(1_000_000, 262_144, &h));
}

fn file(path: &str, bitrate: u16) -> ShareFile {
    ShareFile::new(
        raw(path),
        PathBuf::from("/nonexistent"),
        PathBuf::from("/nonexistent"),
        1000,
        FileHash {
            digest: [7; 16],
            size: 1000,
        },
        MediaInfo {
            bitrate,
            frequency: 44_100,
            duration: 200,
        },
    )
}

fn hits(files: &[ShareFile], q: &str, media: MediaCode) -> Vec<String> {
    let snap = Snapshot::from_files(files.iter().cloned());
    match ShareQuery::new(q.as_bytes(), media) {
        None => vec!["<not run>".into()],
        Some(q) => snap
            .search(&q, 40)
            .iter()
            .map(|f| String::from_utf8_lossy(f.path.as_bytes()).into_owned())
            .collect(),
    }
}

#[test]
fn keyword_matching() {
    let files = [
        file("Share\\Pink Floyd - Wish You Were Here.mp3", 192),
        file("Share\\Pink Floyd - Animals.mp3", 128),
        file("Share\\floyd networks.txt", 24),
        file("Share\\floydian slip.txt", 24),
    ];
    let any = MediaCode::Any;
    // Any order, case-insensitive.
    assert_eq!(
        hits(&files, "WISH floyd", any),
        ["Share\\Pink Floyd - Wish You Were Here.mp3"]
    );
    // Word start is required; one trailing letter is tolerated, more are not.
    assert_eq!(hits(&files, "network", any), ["Share\\floyd networks.txt"]);
    assert_eq!(hits(&files, "net", any), Vec::<String>::new());
    assert_eq!(hits(&files, "ilo", any), Vec::<String>::new());
    // Exclusion and phrase.
    assert_eq!(
        hits(&files, "floyd -wish -networks -floydian", any),
        ["Share\\Pink Floyd - Animals.mp3"]
    );
    assert_eq!(
        hits(&files, "\"pink floyd\" animals", any),
        ["Share\\Pink Floyd - Animals.mp3"]
    );
    assert_eq!(hits(&files, "\"floyd pink\"", any), Vec::<String>::new());
    // `~` is a plain substring.
    assert_eq!(hits(&files, "~loyd", any).len(), 4);
    // Media code: mp3 only, and a bitrate comparison through the media code of the primary.
    assert_eq!(hits(&files, "floyd", MediaCode::Mp3).len(), 2);
    assert_eq!(hits(&files, "floyd", MediaCode::NotMp3).len(), 1);
}

#[test]
fn queries_made_only_of_stop_words_do_not_run() {
    let files = [file("Share\\the beatles.mp3", 128)];
    assert_eq!(hits(&files, "the mp3 music", MediaCode::Any), ["<not run>"]);
    assert_eq!(hits(&files, "-beatles", MediaCode::Any), ["<not run>"]);
    assert_eq!(hits(&files, "a", MediaCode::Any), ["<not run>"]);
    // A stop word next to a real term still has to match.
    assert_eq!(
        hits(&files, "the beatles", MediaCode::Any),
        ["Share\\the beatles.mp3"]
    );
    assert_eq!(
        hits(&files, "of beatles", MediaCode::Any),
        Vec::<String>::new()
    );
}

#[test]
fn request_paths_match_by_exact_bytes_only() {
    let snap = Snapshot::from_files([file("share\\Song.mp3", 128), file("share\\a.txt", 24)]);
    assert!(snap.get(b"share\\Song.mp3").is_some());
    assert!(snap.get(b"share\\song.mp3").is_none(), "no case folding");
    assert!(
        snap.get(b"C:\\share\\Song.mp3").is_none(),
        "no drive prefix rule"
    );
    assert!(snap.get(b"Library\\Song.mp3").is_none());
    assert!(snap.get(b"share\\..\\share\\a.txt").is_none());
    assert!(snap.get(b"share/a.txt").is_none());
    assert!(snap.get(b"\\share\\a.txt").is_none());
    assert!(snap.get(b"/etc/passwd").is_none());
}

#[test]
fn local_search_lower_cases_query_and_path_alike() {
    // A letter right after a byte >= 0x80 keeps its case on both sides, so a query typed exactly
    // like the name matches.
    let files = [file("Share\\\u{c9}AB.txt", 24)];
    assert_eq!(hits(&files, "~\u{c9}AB", MediaCode::Any).len(), 1);
    assert_eq!(hits(&files, "~\u{c9}ab", MediaCode::Any).len(), 0);
}

#[tokio::test]
async fn unreadable_root_keeps_its_previous_entries() {
    let keep = TempDir::new("keep");
    let gone = TempDir::new("gone");
    std::fs::write(keep.join("a.txt"), pattern(100, 1)).unwrap();
    std::fs::create_dir_all(gone.join("sub")).unwrap();
    std::fs::write(gone.join("sub/b.txt"), pattern(100, 2)).unwrap();
    let cache = TempDir::new("keepcache");
    let mut cfg = ShareConfig::new(vec![
        ShareRoot::new("Keep", keep.path()),
        ShareRoot::new("Gone", gone.path()),
    ]);
    cfg.cache_file = Some(cache.join("hashes"));
    let idx = ShareIndex::new(cfg).unwrap();
    assert_eq!(idx.rescan().await.unwrap().added.len(), 2);

    // The drive of one folder goes away.
    let parked = std::path::PathBuf::from(format!("{}.parked", gone.path().display()));
    std::fs::rename(gone.path(), &parked).unwrap();
    let diff = idx.rescan().await.unwrap();
    assert!(diff.is_empty(), "nothing is un-shared: {:?}", diff.removed);
    assert_eq!(diff.failed_dirs.len(), 1);
    assert_eq!(diff.failed_dirs[0].dir, gone.path());
    assert_eq!(diff.failed_dirs[0].kind, std::io::ErrorKind::NotFound);
    assert_eq!(paths(&idx.snapshot()), ["Gone\\sub\\b.txt", "Keep\\a.txt"]);

    // It comes back: still no change, and the hash came from the cache that was carried over.
    std::fs::rename(&parked, gone.path()).unwrap();
    let diff = idx.rescan().await.unwrap();
    assert!(diff.is_empty() && diff.failed_dirs.is_empty());
    assert_eq!(diff.cache_hits, 2);

    // A folder that really lost its files is not "unreadable".
    std::fs::remove_file(gone.join("sub/b.txt")).unwrap();
    let diff = idx.rescan().await.unwrap();
    assert_eq!(diff.removed, [raw("Gone\\sub\\b.txt")]);
}

#[tokio::test]
async fn the_hash_cache_file_is_never_shared() {
    let d = TempDir::new("cachein");
    std::fs::write(d.join("a.txt"), pattern(100, 1)).unwrap();
    let mut cfg = config(&d, Some(d.join("hashes.idx")));
    cfg.include_hidden = true;
    let idx = ShareIndex::new(cfg).unwrap();
    idx.rescan().await.unwrap();
    assert!(d.join("hashes.idx").exists());
    // The second scan sees the cache file on disk next to the shared files.
    let diff = idx.rescan().await.unwrap();
    assert_eq!(paths(&idx.snapshot()), ["Share\\a.txt"]);
    assert!(diff.is_empty());
    assert_eq!(diff.skipped_count(), 0);
}

#[tokio::test]
async fn a_dropped_rescan_stops_and_the_next_one_runs_alone() {
    let d = TempDir::new("dropped");
    for i in 0..300 {
        std::fs::write(d.join(&format!("f{i:03}.bin")), pattern(2000, i)).unwrap();
    }
    let idx = ShareIndex::new(config(&d, Some(d.join("../hashes-dropped.idx")))).unwrap();
    let task = tokio::spawn({
        let idx = idx.clone();
        async move { idx.rescan().await }
    });
    tokio::task::yield_now().await;
    task.abort();
    let _ = task.await;
    // Whatever the aborted scan had done, it published nothing.
    assert!(idx.snapshot().is_empty());
    let diff = idx.rescan().await.unwrap();
    assert_eq!(diff.added.len(), 300);
    assert_eq!(idx.snapshot().len(), 300);
    let _ = std::fs::remove_file(d.join("../hashes-dropped.idx"));
}

#[tokio::test]
async fn cancel_scan_without_a_scan_does_nothing() {
    let d = TempDir::new("nocancel");
    std::fs::write(d.join("a.txt"), pattern(100, 1)).unwrap();
    let idx = ShareIndex::new(config(&d, None)).unwrap();
    idx.cancel_scan();
    assert_eq!(idx.rescan().await.unwrap().added.len(), 1);
}

fn huge(size: u64) -> (RawString, PathBuf, PathBuf, u64, FileHash, MediaInfo) {
    (
        raw("Share\\huge.bin"),
        PathBuf::from("/nonexistent"),
        PathBuf::from("/nonexistent"),
        size,
        FileHash {
            digest: [7; 16],
            size: 5,
        },
        MediaInfo::NONE,
    )
}

fn try_new(size: u64) -> Result<ShareFile, SkipReason> {
    let (path, real, root, size, hash, media) = huge(size);
    ShareFile::try_new(path, real, root, size, hash, media)
}

#[test]
fn a_file_that_does_not_fit_the_wire_size_is_refused_not_wrapped() {
    // 4 GiB + 5 would wrap to 5 bytes in a 32-bit size field.
    assert!(matches!(try_new((1 << 32) + 5), Err(SkipReason::TooLarge)));
    assert!(try_new(1 << 31).is_err());
    let ok = try_new((1 << 31) - 1).unwrap();
    assert_eq!(ok.index_entry().info.size, (1 << 31) - 1);

    // `new` takes anything; the snapshot leaves out what cannot be listed, and a file that got
    // past it is never listed with a wrapped size.
    let (path, real, root, size, hash, media) = huge((1 << 32) + 5);
    let big = ShareFile::new(path, real, root, size, hash, media);
    assert_eq!(big.index_entry().info.size, u32::MAX);
    assert_eq!(big.shared_file().size, u32::MAX);
    let snap = Snapshot::from_files([big, file("Share\\small.bin", 0)]);
    assert_eq!(snap.len(), 1);
    assert_eq!(snap.index_entries().len(), 1);
}
