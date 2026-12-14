//! Per-secondary file index and the keyword matcher (03-secondary §8.3, §8.4, §12).

use std::collections::HashMap;

use bytes::Bytes;
use wpnp_proto::search::{Keywords, MediaCode};
use wpnp_proto::types::{FileInfo, RawString, SharedFile};

/// Bytes counted per indexed file besides its path (the map slot, the hash and the media data).
const ENTRY_OVERHEAD: usize = 96;

/// Memory counted for one indexed file.
fn cost(path_len: usize) -> usize {
    path_len + ENTRY_OVERHEAD
}

/// Most results one query produces (04-primary §10.2).
pub(crate) const MAX_RESULTS: usize = 40;

/// Parse a keyword string; `None` when the stop-list gate says the query returns nothing.
pub(crate) fn parse_keywords(keywords: &[u8]) -> Option<Keywords> {
    let k = Keywords::parse(keywords);
    k.is_searchable().then_some(k)
}

/// What a query looks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// Keyword terms.
    Keywords(Keywords),
    /// A 16-byte digest.
    Digest([u8; 16]),
}

/// A complete query with its filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    pub(crate) target: Target,
    pub(crate) min_line_type: u8,
    pub(crate) media: MediaCode,
}

/// One indexed file.
#[derive(Debug, Clone)]
pub(crate) struct IndexedFile {
    pub(crate) path: Bytes,
    pub(crate) info: FileInfo,
}

impl IndexedFile {
    /// The wire form of the entry; `None` if the path cannot be a protocol string.
    pub(crate) fn to_shared(&self) -> Option<SharedFile> {
        Some(SharedFile {
            path: RawString::new(&self.path).ok()?,
            hash: self.info.hash,
            size: self.info.size,
            media: Some(self.info.media),
        })
    }
}

/// The files one secondary shares.
#[derive(Debug, Default)]
pub(crate) struct FileIndex {
    files: HashMap<Bytes, IndexedFile>,
    bytes: usize,
}

impl FileIndex {
    pub(crate) fn len(&self) -> usize {
        self.files.len()
    }

    /// Memory counted for the entries (path bytes plus a fixed overhead per file).
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Add or replace a file; refused (`false`) when the index is full and the path is new, or
    /// when the entry would grow the index by more than `room` bytes.
    pub(crate) fn add(
        &mut self,
        path: Bytes,
        info: FileInfo,
        max_files: usize,
        room: usize,
    ) -> bool {
        let old = self.files.get(&path).map(|f| cost(f.path.len()));
        if old.is_none() && self.files.len() >= max_files {
            return false;
        }
        let new = cost(path.len());
        if new > old.unwrap_or(0).saturating_add(room) {
            return false;
        }
        self.bytes = self.bytes + new - old.unwrap_or(0);
        self.files.insert(path.clone(), IndexedFile { path, info });
        true
    }

    pub(crate) fn remove(&mut self, path: &[u8]) {
        if let Some(f) = self.files.remove(path) {
            self.bytes -= cost(f.path.len());
        }
    }

    /// Remove every entry stored under `folder` (`folder\…`).
    pub(crate) fn remove_folder(&mut self, folder: &[u8]) {
        let mut prefix = folder.to_vec();
        if prefix.last() != Some(&b'\\') {
            prefix.push(b'\\');
        }
        let mut freed = 0;
        self.files.retain(|p, _| {
            let keep = !p.starts_with(&prefix);
            if !keep {
                freed += cost(p.len());
            }
            keep
        });
        self.bytes -= freed;
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &IndexedFile> {
        self.files.values()
    }

    /// Append matches of `query` to `out` until it holds `limit` entries or `scan_limit` entries
    /// were examined; returns the number of entries examined.
    pub(crate) fn search<'a>(
        &'a self,
        query: &Query,
        owner_line_type: u8,
        out: &mut Vec<&'a IndexedFile>,
        limit: usize,
        scan_limit: usize,
    ) -> usize {
        if owner_line_type < query.min_line_type {
            return 0;
        }
        let mut scanned = 0;
        for f in self.files.values() {
            if out.len() >= limit || scanned >= scan_limit {
                break;
            }
            scanned += 1;
            let ok = match &query.target {
                Target::Digest(d) => f.info.hash.digest == *d,
                Target::Keywords(k) => {
                    k.matches(&f.path) && query.media.matches(&f.path, f.info.media.bitrate)
                }
            };
            if ok {
                out.push(f);
            }
        }
        scanned
    }
}

#[cfg(test)]
#[allow(clippy::assert_is_empty)]
mod tests {
    use super::*;
    use wpnp_proto::types::{FileHash, MediaInfo};

    fn info(digest: u8, bitrate: u16) -> FileInfo {
        FileInfo {
            hash: FileHash {
                digest: [digest; 16],
                size: 5,
            },
            size: 5,
            media: MediaInfo {
                bitrate,
                frequency: 44100,
                duration: 10,
            },
        }
    }

    fn kw(s: &str, media: MediaCode) -> Query {
        Query {
            target: Target::Keywords(parse_keywords(s.as_bytes()).expect("gate")),
            min_line_type: 0,
            media,
        }
    }

    fn run(ix: &FileIndex, q: &Query) -> Vec<String> {
        let mut out = Vec::new();
        ix.search(q, 7, &mut out, MAX_RESULTS, usize::MAX);
        let mut names: Vec<String> = out
            .iter()
            .map(|f| String::from_utf8_lossy(&f.path).into_owned())
            .collect();
        names.sort();
        names
    }

    fn sample() -> FileIndex {
        let mut ix = FileIndex::default();
        for (p, d) in [
            (
                "Books\\Networks & computers\\Advanced Linux Networking.pdf",
                1,
            ),
            ("Music\\Metallica - One.mp3", 2),
            ("Music\\Metallica Live.avi", 3),
            ("Docs\\netcat.txt", 4),
        ] {
            assert!(ix.add(
                Bytes::copy_from_slice(p.as_bytes()),
                info(d, 128),
                100,
                usize::MAX
            ));
        }
        ix
    }

    #[test]
    fn words_match_by_word_rule() {
        let ix = sample();
        assert_eq!(run(&ix, &kw("linux", MediaCode::Any)).len(), 1);
        assert_eq!(
            run(&ix, &kw("network", MediaCode::Any)).len(),
            1,
            "network finds Networks"
        );
        assert!(
            run(&ix, &kw("net", MediaCode::Any))
                .iter()
                .all(|p| p.contains("netcat"))
        );
        assert!(run(&ix, &kw("etallica", MediaCode::Any)).is_empty());
        assert_eq!(run(&ix, &kw("~etallica", MediaCode::Any)).len(), 2);
    }

    #[test]
    fn negation_phrases_and_order() {
        let ix = sample();
        assert_eq!(run(&ix, &kw("metallica -live", MediaCode::Any)).len(), 1);
        assert_eq!(run(&ix, &kw("\"advanced linux\"", MediaCode::Any)).len(), 1);
        assert_eq!(run(&ix, &kw("linux advanced", MediaCode::Any)).len(), 1);
        assert_eq!(run(&ix, &kw("METALLICA", MediaCode::Any)).len(), 2);
    }

    #[test]
    fn stop_list_gates_the_query() {
        assert!(parse_keywords(b"mp3 the").is_none());
        assert!(parse_keywords(b"a").is_none());
        assert!(parse_keywords(b"the linux").is_some());
        assert!(parse_keywords(b"-linux the").is_none());
    }

    #[test]
    fn media_and_line_type_filters() {
        let ix = sample();
        assert_eq!(run(&ix, &kw("metallica", MediaCode::Mp3)).len(), 1);
        assert_eq!(run(&ix, &kw("metallica", MediaCode::Video)).len(), 1);
        let mut out = Vec::new();
        let q = Query {
            min_line_type: 8,
            ..kw("metallica", MediaCode::Any)
        };
        ix.search(&q, 7, &mut out, MAX_RESULTS, usize::MAX);
        assert!(out.is_empty());
    }

    #[test]
    fn hash_search_and_limits() {
        let mut ix = sample();
        let q = Query {
            target: Target::Digest([2; 16]),
            min_line_type: 0,
            media: MediaCode::Any,
        };
        assert_eq!(run(&ix, &q).len(), 1);
        ix.remove(b"Music\\Metallica - One.mp3");
        assert!(run(&ix, &q).is_empty());
        ix.remove_folder(b"Music");
        assert_eq!(ix.len(), 2);
        assert!(!ix.add(Bytes::from_static(b"new"), info(9, 0), 2, usize::MAX));
        assert!(
            ix.add(
                Bytes::from_static(b"Docs\\netcat.txt"),
                info(9, 0),
                2,
                usize::MAX
            ),
            "replace is allowed"
        );
    }

    #[test]
    fn byte_budget_limits_growth_not_replacement() {
        let mut ix = FileIndex::default();
        let room = 2 * cost(4);
        assert!(ix.add(Bytes::from_static(b"aaaa"), info(1, 0), 100, room));
        assert!(ix.add(Bytes::from_static(b"bbbb"), info(2, 0), 100, room - cost(4)));
        assert_eq!(ix.bytes(), 2 * cost(4));
        assert!(
            !ix.add(Bytes::from_static(b"cccc"), info(3, 0), 100, 0),
            "no room for a new file"
        );
        assert!(
            ix.add(Bytes::from_static(b"aaaa"), info(9, 0), 100, 0),
            "replacing needs no room"
        );
        assert!(
            !ix.add(Bytes::from_static(b"aaaa-longer"), info(9, 0), 100, 0),
            "a longer path is new"
        );
        ix.remove(b"aaaa");
        assert_eq!(ix.bytes(), cost(4));
        ix.remove_folder(b"bbbb");
        assert_eq!(ix.bytes(), cost(4), "not a folder prefix");
        assert!(ix.add(Bytes::from_static(b"d\\x"), info(4, 0), 100, usize::MAX));
        ix.remove_folder(b"d");
        assert_eq!(ix.bytes(), cost(4));
    }

    #[test]
    fn result_cap() {
        let mut ix = FileIndex::default();
        for i in 0..100 {
            ix.add(
                Bytes::from(format!("song{i} linux")),
                info(1, 0),
                1000,
                usize::MAX,
            );
        }
        let mut out = Vec::new();
        let scanned = ix.search(
            &kw("linux", MediaCode::Any),
            7,
            &mut out,
            MAX_RESULTS,
            usize::MAX,
        );
        assert_eq!(out.len(), MAX_RESULTS);
        assert_eq!(scanned, MAX_RESULTS, "the scan stops at the cap");
        out.clear();
        let scanned = ix.search(&kw("linux", MediaCode::Any), 7, &mut out, MAX_RESULTS, 10);
        assert_eq!(
            (scanned, out.len()),
            (10, 10),
            "the scan stops at its budget"
        );
    }
}
