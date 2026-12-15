//! Per-secondary file index and the keyword matcher (03-secondary §8.3, §8.4, §12).

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use wpnp_proto::search::{Keywords, MediaCode};
use wpnp_proto::types::{FileInfo, RawString, SharedFile};

/// Bytes counted per indexed file besides its path: two `Bytes` handles (the map key and the
/// entry), the hash and media data, the B-tree node share, the shared-buffer header the two
/// handles force and the allocator headers of both allocations. Measured on the layout (about
/// 190 bytes), rounded up.
const ENTRY_OVERHEAD: usize = 224;

/// Memory counted for one indexed file.
fn cost(path_len: usize) -> usize {
    path_len + ENTRY_OVERHEAD
}

/// Most results one query produces (04-primary §10.2).
pub(crate) const MAX_RESULTS: usize = 40;

/// Parse a keyword string; `None` when the stop-list gate says the query returns nothing, or
/// when it has more than `max_terms` terms (every term costs a scan of each path, so the term
/// count bounds the work one query makes).
pub(crate) fn parse_keywords(keywords: &[u8], max_terms: usize) -> Option<Keywords> {
    let k = Keywords::parse(keywords);
    (k.terms().len() <= max_terms && k.is_searchable()).then_some(k)
}

/// Bytes of a search term that count as one work unit per examined entry.
const TERM_UNIT: usize = 64;

impl Target {
    /// Work units one examined entry costs: one per keyword term of up to [`TERM_UNIT`] bytes
    /// (each scans the path; a longer term takes proportionally longer), one for a digest.
    pub(crate) fn weight(&self) -> u64 {
        match self {
            Self::Keywords(k) => k
                .terms()
                .iter()
                .map(|t| t.text.len().div_ceil(TERM_UNIT).max(1) as u64)
                .sum::<u64>()
                .max(1),
            Self::Digest(_) => 1,
        }
    }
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
    /// Ordered by path: a folder is a key range, and a listing is already sorted.
    files: BTreeMap<Bytes, IndexedFile>,
    bytes: usize,
    /// Where the next search resumes (the first entry it did not examine), so a search that
    /// stops at its scan budget does not always leave the same entries unexamined.
    cursor: Mutex<Option<Bytes>>,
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

    /// Remove every entry stored under `folder` (`folder\…`). Costs `O(k log n)` for `k` removed
    /// entries, whatever the size of the index.
    pub(crate) fn remove_folder(&mut self, folder: &[u8]) {
        let mut prefix = folder.to_vec();
        if prefix.last() != Some(&b'\\') {
            prefix.push(b'\\');
        }
        // Every path under the folder sorts in `[prefix, prefix with its last byte + 1)`; the
        // last byte is a backslash, so the increment cannot overflow.
        let mut end = prefix.clone();
        end.pop();
        end.push(b'\\' + 1);
        let range = (
            Bound::Included(prefix.as_slice()),
            Bound::Excluded(end.as_slice()),
        );
        let doomed: Vec<Bytes> = self
            .files
            .range::<[u8], _>(range)
            .map(|(k, _)| k.clone())
            .collect();
        for key in doomed {
            if let Some(f) = self.files.remove(&key) {
                self.bytes -= cost(f.path.len());
            }
        }
    }

    /// The entries in path order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &IndexedFile> {
        self.files.values()
    }

    /// Append matches of `query` to `out` until it holds `limit` entries or `scan_limit` entries
    /// were examined; returns the number of entries examined. The next call resumes where this
    /// one stopped (wrapping around), so entries past a cut-off are reached by later searches.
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
        let start = self
            .cursor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let (tail, head) = match &start {
            Some(k) => (
                self.files
                    .range::<[u8], _>((Bound::Included(&k[..]), Bound::Unbounded)),
                Some(
                    self.files
                        .range::<[u8], _>((Bound::Unbounded, Bound::Excluded(&k[..]))),
                ),
            ),
            None => (self.files.range::<[u8], _>(..), None),
        };
        let mut scanned = 0;
        for (key, f) in tail.chain(head.into_iter().flatten()) {
            if out.len() >= limit || scanned >= scan_limit {
                *self.cursor.lock().unwrap_or_else(PoisonError::into_inner) = Some(key.clone());
                return scanned;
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
            target: Target::Keywords(parse_keywords(s.as_bytes(), 16).expect("gate")),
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
    fn a_long_term_costs_more_scan_work_than_a_short_one() {
        let short = kw("blue song", MediaCode::Any).target;
        assert_eq!(short.weight(), 2, "one unit per short term");
        let phrase = format!("\"{}\"", "ab ".repeat(60).trim_end());
        let long = kw(&phrase, MediaCode::Any).target;
        let Target::Keywords(k) = &long else {
            unreachable!()
        };
        assert_eq!(k.terms().len(), 1);
        assert_eq!(
            long.weight(),
            k.terms()[0].text.len().div_ceil(TERM_UNIT) as u64
        );
        assert!(long.weight() >= 3, "a 179-byte phrase costs several units");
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
        assert!(parse_keywords(b"mp3 the", 16).is_none());
        assert!(parse_keywords(b"a", 16).is_none());
        assert!(parse_keywords(b"the linux", 16).is_some());
        assert!(parse_keywords(b"-linux the", 16).is_none());
    }

    #[test]
    fn term_count_is_bounded() {
        let many = "-\x01 ".repeat(40) + "linux";
        assert!(parse_keywords(many.as_bytes(), 16).is_none());
        assert!(parse_keywords(many.as_bytes(), 64).is_some());
        let q = Query {
            target: Target::Keywords(parse_keywords(b"linux -live ~net", 16).unwrap()),
            min_line_type: 0,
            media: MediaCode::Any,
        };
        assert_eq!(q.target.weight(), 3, "one unit per term");
        assert_eq!(Target::Digest([0; 16]).weight(), 1);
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
    fn folder_removal_takes_only_the_folder() {
        let mut ix = FileIndex::default();
        for p in ["a\\x", "a\\sub\\y", "a", "a-b\\z", "a]", "b\\w"] {
            assert!(ix.add(
                Bytes::copy_from_slice(p.as_bytes()),
                info(1, 0),
                100,
                usize::MAX
            ));
        }
        ix.remove_folder(b"a");
        let left: Vec<_> = ix.iter().map(|f| f.path.clone()).collect();
        assert_eq!(left, [&b"a"[..], b"a-b\\z", b"a]", b"b\\w"]);
        assert_eq!(
            ix.bytes(),
            left.iter().map(|p| cost(p.len())).sum::<usize>()
        );
    }

    #[test]
    fn a_cut_off_search_resumes_where_it_stopped() {
        let mut ix = FileIndex::default();
        for i in 0..30 {
            ix.add(
                Bytes::from(format!("song{i:02} linux")),
                info(1, 0),
                1000,
                usize::MAX,
            );
        }
        let q = kw("linux", MediaCode::Any);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let mut out = Vec::new();
            assert_eq!(ix.search(&q, 7, &mut out, MAX_RESULTS, 10), 10);
            seen.extend(out.iter().map(|f| f.path.clone()));
        }
        assert_eq!(seen.len(), 30, "three budgeted scans cover the whole index");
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
