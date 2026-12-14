//! Per-user file tables and the global word index (07 §3, §4, §11.4).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::UserId;
use crate::proto::{MediaType, NapText, SearchRequest, index_words};

/// Longest path a server accepts (07 §3.1).
pub const MAX_PATH: usize = 255;
/// Longest stored hash string (07 §3.3).
pub const MAX_HASH: usize = 64;
/// Words kept per file (07 §3.1, §11.4).
const MAX_WORDS: usize = 31;
/// Bookkeeping bytes charged per file (records, the path map, the second path copy).
const FILE_OVERHEAD: usize = 192;
/// Bytes charged per word posting (map key, set node, per-file entry).
const WORD_OVERHEAD: usize = 96;
/// Most learned stop words kept.
const MAX_STOP_WORDS: usize = 65_536;
/// Most include terms and most exclude terms a search may use.
const MAX_TERMS: usize = 16;
/// Most posting entries a single search may visit.
const MAX_EXAMINED: usize = 100_000;

/// Which of the three share commands a file came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind {
    /// `100` / `870`: always type mp3.
    Mp3,
    /// `10300` with the given media type (never `Mp3`/`Any`).
    Typed(MediaType),
}

impl ShareKind {
    fn media(self) -> MediaType {
        match self {
            Self::Mp3 => MediaType::Mp3,
            Self::Typed(m) => m,
        }
    }
}

/// One shared file.
#[derive(Clone, Debug)]
pub struct FileRec {
    /// Path exactly as shared.
    pub path: NapText,
    /// Hash field, lower-cased and cut to [`MAX_HASH`].
    pub md5: NapText,
    /// Bytes.
    pub size: u64,
    /// Table bitrate (0 for typed shares).
    pub bitrate: u32,
    /// Table frequency (0 for typed shares).
    pub freq: u32,
    /// Seconds.
    pub duration: u32,
    /// Share kind.
    pub kind: ShareKind,
}

/// A file's address in the global index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileKey {
    /// Owner.
    pub user: UserId,
    /// Per-owner number.
    pub id: u32,
}

/// Why a share was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    /// Same path already shared.
    Duplicate,
    /// Per-user file count reached.
    TooManyFiles,
    /// A byte budget (per user or global) is exhausted.
    IndexFull,
    /// The path exceeds [`MAX_PATH`].
    PathTooLong,
    /// The path has no usable file name.
    Unparsable,
    /// The file is below the minimum size.
    TooSmall,
    /// The name is on the server's block list (dropped silently).
    Blocked,
}

/// The files one user shares.
#[derive(Debug, Default)]
pub struct UserFiles {
    next: u32,
    files: BTreeMap<u32, FileRec>,
    by_path: HashMap<Vec<u8>, u32>,
    bytes: usize,
    total_size: u64,
    /// What each file was charged.
    costs: HashMap<u32, usize>,
}

impl UserFiles {
    /// Number of files.
    #[must_use]
    pub fn count(&self) -> usize {
        self.files.len()
    }

    /// Sum of file sizes.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.bytes
    }

    /// Iterate in share order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &FileRec)> {
        self.files.iter().map(|(k, v)| (*k, v))
    }

    /// A file by number.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&FileRec> {
        self.files.get(&id)
    }

    /// A file by exact path.
    #[must_use]
    pub fn find(&self, path: &[u8]) -> Option<&FileRec> {
        self.files.get(self.by_path.get(path)?)
    }
}

/// Limits applied when adding a share.
#[derive(Clone, Copy, Debug)]
pub struct AddLimits {
    /// Files per user.
    pub max_files: usize,
    /// Budget bytes per user.
    pub max_user_bytes: usize,
    /// Smallest accepted size.
    pub min_size: u64,
}

/// Index settings (from the server configuration).
#[derive(Clone, Debug)]
pub struct IndexConfig {
    /// Last path components that feed the word list.
    pub path_depth: usize,
    /// Strip the file suffix before tokenising.
    pub ignore_suffix: bool,
    /// Words in more files than this become stop words.
    pub stop_threshold: usize,
    /// Initial stop words (lower case).
    pub stop_words: Vec<String>,
    /// Global byte budget for all users' tables.
    pub max_total_bytes: usize,
    /// Lower-case substrings that block a file name.
    pub blocked: Vec<String>,
}

impl Default for IndexConfig {
    fn default() -> Self {
        Self {
            path_depth: 2,
            ignore_suffix: true,
            stop_threshold: 5000,
            stop_words: Vec::new(),
            max_total_bytes: 512 * 1024 * 1024,
            blocked: Vec::new(),
        }
    }
}

/// The global word index plus resume-hash index.
#[derive(Debug, Default)]
pub struct FileIndex {
    pub(crate) cfg: IndexConfig,
    words: HashMap<Vec<u8>, BTreeSet<FileKey>>,
    stop: HashSet<Vec<u8>>,
    hashes: HashMap<(Vec<u8>, u64), BTreeSet<FileKey>>,
    files: usize,
    bytes: usize,
    size: u64,
}

/// The words of a path that go into the index, before stop-word removal.
fn path_words(path: &[u8], depth: usize, ignore_suffix: bool) -> Vec<Vec<u8>> {
    let comps: Vec<&[u8]> = path
        .split(|&b| b == b'\\' || b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    let start = comps.len().saturating_sub(depth.max(1));
    let mut text: Vec<u8> = Vec::new();
    for (i, c) in comps[start..].iter().enumerate() {
        let last = start + i + 1 == comps.len();
        let mut c: &[u8] = c;
        if last
            && ignore_suffix
            && let Some(dot) = c.iter().rposition(|&b| b == b'.')
        {
            let suffix = &c[dot + 1..];
            if dot > 0 && !suffix.is_empty() && suffix.len() <= 5 && !suffix.contains(&b' ') {
                c = &c[..dot];
            }
        }
        text.extend_from_slice(c);
        text.push(b' ');
    }
    let mut seen = HashSet::new();
    index_words(&text)
        .into_iter()
        .filter(|w| seen.insert(w.clone()))
        .collect()
}

/// The last component of a backslash/slash path.
fn base_name(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'\\' || b == b'/')
        .next()
        .unwrap_or(path)
}

impl FileIndex {
    /// A new, empty index.
    #[must_use]
    pub fn new(cfg: IndexConfig) -> Self {
        let stop = cfg
            .stop_words
            .iter()
            .map(|w| w.to_ascii_lowercase().into_bytes())
            .collect();
        Self {
            cfg,
            stop,
            ..Self::default()
        }
    }

    /// Files in the index.
    #[must_use]
    pub fn files(&self) -> usize {
        self.files
    }

    /// Distinct indexed words.
    #[must_use]
    pub fn words(&self) -> usize {
        self.words.len()
    }

    /// Memory charged to the index.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    fn words_of(&self, path: &[u8]) -> Vec<Vec<u8>> {
        let mut w = path_words(path, self.cfg.path_depth, self.cfg.ignore_suffix);
        w.retain(|x| !self.stop.contains(x));
        if w.len() > MAX_WORDS {
            w.drain(..w.len() - MAX_WORDS);
        }
        w
    }

    /// Add a file for `user`.
    pub fn add(
        &mut self,
        user: UserId,
        files: &mut UserFiles,
        mut rec: FileRec,
        lim: AddLimits,
    ) -> Result<(), AddError> {
        // the hash is a bare word: anything that would break a frame is dropped
        if rec.md5.iter().any(|&b| b <= b' ' || b == b'"' || b == 0x7f) {
            rec.md5 = NapText::default();
        }
        if rec.path.len() > MAX_PATH {
            return Err(AddError::PathTooLong);
        }
        let base = base_name(&rec.path);
        if base.is_empty() || rec.path.is_empty() {
            return Err(AddError::Unparsable);
        }
        if rec.size < lim.min_size {
            return Err(AddError::TooSmall);
        }
        if !self.cfg.blocked.is_empty() {
            let lower = rec.path.to_ascii_lowercase();
            if self
                .cfg
                .blocked
                .iter()
                .any(|b| !b.is_empty() && find_sub(&lower, b.as_bytes()))
            {
                return Err(AddError::Blocked);
            }
        }
        if files.by_path.contains_key(rec.path.as_bytes()) {
            return Err(AddError::Duplicate);
        }
        if files.files.len() >= lim.max_files {
            return Err(AddError::TooManyFiles);
        }
        let words = self.words_of(&rec.path);
        if words.is_empty() {
            return Err(AddError::Unparsable);
        }
        let cost = 2 * (rec.path.len() + rec.md5.len())
            + FILE_OVERHEAD
            + words.iter().map(|w| w.len() + WORD_OVERHEAD).sum::<usize>();
        if files.bytes.saturating_add(cost) > lim.max_user_bytes
            || self.bytes.saturating_add(cost) > self.cfg.max_total_bytes
        {
            return Err(AddError::IndexFull);
        }
        let id = files.next;
        files.next = files.next.wrapping_add(1);
        let key = FileKey { user, id };
        for w in words {
            let set = self.words.entry(w.clone()).or_default();
            set.insert(key);
            if set.len() > self.cfg.stop_threshold {
                self.words.remove(&w);
                if self.stop.len() < MAX_STOP_WORDS {
                    self.stop.insert(w);
                }
            }
        }
        if !rec.md5.is_empty() {
            self.hashes
                .entry((rec.md5.to_vec(), rec.size))
                .or_default()
                .insert(key);
        }
        files.by_path.insert(rec.path.to_vec(), id);
        files.bytes += cost;
        files.costs.insert(id, cost);
        files.total_size = files.total_size.saturating_add(rec.size);
        self.bytes += cost;
        self.size = self.size.saturating_add(rec.size);
        self.files += 1;
        files.files.insert(id, rec);
        Ok(())
    }

    fn drop_file(&mut self, user: UserId, id: u32, rec: &FileRec, cost: usize) {
        let key = FileKey { user, id };
        for w in path_words(&rec.path, self.cfg.path_depth, self.cfg.ignore_suffix) {
            if let Some(set) = self.words.get_mut(&w) {
                set.remove(&key);
                if set.is_empty() {
                    self.words.remove(&w);
                }
            }
        }
        if !rec.md5.is_empty() {
            let hk = (rec.md5.to_vec(), rec.size);
            if let Some(set) = self.hashes.get_mut(&hk) {
                set.remove(&key);
                if set.is_empty() {
                    self.hashes.remove(&hk);
                }
            }
        }
        self.bytes = self.bytes.saturating_sub(cost);
        self.size = self.size.saturating_sub(rec.size);
        self.files = self.files.saturating_sub(1);
    }

    /// Remove one file by exact path; `true` when it was shared.
    pub fn remove(&mut self, user: UserId, files: &mut UserFiles, path: &[u8]) -> bool {
        let Some(id) = files.by_path.remove(path) else {
            return false;
        };
        let Some(rec) = files.files.remove(&id) else {
            return false;
        };
        let cost = files.costs.remove(&id).unwrap_or(0);
        files.bytes = files.bytes.saturating_sub(cost);
        files.total_size = files.total_size.saturating_sub(rec.size);
        self.drop_file(user, id, &rec, cost);
        true
    }

    /// Remove everything a user shares; returns how many files went.
    pub fn clear_user(&mut self, user: UserId, files: &mut UserFiles) -> usize {
        let n = files.files.len();
        for (id, rec) in std::mem::take(&mut files.files) {
            let cost = files.costs.get(&id).copied().unwrap_or(0);
            self.drop_file(user, id, &rec, cost);
        }
        files.costs.clear();
        files.by_path.clear();
        files.bytes = 0;
        files.total_size = 0;
        n
    }

    /// Files with this hash string and size (`215`), in a stable order.
    pub fn by_hash(&self, md5: &[u8], size: u64) -> impl Iterator<Item = FileKey> + '_ {
        self.hashes
            .get(&(md5.to_ascii_lowercase(), size))
            .into_iter()
            .flat_map(|s| s.iter().copied())
    }

    /// Compile a search request into word sets; `None` when no usable include word remains.
    #[must_use]
    pub fn compile(&self, req: &SearchRequest) -> Option<NapIndexQuery> {
        let mut include: Vec<Vec<u8>> = Vec::new();
        let mut exclude: Vec<Vec<u8>> = Vec::new();
        for text in &req.contains {
            for tok in text.split(|&b| b.is_ascii_whitespace()) {
                if let Some(rest) = tok.strip_prefix(b"-") {
                    exclude.extend(index_words(rest));
                } else {
                    include.extend(index_words(tok));
                }
            }
        }
        for text in &req.excludes {
            exclude.extend(index_words(text));
        }
        include.retain(|w| !self.stop.contains(w));
        exclude.retain(|w| !self.stop.contains(w));
        include.sort();
        include.dedup();
        exclude.sort();
        exclude.dedup();
        if include.is_empty() {
            return None;
        }
        include.truncate(MAX_TERMS);
        exclude.truncate(MAX_TERMS);
        Some(NapIndexQuery { include, exclude })
    }

    /// Candidate files for a compiled query, in index order (owner, then share order). The
    /// caller applies owner-dependent filters; `accept` returns `false` to skip a candidate and
    /// the walk stops when `accept` has taken `limit` of them or the examination budget is spent.
    pub fn walk(&self, q: &NapIndexQuery, limit: usize, mut accept: impl FnMut(FileKey) -> bool) {
        let mut lists: Vec<&BTreeSet<FileKey>> = Vec::with_capacity(q.include.len());
        for w in &q.include {
            match self.words.get(w) {
                Some(l) => lists.push(l),
                None => return,
            }
        }
        lists.sort_by_key(|l| l.len());
        let mut excl: Vec<&BTreeSet<FileKey>> =
            q.exclude.iter().filter_map(|w| self.words.get(w)).collect();
        excl.sort_by_key(|l| l.len());
        let (first, rest) = lists.split_first().expect("include is non-empty");
        let mut taken = 0usize;
        for (examined, key) in first.iter().enumerate() {
            if examined >= MAX_EXAMINED || taken >= limit {
                break;
            }
            if rest.iter().all(|l| l.contains(key))
                && !excl.iter().any(|l| l.contains(key))
                && accept(*key)
            {
                taken += 1;
            }
        }
    }
}

/// A compiled query: every `include` word must be present, no `exclude` word may be.
#[derive(Clone, Debug)]
pub struct NapIndexQuery {
    include: Vec<Vec<u8>>,
    exclude: Vec<Vec<u8>>,
}

/// Does a file's kind satisfy a search's `TYPE`?
#[must_use]
pub fn media_matches(req: &SearchRequest, kind: ShareKind) -> bool {
    match req.media.unwrap_or(MediaType::Mp3) {
        MediaType::Any => true,
        m => m == kind.media(),
    }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(path: &str, size: u64, kind: ShareKind) -> FileRec {
        FileRec {
            path: NapText::from(path),
            md5: NapText::from("abc"),
            size,
            bitrate: 128,
            freq: 44100,
            duration: 200,
            kind,
        }
    }

    const LIM: AddLimits = AddLimits {
        max_files: 3,
        max_user_bytes: 1 << 20,
        min_size: 0,
    };

    fn run(ix: &FileIndex, req: &SearchRequest) -> Vec<FileKey> {
        let Some(q) = ix.compile(req) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        ix.walk(&q, 100, |k| {
            out.push(k);
            true
        });
        out
    }

    #[test]
    fn words_use_two_components_without_suffix() {
        let w = path_words(b"C:\\share\\deep\\Artist - Title.mp3", 2, true);
        assert_eq!(
            w,
            vec![b"deep".to_vec(), b"artist".to_vec(), b"title".to_vec()]
        );
        let w = path_words(b"C:\\share\\deep\\Artist - Title.mp3", 2, false);
        assert!(w.contains(&b"mp3".to_vec()));
    }

    #[test]
    fn add_search_remove_and_limits() {
        let mut ix = FileIndex::new(IndexConfig::default());
        let mut f = UserFiles::default();
        let u = UserId(1);
        ix.add(
            u,
            &mut f,
            rec("C:\\a\\Foo Bar.mp3", 10, ShareKind::Mp3),
            LIM,
        )
        .unwrap();
        assert_eq!(
            ix.add(
                u,
                &mut f,
                rec("C:\\a\\Foo Bar.mp3", 10, ShareKind::Mp3),
                LIM
            ),
            Err(AddError::Duplicate)
        );
        ix.add(
            u,
            &mut f,
            rec("C:\\a\\Foo Baz.mp3", 10, ShareKind::Mp3),
            LIM,
        )
        .unwrap();
        ix.add(u, &mut f, rec("C:\\a\\Qux.mp3", 10, ShareKind::Mp3), LIM)
            .unwrap();
        assert_eq!(
            ix.add(u, &mut f, rec("C:\\a\\More.mp3", 10, ShareKind::Mp3), LIM),
            Err(AddError::TooManyFiles)
        );
        assert_eq!(run(&ix, &SearchRequest::words("foo")).len(), 2);
        assert_eq!(run(&ix, &SearchRequest::words("foo bar")).len(), 1);
        assert_eq!(
            run(&ix, &SearchRequest::words("fo")).len(),
            0,
            "whole words only"
        );
        let mut ex = SearchRequest::words("foo");
        ex.excludes.push(NapText::from("baz"));
        assert_eq!(run(&ix, &ex).len(), 1);
        let mut dash = SearchRequest::default();
        dash.contains.push(NapText::from("foo -bar"));
        assert_eq!(run(&ix, &dash).len(), 1);
        assert!(ix.remove(u, &mut f, b"C:\\a\\Foo Bar.mp3"));
        assert_eq!(run(&ix, &SearchRequest::words("foo bar")).len(), 0);
        assert_eq!(ix.clear_user(u, &mut f), 2);
        assert_eq!(ix.files(), 0);
        assert_eq!(f.bytes(), 0);
    }

    #[test]
    fn stop_words_and_budgets() {
        let mut ix = FileIndex::new(IndexConfig {
            stop_threshold: 2,
            ..IndexConfig::default()
        });
        let lim = AddLimits {
            max_files: 100,
            max_user_bytes: 1 << 20,
            min_size: 0,
        };
        let mut f = UserFiles::default();
        for n in 0..3 {
            ix.add(
                UserId(1),
                &mut f,
                rec(&format!("C:\\x\\the song{n}.mp3"), 1, ShareKind::Mp3),
                lim,
            )
            .unwrap();
        }
        assert!(ix.compile(&SearchRequest::words("the")).is_none());
        assert_eq!(run(&ix, &SearchRequest::words("the song1")).len(), 1);

        let mut ix = FileIndex::new(IndexConfig {
            max_total_bytes: 500,
            ..IndexConfig::default()
        });
        let mut f = UserFiles::default();
        ix.add(
            UserId(1),
            &mut f,
            rec("C:\\x\\one.mp3", 1, ShareKind::Mp3),
            lim,
        )
        .unwrap();
        assert_eq!(
            ix.add(
                UserId(1),
                &mut f,
                rec("C:\\x\\two.mp3", 1, ShareKind::Mp3),
                lim
            ),
            Err(AddError::IndexFull)
        );
    }

    #[test]
    fn hashes_are_bare_words_and_sizes_saturate() {
        let mut ix = FileIndex::new(IndexConfig::default());
        let lim = AddLimits {
            max_files: 100,
            max_user_bytes: 1 << 20,
            min_size: 0,
        };
        let mut f = UserFiles::default();
        let mut r = rec("C:\\x\\alpha one.mp3", u64::MAX, ShareKind::Mp3);
        r.md5 = NapText::from("h 1 2 3 4 victim 123 8");
        ix.add(UserId(1), &mut f, r, lim).unwrap();
        ix.add(
            UserId(1),
            &mut f,
            rec("C:\\x\\beta two.mp3", u64::MAX, ShareKind::Mp3),
            lim,
        )
        .unwrap();
        assert!(f.find(b"C:\\x\\alpha one.mp3").unwrap().md5.is_empty());
        assert_eq!(f.total_size(), u64::MAX);
    }

    #[test]
    fn every_indexed_word_is_charged_and_refunded() {
        let mut ix = FileIndex::new(IndexConfig::default());
        let lim = AddLimits {
            max_files: 100,
            max_user_bytes: 1 << 20,
            min_size: 0,
        };
        let mut f = UserFiles::default();
        let name = (0..40)
            .map(|i| format!("w{i:02}x "))
            .collect::<Vec<_>>()
            .concat();
        let path = format!("C:\\x\\{name}.mp3");
        ix.add(UserId(1), &mut f, rec(&path, 1, ShareKind::Mp3), lim)
            .unwrap();
        assert!(ix.bytes() >= 31 * WORD_OVERHEAD, "{}", ix.bytes());
        assert!(ix.remove(UserId(1), &mut f, path.as_bytes()));
        assert_eq!(ix.bytes(), 0);
    }

    #[test]
    fn search_terms_are_capped() {
        let ix = FileIndex::new(IndexConfig::default());
        let text: Vec<String> = (0..100).map(|i| format!("word{i}")).collect();
        let mut req = SearchRequest::words("keep");
        req.excludes = vec![NapText::from(text.join(" "))];
        let q = ix.compile(&req).unwrap();
        assert!(q.exclude.len() <= MAX_TERMS);
    }

    #[test]
    fn media_rules() {
        let mut r = SearchRequest::words("x");
        assert!(media_matches(&r, ShareKind::Mp3));
        assert!(!media_matches(&r, ShareKind::Typed(MediaType::Video)));
        r.media = Some(MediaType::Video);
        assert!(media_matches(&r, ShareKind::Typed(MediaType::Video)));
        assert!(!media_matches(&r, ShareKind::Mp3));
        r.media = Some(MediaType::Any);
        assert!(media_matches(&r, ShareKind::Mp3));
    }
}
