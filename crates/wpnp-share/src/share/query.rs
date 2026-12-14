//! Keyword matching against shared files, as a primary does it for its index (03-secondary §8.4,
//! §8.3). The keyword grammar and the stop-word gate live in [`wpnp_proto::search::Keywords`];
//! this adds the media selection and the shared-file view.

use wpnp_proto::search::{Keywords, MediaCode};
use wpnp_proto::secondary::KeywordSearch;

use super::ShareFile;

/// A parsed search: keywords and media selection.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ShareQuery {
    keywords: Keywords,
    media: MediaCode,
}

impl ShareQuery {
    /// Parse `keywords` (the first string of `0x1771`). `None` when the query would not run: no
    /// positive term of two or more bytes outside the stop list.
    #[must_use]
    pub fn new(keywords: &[u8], media: MediaCode) -> Option<Self> {
        let keywords = Keywords::parse(keywords);
        keywords.is_searchable().then_some(Self { keywords, media })
    }

    /// The query a primary would run for a `0x1771`.
    #[must_use]
    pub fn from_search(s: &KeywordSearch) -> Option<Self> {
        Self::new(s.keywords.as_bytes(), s.filter.media)
    }

    /// Whether the file's path and bitrate satisfy the terms and the media selection.
    #[must_use]
    pub fn matches(&self, file: &ShareFile) -> bool {
        let path = file.path.as_bytes();
        self.media.matches(path, file.media.bitrate) && self.keywords.matches(path)
    }
}
