//! User-name rules of a chat host (06-chat §3.4).

/// The three independent name settings of the original host (06-chat §3.4). The defaults are
/// shape 0, uniqueness 1 and display 1.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub struct NameRules {
    /// 0: strict shape (`DDD_DDDDD` at the end); non-zero: relaxed shape (`_DDDDD`). The
    /// effective value is the minimum of the three settings.
    pub shape: u8,
    /// Trailing bytes ignored when comparing names: 0 → 9, 1 → 6, ≥ 2 → 0. Values ≥ 3
    /// additionally restrict the comparison to users with the same peer IP
    /// ([`requires_same_ip`](Self::requires_same_ip)).
    pub uniqueness: u8,
    /// Trailing bytes the display name drops: 0 → 9, 1 → 6, ≥ 2 → 0.
    pub display: u8,
}

impl Default for NameRules {
    fn default() -> Self {
        Self {
            shape: 0,
            uniqueness: 1,
            display: 1,
        }
    }
}

impl NameRules {
    /// Rules with the three settings given explicitly.
    #[must_use]
    pub const fn new(shape: u8, uniqueness: u8, display: u8) -> Self {
        Self {
            shape,
            uniqueness,
            display,
        }
    }
}

/// Bytes a mode number stands for: 0 → 9, 1 → 6, otherwise 0.
const fn bytes_of(mode: u8) -> usize {
    match mode {
        0 => 9,
        1 => 6,
        _ => 0,
    }
}

impl NameRules {
    /// Trailing bytes ignored by the uniqueness check.
    #[must_use]
    pub const fn ignored(self) -> usize {
        bytes_of(self.uniqueness)
    }

    /// Whether only users with the same peer IP count in the uniqueness check.
    #[must_use]
    pub const fn requires_same_ip(self) -> bool {
        self.uniqueness >= 3
    }

    /// The effective shape mode: the minimum of the three settings.
    #[must_use]
    pub fn effective_shape(self) -> u8 {
        self.shape.min(self.uniqueness).min(self.display)
    }

    /// Rule 1 / 1′: strict shape needs length ≥ 10 and `DDD_DDDDD` at the end; relaxed shape
    /// length ≥ 7 and `_DDDDD`. At most 61 bytes either way.
    #[must_use]
    pub fn valid_shape(self, name: &[u8]) -> bool {
        let (min, digits) = if self.effective_shape() == 0 {
            (10, 3)
        } else {
            (7, 0)
        };
        if name.len() < min || name.len() > super::entry::MAX_NAME_LEN {
            return false;
        }
        let (head, ids) = name.split_at(name.len() - 5);
        let Some((&sep, head)) = head.split_last() else {
            return false;
        };
        sep == b'_'
            && ids.iter().all(u8::is_ascii_digit)
            && head[head.len() - digits..].iter().all(u8::is_ascii_digit)
    }

    /// Rule 2: two names of the same total length whose bytes before the ignored tail are equal
    /// ignoring ASCII case collide. Names of different lengths never do. (The same-IP
    /// restriction of high uniqueness modes is the caller's: it knows the peers.)
    #[must_use]
    pub fn collides(self, a: &[u8], b: &[u8]) -> bool {
        let keep = a.len().saturating_sub(self.ignored());
        a.len() == b.len() && a[..keep].eq_ignore_ascii_case(&b[..keep])
    }

    /// The display name chat lines show for `name` among the other users' names: `L` is the
    /// longest common prefix (ignoring ASCII case) with a same-length other name, but at least
    /// `len - drop`; with `d = len - L`, `d ≥ 9` drops 9 bytes, `d ≥ 6` drops 6, else the full
    /// name stays.
    #[must_use]
    pub fn display_name<I>(self, name: &[u8], others: I) -> &[u8]
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let common = others
            .into_iter()
            .filter(|o| o.as_ref().len() == name.len())
            .map(|o| {
                name.iter()
                    .zip(o.as_ref())
                    .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
                    .count()
            })
            .max()
            .unwrap_or(0);
        let l = common.max(name.len().saturating_sub(bytes_of(self.display)));
        let d = name.len() - l;
        if d >= 9 {
            &name[..name.len() - 9]
        } else if d >= 6 {
            &name[..name.len() - 6]
        } else {
            name
        }
    }
}
