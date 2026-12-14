//! The constant tables of `docs/spec/01-crypto.md`, parsed at compile time from the hex files in
//! `data/` (one source of truth with the spec's `docs/spec/data/`).
//!
//! A table that has the wrong size, a bad hex digit or that is not a permutation where the spec
//! requires one fails the build.

/// Value of one hex digit.
const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

/// The `N` bytes written as hex digits in `text`, white space ignored.
const fn parse_hex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.as_bytes();
    let mut out = [0u8; N];
    let mut digits = 0;
    let mut i = 0;
    while i < text.len() {
        let c = text[i];
        i += 1;
        if c.is_ascii_whitespace() {
            continue;
        }
        assert!(digits < 2 * N, "table has too many hex digits");
        let v = nibble(c);
        if digits % 2 == 0 {
            out[digits / 2] = v << 4;
        } else {
            out[digits / 2] |= v;
        }
        digits += 1;
    }
    assert!(digits == 2 * N, "table has too few hex digits");
    out
}

/// The `index`-th run of 256 bytes of `all`.
const fn table(all: &[u8], index: usize) -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = all[256 * index + i];
        i += 1;
    }
    t
}

/// Whether the 256 values of `t` are all different.
const fn is_permutation(t: &[u8; 256]) -> bool {
    let mut seen = [false; 256];
    let mut i = 0;
    while i < 256 {
        if seen[t[i] as usize] {
            return false;
        }
        seen[t[i] as usize] = true;
        i += 1;
    }
    true
}

/// `table(all, index)`, which must be a permutation.
const fn permutation(all: &[u8], index: usize) -> [u8; 256] {
    let t = table(all, index);
    assert!(is_permutation(&t), "table is not a permutation");
    t
}

/// The inverse permutation of `t`.
const fn invert(t: &[u8; 256]) -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut v = 0;
    while v < 256 {
        inv[t[v] as usize] = v as u8;
        v += 1;
    }
    inv
}

const WPN: [u8; 4 * 256] = parse_hex(include_str!("../data/wpn-cipher-tables.hex"));
const UDP: [u8; 3 * 256] = parse_hex(include_str!("../data/udp-cipher-tables.hex"));
const CHAIN_DATA: [u8; 12 * 256] = parse_hex(include_str!("../data/cache-chain-table.hex"));

const F0_T: [u8; 256] = permutation(&WPN, 0);
const F2_T: [u8; 256] = permutation(&WPN, 1);
const F4_T: [u8; 256] = permutation(&WPN, 2);
const F6_T: [u8; 256] = permutation(&WPN, 3);
const UA_T: [u8; 256] = permutation(&UDP, 0);

// Statics, so that indexing reads one copy in the binary instead of materialising the array.

/// Session cipher forward tables (§2.1).
pub(crate) static F0: [u8; 256] = F0_T;
pub(crate) static F2: [u8; 256] = F2_T;
pub(crate) static F4: [u8; 256] = F4_T;
pub(crate) static F6: [u8; 256] = F6_T;
/// Inverses of [`F0`], [`F2`] and [`F6`].
pub(crate) static I0: [u8; 256] = invert(&F0_T);
pub(crate) static I2: [u8; 256] = invert(&F2_T);
pub(crate) static I6: [u8; 256] = invert(&F6_T);

/// UDP cipher tables and the inverse of the first (§8).
pub(crate) static UA: [u8; 256] = UA_T;
pub(crate) static UB: [u8; 256] = permutation(&UDP, 1);
pub(crate) static UC: [u8; 256] = permutation(&UDP, 2);
pub(crate) static UAI: [u8; 256] = invert(&UA_T);

/// Cache chain table: `CHAIN[12 * v + j]` for byte value `v` and key position `j`; every column
/// (fixed `j`) is a permutation of the byte values (§7).
pub(crate) static CHAIN: [u8; 12 * 256] = CHAIN_DATA;

const _: () = {
    let mut j = 0;
    while j < 12 {
        let mut column = [0u8; 256];
        let mut v = 0;
        while v < 256 {
            column[v] = CHAIN_DATA[12 * v + j];
            v += 1;
        }
        assert!(is_permutation(&column), "chain column is not a permutation");
        j += 1;
    }
};

#[cfg(test)]
mod tests {
    use std::{path::Path, string::String};

    use super::*;

    /// The in-crate copies are the spec's data files (when this is the repository checkout and
    /// not an unpacked crate).
    #[test]
    fn tables_equal_the_spec_data_when_present() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/data");
        if !dir.is_dir() {
            return;
        }
        for (name, ours) in [
            (
                "wpn-cipher-tables.hex",
                include_str!("../data/wpn-cipher-tables.hex"),
            ),
            (
                "udp-cipher-tables.hex",
                include_str!("../data/udp-cipher-tables.hex"),
            ),
            (
                "cache-chain-table.hex",
                include_str!("../data/cache-chain-table.hex"),
            ),
        ] {
            let spec = std::fs::read_to_string(dir.join(name)).unwrap();
            let squeeze = |s: &str| s.split_ascii_whitespace().collect::<String>();
            assert_eq!(
                squeeze(ours),
                squeeze(&spec),
                "{name} differs from docs/spec/data"
            );
        }
    }

    #[test]
    fn inverses_invert() {
        for v in 0..=255u8 {
            assert_eq!(I0[usize::from(F0[usize::from(v)])], v);
            assert_eq!(I2[usize::from(F2[usize::from(v)])], v);
            assert_eq!(I6[usize::from(F6[usize::from(v)])], v);
            assert_eq!(UAI[usize::from(UA[usize::from(v)])], v);
        }
    }
}
