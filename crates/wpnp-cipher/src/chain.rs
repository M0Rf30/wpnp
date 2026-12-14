//! Cache chain cipher (§7).

use crate::tables::CHAIN;

/// Positions of a record that are combined by XOR; all others use addition (§7).
const XOR_POSITIONS: [bool; 12] = [
    false, false, true, false, true, true, true, false, true, false, false, true,
];

/// Replaces the key by `CHAIN[12·e[j] + j]` for every `j`, using the encoded bytes.
fn next_key(key: &mut [u8; 12], encoded: &[u8; 12]) {
    for (j, (k, &e)) in key.iter_mut().zip(encoded).enumerate() {
        *k = CHAIN[12 * usize::from(e) + j];
    }
}

/// Decodes the 12-byte records of a node list, starting from the list's IV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainDecoder {
    key: [u8; 12],
}

impl ChainDecoder {
    /// A decoder whose initial key is the IV sent by the cache.
    #[must_use]
    pub const fn new(iv: [u8; 12]) -> Self {
        Self { key: iv }
    }

    /// Decodes the next record and advances the key.
    pub fn decode_record(&mut self, encoded: &[u8; 12]) -> [u8; 12] {
        let mut d = [0u8; 12];
        for (j, out) in d.iter_mut().enumerate() {
            *out = if XOR_POSITIONS[j] {
                encoded[j] ^ self.key[j]
            } else {
                encoded[j].wrapping_sub(self.key[j])
            };
        }
        next_key(&mut self.key, encoded);
        d
    }
}

/// Encodes 12-byte records (cache-server side); the exact inverse of [`ChainDecoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEncoder {
    key: [u8; 12],
}

impl ChainEncoder {
    /// An encoder whose initial key is the IV that is sent in clear before the records.
    #[must_use]
    pub const fn new(iv: [u8; 12]) -> Self {
        Self { key: iv }
    }

    /// Encodes the next record and advances the key.
    pub fn encode_record(&mut self, decoded: &[u8; 12]) -> [u8; 12] {
        let mut e = [0u8; 12];
        for (j, out) in e.iter_mut().enumerate() {
            *out = if XOR_POSITIONS[j] {
                decoded[j] ^ self.key[j]
            } else {
                decoded[j].wrapping_add(self.key[j])
            };
        }
        next_key(&mut self.key, &e);
        e
    }
}
