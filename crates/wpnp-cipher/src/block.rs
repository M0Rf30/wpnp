//! Key block (§3) and handshake pairs (§4.1).

/// ID of the acceptor block that announces a peer-cache node list (§3.1, §7);
/// [`block_id::CACHE_ACCEPT`].
pub const CACHE_ANSWER_ID: u16 = block_id::CACHE_ACCEPT;

/// The key-block IDs of `01-crypto.md` §3.1.
pub mod block_id {
    /// `0x50`, connector: primary-to-primary link.
    pub const PRIMARY_CONNECT: u16 = 0x50;
    /// `0x51`, acceptor: answer to [`PRIMARY_CONNECT`].
    pub const PRIMARY_ACCEPT: u16 = 0x51;
    /// `0x52`, connector: a secondary, or a peer-cache client.
    pub const SECONDARY_CONNECT: u16 = 0x52;
    /// `0x53`, acceptor: answer to [`SECONDARY_CONNECT`], a session follows.
    pub const SECONDARY_ACCEPT: u16 = 0x53;
    /// `0x54`, acceptor: answer to [`SECONDARY_CONNECT`], "I am a cache".
    pub const CACHE_ACCEPT: u16 = 0x54;
    /// `0x57`, connector: a chat client.
    pub const CHAT_CONNECT: u16 = 0x57;
    /// `0x58`, acceptor: answer to [`CHAT_CONNECT`] from a chat host.
    pub const CHAT_ACCEPT: u16 = 0x58;
}

const MIX_START: u8 = 0x57;
const MIX_STEPS: usize = 105;

/// The 16-byte block that opens every TCP link and cache session (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyBlock(pub [u8; 16]);

impl KeyBlock {
    /// Builds a block announcing `id` from 16 caller-supplied random bytes (§3.2).
    #[must_use]
    pub fn generate(id: u16, random: [u8; 16]) -> Self {
        let mut b = random;
        let [id_lo, id_hi] = id.to_le_bytes();
        b[4] = b[13] ^ b[15] ^ b[5] ^ b[2];
        b[9] = (b[14] ^ b[8] ^ b[1]).wrapping_add(id_lo);
        b[11] = (b[12] ^ b[10] ^ b[7] ^ b[6] ^ b[3] ^ b[0]).wrapping_add(id_hi);

        let mut acc = MIX_START;
        for k in 0..MIX_STEPS {
            let i = k % 16;
            acc = if k % 5 == 0 {
                b[i] ^ acc
            } else {
                b[i].wrapping_add(acc)
            };
            b[i] = acc;
        }
        Self(b)
    }

    /// The ID announced by this block, or `None` when the block is not well formed (§3.3).
    #[must_use]
    pub fn id(&self) -> Option<u16> {
        let mut u = self.0;
        for k in (0..MIX_STEPS).rev() {
            let i = k % 16;
            let prev = if k >= 1 { u[(k - 1) % 16] } else { MIX_START };
            u[i] = if k % 5 == 0 {
                u[i] ^ prev
            } else {
                u[i].wrapping_sub(prev)
            };
        }
        if u[4] != u[13] ^ u[15] ^ u[5] ^ u[2] {
            return None;
        }
        let lo = u[9].wrapping_sub(u[14] ^ u[8] ^ u[1]);
        let hi = u[11].wrapping_sub(u[12] ^ u[10] ^ u[7] ^ u[6] ^ u[3] ^ u[0]);
        Some(u16::from_le_bytes([lo, hi]))
    }

    /// Whether the block is well formed and announces exactly `id`.
    #[must_use]
    pub fn announces(&self, id: u16) -> bool {
        self.id() == Some(id)
    }

    /// The community patch's byte transform (§3.4): bytes 0..14 are rewritten, byte 15 is kept.
    /// The transform is its own inverse.
    #[must_use]
    pub fn mangle(&self) -> Self {
        let mut b = self.0;
        for (i, x) in b.iter_mut().take(15).enumerate() {
            match i % 5 {
                0 => *x = !*x,
                1 => *x ^= 0xf0,
                2 => *x ^= 0x0f,
                _ => *x ^= 0x77,
            }
        }
        Self(b)
    }
}

impl From<[u8; 16]> for KeyBlock {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

/// A connector/acceptor block-ID pair (§3.1) and the session-key layout that goes with it (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandshakePair {
    /// `0x52` / `0x53`: a secondary connecting to a primary.
    Secondary,
    /// `0x57` / `0x58`: a chat client connecting to a chat host (`06-chat.md` §2).
    Chat,
    /// `0x50` / `0x51`: primary-to-primary link.
    Primary,
    /// `0x52` / `0x54`: a peer-cache client and a cache that answers "I am a cache" (§3.1, §7).
    /// No stream cipher follows: the records use [`ChainDecoder`](crate::ChainDecoder), so
    /// [`SessionKeys::for_connector`](crate::SessionKeys::for_connector) yields `None`.
    ///
    /// Its connector ID is the same as [`Secondary`](Self::Secondary)'s, so
    /// [`from_connector_id`](Self::from_connector_id) never returns it; an acceptor ID of
    /// `0x54` does ([`from_acceptor_id`](Self::from_acceptor_id)).
    Cache,
}

impl HandshakePair {
    /// The block ID the connector sends.
    #[must_use]
    pub const fn connector_id(self) -> u16 {
        match self {
            Self::Secondary | Self::Cache => block_id::SECONDARY_CONNECT,
            Self::Chat => block_id::CHAT_CONNECT,
            Self::Primary => block_id::PRIMARY_CONNECT,
        }
    }

    /// The block ID the acceptor answers with.
    #[must_use]
    pub const fn acceptor_id(self) -> u16 {
        match self {
            Self::Secondary => block_id::SECONDARY_ACCEPT,
            Self::Cache => block_id::CACHE_ACCEPT,
            Self::Chat => block_id::CHAT_ACCEPT,
            Self::Primary => block_id::PRIMARY_ACCEPT,
        }
    }

    /// The pair whose connector ID is `id`, if any. `0x52` is [`Secondary`](Self::Secondary):
    /// the acceptor decides between that and [`Cache`](Self::Cache) by its answer.
    #[must_use]
    pub const fn from_connector_id(id: u16) -> Option<Self> {
        match id {
            block_id::SECONDARY_CONNECT => Some(Self::Secondary),
            block_id::CHAT_CONNECT => Some(Self::Chat),
            block_id::PRIMARY_CONNECT => Some(Self::Primary),
            _ => None,
        }
    }

    /// The pair whose acceptor ID is `id`, if any: how a connector classifies the block it got
    /// back (`0x54` is a cache, §7).
    #[must_use]
    pub const fn from_acceptor_id(id: u16) -> Option<Self> {
        match id {
            block_id::SECONDARY_ACCEPT => Some(Self::Secondary),
            block_id::CACHE_ACCEPT => Some(Self::Cache),
            block_id::CHAT_ACCEPT => Some(Self::Chat),
            block_id::PRIMARY_ACCEPT => Some(Self::Primary),
            _ => None,
        }
    }

    /// Whether a stream cipher follows the handshake (every pair except [`Cache`](Self::Cache)).
    #[must_use]
    pub const fn has_stream_cipher(self) -> bool {
        !matches!(self, Self::Cache)
    }

    /// Initial states `(A→C, C→A)` derived from the acceptor's block as transmitted (§4.2);
    /// `None` for a pair without a stream cipher.
    pub(crate) fn initial_states(self, block: &KeyBlock) -> Option<([u8; 4], [u8; 4])> {
        let b = &block.0;
        Some(match self {
            Self::Secondary => (
                [b[7].wrapping_add(0x54), b[3], b[9], b[5]],
                [b[2].wrapping_add(0x55), b[8], b[13], b[6]],
            ),
            Self::Chat => (
                [b[7].wrapping_sub(0x22), b[3], b[9], b[5]],
                [b[2].wrapping_add(0x7a), b[8], b[13], b[6]],
            ),
            Self::Primary => (
                [b[2].wrapping_sub(0x68), b[5], b[9], b[11]],
                [b[4].wrapping_sub(0x67), b[12], b[10], b[7]],
            ),
            Self::Cache => return None,
        })
    }
}
