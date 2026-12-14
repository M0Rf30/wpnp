//! Session stream cipher (§5) and per-connection key setup (§4.2).

use crate::{
    block::{HandshakePair, KeyBlock},
    tables::{F0, F2, F4, F6, I0, I2, I6},
};

/// One direction of the session stream cipher. The state persists across packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCipher {
    s: [u8; 4],
}

impl StreamCipher {
    /// A cipher starting in `state` = `(s0, s1, s2, s3)`.
    #[must_use]
    pub const fn new(state: [u8; 4]) -> Self {
        Self { s: state }
    }

    /// The current state `(s0, s1, s2, s3)`.
    #[must_use]
    pub const fn state(&self) -> [u8; 4] {
        self.s
    }

    /// State update after a byte, keyed by the ciphertext byte `c`.
    #[inline]
    fn advance(&mut self, c: u8) {
        let [s0, s1, s2, s3] = self.s;
        let t = s2.wrapping_add(F4[usize::from(c)]);
        self.s = [
            s0.wrapping_add(s1),
            (s1 ^ s3).wrapping_add(1),
            t.wrapping_add(1),
            (s3 ^ t).wrapping_add(1),
        ];
    }

    /// Encrypts `buf` in place, advancing the state.
    pub fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        for byte in buf {
            let [s0, s1, s2, s3] = self.s;
            let p = usize::from(*byte);
            let c = match s2 & 3 {
                0 => I2[p] ^ s1,
                1 => I6[p] ^ s1,
                2 => I0[p ^ usize::from(s0)],
                _ => I6[p ^ usize::from(s3)],
            };
            *byte = c;
            self.advance(c);
        }
    }

    /// Decrypts `buf` in place, advancing the state.
    pub fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        for byte in buf {
            let [s0, s1, s2, s3] = self.s;
            let c = *byte;
            *byte = match s2 & 3 {
                0 => F2[usize::from(c ^ s1)],
                1 => F6[usize::from(c ^ s1)],
                2 => F0[usize::from(c)] ^ s0,
                _ => F6[usize::from(c)] ^ s3,
            };
            self.advance(c);
        }
    }
}

/// The two independent cipher states of one connection, from this side's point of view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// Decrypts bytes received from the peer.
    pub recv: StreamCipher,
    /// Encrypts bytes sent to the peer.
    pub send: StreamCipher,
}

impl SessionKeys {
    /// Keys for the connector: receives with the `A→C` state, sends with `C→A` (§4.2).
    /// `acceptor_block` is the acceptor's block as transmitted. `None` when `pair` has no stream
    /// cipher ([`HandshakePair::Cache`]).
    #[must_use]
    pub fn for_connector(pair: HandshakePair, acceptor_block: &KeyBlock) -> Option<Self> {
        let (a2c, c2a) = pair.initial_states(acceptor_block)?;
        Some(Self {
            recv: StreamCipher::new(a2c),
            send: StreamCipher::new(c2a),
        })
    }

    /// Keys for the acceptor: receives with the `C→A` state, sends with `A→C` (§4.2). `None`
    /// when `pair` has no stream cipher ([`HandshakePair::Cache`]).
    #[must_use]
    pub fn for_acceptor(pair: HandshakePair, acceptor_block: &KeyBlock) -> Option<Self> {
        let (a2c, c2a) = pair.initial_states(acceptor_block)?;
        Some(Self {
            recv: StreamCipher::new(c2a),
            send: StreamCipher::new(a2c),
        })
    }
}
