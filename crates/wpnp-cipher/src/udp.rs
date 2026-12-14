//! UDP datagram cipher (§8) and UDP token (§9).

use alloc::vec::Vec;

use crate::{
    Error,
    tables::{UA, UAI, UB, UC},
};

const PASSES: usize = 17;

/// Largest payload the original client sends in one datagram (§8; a buffer size, **UNVERIFIED**
/// as a network limit). [`udp_encode`] does not enforce it: the caller decides.
pub const MAX_UDP_SEND_PAYLOAD: usize = 4050;

/// Datagrams longer than this are discarded by the original client (§8; a buffer size,
/// **UNVERIFIED** as a network limit). [`udp_decode_in_place`] does not enforce it: each call
/// costs 17 passes over the datagram, so a receiver SHOULD drop longer ones before decoding.
pub const MAX_UDP_RECV_DATAGRAM: usize = 2048;

/// Encodes `buf` = 4 prefix bytes ‖ payload in place (§8). The prefix should be random.
///
/// # Errors
/// [`Error::DatagramTooShort`] when `buf` is 4 bytes or shorter (empty payload).
pub fn udp_encode_in_place(buf: &mut [u8]) -> Result<(), Error> {
    let n = buf.len();
    if n <= 4 {
        return Err(Error::DatagramTooShort(n));
    }
    let mut acc = n as u8;
    let mut i = 0;
    for k in 0..PASSES * n {
        let v = UA[usize::from(buf[i])] ^ acc;
        buf[i] = v;
        acc = UB[usize::from(UC[k & 255] ^ v)];
        i += 1;
        if i == n {
            i = 0;
        }
    }
    Ok(())
}

/// Builds the datagram for `payload` with the given 4-byte `prefix` (§8).
///
/// # Errors
/// [`Error::DatagramTooShort`] when `payload` is empty.
pub fn udp_encode(prefix: [u8; 4], payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&prefix);
    buf.extend_from_slice(payload);
    udp_encode_in_place(&mut buf)?;
    Ok(buf)
}

/// Decodes a datagram in place and returns the payload, `buf[4..]` (§8).
/// The four prefix bytes are left in an unspecified state.
///
/// # Errors
/// [`Error::DatagramTooShort`] when `buf` is 4 bytes or shorter.
pub fn udp_decode_in_place(buf: &mut [u8]) -> Result<&[u8], Error> {
    let n = buf.len();
    if n <= 4 {
        return Err(Error::DatagramTooShort(n));
    }
    // k = 17n − 1: i = n − 1, j = n − 2.
    let mut i = n - 1;
    let mut j = n - 2;
    for k in (1..PASSES * n).rev() {
        let key = UB[usize::from(UC[(k - 1) & 255] ^ buf[j])];
        buf[i] = UAI[usize::from(buf[i] ^ key)];
        i = j;
        j = if j == 0 { n - 1 } else { j - 1 };
    }
    Ok(&buf[4..])
}

const TOKEN_START: u8 = 0xd5;
const TOKEN_STEPS: usize = 102;

/// Builds a 6-byte UDP token from the free byte `f` and four random bytes `r0..r3` (§9).
#[must_use]
pub fn udp_token_generate(f: u8, random: [u8; 4]) -> [u8; 6] {
    let [r0, r1, r2, r3] = random;
    let mut t = [r0, f, r1, 0, r2, r3];
    t[3] = (t[1].wrapping_add(t[5]) ^ t[2]) ^ t[4];
    t[0] = (t[4] ^ t[1]).wrapping_add(t[2] ^ t[5]);
    t[4] ^= t[5];

    let mut acc = TOKEN_START;
    for k in 0..TOKEN_STEPS {
        let i = k % 6;
        acc = if k % 5 == 0 {
            t[i] ^ acc
        } else {
            t[i].wrapping_add(acc)
        };
        t[i] = acc;
    }
    t
}

/// Checks a received 6-byte token (§9).
#[must_use]
pub fn udp_token_valid(token: &[u8; 6]) -> bool {
    let mut t = *token;
    for k in (0..TOKEN_STEPS).rev() {
        let i = k % 6;
        let prev = if k >= 1 { t[(k - 1) % 6] } else { TOKEN_START };
        t[i] = if k % 5 == 0 {
            t[i] ^ prev
        } else {
            t[i].wrapping_sub(prev)
        };
    }
    t[3] == (t[5].wrapping_add(t[1]) ^ t[5] ^ t[4] ^ t[2])
        && t[0] == (t[5] ^ t[4] ^ t[1]).wrapping_add(t[5] ^ t[2])
}
