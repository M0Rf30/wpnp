# 01 – Cryptography and obfuscation

Everything in WPNP that scrambles bytes is defined here: the 16-byte *key block* handshake, the
*session stream cipher* that protects every TCP link after the handshake, the *cache chain
cipher* used for peer-cache node lists, the *UDP datagram cipher* and the *UDP token*. None of
these is cryptographically strong; they are obfuscation. They must be reproduced exactly to
interoperate.

All arithmetic on bytes is modulo 256 unless stated. `^` is XOR. `x[i]` indexes bytes from 0.
Test vectors are in `vectors/crypto.json` (an array of cases; every case has a `kind` field that
names the section below it belongs to) and `vectors/peer-cache.json`.

## 1. Which cipher is used where

| Channel | Cipher |
|---|---|
| TCP connection to a primary on its P port (secondary↔primary, primary↔primary): first 16 bytes in each direction | key block (§3), **not** encrypted |
| TCP connection to a chat host (`06-chat.md`): first 16 bytes in each direction | key block with ID `0x57` (client) / `0x58` (host), **not** encrypted |
| Same connections (primary, secondary, chat), everything after the two key blocks | session stream cipher (§5) |
| TCP connection to a peer cache (TCP 7950–7952): the node records | key block with ID `0x54` (§3) then chain cipher (§7) |
| UDP datagrams between nodes | UDP datagram cipher (§8) |
| 6-byte token inside the UDP packets `'A'`/`'B'`/`'C'`/`'D'`/`'E'`, `'Q'`/`'R'`/`'S'`/`'T'` and the `J`/`K`/`L`/`M` transactions | UDP token (§9) |
| File-transfer connections (`GET`/`SEND` lines) | none: plaintext |

Chat therefore uses the same stream cipher as the WPN session, set up by a `0x57`/`0x58` block pair
instead of `0x52`/`0x53`. No other scrambling routine exists in the client: the stream-cipher setup
routines are called only from the link, secondary-session and chat connection code; the file-transfer
code never calls them. VERIFIED by listing every call site in the original client.

Naming: in this specification `0x50`…`0x58` always means a TCP key-block ID (§3.1). UDP packet types
are always written as ASCII letters in quotes (`'A'`, `'Q'`, `'N'`, …); see `00-conventions.md`, "Identifier namespaces".

## 2. Tables (`data/`)

| File | Size | Content | Indexing |
|---|---|---|---|
| `data/wpn-cipher-tables.hex` | 4 × 256 bytes (32 lines of 32 bytes) | four byte permutations `F0`, `F2`, `F4`, `F6`, concatenated in that order | `F0` = bytes 0..255, `F2` = 256..511, `F4` = 512..767, `F6` = 768..1023; `Fx[v]` = byte `v` of the table |
| `data/cache-chain-table.hex` | 3072 bytes (96 lines) | 256 × 12 table `CHAIN` | `CHAIN[12·v + j]`, v = a byte value, j = 0..11 |
| `data/udp-cipher-tables.hex` | 3 × 256 bytes (24 lines) | byte permutations `UA`, `UB`, `UC` concatenated in that order | `UA` = bytes 0..255, `UB` = 256..511, `UC` = 512..767 |

Inverse permutations are not stored: `Ix` is defined by `Ix[Fx[v]] = v` (likewise `UAI[UA[v]] = v`).
Every table above is a permutation of 0..255 (for `CHAIN`, each column j, i.e. the 256 bytes
`CHAIN[12·v + j]` for fixed j, is a permutation).

## 3. The 16-byte key block

Every TCP link and every cache session begins with a 16-byte block in which the sender announces a
16-bit *ID*. The ID tells the receiver what kind of session the sender wants (or is offering).
Blocks are random-looking: a fresh random block is generated for every connection.

### 3.1 Block IDs

| ID | Sent by | Meaning |
|---|---|---|
| `0x50` | connector | primary↔primary link (answered by `0x51`; `04-primary.md` §5.1) |
| `0x51` | acceptor | answer to `0x50` |
| `0x52` | connector | a secondary connecting to a primary (answered by `0x53`). It is also what a peer-cache client sends: a node with no free slot answers `0x54` instead of `0x53` (§7). Primary↔primary links do **not** use it; they use `0x50`. |
| `0x53` | acceptor | answer to `0x52`: session follows |
| `0x54` | acceptor | answer to `0x52`: "I am a cache": a node list follows (§7), no stream cipher |
| `0x57` | connector | a **chat client** connecting to a chat host (`06-chat.md` §2). Not a secondary-session ID: a primary's listener hands such a connection to its built-in chat host, and only while that host is running (see below). |
| `0x58` | acceptor | answer to `0x57` from a chat host |

An acceptor that receives a block whose ID it does not serve closes the connection. A node's TCP
listener serves `0x50`, `0x52` and `0x57` on one port; it passes `0x57` on to its chat host only if the
node is in primary mode with networking running, hosts a named channel, and has a free user slot,
otherwise it closes (VERIFIED against the original client's accept code). That is why live tests saw
`0x58` from one of nine primaries and an immediate close from the other eight (§4.1): only one of them
hosted a channel (**[INFERENCE]**: the hosting state of the nine nodes was not observed directly).
`0x52` is the ID that every live primary tested accepts for a secondary session; implementations
acting as a secondary MUST send `0x52`, and as a chat client `0x57`.
VERIFIED live (nine primaries) and against the original client.

### 3.2 Generation

Let `ID` be the 16-bit ID; `ID_lo = ID & 255`, `ID_hi = ID >> 8`.

1. Fill `b[0..15]` with random bytes.
2. `b[4] = b[13] ^ b[15] ^ b[5] ^ b[2]`
3. `b[9] = (b[14] ^ b[8] ^ b[1]) + ID_lo`
4. `b[11] = (b[12] ^ b[10] ^ b[7] ^ b[6] ^ b[3] ^ b[0]) + ID_hi`

   (the right-hand sides use the random values from step 1; the three groups of source bytes do
   not overlap with the bytes being replaced)
5. Mix: set `acc = 0x57`. For `k = 0, 1, …, 104`: let `i = k mod 16`. If `k mod 5 = 0` then
   `acc = b[i] ^ acc`, otherwise `acc = b[i] + acc`. Then store `b[i] = acc`.
6. The 16 bytes `b[0..15]` are sent as they are after step 5.

Vectors: `kind = "block_generation"`, fields `ident`, `random_bytes` (the 16 bytes of step 1),
`block` (result). Source `original-client`: the original routine was run with its random
source fixed.

### 3.3 Extraction and validation

Given a received block `r[0..15]`:

1. Copy to `u`. For `k = 104, 103, …, 0`: let `i = k mod 16`, and `prev = u[(k−1) mod 16]` if
   `k ≥ 1`, else `0x57`. If `k mod 5 = 0` then `u[i] = u[i] ^ prev`, else `u[i] = u[i] − prev`.
   (`prev` is read from the array as it is at that moment.)
2. The block is well formed only if `u[4] = u[13] ^ u[15] ^ u[5] ^ u[2]`.
3. `ID_lo = u[9] − (u[14] ^ u[8] ^ u[1])`, `ID_hi = u[11] − (u[12] ^ u[10] ^ u[7] ^ u[6] ^ u[3] ^ u[0])`.
4. The ID is `ID_hi·256 + ID_lo`. A receiver that expects a particular ID (or one of a set) must
   reject blocks that are not well formed or whose ID is not acceptable.

Vectors: `kind = "block_extraction"`, fields `block`, `expect_id`, `accepted`,
`accepted_for_id_plus_1`. Source `original-client`.

### 3.4 Tolerance for "mangled" blocks (optional)

The community patch (see `02-peer-cache.md` §8) retries identification of a received block after
applying this byte transform to bytes 0..14 (byte 15 unchanged): for `i = 0..14`, with `i mod 5`
equal to 0: `x = ~x`; 1: `x ^= 0xf0`; 2: `x ^= 0x0f`; 3 and 4: `x ^= 0x77`. The transform is its own
inverse. Which software emits such blocks is **UNVERIFIED**; the original client never does and
does not accept them. An implementation does not need this. Vector: `kind = "block_mangle"`.

## 4. Handshake and session keys

### 4.1 Sequence (TCP, ports: primaries 6699, caches 7950–7952)

1. The connector opens the TCP connection.
2. The **acceptor** immediately sends one ASCII digit. The original client sends `'1'` (0x31);
   live community caches send `'8'`. A connector only checks that the byte is `'0'`..`'9'`; the digit
   takes no part in any key. (Primaries that are full or unwilling accept the TCP connection and send
   this digit but then never answer the block.)
3. The connector sends its 16-byte block (§3.2) with its ID.
4. The acceptor replies with its own block: `0x53` for a `0x52` connector (or `0x54`, cache mode,
   §7), `0x58` for `0x57`, `0x51` for `0x50`. The acceptor does not wait for the connector before
   sending the digit, but it does not send its block before reading the connector's block, **except**
   a live community cache, which sends digit + block + node list at once and does not read the
   connector's block (§7).
5. Both sides derive the stream keys from the **acceptor's block as transmitted** (the mixed bytes,
   not the unmixed ones), see §4.2. The connector's own block takes no part in key derivation.
6. All further bytes in both directions go through the stream cipher of §5, one independent cipher
   state per direction.

VERIFIED live: connector `0x52` against nine primaries; one real session (login packet, reply)
decrypted correctly in both directions (`vectors/crypto.json`, case `live_session_conn_52`).

### 4.2 Initial states

Let `B[0..15]` be the acceptor's block bytes as transmitted. Each stream's initial state is four
bytes `(s0, s1, s2, s3)`. Two directions: `A→C` (acceptor sends, connector receives) and `C→A`.

| Pair | `A→C` initial state | `C→A` initial state |
|---|---|---|
| `0x52` / `0x53` | `(B[7] + 0x54, B[3], B[9], B[5])` | `(B[2] + 0x55, B[8], B[13], B[6])` |
| `0x57` / `0x58` | `(B[7] − 0x22, B[3], B[9], B[5])` | `(B[2] + 0x7a, B[8], B[13], B[6])` |
| `0x50` / `0x51` | `(B[2] − 0x68, B[5], B[9], B[11])` | `(B[4] − 0x67, B[12], B[10], B[7])` |

The connector decrypts what it receives with the `A→C` state and encrypts what it sends with the
`C→A` state; the acceptor does the opposite. State persists across packets for the life of the
connection (the cipher is a continuous stream; packet boundaries do not reset it).

Vectors: `kind = "key_derivation"` (fields `connector_id`, `acceptor_id`, `acceptor_block`,
`connector_recv_state` = the `A→C` state, `connector_send_state` = the `C→A` state; source
`derived`) and `kind = "session_stream"` (fields `connector_id`, `acceptor_block`,
`connector_to_acceptor_plain/_cipher`, `acceptor_to_connector_plain/_cipher`; the case
`live_session_conn_52` is a `live-capture`, the others `derived`). The derivation formulas were read
from the original client's connector and acceptor code for all three pairs; `0x52`/`0x53` is
additionally confirmed by the live session. For `0x50`/`0x51` and `0x57`/`0x58`, only code evidence
exists (no live link was made).

## 5. Session stream cipher

A byte-at-a-time cipher with four bytes of state `(s0, s1, s2, s3)` per direction, initialised as in
§4.2. The mode of each byte is `m = s2 & 3`. Ciphertext and plaintext have the same length.

**Decrypt** one ciphertext byte `c` to plaintext `p`:

| `m` | `p` |
|---|---|
| 0 | `F2[c ^ s1]` |
| 1 | `F6[c ^ s1]` |
| 2 | `F0[c] ^ s0` |
| 3 | `F6[c] ^ s3` |

**Encrypt** one plaintext byte `p` to ciphertext `c`:

| `m` | `c` |
|---|---|
| 0 | `I2[p] ^ s1` |
| 1 | `I6[p] ^ s1` |
| 2 | `I0[p ^ s0]` |
| 3 | `I6[p ^ s3]` |

**State update** after every byte, using the **ciphertext** byte `c` (so both sides stay in step) and the
state values from before this byte:

1. `t = s2 + F4[c]`
2. `s0' = s0 + s1`
3. `s1' = (s1 ^ s3) + 1`
4. `s2' = t + 1`
5. `s3' = (s3 ^ t) + 1`

Vectors: `kind = "stream_cipher"`, fields `state` (initial `[s0,s1,s2,s3]`), `plaintext`,
`ciphertext`, `state_after`. Source `original-client`.

Packet framing on top of the cipher (type, length, bodies) is specified in `03-secondary.md`.
For orientation: after decryption a packet is `u16le type`, `u16le length`, body; the original
client treats lengths ≥ 4000 as a protocol error.

## 6. Where session streams are *not* used

A connection that answers a `0x52` block with ID `0x54` carries no stream cipher; see §7.
A transfer connection starts with the plain text `GET` or `SEND` rather than a block, and stays
plain.

## 7. Cache chain cipher (node lists from a peer cache)

After a `0x54` block, the acceptor sends a 12-byte *IV* followed by any number of 12-byte encoded
*records*, then closes. (Record semantics, counts and the rest of the cache protocol are in
`02-peer-cache.md`.) Position `j` of a record is the byte offset 0..11 inside it.

Let `K[0..11]` be the *key*, initialised to the IV. For each encoded record `e[0..11]`:

1. Decode: for `j` in {2, 4, 5, 6, 8, 11} (the "xor positions"): `d[j] = e[j] ^ K[j]`. For every
   other `j`: `d[j] = e[j] − K[j]`.
2. New key: for every `j`: `K[j] = CHAIN[12·e[j] + j]` (indexed by the **encoded** byte).

Encoding (needed by a cache server): `e[j] = d[j] ^ K[j]` at the xor positions, `d[j] + K[j]`
elsewhere, then the same key update with the encoded bytes. The IV is random, and sent in clear.

Vectors: `vectors/peer-cache.json`: `kind = "live_session"` (fields `raw_session`, `iv`,
`decoded_records`, source `live-capture`; decoding was checked on 12 live sessions) and
`kind = "chain_encode"` (`iv`, `records`, `encoded` = IV followed by encoded records; source
`derived`: decoding is verified live, encoding is the exact inverse and was also checked by
re-encoding every live capture to identical bytes).

## 8. UDP datagram cipher

Every UDP datagram between nodes is passed through this keyless obfuscation. The *payload* is the
cleartext packet (its first byte is the UDP message type, see `04-primary.md`).

**Encode** `payload` (length L ≥ 1):

1. `buf = P ‖ payload`, where `P` is 4 random bytes. `n = L + 4`.
2. `acc = n & 255`.
3. For `k = 0, 1, …, 17·n − 1`: `i = k mod n`; `buf[i] = UA[buf[i]] ^ acc`;
   `acc = UB[UC[k & 255] ^ buf[i]]`.
4. Send `buf` (length `n`).

**Decode** a datagram of length `n > 4`:

1. `buf` = the datagram.
2. For `k = 17·n − 1` down to `1`: `i = k mod n`, `j = (k − 1) mod n`;
   `buf[i] = UAI[ buf[i] ^ UB[ UC[(k − 1) & 255] ^ buf[j] ] ]`.
   (`buf[j]` is read at its current, not yet decoded, value.)
3. The payload is `buf[4 .. n−1]`. The first prefix byte `buf[0]` does not come out as it was
   encoded (decoding stops one step short of undoing step `k = 0`) and carries no meaning; the
   other three prefix bytes are also meaningless.

Receiving limits in the original client: datagrams longer than 2048 bytes are discarded; it never
sends payloads longer than 4050 bytes (**UNVERIFIED** as network limits; they are buffer sizes).
Cost is 17 passes, so avoid recomputing needlessly.

Vectors: `kind = "udp_cipher"`, fields `prefix`, `payload`, `datagram`. Source `original-client`: the
datagram built by an implementation of the encode steps was decoded by the original routine and
yielded the payload, for payload lengths 1, 6, 17, 100 and 400. VERIFIED for the decoder; the encode
steps follow the community patch's independent implementation, which has the same structure.

## 9. UDP token

A 6-byte value used as a "cookie" in every UDP handshake: the link set-up packets `'A'`…`'E'`, the
seed/cache exchange `'Q'`/`'R'`/`'S'`/`'T'` (`02-peer-cache.md` §7) and the `J`/`K`/`L`/`M`
transactions (`04-primary.md` §7, §11). A receiver of a token it did not create checks validity as
below; a node that created the token also compares the bytes. Bytes `t[0..5]`.

**Generate** (the caller supplies one free byte `f`; the original leaves that byte as whatever the
packet buffer already held, so any value is valid):

1. Draw random bytes `r0, r1, r2, r3`.
2. `t[1] = f`, `t[2] = r1`, `t[5] = r3`, `t[4] = r2`, `t[0] = r0` (temporary values).
3. `t[3] = ((t[1] + t[5]) ^ t[2]) ^ t[4]`.
4. `t[0] = (t[4] ^ t[1]) + (t[2] ^ t[5])`.
5. `t[4] = t[4] ^ t[5]`.
6. Mix: `acc = 0xd5`; for `k = 0 … 101`: `i = k mod 6`; if `k mod 5 = 0` then `acc = t[i] ^ acc` else
   `acc = t[i] + acc`; `t[i] = acc`.

**Validate** a received 6-byte token:

1. For `k = 101` down to `0`: `i = k mod 6`; `prev = t[(k−1) mod 6]` if `k ≥ 1` else `0xd5`; if
   `k mod 5 = 0` then `t[i] = t[i] ^ prev` else `t[i] = t[i] − prev`.
2. Valid iff `t[3] = ((t[5] + t[1]) ^ t[5] ^ t[4] ^ t[2])` and `t[0] = (t[5] ^ t[4] ^ t[1]) + (t[5] ^ t[2])`.

Vectors: `kind = "udp_token"`, fields `b1` (= `f`), `random_bytes` (`r0, r1, r2, r3` in the order
of step 1), `token`, `valid`. The `_corrupt` cases flip one byte of a good token and record whether
the original validator still accepts it (`valid`). Source `original-client`.

## 10. Other primitive seen (not specified here)

The primary link code contains a keyed 32-bit fingerprint (XOR of the four state words after one
MD5 compression of a 64-byte block holding a per-node secret, a value and zeros), compared against
values received from peers and used for a 20 s rate limit. Its role belongs to `04-primary.md`; its
exact block layout is **UNVERIFIED** and not needed for interoperating with the live network as a
secondary.
