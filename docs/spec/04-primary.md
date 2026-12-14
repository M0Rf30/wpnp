# 04 — Primary mode: links, routing, relays, limits

This file specifies what a **primary** node does: how it accepts secondaries, how it finds and links to
other primaries, which messages primaries exchange (over TCP and over UDP), how searches, results,
browse, whois, private messages and transfer notices cross the network, and the limits it applies.
Cipher details are in `01-crypto.md`, node/cache records in `02-peer-cache.md`, the messages a
secondary exchanges with its primary in `03-secondary.md`, transfer layouts in `05-transfer.md`.

All multi-byte integers are **little-endian** unless stated. IPv4 addresses inside P↔P frames and UDP
packets are 4 bytes in **network order** (first octet first) unless the text says "u32le".

Evidence levels: statements are **VERIFIED** (checked against the original client's code, and — where
the text says "bed" — against packet captures of original clients) unless marked **UNVERIFIED**. No
primary-to-primary traffic was ever captured from the live network (never join it as a primary).
The primary↔primary traffic was captured on an isolated test bed (four original WinMX 3.54 primaries,
two original secondaries and an external link peer on an internal network; "bed" below). Vectors with
source `original-client` in `vectors/primary.json` come from those captures; vectors with source
`derived` are built from the layouts here.

## 1. Model

```
 secondary ──TCP (WPN session, 03)── primary ══TCP P-link (§5)══ primary ── … 
                                        ║                          ║
                                        ╚════ UDP 6257 (§7, §9) ═══╝
```

- A primary listens on one TCP port (default 6699) and one UDP port (default 6257). Both ports are
  announced to other nodes in node records, so they may differ from the defaults.
- **TCP P-links** form a sparse mesh. Over them primaries *flood* small frames (keyword and hash
  searches, node lists, heartbeats). Each frame carries its origin and a hop count.
- **UDP** is used for everything addressed to one specific node: link set-up probes (§7), search
  results (§10.3), private messages, whois, browse and transfer notices (§11), and extra node lists.
  A node is addressed by its **peer ID string** (`03-secondary.md` §5: `"WinMX "` + 8 hex digits of
  the IP + 4 hex digits of the UDP port, 18 characters) which every secondary carries in its
  messages; an implementation turns it back into (IPv4, UDP port) (see §3.3).
- A primary also serves its own **secondaries** (TCP sessions of `03-secondary.md`), tracks them in a
  user table, and is itself usable as a user (it has a name and can share files).

## 2. Becoming a primary

### 2.1 Eligibility

The original client enters primary mode only when ALL hold:

1. the machine is rated ≥ 255 MHz (a user override setting skips this test);
2. the user has not forced secondary-only mode (the client defaults to secondary-only when the CPU is
   slower than 600 MHz);
3. the connection type setting is "7" or better (anything below is refused; value scale is the
   client's connection-speed list, 7 = a broadband class);
4. both a TCP port and a UDP port are configured and non-zero;
5. no proxy is configured (setting `Proxy_Type` must be 0).

Settings names: `WPNP_OverrideCPURule` (skips test 1), `WPNProtocol_SecondaryMode`,
`LocalConnectionType`, `TCPPort`, `UDPPort`, `Proxy_Type`. The decision is purely settings-based:
**the original performs no reachability or firewall test** before it becomes a primary and then
advertises itself (VERIFIED, bed). A new implementation SHOULD apply its own policy and, since the
network cannot tell, ought to check reachability itself: inbound TCP on its port and inbound UDP on its
UDP port. Both sockets bind to all interfaces. The original enables its UDP engine only while in
primary mode.

### 2.2 Bandwidth setting and slot limits

One configured number, the primary **bandwidth limit** `BW` (bytes/s, a configuration
setting of the original client, default 7168 = 0x1c00), selects five limits:

| Symbol | Meaning |
|---|---|
| `SEC_ADV` | secondary slots *advertised* (spare count = `SEC_ADV − current secondaries`, clamped at 0) |
| `SEC_MAX` | hard maximum of simultaneous secondary sessions |
| `LINK_WANT` | number of P-links the node tries to hold by connecting outward |
| `PRI_ADV` | primary slots advertised (spare = `PRI_ADV − current links`, clamped at 0) |
| `LINK_MAX` | hard maximum of P-links, in and out |

| `BW` up to (bytes/s) | `SEC_ADV` | `SEC_MAX` | `LINK_WANT` | `PRI_ADV` | `LINK_MAX` |
|---|---|---|---|---|---|
| 7168 (default) | 9 | 12 | 5 | 6 | 8 |
| 8192 | 10 | 14 | 7 | 8 | 9 |
| 9216 | 11 | 15 | 7 | 8 | 9 |
| 10240 | 12 | 16 | 7 | 9 | 11 |
| 11264 | 13 | 17 | 7 | 10 | 12 |
| 12288 | 14 | 18 | 7 | 11 | 13 |
| above 13312 | 15 | 19 | 8 | 12 | 16 |

Rows between 12288 and 13312 and the last row's `LINK_WANT/PRI_ADV/LINK_MAX` were read from code but
not re-checked: **UNVERIFIED**. A node with no bandwidth setting at all uses `10 / 12 / 6 / 7 / 8`.
These are policy; an interoperable primary only needs *some* consistent values. Keep
`LINK_MAX ≥ 4` or the mesh degrades.

The client also throttles its own traffic: incoming limit ≥ `(BW + 2000) × 1.5`, outgoing limit
≥ `BW + 2000`, never below 2000 bytes/s each. Policy only.

### 2.3 Conditions under which a primary refuses

| Situation | Reaction |
|---|---|
| not in primary mode, or `SEC_MAX − current secondaries ≤ 0`, when a `0x52` block arrives | node-list reply of §8.4 (cache style) then close |
| `LINK_MAX − current links < 1` when a `0x50` block arrives | accept TCP, send the digit, never answer, close (silent) |
| first byte after the digit is not a known block (neither a link/secondary/chat block nor `GET`/`SEND`) | close |

## 3. Node table

Every primary keeps a table of other primaries it has heard of. The table is the source of
"who do I connect to" and of every node list the primary hands out.

### 3.1 Entry

| Field | Meaning |
|---|---|
| ip (4 bytes) | key. The original hashes `((ip >> 16) ^ ip) & 0xFFFF` over `ip` as a u32le; any map will do |
| udp port (u16) | from the most recent frame/datagram header |
| tcp port (u16) | idem |
| spare primary slots (u8) | last advertised |
| spare secondary slots (u8) | last advertised |
| last-touched time | ms tick |
| duplicate-suppression list | see §6.2, per origin |
| in-list flag, "unconfirmed" flag | bookkeeping |

An entry is **deleted** when 180 s pass without any frame, datagram or list update touching it
(checked when the entry is next looked up, and by a purge that runs every 60 s).

### 3.2 12-byte node record (used in 0x03A1, 'B' frames, 'D'/'E'/'T' datagrams, cache lists)

Same shape as `02-peer-cache.md` §4:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | bytes | ip | IPv4, network order |
| 4 | 2 | u16le | udp port | |
| 6 | 2 | u16le | tcp port | |
| 8 | 1 | u8 | spare primary slots | |
| 9 | 1 | u8 | spare secondary slots | |
| 10 | 2 | u16le | age | seconds since the sender last heard from this node |

Example: `47aca335 7118 2b1a 00 04 0c00` = 71.172.163.53, UDP 6257, TCP 6699, 0 spare primary slots, 4
spare secondary slots, 12 s old (vector `node-record-12`).

Serialising a list: walk the table, skip nodes whose age ≥ 180 s, apply the *filter*:
`any` (all), `spare-primary` (spare primary ≠ 0) or `spare-secondary` (spare secondary ≠ 0), stop when
the byte budget is full. The budget is 240 bytes (20 records) for 'B' frames and cache-style replies,
96 bytes (8 records) for 0x03A1, 1200 bytes for 'T' datagrams. The original also does not hand out the
node being talked to; recommended.

### 3.3 Peer ID string

- *Format*: `ipword` = the u32 whose **little-endian** bytes are the IPv4 octets in order (the first
  octet is the low byte); `port` = UDP port as a number. The string is
  `"WinMX " + 8 lowercase hex digits of ipword + 4 lowercase hex digits of port` (18 characters; the hex
  digits are the numbers written most-significant digit first).
- *Parse*: the string MUST be exactly 18 characters; `ipword` = hex value of characters 6..13,
  `port` = hex value of characters 14..17; the IPv4 octets are the bytes of `ipword` from low to high.

Example `WinMX 4a7519adb170`: `ipword = 0x4a7519ad`, so the octets are `ad 19 75 4a` (173.25.117.74);
`port = 0xb170` = 45424. (VERIFIED against the original parser; the example came from a real secondary.)
So the IP octets appear **reversed** in the printed digits.

### 3.4 Own address (node identity)

A primary's *origin IP* (used in every P-frame header, in node records about itself and as its "node
ID") is the IPv4 address other nodes see. A node does not know it at start-up; it learns it from the
"your IP" field of replies:

1. UDP `'4'` (§7.5) reply: adopted at once.
2. UDP `'D'`/`'E'` replies (§7.1): adopted after **three** consecutive equal reports.
3. (Probably also from the TCP session replies of `03-secondary.md`; not checked.)

A value is **never adopted** if it is private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), loopback
(127/8), link-local (169.254/16), `0.x.x.x` or `255.255.255.255`. Until a public address has been
learned the original keeps the placeholder 127.0.0.1 and stamps its frames with it, and its links never
form. Consequence for a bed or LAN test: use public-looking addresses (the bed uses 198.18.77.0/24).
A node behind NAT can therefore only be a primary when the NAT address is the one the peers report.
VERIFIED (original code and bed).

## 4. Sockets and session classes

One TCP listener serves four session classes, told apart by the first bytes (VERIFIED):

1. The acceptor sends the digit `'1'` at once (`01-crypto.md` §4.1).
2. A connector replies with a 16-byte key block (`01-crypto.md` §3). The block's **ID** selects the
   class: `0x50` P-link (answered with a `0x51` block, §5); `0x52` secondary (answered `0x53`, §8, or
   `0x54` cache-style when full, §8.4); `0x57` chat client, handed to the node's chat host and answered
   `0x58` (`06-chat.md` §2). The `0x50` and `0x57` branches work only while the node is in primary mode
   with its network engine running; `0x57` additionally needs a hosted channel with a free user slot,
   otherwise the connection is closed without an answer. Any other ID is closed. (A key-block ID is
   *not* a P-frame or UDP type; see `00-conventions.md`, "Identifier namespaces".)
3. If instead the first bytes are ASCII `GET` or `SEND` the connection is a file transfer
   (`05-transfer.md`).

Live primaries on port 6699 were observed to send exactly the single byte `'1'` and then wait for the
connector's block, as described. VERIFIED live.

UDP: one socket bound to the UDP port. Every datagram goes through the keyless UDP cipher of
`01-crypto.md` §8 (4 random prefix bytes + payload); the first payload byte is the **packet type**.
Max payload 4050 bytes sent, 2048 bytes accepted. The original queues outgoing datagrams with a
priority 0..15 (0 = urgent) and drains them in priority order, paced to the bandwidth setting;
priorities used are listed per packet. A pure receiver need not implement priorities.

The UDP "token" of `01-crypto.md` §9 is a 6-byte value with an internal checksum. A node creates a
fresh token for every handshake and later accepts only tokens that pass the check.

## 5. The P-link (primary ↔ primary TCP)

### 5.1 Establishment

1. The connector (the node that wants a link) opens TCP to the peer's TCP port.
2. The acceptor sends `'1'`. The connector sends its key block with ID **0x50**.
3. The acceptor answers with an ID **0x51** block. Session keys are derived as in `01-crypto.md`
   §4.2 (the 0x50/0x51 pair uses the "link" key schedule given there); both directions are then
   stream-ciphered.
4. The link is **established** after step 3. There is no further login message; frames flow at once.
   (VERIFIED in the original's connect/accept code; never run against a live primary.)

An acceptor drops any older link to the same peer IP before it accepts a new one.

### 5.2 Link lifecycle (state machine)

| State | Entered | Leaves when | Timeout |
|---|---|---|---|
| IDLE | object created | connect starts | 30 s (8 s if created from a UDP probe) then destroyed |
| CONNECTING | TCP connect issued (outgoing) / socket accepted (incoming) | digit seen & block exchanged | 15 s |
| CONNECTED | block exchange finished | no traffic for **12 s** (the check is `now − last-activity ≥ 12001 ms`, evaluated about once per second) → the node that notices closes the link | 12 s idle |

**What counts as traffic (VERIFIED: original code and bed).** One per-link "last activity" tick is
refreshed (a) whenever bytes are received on the link and (b) whenever a queued outgoing frame has
been written to the socket; it is also set when the block exchange finishes. Receiving *any* bytes
counts, even for a frame that the duplicate test later drops. Nothing is exchanged after the block
exchange by itself: the original sends **no keepalive of its own on a P-link**. Its only periodic
frame is `Z` every 300 s (§6.4); `N` is created only on demand (§6.1). Consequence (VERIFIED on the
bed): two original primaries linked to each other with no secondaries and nothing else on the network
see their link closed about 12–13 s after the handshake, by the connector's FIN, and re-open it
within seconds over and over. A link survives in the original only because other traffic (relayed
frames from the mesh, searches, `N` frames triggered by secondaries' `0x238D`) happens to cross it
at least every 12 s. This is the reason the live mesh works at all: it is busy.

**What a compliant implementation must do.** Do not rely on traffic from others. For each connected
link, make sure *something* is written to it at least every **8 s**, and expect the original peer to
close the link otherwise:

1. Preferred keepalive: a frame of type `Z`, payload `5a`, **hop count 8**, origin = yourself, a
   fresh sequence, sent only to that one link. The receiving original adds 1 to the hop count (9),
   which is not below the limit of class `S`–`Z` (§5.5), so it is **not relayed**; it still refreshes the
   link's tick. A receiver applies the duplicate test of §6.2 (checksum of a one-byte `Z` repeats ⇒
   dropped as duplicate after three in 60 s); that is harmless, because the tick is refreshed before
   the test. (**UNVERIFIED** on the bed for this exact frame; the tick rule and the hop rule are
   verified separately. Frames with hop 0 are also acceptable but then travel through the mesh.)
2. Alternative, verified on the bed with an external peer: a hop-0 `N` frame every 5 s (the bed peer did
   this and its links to four originals stayed up for the whole run). It is flooded to the entire mesh,
   so use it sparingly (§6.1), and note the duplicate rule drops the 5th and later `N` within 60 s.
3. Your own idle check SHOULD be ≥ 30 s: the originals send little.
4. Relaying frames from other links to this link also counts as traffic, so a busy node needs no extra
   keepalive on busy links.

A node that wants to keep a link to an original primary alive and cannot send keepalives will be
disconnected by the original after ~12 s; when the original is the connector it will reconnect.

An outgoing attempt is only made after the UDP probe of §7 has told the target it has a free slot (§7.3,
'E' reply).

### 5.3 Maintaining links

A primary runs this check about once per second:

1. `want = LINK_WANT − current links`. If `want ≤ 0`, or two connects are already in progress, stop.
2. If `want == 1` allow a new attempt at most once per 60 s; otherwise no limit besides step 1.
3. Pick a candidate from the node table: preferably one with `spare primary ≠ 0`, not already linked,
   not recently tried. Start the UDP probe of §7 to it.
4. On an 'E' reply (§7.3), open the TCP connection (§5.1).

Incoming acceptance: accept while `LINK_MAX − current links ≥ 1`, else §2.3.

### 5.4 Frame format

Every message on a P-link is a **frame**: a 17-byte header followed by the payload. The whole byte
stream is stream-ciphered (`01-crypto.md` §5); there is no extra outer length prefix, the header
carries the payload length.

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | bytes | origin IP | IPv4 of the node that created the frame, network order |
| 4 | 2 | u16le | origin UDP port | |
| 6 | 2 | u16le | origin TCP port | |
| 8 | 4 | u32le | sequence | bytes 0..2 = a per-node counter (little-endian, 24 bit), byte 3 = random |
| 12 | 1 | u8 | hop count | 0 when created; the *relayer* increments it |
| 13 | 1 | u8 | spare primary slots | origin's value when it created the frame |
| 14 | 1 | u8 | spare secondary slots | idem |
| 15 | 2 | u16le | payload length | n |
| 17 | n | bytes | payload | first byte = **type letter** (ASCII `A`..`Z`, upper case) |

The counter starts at 1000. A new frame takes the current counter value as its sequence (the top byte is then
replaced by the random byte described above), after which the counter is incremented and, if it has become larger
than 0x0F42400 (16 000 000), reset to 1000. So **0x0F42400 itself is a valid sequence and is sent**; the frame after it
carries 1000 (VERIFIED against the original builder). Payload length is limited by buffer sizes; frames of ≥ 12 bytes total are processed, the
original never built payloads above 0x400 bytes. Spare counts are the origin's current values (§2.2).

Example (vector `pframe-heartbeat-n`): origin 5.6.7.8, UDP 6257, TCP 6699, counter 1000 with random
byte 0x5a, hop 0, spares 2 and 5, payload `4e`:
`05060708 7118 2b1a e803005a 00 02 05 0100 4e`.

### 5.5 Receive procedure (every frame, any type)

Let *L* be the link the frame arrived on.

1. If hop count is 0 and the origin IP differs from the IP of the peer of *L*: **drop** (a node may
   only introduce frames it created).
2. If the 17-byte header's first 12 bytes equal the first 12 bytes of a frame still waiting in
   *L*'s own output queues: remove that waiting frame (the peer evidently has it) and **drop** the
   incoming frame (an optimisation against echoes).
3. Compute the **duplicate checksum**: `c = 0` (u32); for each payload byte `i = 0..n−1`:
   `c ^= byte << (8·(i mod 4))`. (Example: single-byte payload `N` → `0x0000004e`.)
4. Find or create the node-table entry for the origin IP. Run the duplicate test of §6.2 with
   (sequence, `c`). If it says *duplicate*: drop (no delivery, no relay).
5. Update the origin's entry: UDP port, TCP port, spare primary, spare secondary (all from the header),
   touch time, clear the unconfirmed flag.
6. **Deliver locally** according to the type (§6.1).
7. Increment hop count by one.
8. **Relay** the frame (header with the new hop count, same payload) to every other established link
   (not *L*) if the incremented hop count is *below* the limit of the type's class:

   | Type letters | Limit |
   |---|---|
   | `A`–`F` | 12 |
   | `G`–`N` | 11 |
   | `O`–`R` | 10 |
   | `S`–`Z` | 9 |

   E.g. a search (`S`) created at hop 0 is relayed by its neighbours (hop 1) and so on until it
   would reach hop 9, i.e. it is seen by nodes up to 8 links away.
9. Output queue choice per link: 32 queues (index 0..31), lower index served first. Index =
   `hop + 1` (new hop count + 1); for types `A G H I N O` index = `hop/2 + 1`, at least 3; for `B`
   index = (`hop + 1`)/2 + 1. A relayed 'B' frame is truncated so that the whole frame is at most
   0x102 (258) bytes (never triggered by the 241-byte maximum of a legitimate 'B').
   Queue order is a bandwidth-sharing policy only; any order works on the wire.

Local creation (frames the node originates) follows the same header rules with hop 0 and goes to *all*
links.

## 6. Frame types and duplicate suppression

### 6.1 Types

| Type | Payload | Created by | Local action on receipt |
|---|---|---|---|
| `N` (P-frame) | exactly 1 byte (`4e`) | **only on demand**: a primary creates one when one of its secondaries sends `0x238D` (channel-list request, `06-chat.md` §10.1), at most one per 15 s; there is **no timer-driven `N`** (VERIFIED, original code and bed) | the channel-announce query: if this node hosts a visible channel, answer with UDP `'G'` (§10.5, `06-chat.md` §11); refresh the origin's node entry |
| `Z` | 1 byte (`5a`) | every primary, every 300 s (first one about 300 s after start) (VERIFIED, bed: `Z` seen at 1797182943 and 1797183243 from one primary) | none, relay only |
| `B` | `B` + up to 20 × 12-byte node records (§3.2) | rarely (§6.3) | merge records (§6.3) |
| `S` | keyword search, §10.1 | primary on behalf of a secondary with a reachable port | enqueue a local search (§10.2) |
| `T` | keyword search, firewalled requester | idem, secondary port = 0 | idem |
| `U` | hash search, §10.1 | idem | local hash search |
| `V` | hash search, firewalled requester | idem | idem |
| other letters `A` `C`–`M` `O`–`R` `W`–`Y` | not used by the original client except as relay-only | – | none, relay according to §5.5 |

Unknown letters are relayed like any other: a primary MUST NOT drop frames merely because it does not
understand the type. (Whether the live network uses the relay-only letters is **UNVERIFIED**: no primary link was ever made, so no traffic was observed.)

### 6.2 Duplicate and rate suppression (per origin IP)

Each origin entry holds a **seen list**, newest first; an item stores `{sequence, checksum, first-seen,
last-seen}`. For a frame with sequence `s` and checksum `c` at time `now` (ms):

1. Walk the list from the newest item. If `now > item.last-seen + 720000`: delete this item and every
   older one, stop walking.
2. If `item.sequence == s`: set `item.last-seen = now`, result **duplicate** (stop).
3. Else if `item.checksum == c` and `now < item.first-seen + 60000`: count it. If the count reaches
   3 — 5 when `c = 0x0000004e`, the heartbeat — the result is **duplicate**.
4. After the walk, count items whose `first-seen` is within the last 60 s / 120 s / 300 s / 600 s. If
   the 60 s count ≥ 31, or the 120 s count ≥ 51, or the 300 s count ≥ 111, or the 600 s count ≥ 181:
   **duplicate** (flood protection against a chatty origin).
5. Otherwise insert `{s, c, now, now}` at the head and report **new**.

Rule 3 stops an origin that re-sends the same *content* under fresh sequences (e.g. a repeated
search) more than twice per minute. VERIFIED from the code; no live capture.

### 6.3 'B' node-list frames

Payload: `'B'` then *k* ≤ 20 records of §3.2 (`1 + 12k` bytes).

- **Receive**: a node accepts at most one 'B' per 40 s (others are still relayed). It parses the
  records, and for each record whose IP is already in its table (entry not flagged "in list") it
  refreshes ports and spares. **UNVERIFIED**: whether records of unknown nodes are inserted, the
  condition tested the opposite flag; implementations SHOULD insert unknown nodes, because UDP
  handshakes (§7) are the verified way of learning nodes and 'B' is rare.
- **Create**: only when the table holds ≥ 400 nodes and ≥ 55 s have passed since the last 'B' seen
  or sent, a node sends one with probability about 1 in 5·10⁷ per check after 55 s, rising to about
  1 in 2·10⁶ after ~260 s; the payload is the 240-byte list with filter `any`. Implementations can
  omit creating 'B' frames entirely.

### 6.4 Periodic frames

| Frame | Period | Notes |
|---|---|---|
| P-frame `Z` | 300.001 s | the **only** periodic P-frame; hop 0, flooded to all links |
| P-frame `N` | *not periodic* | created on demand, at most once per 15 s, when a secondary asks for the channel list (`0x238D`); the node also performs the local effects of its own `N` (the UDP `'G'` answer of §10.5) |
| node purge | 60 s | |
| link maintenance | 1 s | §5.3 |

A node that is **not** a primary (secondary-only) has no P-links and creates none of these frames;
its only periodic traffic toward its primary is the keepalive of `03-secondary.md` §7.7. (`0x238D`
is user-driven, at most once per 300 s, `06-chat.md` §10.1.)

## 7. UDP link set-up and node lists

Used by a node that wants to link (the *initiator*, "I") to a candidate (the *responder*, "R"). It
proves reachability, learns whether R has spare slots, and receives a list of other nodes.

Every packet below is the cleartext payload; apply the §4 UDP cipher on the wire. Tokens are the
6-byte values of `01-crypto.md` §9. Datagrams are sent with priority 3.

### 7.0 UDP datagram types (one table; ASCII letters only)

The first payload byte of a UDP datagram is its type. This table is the only list; UDP types are never
written as hex IDs in this specification (hex `0x50`…`0x58` are TCP key-block IDs, `01-crypto.md` §3.1).

| Type | Length | Purpose | Section |
|---|---|---|---|
| `'A'` `'B'` `'C'` `'D'` `'E'` | 11 / 13 / 13 / ≥ 21 / ≥ 23 | link set-up probe, challenge, confirm, no-slot reply, connect reply | §7.1 |
| `'Q'` `'R'` `'S'` `'T'` | 7 / 17 / 17 / ≥ 13 | seed / cache exchange (`'Q'` = query, `'R'`/`'S'` = reply, `'T'` = node-list upload) | §7.5 |
| `'N'` | ≥ 36 | **search result** (one per file) | §10.3 |
| `'G'` | ≥ 13 | chat-channel announcement, answer to a P-frame `'N'` | §10.5, `06-chat.md` §11 |
| `J` `K` `L` `M` + step letter | ≥ 8 | relayed transactions: private message, whois, browse, transfer notice | §11 |
| `'H'` + `'A'` | ≥ 8 | rename notice | §11.6 |
| `'n'` `'y'` `'z'` `'^'` `'~'` `'s'` `'t'` `'u'` `'v'` | various | optional / not needed | §7.5 |
| `'5'` `'2'` `'3'` `'4'` | – | legacy link set-up, never answered | §7.5 |

The uppercase and lowercase forms are different types (`'N'` result vs. `'n'` heartbeat). A TCP
P-frame also has a letter type (§6.1); P-frame letters and UDP letters are separate namespaces
(`00-conventions.md`, "Identifier namespaces"): P-frame `'N'` ≠ UDP `'N'`.

### 7.1 Packet formats

**'A' — probe, I→R, 11 bytes**

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | type | `'A'` (0x41) |
| 1 | 6 | token | token₁ | fresh, valid per §9 of `01-crypto.md` |
| 7 | 1 | u8 | spare primary | I's value (§2.2) |
| 8 | 1 | u8 | spare secondary | I's value |
| 9 | 2 | u16le | TCP port | I's listening TCP port |

R checks that token₁ is valid, creates a **pending record** keyed by (I's IP, I's UDP source port)
(at most 4091 records; a record lives 30 s), replies 'B'. If an 'A' from the same (ip, port) arrives
again while a record exists, R re-sends the same 'B'.

**'B' — challenge, R→I, 13 bytes**

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | type | `'B'` |
| 1 | 6 | token | token₁ echo | the bytes of the 'A' token |
| 7 | 6 | token | token₂ | fresh token chosen by R |

I accepts 'B' only if token₁ echo equals the token it sent and token₂ passes the §9 validity check.

**'C' — confirm, I→R, 13 bytes**: `'C'` + the 12 bytes of the 'B' (token₁ echo ‖ token₂), unchanged.
R accepts only if (source ip, source port) and the 12 bytes match a pending record. R then creates or
updates the node entry for I: UDP port = the datagram's *source* port, TCP port, spare primary and
spare secondary from the 'A' record, clears the unconfirmed flag, and replies 'D' or 'E'.

**'D' — "no slot, here are nodes", R→I** (sent when `LINK_MAX − current links ≤ 0`)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | type | `'D'` |
| 1 | 12 | token×2 | echo | the 12 bytes of the 'C' |
| 13 | 4 | bytes | your IP | I's IP as R sees it (network order) |
| 17 | 2 | u16le | constant | `0x1940` (UNVERIFIED meaning; send exactly this) |
| 19 | 2 | u16le | constant | `0x0001` (UNVERIFIED meaning; send exactly this) |
| 21 | 12·k | records | nodes | §3.2 records of R's nodes with spare primary ≠ 0; the original stops adding once the list is ≥ 109 bytes, i.e. k ≤ 10 |

**'E' — "connect to me", R→I** (R has `LINK_MAX − current links > 0`)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | type | `'E'` |
| 1 | 12 | token×2 | echo | |
| 13 | 2 | u16le | TCP port | R's TCP listening port |
| 15 | 4 | bytes | your IP | I's IP as R sees it |
| 19 | 2 | u16le | constant | `0x1940` |
| 21 | 2 | u16le | constant | `0x0001` |
| 23 | 1 | u8 | m | number of R's current links |
| 24 | 4·m | bytes | peers | IPv4 (network order) of each node R is linked to |
| 24+4m | 12·k | records | nodes | as in 'D' |

Vectors: `udp-link-a`, `udp-link-b`, `udp-link-c`, `udp-link-d-one-record`,
`udp-link-e-one-link-one-record` (fixed tokens; each also gives the datagram with prefix 00000000).

### 7.2 Initiator, on 'D'

Check that the echo equals the 12 bytes sent in 'C' and the packet is ≥ 21 bytes. Insert/refresh every
record (ip, ports, spares; skip records whose IP equals the "your IP" field, i.e. itself) and clear
their "unconfirmed" flag. The attempt is finished; **no TCP link is opened**.

### 7.3 Initiator, on 'E'

Check the echo and length ≥ 23. Take the TCP port at offset 13 and the peer list (`m` IPs, bounded by
the datagram length), then insert the records that follow it as in §7.2. If any peer IP listed by R is
already one of I's own link peers, the original does **not** connect (it would only close a triangle);
otherwise, and when the TCP port is non-zero, I opens a P-link to (R's IP, that TCP port) as in §5.1.

**Triangle rule: VERIFIED on the bed.** An external peer was linked to four original primaries: the
primaries' `'E'` replies listed that peer, which every one of them already had as a link, and **no link
formed among the originals** (UDP A/B/C/E were exchanged, TCP stayed closed). After the peer kept only
one link, the originals linked to each other. So: never open a link to a node whose `'E'` peer list
contains one of your current link peers. An `'E'` captured on the bed is vector `udp-orig-E`
(`'E'`, echo 12 B, TCP port `2b1a`, your IP, `4019`, `0100`, m = 1, one peer IP, then 12-byte records).

### 7.4 Initiator timing

An initiator's pending 'A' is retried by the link maintenance; a pending outgoing probe is abandoned
after 8 s without 'B' and an incomplete handshake after 30 s. **UNVERIFIED**: exact retransmission.

### 7.5 Other node-exchange packets

Besides the above, the original client sends and understands the following. They are *optional*
for interoperability, since A–E already bootstrap a node.

- **`'Q'` / `'R'` / `'S'` / `'T'` — seed exchange.** Layouts (VERIFIED against the *initiator* code of the
  original client; it has no responder code, so the seed side is unobserved, and live caches never answered):

  | Packet | Direction | Layout |
  |---|---|---|
  | `'Q'` | node → seed or cache | 7 bytes: `'Q'` + token (§9 of `01-crypto.md`) |
  | `'R'` | seed → node | 17 bytes: `'R'`, 6-byte echo of the `'Q'` token, 6-byte token₂ (must pass the §9 validity check), u32le *interval* |
  | `'S'` | seed → node | same 17-byte layout as `'R'`; asks the node to upload its list |
  | `'T'` | node → seed | `'T'` + the 12 token bytes of the `'S'` (echo ‖ token₂) + up to 1200 bytes of the node's own 12-byte records (§3.2, filter `any`) |

  A node sends `'Q'` to a seed or cache at most once per 15 minutes, and only with a random probability
  per check: the node draws a random number on each periodic check and sends only when the draw modulo the
  current **divisor** equals a fixed small value, so the chance per check is 1 / divisor. The initial
  divisor is **36000** (VERIFIED in the original client; it is also reset to 36000 on some state resets, which
  ones is UNVERIFIED, reason: several call sites not traced). The reply must echo the sent token and carry a
  valid token₂ and is dropped otherwise. The u32le at offset 13 *replaces* the divisor only if it is at least
  1801; a smaller value is ignored and the previous divisor stays in force (it does not become 1801). How often
  the periodic check runs, and so the real time unit of the divisor, is **UNVERIFIED** (reason: the caller's timer was not
  traced). The records in `'T'` are the node's **table** records only (the same serialiser as the node list
  of §7.1: oldest-first table order, at most 100 records so that the payload stays within 1200 bytes, filter
  `any`); the builder never adds a record describing the sending node, and a seed learns the sender from the UDP
  source address (own record: MAY be omitted, VERIFIED omitted in the original). On `'R'` the exchange ends; on `'S'` the node answers with `'T'`, i.e. **the node uploads its list
  to the seed**; nothing in the original client answers `'T'` or `'Q'`. This is the only mechanism by
  which the original client gives addresses to a cache (`02-peer-cache.md` §1, §7).
- **`'y'`** (3 bytes): `'y'` + u16le TCP port: tells R the sender's TCP port; R records it with spare
  secondary = 1. **UNVERIFIED** use.
- **`'z'`** (25 bytes): `'z'` + 4×(IPv4, u16le UDP port): up to four node addresses to add.
  **UNVERIFIED** use.
- **`'^'`** (≥ 6 bytes): UDP-carried bundle of small frames: `'^'` + u32le sequence + a run of
  items each starting with a length byte. Items go through the duplicate test of §6.2 with the
  origin's address. **UNVERIFIED**: item layout.
- **`'~'`** (1 byte): ping; answered at most once per 20 s per sender (a 64-entry ring). **UNVERIFIED**
  reply.
- **Lowercase search floods** `'s'`/`'t'` (≥ 8 bytes) and `'u'`/`'v'` (23 bytes): UDP forms of the S/T/U/V
  search frames; handled as §10 but without a TCP header. **UNVERIFIED** layouts; never needed to
  interoperate as a TCP-linked primary.
- **`'n'`** (5 bytes): heartbeat over UDP; triggers the same UDP `'G'` reaction as a P-frame `'N'`.

Dispatch order of an arriving UDP packet (decrypt first): (1) `'A'` of length 11 and `'C'` of length 13 →
§7.1; (2) the transaction families `J`, `K`, `L`, `M` and `'H'` (≥ 8 bytes), UDP `'N'` (result, ≥ 36 bytes,
§10.3) and UDP `'G'` (≥ 13 bytes, §10.5); (3) the node-exchange letters above; (4) otherwise offer the
datagram to each established P-link object (this is how `'B'`/`'D'`/`'E'` replies reach the initiator that
sent `'A'`; matching is by sender IP). A datagram shorter than the minimum of its type is dropped.

### 7.6 Legacy seed exchange `'5'` → `'2'` → `'3'` → `'4'` (UDP)

A second link-up handshake with the same shape as A/B/C/D. The original uses it to bootstrap from the
**seed** nodes (the old well-known cache names, UDP ports 7940 and 7941; the community patch also
points them at its cache hosts); nodes learned from a seed's TCP node list carry a "seed" marker and
are probed with `'5'`, nodes learned any other way are probed with `'A'`. Only the initiator side
exists in the original: a node never *answers* `'5'`. VERIFIED on the bed (a stand-in seed answered; the
originals then found each other), source `original-client` vectors `udp-orig-5/2/3/4`.

| Step | Packet | Size | Layout |
|---|---|---|---|
| 1 | `'5'` I→seed | 12 | `'5'`, token₁ (6), spare primary (u8), spare secondary (u8), TCP port (u16le), **location** (u8, setting `WPNP_Location`, clamped to 0..5, default 0) |
| 2 | `'2'` seed→I | 13 | `'2'`, token₁ echo (6), token₂ (6): the `'B'` layout |
| 3 | `'3'` I→seed | 13 | `'3'`, the 12 bytes of the `'2'` body: the `'C'` layout |
| 4 | `'4'` seed→I | ≥ 21 | `'4'`, echo (12), "your IP" (4), `0x1940` (u16le), `0x0001` (u16le), then 12-byte records (§3.2): the `'D'` layout |

The initiator sends one `'5'` to one seed about every 10 s while it has no links. On `'4'` it checks
the echo, adopts "your IP" at once (§3.4), inserts every record (skipping its own address) with the seed
marker cleared, and starts the `'Q'` exchange of §7.5 with the seed. A seed that wants to serve such
nodes answers as in the table. A new primary should send `'A'` to every node it learns. A **cache or seed host MUST answer `'5'`** as in the table
(`02-peer-cache.md` §7.1): without it originals do not form a mesh. A primary need not answer `'5'` to interoperate with originals (they send it only to cache hosts).

## 8. Serving secondaries

### 8.1 Acceptance

When a `0x52` block arrives on the TCP port (§4):

1. If primary mode is off or `SEC_MAX − current secondaries ≤ 0`: go to §8.4.
2. Else answer with the `0x53` block, derive keys (`01-crypto.md` §4), create a secondary session.
3. The session expects `0x03E9` login first (`03-secondary.md` §7.2). Fields in it are used as below.

### 8.2 Per-secondary state

| Field | Source |
|---|---|
| client ID (u16) | **assigned by the primary** at login: uniform random in 10000..64999, re-drawn if it equals the primary's own ID or any other session's ID; sent in `0x0460` (`03-secondary.md` §4, §7.3) |
| announced name | login name after the name rules of `03-secondary.md` §4; the full user name is `name + "_" + decimal client ID` |
| line type, TCP port, UDP port, IP | login |
| network address of the secondary | the TCP peer address |
| queue-status string (≤ 200 bytes) | `0x0384` |
| announced name string (≤ 96 bytes) | `0x038D` |
| file list | index messages `0xFA1`–`0xFA4` (`03-secondary.md` §12); lines for each shared file |
| recent searches | up to 8 entries `{search id, relay sequence, time}` (§10.4) |
| search rate window | 10 slots, 60 s (§10.2) |
| last-received / last-sent times | for §9 |

Users are found by their full user name; the case rule for that lookup is **UNVERIFIED** (see
`03-secondary.md` §4, "Case"). Because the ID is drawn to be unique among the primary's sessions, two
live sessions never share a full name; a secondary cannot choose its ID.

### 8.3 Timers of a secondary session

| Rule | Value |
|---|---|
| nothing sent for 90 s | send `0xFDE8` (65000) keepalive (`03-secondary.md` §7.7) |
| nothing received for 120 s | disconnect |
| `0x03A1` alternative-primary list | first 30 s after login, then every 30 s: up to 8 records with `spare secondary ≠ 0` (§3.2 with the 12-byte format of `03-secondary.md` §7.8, the age field sent as 0) |
| flood guard | history of ≤ 30 packet records (time, size); entries older than 10 s are removed; violation if more than 5 records remain or their total size exceeds 700 bytes → disconnect (applies to bursts of searches/messages; implementations may treat it as a per-session throttle) |

### 8.4 When full (cache-style reply)

If primary mode is off or there is no free secondary slot, the primary sends, in one write: its `0x54`
block, 12 random IV bytes, then the node list of `02-peer-cache.md` §6.2 (filter `spare secondary ≠ 0`,
at most 20 records, encoded per that section), then closes. Total = 28 + 12·k bytes. The connecting
secondary then tries one of the nodes. **VERIFIED** layout (against the community docs and the code); the
reaction of the original client to the reply is live-confirmed in `02`.

### 8.5 Messages a primary handles from a secondary

Layouts in `03-secondary.md`; the primary's duty:

| S→P | Primary action |
|---|---|
| `0x03E9` login | create session, tell flood layer, set user fields |
| `0x0384`, `0x038D` | store (§8.2) (`0x0460` is the primary's own reply to the login, not a message it handles) |
| `0x038E` rename-in-queue | send UDP `'H'` (§11.6) to the primary named in the message |
| `0x0FA1`..`0x0FA4` | maintain the secondary's shared-file index (add/remove entries) |
| `0x1771`, `0x1772` | start a search (§10.1) |
| `0x1775` | cancel a search (local bookkeeping only) |
| `0x1389` whois | UDP K (§11.2) |
| `0x13EC` PM | UDP J (§11.1) |
| `0x144F` PM ack | J answer (§11.1) |
| `0x1B59` browse, `0x1B5A` cancel | UDP L (§11.5) |
| `0x1F41`, `0x1F4A`, `0x1F54`, `0x1F5E`, `0x1F68` | UDP `M` subtypes 1, 2, 3, 5, 4 (`05-transfer.md` §3) |
| `0x238D` | channel-list request (`06-chat.md`) |

## 9. Timer summary

| What | Value |
|---|---|
| P-frame `N` | on demand only (secondary's `0x238D`), at most one per 15 s |
| P-frame `Z` flood | 300.001 s (the only periodic P-frame) |
| keepalive an implementation must add per link | at least every 8 s (§5.2) |
| node entry lifetime | 180 s since last touch |
| node-table purge | 60 s |
| P-link idle timeout | 12 s |
| P-link connecting timeout | 15 s |
| UDP handshake pending record | 30 s |
| UDP J/L/M responder record | M: 28 s; J: entries older than 30 s are dropped; L: **UNVERIFIED** (not followed) |
| UDP transaction resend (J, L, M initiator) | every 8 s, at most 2 re-sends (3 transmissions in all); then the transaction is abandoned (§11.1) |
| whois timeout (initiator) | 8 s |
| browse: first reply 8 s, whole transfer 40 s | |
| secondary keepalive / dead | 90 s / 120 s |
| 0x03A1 period | 30 s |
| search queue item age limit | 16 s |
| duplicate list item life | 720 s |

## 10. Searches

### 10.1 From secondary to flood

A secondary sends `0x1771` (keyword) or `0x1772` (hash) (`03-secondary.md` §8). The primary:

1. Applies the per-secondary limit (§10.2).
2. Chooses the letter: keyword → `S` if the secondary's reported TCP port ≠ 0, else `T`;
   hash → `U` if the port ≠ 0, else `V`.
3. Builds the payload. **Keyword** (`S`/`T`): the letter, the request's *min line type* byte
   (request offset 4), the request's *media code* byte (offset 6), then the keyword string with its NUL
   and the second string with its NUL — **each string is copied only if it is non-empty** (a request
   whose both strings are empty is dropped). The normal case, an empty second string, therefore gives
   `53 <minline> <media> keywords 00`: bed capture `53 00 02 77706e707465737400` = `S`, min line 0,
   media 2, `wpnptest\0` (frame `pframe-orig-s`). Each string is at most 400 characters; the
   secondary's 4-byte search ID and the two reserved bytes are **not** copied. **Hash** (`U`/`V`): the letter, min line type, media code,
   then the 16-byte digest (payload 19 bytes, frame 36 bytes).
4. Wraps it in a P-frame (§5.4) with hop 0 and a fresh sequence; the frame's **sequence** is the
   *search ID*: results will carry it (§10.3). Records `{search id = sequence}` in the secondary's
   recent-search table (§10.4).
5. Floods to all links (queue index 1).
6. Also queues the same search against the primary's own file index (§10.2).

Because an empty string is simply left out, a keyword frame whose payload carries a single string is
indistinguishable on the wire from a query with keywords only: a receiver reads the first NUL-terminated string
as the query. A request with an empty first string and a non-empty second string therefore reaches the other
nodes as a keyword-only query whose keywords are the second string. The original receiver's use of an actual
second string is **UNVERIFIED** (reason: the matcher entry was only followed for the first string; `03-secondary.md`
§8.4 says the primary does not use the second string for ordinary searches). A sender SHOULD put the query text in
the first string and leave the second empty; an encoder MAY refuse an empty first string; a decoder MUST accept
frames with one or two strings.

Vectors `pframe-keyword-search-s`, `pframe-hash-search-u`.

### 10.2 Receiving a search; the local search

For `S`/`T`/`U`/`V` frames the local action (after §5.5 step 4) is to put an item
`{origin IP, origin UDP port, sequence, firewalled flag, tick, query bytes}` into a work queue and
match it against every local secondary's file index and the node's own shared files.

- Items waiting more than 16 s are discarded.
- At most 40 results are produced per query. The matcher (term syntax, stop list) is in
  `03-secondary.md` §8.4.
- A match is returned with one UDP **result datagram** per file (§10.3) sent to the origin's
  (IP, UDP port) taken from the frame header, with the origin sequence as search ID.
- Firewalled letters (`T`, `V`) tell result owners the requester's port is closed; the owner's
  secondary information is the same either way. (Whether the firewalled flag changes any behaviour of
  the answering side other than being stored is **UNVERIFIED**.)
- Matching semantics (word matching, media type codes, line-type filter) are in `03-secondary.md`
  §8.3.

Per-secondary limiting (applied when the secondary submits a search): the session keeps 10 slots
`{time, key}`; the search is refused (dropped silently) if no slot is free (a slot is free if its time is
older than 60 s) or if 4 or more slots with the same key were used in the last 60 s. The key is a
checksum of the search text (**UNVERIFIED** exactly which value; reason: the folding routine was not isolated, only that the same text gives the same key).
The slot count of 10 is VERIFIED (original primary code) and is the same limit as `03-secondary.md` §8.1; the secondary-facing
text of that file used to say 50 and was corrected.

### 10.3 Result datagram (UDP `'N'`, R→origin)

Not to be confused with the P-frame `'N'` heartbeat of §6.1 (separate namespaces,
`00-conventions.md`). One datagram per matching file, priority 5. Payload:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | type | `'N'` (0x4e) |
| 1 | 4 | u32le | search ID | the sequence of the search frame, byte-for-byte |
| 5 | n+1 | string | path | shared file name, NUL-terminated (Windows style, `\`) |
| var | 16 | bytes | hash | file hash digest (`05-transfer.md`) |
| +16 | 4 | u32le | size A | total file size (the 20-byte hash id of `03` is digest ‖ this) |
| +20 | 4 | u32le | size B | available size (`05-transfer.md` §7.1); equal to size A for a complete file |
| +24 | 1 | u8 | meta length | `0x0b` if media metadata follows, else `0x00`; receivers skip that many bytes whatever the value (`03-secondary.md` §8.5) |
| +25 | 11 | | metadata | only if meta length = 0x0b: `'M'` (0x4d), u16le bitrate (kbit/s), u32le frequency (Hz), u32le duration (s) — same block as in `03-secondary.md` §8.5 |
| var | 1 | u8 | line type | owner's connection speed code |
| +1 | 4 | bytes | owner IP | IPv4, network order, of the owning secondary |
| +5 | n+1 | string | owner name | full name `name_id` |
| var | n+1 | string | queue info | owner's queue-status string (`0x0384`) |

Vector `udp-n-result-mp3` (and `search-n-to-177a`, which also shows the conversion of the receiver
below). The layout of everything after the 5-byte `'N'` + id prefix is VERIFIED live, because the
receiving primary forwards it to the secondary unchanged (`03-secondary.md` §8.5, live captures); the
datagram form itself was verified against the sender code.

**Receiver** (the origin primary, on any 'N' datagram):

1. The datagram's source IP must be a known node-table entry; otherwise drop.
2. Apply the per-sender trust/rate check: drop when the sender has been sending too many results to
   this node (the original keeps counters per sender; **UNVERIFIED** thresholds — an implementation may
   use ≤ 40 results per search id per sender, matching the sender-side cap).
3. Find the local secondary whose recent-search table (§10.4) holds the search ID. Drop if none.
4. Build `0x177A` (`03-secondary.md` §8.5) as: the **secondary's own search ID** (4 bytes, from the
   recent-search table), the datagram's **source IPv4** (4 bytes, network order), the datagram's
   **source UDP port** (u16le), and then the received datagram **unchanged from its first byte**
   (`'N'`, 4-byte relay id, path, …, queue info). The five-byte "relay tag" of `0x177A` is therefore
   exactly the datagram's first five bytes: `'N'` followed by the u32le P-frame sequence of the search
   (`03-secondary.md` §8.5 holds the one definition); everything after it has the layout `03` gives.

The relay tag in live `0x177A` packets looked like `4e xx 04 00 yy`; this matches the sequence layout
of §5.4 (24-bit little-endian counter, then a random byte) and VERIFIES it against the live network
(a result's relay id is the sequence of the originating search frame).

### 10.4 Recent-search table

Per secondary, up to 8 entries `{secondary's search token, relay sequence, creation time}` (a new
entry is added by §10.1 step 4 and removed by `0x1775` or when the table is full, oldest first).

### 10.5 UDP `'G'`: chat-channel announcement

A node that **hosts a visible chat channel** (at least 1 user, non-zero user limit, non-empty base name)
answers a P-frame `'N'` (§6.1) — and a UDP `'n'` — by sending a UDP `'G'` datagram to the frame's
origin (IP, UDP port), priority 3. The layout is the one in `06-chat.md` §11 (token = the sequence of the
`'N'` frame; then `users` ≤ 600, `max` ≤ 600, the hosting node's TCP port u16le, the channel's base
name ≤ 60 bytes, the topic ≤ 400 bytes). The receiver (length ≥ 13) turns it into a channel entry for
its secondaries' `0x238E` list (`06-chat.md` §10.2, §11). It is a channel announcement, not a
directory of primaries. A node that hosts no channel sends nothing; every node ignores a UDP `'G'`
it did not ask for (token not remembered, `06-chat.md` §11 step 3).

## 11. Relayed point-to-point transactions over UDP (J, K, L, M, H)

Applies to private messages, whois, browse, transfer notices and rename notices. The initiating
primary (I) sits between its secondary and a target primary (R) found from the target's peer ID
string (`03-secondary.md` §5). All packets are sent with priority 3 (H: 2).

### 11.1 Generic 3-step transaction (J, L, M)

Packet types are two bytes: family letter then step letter. Fields:

| Packet | Layout | Size |
|---|---|---|
| A | `F`,`A`, token₁ | 8 |
| B | `F`,`B`, token₁ echo, token₂ | 14 |
| C | `F`,`C`, token₁, token₂, data… | ≥ 14 (`M`: ≥ 17, subtype byte at offset 14 and data from offset 15) |
| D | `F`,`D`, token₁, token₂, data… | ≥ 14 |

(`F` = `J`, `L` or `M`; K and H differ, below.)

1. I creates token₁ and sends A, then stores a record with state "A sent" (keyed by target
   (IP, port) and token₁).
2. R, on A (needs the target to exist as a record slot; caps: J 64, L 64, M 512 records) creates
   token₂ and sends B. If A repeats it re-sends B. A record expires after 28 s.
3. I, on B (matched by source IP/port and token₁ echo, token₂ valid), moves to "B received" and
   sends C with the family-specific data.
4. R, on C (matched by source IP/port and both tokens), performs the action and sends D.
5. Retransmission: I re-sends its last packet when it has had no answer for 8 s, at most twice, so each
   packet is transmitted at most 3 times in all (VERIFIED against the original client's code for `M` and
   `J`; `L` uses the same constants by the same comparison). When the retries run out the record is
   dropped. A failure notice to the secondary is produced only where the family defines one **and** the
   record never got past state "A sent" (for `M` see `05-transfer.md` §3.7); a transaction that stalls
   after the `C` step ends silently.

Tokens: token₁ MUST be a valid §9 token created by I; token₂ valid and created by R; I validates
token₂, R does not re-validate token₁ at C but compares the bytes.

### 11.2 K — whois (single exchange)

I→R request (priority 3, resent every 8 s, timeout 8 s):

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 2 | | type | `K`,`A` |
| 2 | 6 | token | token | fresh valid token |
| 8 | n+1 | string | user name | full name `name_id`, NUL-terminated (length ≥ 10 total) |

R has no 'B' step. The reply, if R finds the user among its secondaries (or R itself):

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 2 | | type | `K`,`B` |
| 2 | 6 | token | token echo | |
| 8 | 1 | u8 | line type | |
| 9 | 4 | u32le | online seconds | `(now − login tick)/1000` |
| 13 | 2 | u16le | file count | |
| 15 | n+1 | string | info | the user's `0x0384` queue-status string; total length 16 + n |

I turns a reply (length ≥ 17) into `0x138A` for the asking secondary (`03-secondary.md` §9). If R does
not know the user it sends `K`,`C`, token echo, message string (NUL) at offset 8 — the text observed is
`User offline or switched hosts.`; I turns it into `0x138B` ("Whois query failed.\r\nUser: %s\r\n\r\n%s\r\n"
with user name and message). If I hears nothing for 8 s it produces the same `0x138B` with the text
"Request timed out.". Vectors `udp-k-a`, `udp-k-b`.

### 11.3 J — private message (0x13EC)

Pattern §11.1. The `C` data begins at offset 14 and is **three NUL-terminated strings**: sender's full
name, target's full name, message text. The order is **VERIFIED on the bed** (vector `udp-orig-j-c`): sender, target, text. The original routes by the
target string and compares it with its secondaries' full names (own user first). The addressing of the
datagram itself comes from the peer ID string in the secondary's `0x13EC` (§3.3). R delivers
`0x13F6` (PM, `03-secondary.md` §10.2) to that secondary. The 12-byte message ID of `0x13F6` is
chosen by R; (the original's choice was not recoverable from the wire; any 12 bytes work.) The sender's peer ID
string in `0x13F6` is built by R from the *source address of the UDP datagram* (§3.3 format).

**Timing of the acknowledgement.** R keeps its record of the transaction for about 30 s (VERIFIED: the
original drops responder entries older than 30 000 ms when it sweeps; the age counts from the record's creation,
which is not later than the `C` step); the recipient's `0x144F` must reach R inside that window to be turned
into a `J`,`D`. So an acknowledgement MAY be delayed (for instance until the user has seen the message) but
SHOULD be sent within a few seconds and MUST NOT take more than about 30 s; a later one finds no record and is
dropped, and the sender then sees no `0x13ED` at all (**UNVERIFIED** whether the original sender shows a timeout of
its own, reason: only the responder's sweep was followed). Whether the original recipient answers instantly or
waits for its user is **UNVERIFIED** (reason: the client's ack path was not traced).

When the recipient secondary acknowledges with `0x144F` (`03-secondary.md` §10.3: sender peer ID,
sender user name, 12-byte message ID, status text), R sends the packet `J`,`D` with at least 15
bytes and the status string (`SENT` …) NUL-terminated at offset 14; I turns it into `0x13ED`
(`03-secondary.md` §10.4) for the original sender. The original sends exactly **one** `J`,`D` for a PM: the tokens followed by the status string (vector `udp-orig-j-d`, 23 bytes for `SENT`); when the recipient's privacy settings reject the message the status text is `Message not allowed due to privacy settings.` (vector `udp-orig-j-d-privacy`) and the sender's client shows it. A responder that first sends the bare 14-byte transport `D` and then the status `D` (as the clean-room primary does) interoperates: the original initiator accepted it. The fields are VERIFIED; a PM is delivered even if the status
reply is not implemented, but then the sender sees no `0x13ED`.

### 11.4 M — transfer notices

**The `M` exchange is specified once, in `05-transfer.md` §3** (packet forms, state machine, timers, all five
subtypes including `0x1F68`/subtype 4 and `0x1F5E`/subtype 5, delivery failures). This file adds only the
envelope facts that the generic pattern of §11.1 fixes:

- The `M` packets are `A` (8 bytes), `B` (14), `C` (≥ 17: the subtype byte at offset 14, the body from
  offset 15) and `D` (14); both tokens are §9 tokens of `01-crypto.md`.
- R delivers to the **local secondary whose full name equals the target string** (own user first). If the
  target is unknown there is no reply, and the initiator's record fails as `05-transfer.md` §3.7 says.
- Initiator timers are those of §11.1 (8 s, 2 re-sends); a responder record lives 28 s; at most 512
  responder records and 1024 initiator records.
- The mapping of the five S→P messages to subtypes and to the P→S messages is the table at the head of
  `05-transfer.md` §3. R fills the "peer ID" field of the P→S message from the UDP datagram's source address
  (§3.3 here).

Evidence: VERIFIED against the original client's code in both directions, and **subtypes 1 and 4 captured
on the bed** between two original primaries (vectors `udp-orig-m-0` … `udp-orig-m-7`): a download request
`0x1F41` (downloader `foxtrot106_56610`, uploader `echo105_32934`) became `M`,`A` → `B` → `C` → `D`
with `C` = tokens, subtype `01`, flag `00`, line type `08`, strings `foxtrot106_56610\0`
`echo105_32934\0` `share\wpnptest-sample.mp3\0` (**sender, target, file**: confirmed) and was delivered
as `0x1FB8`; the uploader's answer `0x1F68` became a second transaction with subtype `04`, u32 IPv4 of the
uploader's secondary (network order), u16le its TCP port, then strings `echo105_32934\0`
`foxtrot106_56610\0` `share\wpnptest-sample.mp3\0` (sender = uploader, target = downloader) and was
delivered as `0x1FC2`. The peer ID strings placed into `0x1FB8`/`0x1FC2` were the source IP and UDP
port of the incoming datagram (`WinMX 0e4d12c61871` = 198.18.77.14, port 6257). The transport
`D` acknowledgements are 14 bytes (two tokens). Subtypes 2, 3 and 5 were later captured in interop runs (vectors `udp-orig-plain-m-2`, `udp-orig-plain-m-5`; subtype 3 = busy, built by the clean-room primary: sender, target, file, then the text `Busy (N in queue)`, accepted by the original, which then showed the follow-up subtype 5 position as "Remotely Queued").

### 11.5 L — browse (0x1B59)

I→R request after the generic A/B steps: not the generic C, see below.

1. `L`,`A`, token₁, user name (NUL), total length ≥ 9. R answers:
2. `L`,`B`, token₁ echo, token₂, then u16le **chunk count** (16 bytes total). If R does not know the
   user, the count is 0 and an error string follows at offset 16.
3. I sends `L`,`C`, token₁, token₂, u8 *n*, then *n* u16le **chunk indices** (the original asks for ≤ 10
   at a time, window ≤ 40 outstanding; R accepts packets of 16..256 bytes).
4. R answers each index with `L`,`D`, token₁, token₂, u16le chunk index, then the chunk data (≥ 43 bytes
   per datagram). I removes the index from its outstanding list, forwards the data to the browsing
   secondary (as `0x1BBC` entries, `03-secondary.md` §11) and requests more.
5. Timers: first answer within 8 s; all chunks within 40 s, else "Browse operation timed out." goes to the
   secondary. Cancel (`0x1B5A`) deletes the record.

Chunk contents: a slice of the browsed user's shared-file entries. Captured (vectors `udp-orig-l-a` … `l-d`): `B` carries the chunk count as u16le after both tokens, `C` is the two tokens, `n` (u8) and `n` u16le indices, `D` is both tokens, the u16le index, then the entries (path cstr, 16-byte hash, further binary fields). One chunk held the whole 1-file share. The exact chunk size is still UNVERIFIED.

### 11.6 H — rename notice

`H`,`A`, token₆, u16le old client ID (the number after the last `_` of the user's previous name),
old full name (NUL), new full name (NUL). Sent when a secondary's `0x038E` arrives, to the (IP, UDP
port) contained in that message; one packet only, no 'B'. **UNVERIFIED** receiver behaviour.

### 11.7 Responder records and overload

Each family bounds its pending records (J/L 64, M 512, K 128 outstanding on the initiator side); a
primary that is full simply does not answer. A packet that is too short or has an invalid token is
dropped silently.

## 12. Other primary duties

- **User table**: the primary resolves a user by full name among its sessions and its own user;
  whois and message routing depend on that.
- **File index of secondaries**: when asked to search (§10.2) the primary matches the files its
  secondaries announced (`03-secondary.md` §12), the originals use an in-memory ring of queued queries
  and a worker thread.
- **Own user**: a primary also behaves like a secondary user for itself (name, line type, shares);
  rename announces `0x039D` to its secondaries (`03-secondary.md` §7.5). The model is **exactly one** local user
  per node, the node's own client: it has a full name of the same shape as every other user (`<name>_<number>`,
  `05-transfer.md` §1), it is matched before the sessions of secondaries in every by-name lookup (PM, whois,
  browse, `M` transfers: §11), and its files are searched with the others (§10.2). An implementation SHOULD admit it outside the secondary
slot count and any per-address limit (a design choice, not a wire rule). VERIFIED that lookups try the own user
first and that there is one such user (original client); how the original chooses the number in its own name is
  **UNVERIFIED** (reason: not traced; a number outside the 10000–64999 range handed out to secondaries
  avoids any clash).
- **Free-slot reporting**: the spare counts in frame headers, 'A' packets and node records are the
  only load signal. Recompute at each use.

## 13. Minimal interoperable primary

An implementation can be useful with this subset:

1. Listen on TCP and UDP; handle `0x52` sessions (§8), including full-redirect (§8.4).
2. Implement UDP 'A'/'C' responder and the 'B'/'D'/'E' replies (§7) so others can find and link to you.
3. Accept `0x50` links (§5.1); implement frame parsing, duplicate test, delivery of P-frames `S T U V N B`,
   relay with hop limits (§5.5, §6).
4. Flood the P-frame `Z` every 300 s (the only periodic frame); create an `N` only when one of your
   secondaries sends `0x238D` (≤ 1 per 15 s); **write a keepalive to every link at least every 8 s**
   (§5.2), because originals close an idle link after ~12 s; answer searches by sending UDP `'N'`
   result datagrams (§10.3).
5. Deliver results arriving as UDP `'N'` datagrams to secondaries (`0x177A`).
6. Implement J K L M as responder and initiator (§11; `M` per `05-transfer.md` §3).

## 14. Vectors (`vectors/primary.json`)

Cases with source `original-client` were extracted from captures of original clients on the bed;
cases with source `derived` are built from the layouts. Kinds and fields:

| kind | source | fields |
|---|---|---|
| `plink_session` | original-client | `digit`, `connector_block`, `acceptor_block` (16 bytes each, as sent), `c2a_cipher`/`a2c_cipher` (first ≤ 96 ciphertext bytes after the handshake), `c2a_plain_frames`/`a2c_plain_frames` (decrypted frames, header + payload), totals. Decrypt with the `0x50` key schedule of `01-crypto.md` §4. `plink-handshake-idle` is a link with **no data in either direction** (the idle-close case); `plink-handshake-frames` carries frames |
| `udp_capture` | original-client | `type` (first payload byte), `src`, `dst`, `datagram` (ciphered, with its 4 prefix bytes), `payload` (decrypted). Cases: `udp-orig-A/B/C/E` (link set-up), `udp-orig-5/2/3/4` (seed exchange), `udp-orig-G` (channel announcement), `udp-orig-m-0..7` (two `M` transactions, §11.4) |
| `p_frame` | original-client (`pframe-orig-n/z/s`) and derived | `frame` (header + payload, hex), `payload`, `dup_checksum` (derived ones) |

Further kinds (derived):

| kind | fields |
|---|---|
| `p_frame` | `frame` (header + payload, hex), `payload`, `dup_checksum` (u32 as 8 hex digits, §5.5 step 3) |
| `node_record` | `record` (12 bytes, §3.2) |
| `udp_plain` | `payload` (cleartext, §7/§10/§11), `length`; the link packets also give `datagram_prefix_00000000` = the §4 cipher output (`01-crypto.md` §8) with an all-zero prefix |
| `n_to_177a` | `n_datagram`, `source_ip`, `source_udp_port`, `secondary_search_id`, `payload_177a` (§10.3 step 4) |

The tokens inside the vectors pass the `01-crypto.md` §9 validity check.

## 15. Open points (UNVERIFIED)

Verified on the bed (original primaries, captured): the `0x50`/`0x51` link handshake and the 17-byte
frame header; frames `N`, `Z`, `S` with hop counts 0–2 across the mesh; UDP `'A'`/`'B'`/`'C'`/`'E'`,
the legacy `'5'`/`'2'`/`'3'`/`'4'` exchange, UDP `'G'`; the triangle rule; the 12 s idle close; the
absence of any timer-driven `N`; the 300 s `Z`; `M` transactions of subtypes 1 and 4; own-address rule.

Still UNVERIFIED:

- UDP `'D'` (never produced on the bed: every responder had free slots); the meaning of the `0x1940`
  and `0x0001` constants (constant in every capture); UDP `'Q'`/`'R'`/`'S'`/`'T'` on the wire (the
  originals only started `'Q'` after a `'4'`; no responder answered); `'^'`, `'~'`, `'y'`, `'z'` and the
  lowercase packet layouts.
- The hop-8 `Z` keepalive of §5.2 (rules verified separately, the frame itself not sent).
- J (PM) string order and the `0x144F` reply; K (whois) and L (browse) were not exercised on the bed
  (the capture's chat traffic only), nor were `M` subtypes 2, 3, 5 and `H`; L chunk contents; the retry
  behaviour of `K` and `L` responders.
- `'B'` frames (not seen; condition for creating and for inserting unknown nodes); thresholds of the
  per-sender result limiter and the per-secondary search key; the case rule of user-name lookup;
  the `D`-reply record cap.
- Live network: no primary link was ever made there.
