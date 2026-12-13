# 02 – Peer caches and node discovery

A *peer cache* is a small server whose only job is to hand out the addresses of currently
reachable primary nodes, so that a new client or primary has somewhere to start. This document
covers the cache protocol (client and server side), the 12-byte node record, the cache seed list,
and the changes made by the WinMX Community Patch (host names, blocklist). Ciphers are defined in
`01-crypto.md`; node records inside WPN packets and UDP messages are described in `03-secondary.md`
and `04-primary.md`. Vectors: `vectors/peer-cache.json` (array of cases; `kind` is
`live_session`, `chain_encode` or `blocklist`).

## 1. Overview

* The TCP cache protocol is read-only for the client: there is no registration step on it. The only
  way the original client hands out addresses is the optional UDP `'Q'`/`'S'`/`'T'` exchange (§7), in
  which a node uploads its own node list in a UDP `'T'` datagram after a seed or cache answered
  `'S'`. No live cache ever answered a UDP `'Q'` (§2.1), so how the live caches fill their pool is
  **UNVERIFIED** (the TCP side is all that was observable; the UDP exchange got no replies).
* The original client also behaves as a cache itself when it is a primary with no free link slot: a
  connector that sent a `0x52` block is then answered with block `0x54` and a node list instead of a
  link (§6.2).
* A client keeps a *node cache*: a table of known primaries, one entry per IPv4 address, each with
  UDP port, TCP port, two small counters and a last-seen time.

## 2. Finding caches

### 2.1 Original seed names (dead)

The original client (3.54) seeds its node cache with nine pseudo-nodes with names of the form
`c352<N>.z130<K>.winmx.com`, `N` = 1..9 and `K` = 1 by default (a configuration switch selects
`K` = 1..6; its source is **UNVERIFIED**). These names no longer resolve; without the patch they are
useless. Each seed carries two ports:

| N | UDP port | TCP port |
|---|---|---|
| 1 | 7940 | 7950 |
| 2 | 7940 | 7951 |
| 3 | 7941 | 7952 |
| 4 | 7941 | 7950 |
| 5 | 7940 | 7951 |
| 6 | 7940 | 7952 |
| 7 | 7940 | 7950 |
| 8 | 7941 | 7951 |
| 9 | 7941 | 7952 |

Seeds are inserted into the node cache like any other node (counters `c1 = c2 = 0`), in random order,
and the client simply tries them as it would any primary using their TCP port. Retry cool-down per
seed: 180 s. When it tries a seed over UDP it waits 25 s for an answer before moving to the next.
Whether live caches answer on UDP 7940/7941 is **UNVERIFIED**: a single UDP `'Q'` query (§7) sent to
each of the four live caches got no answer in 4 s (one attempt only; a different packet might be
needed).

### 2.2 Community cache hosts (live)

A new implementation should not use the old names. Use the community names:

* `caches.winmxworld.net`: a CNAME for `caches.winmxconex.com`; at the time of the capture it
  resolved to four A records (87.208.58.127, 68.60.190.190, 84.19.186.186, 191.96.110.18). It
  accepts TCP on **7950, 7951 and 7952** (all three behave identically). VERIFIED live.
* The community patch carries a built-in list of 60 names: `cache0` … `cache9` under each of
  `winmxworld.net`, `winmxcache.com`, `winmxconex.net`, `winmxcache.net`, `winmxconex.com`,
  `mxpie.co.uk` (so e.g. `cache3.winmxcache.com`). Which of them resolve today was not checked
  individually (**UNVERIFIED**). An implementation should resolve `caches.winmxworld.net`
  first, then fall back to random names from this list; a client may also use any cache IP it
  learned elsewhere.

## 3. Cache session (client side)

TCP to a cache host, port 7950 (or 7951 / 7952). Timeouts used by the community patch's own client:
5 s for connect and for each read.

| Step | Direction | Bytes | Content |
|---|---|---|---|
| 1 | cache → client | 1 | greeting digit, ASCII `'0'`..`'9'` (live caches: `'8'`; WinMX: `'1'`). Value ignored. |
| 2 | cache → client | 16 | key block with ID `0x54` (`01-crypto.md` §3). Live caches send the **same block bytes in every session** (`3153e4ecdb1539ce0edcf9bf6fa9ae17`). The block is not needed for anything: the node list is decoded with the chain cipher (`01-crypto.md` §7), which uses only the IV. |
| 3 | cache → client | 12 | IV for the chain cipher (random) |
| 4 | cache → client | 12 × R | `R` encoded node records (`01-crypto.md` §7), `R` = 10 on live caches |
| 5 | cache closes the connection | | |

A live cache sends all of it immediately after the TCP connection is accepted (149 bytes in a
single burst) and does **not** read or require anything from the client. A client may therefore send
nothing. VERIFIED live: four caches, 12 sessions.

A client that talks to a WinMX primary instead (TCP 6699, §6.2) must send its own `0x52` block
(`01-crypto.md` §3.2) after the digit and before the answer block; the answer may be `0x53` (a normal
link follows) or `0x54` (cache mode: IV and records follow exactly as above). Both forms are
handled by the original client with the same record loop.

Client behaviour in the original client after the block is accepted: read 12 bytes (IV); then read 12
bytes at a time, decode each record, insert it into the node cache; stop when the peer closes the
connection or the idle timeout hits. A trailing partial record is ignored. The community
patch's client reads exactly `1 + 16 + 12 + 120 = 149` bytes and keeps the 10 records.

Vectors: `vectors/peer-cache.json`, `kind = "live_session"`: `raw_session` is the whole byte
stream received (digit, block, IV, records), `greeting_digit`, `block`, `block_id`, `iv`,
`decoded_records` (12-byte records after decoding), `nodes` (parsed form, see §4). Source
`live-capture`.

## 4. Node record (12 bytes, after decoding)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | IPv4, network order (first octet first) | `ip` | the node's address |
| 4 | 2 | u16 LE | `udp_port` | UDP port (usually 6257) |
| 6 | 2 | u16 LE | `tcp_port` | TCP port (usually 6699) |
| 8 | 1 | u8 | `c1` | counter 1 (see below) |
| 9 | 1 | u8 | `c2` | counter 2 (see below) |
| 10 | 2 | u16 LE | `age_s` | seconds since this node was last seen by the sender of the list |

`c1` / `c2`: the node's advertised **spare primary-link slots** (`c1`) and **spare secondary slots**
(`c2`), the same two numbers that primaries carry in every P-frame header and UDP `'A'` packet
(`04-primary.md` §3.2; VERIFIED against the original client: the values a primary writes into these
two bytes are exactly those counts, and a receiver stores them in the fields that hold them). A
receiver clamps both to at most 4 when it stores a record. Live caches send larger values (up to at
least 9); a cache's numbers are whatever its operator stored (**UNVERIFIED**: no cache source). The
original client decays stored counts by one step per 5 s of idle time (**UNVERIFIED**: the decay
period was read from the code only). The original client's WinMX-as-cache mode lists only nodes whose
`c2` is greater than 0, i.e. nodes that advertise a free secondary slot. A client that wants to
join as a secondary prefers records with `c2 > 0`.

The same 12-byte layout, *in clear*, is used by the node lists carried in WPN packet `0x03A1`
(inside the session cipher; live capture: 8 records, each `ip`, ports 6699/6699 or other, `c1`,
`c2`, `age`) and in UDP node-list messages; see `03-secondary.md` and `04-primary.md`. The chain
cipher applies only to the TCP cache session.

### 4.1 What the live lists look like

From the 120 records (12 sessions) captured: most are well-formed nodes
(`udp_port` 6257, `tcp_port` 6699), but also non-standard but plausible ports (8003/9003,
56257/56699), repeated entries within one list (and across lists), and junk entries such as
`tcp_port` 65535, or equal ports 50000/50000. Lists are unsorted; every session returns a different
random subset of the cache's pool. A client therefore should:

1. drop records with `ip` 0.0.0.0, a zero port, or `tcp_port` 65535;
2. de-duplicate by address;
3. treat every entry as a *candidate* only: in tests, some listed nodes did not answer on their TCP
   port at all (timeout or "no route"), and some closed the connection after reading the block.

(1–3 are recommendations, not behaviour of the original client, which inserts every record it
receives.)

## 5. Using the node list

To join, connect to a node's `tcp_port` as a secondary (handshake with ID `0x52`,
`01-crypto.md` §4) and fall back to the next candidate on timeout, refusal, or a closed connection
without an answer block. A primary that has no free slot answers `0x54` (cache mode): read its list,
merge the records, and move on. Multiple caches can be queried in a row; a session costs one TCP
connection of 149 bytes. VERIFIED live: records from caches were used to open secondary
sessions on many of the listed nodes.

## 6. Serving the cache protocol

### 6.1 Community cache server (what the live caches do)

For every accepted TCP connection (ports 7950–7952; any port is acceptable):

1. send one ASCII digit (any `'0'`..`'9'`);
2. send a 16-byte block built per `01-crypto.md` §3.2 with ID `0x54` (it may be generated once and
   reused);
3. generate 12 random bytes as the IV and send them;
4. choose 10 nodes from the pool and send them encoded per `01-crypto.md` §7, 12 bytes each;
5. close the connection. Doing steps 1–4 in one `send` is what live caches do; clients must tolerate
   TCP splitting it either way.

How the pool is built and aged is **UNVERIFIED** for the live service. A reasonable server: keep nodes
that recently answered a `0x52` probe and serve a random sample.

### 6.2 WinMX acting as cache (primary without a free slot)

When a primary has no spare link capacity and receives a `0x52` block, the original client:

1. has already sent the greeting digit `'1'` and read the connector's block;
2. sends, in one write: its `0x54` block, a 12-byte IV, then up to 240 bytes (20 records) of encoded
   records chosen from its node cache; only nodes with `c2 > 0` are eligible. Each record is:
   `ip`, the UDP-port word, the TCP-port word, `c1`, `c2`, `(now − last_seen) / 1000` as u16 (all as
   in §4);
3. closes the connection — **only after it has read the client's complete 16-byte `0x52` block**
   (VERIFIED on the bed). A server that writes the reply and closes while the client's block is still
   unread, or arrives after the close, makes the TCP stack answer the client's data with a reset (RST),
   which can discard the reply before the client reads it. A server implementation MUST read the 16
   bytes first (then write, then close). This applies to `04-primary.md` §8.4 as well.

If instead it has spare capacity, it answers `0x53` and runs a normal session. The decision rule is
a capacity test on its link tables (details in `04-primary.md`).

## 7. UDP node exchange

### 7.1 What a cache must answer on UDP (VERIFIED on the bed, original client)

A cache that only serves the TCP session of §6 is **not enough** for original primaries. The seed
bootstrap of the original is UDP and is addressed to the same hosts as the TCP caches:

- **Who sends.** Only a node running as a **primary** sends it (bed: an original primary sent, an original
  secondary sent no UDP to the cache at all). The sender uses its own UDP port (6257) as source.
- **Where.** UDP ports **7940 and 7941** of every cache host, one of the two chosen per attempt (both
  were used in alternation). A cache must therefore listen on both.
- **When.** While the primary has no (or too few) links: one `'5'` about every 10 s when nothing
  answers (observed gaps 10–11 s, 11 tries in the first 3 minutes of a run); after an answered exchange the
  next `'5'` follows within 2–4 s until the node knows enough peers.
- **What the cache does.** It runs the *responder* side of the legacy exchange of `04-primary.md` §7.6, as
  follows, with datagrams protected by the UDP cipher of `01-crypto.md` §8 (the 4 prefix bytes are random;
  a datagram that does not decode, or a `'5'` whose payload is not exactly 12 bytes, is dropped):
  1. receive `'5'`: `'5'`, token₁ (6 bytes, must pass the §9 token check of `01-crypto.md`), spare primary slots (u8),
     spare secondary slots (u8), the sender's TCP port (u16le), location (u8);
  2. reply `'2'` = `'2'`, token₁ echo, **token₂** (a fresh valid §9 token made by the cache); remember
     `(source IP, source port) → token₁‖token₂`;
  3. receive `'3'` = `'3'` + the same 12 bytes; accept only if the source address and all 12 bytes match what was
     remembered (the original sends it about 1 ms after getting `'2'`);
  4. reply `'4'` = `'4'`, the 12 bytes, **the sender's IPv4 address as the cache saw it** (4 bytes in
     dotted-quad order), `0x1940` (u16le), `0x0001` (u16le), then up to ~10 node records of §4 (12 bytes
     each; the stand-in used: UDP port, TCP port, `c1 = c2 = 2`, age 0). Bed examples: `udp-orig-5`, `-2`, `-3`, `-4`.
- **Why it matters.** The `'4'` is what gives the primary its **own public IP address** (`04-primary.md` §3.4 adopts it
  at once) and its first peers (it then runs the `'Q'` exchange of `04-primary.md` §7.5 with the cache).
  Without these answers the original keeps sending `'5'` forever (the 10 s cadence above) and never learns its own
  address from the seed.
- **Without it (bed experiment, same hosts, same node list: 198.18.77.11, .12, .21):**
  - TCP-only cache (`mx cache-serve`): the two original primaries never contacted each other (0 TCP SYN, 0 UDP
    datagrams between them in 3 min); the clean-room primary dialled both of them, but a keyword search by a
    secondary of one original primary returned **0 results** and the clean-room primary logged **0 searches received**.
  - Cache that also answers UDP as above: the originals linked to each other and to the clean-room primary within
    about 2 min, the same search returned the file, the clean-room primary counted the searches received.
  The causal link (no `'4'` → no own address → the original does not originate or relay floods) fits
  `04-primary.md` §3.4 but was not isolated further than "UDP answers off: mesh and search broken; on: working".
- **Secondaries.** A secondary needs only the TCP session of §6 (it takes the node list from it and logs in to the first
  primary that accepts). The UDP responder matters to primaries and to anything that has to *have* primaries
  (a new network, a bed).
- **Minimum a cache must implement for originals:** TCP 7950 (7951/7952 optional) per §6 including the drain rule of §6.2; UDP 7940 and
  7941 with the `'5'`→`'2'`, `'3'`→`'4'` exchange above. The `'A'`→`'B'`, `'C'`→`'D'` handshake of `04-primary.md` §7.1 is
  also answered by the bed cache and is harmless, but originals sent only `'5'` to the cache hosts.

### 7.2 The other UDP datagrams (reference only)

Besides TCP, the original client talks to seeds and caches over UDP with the datagrams `'Q'`, `'R'`,
`'S'` and `'T'`, protected by the §8/§9 primitives of `01-crypto.md`; the layouts and rules are in
`04-primary.md` §7.5. Summary: the client sends `'Q'`; a seed answers `'R'` (nothing more) or `'S'`;
on `'S'` the client sends `'T'` = `'T'` + 12 token bytes + up to 1200 bytes of its own 12-byte node
records (§4 layout, in clear inside the UDP cipher). The original client contains no code that
answers `'Q'` or processes `'T'`; those are seed-side roles. (VERIFIED from the client's code;
UNVERIFIED on the wire, because no live cache replied.)

## 8. The WinMX Community Patch

The patch is a replacement DLL (`oledlg.dll`) that the client loads in place of the Windows
component of that name; it hooks the client's socket calls. Nothing it changes is visible to remote
peers except the items marked "wire". All behaviours below were read from the patch's code; those
verified on the live network are marked.

### 8.1 Configuration file

`oledlg.ini` next to the client, created with defaults if missing. One option per line:

| Line | Default | Meaning |
|---|---|---|
| `/enablefilter` `<0|1>` | 1 | apply the blocklist (§8.3) |
| `/enableupnp` `<0|1>` | 1 | UPnP port mapping (§8.5) |
| `/showblocks` `<0|1>` | 1 | UI only: show a counter of blocked events |
| `/upnpreopen` `<seconds>` | 14400 | UPnP lease refresh interval |
| `/webaddr` `<host>` | `mainbar.winmxworld.com` | host of the client's news/ad bar (not protocol) |
| `/cache` `<host>` | (the 60 names of §2.2) | one per line; the cache host list |

### 8.2 Host-name redirection (wire: DNS)

* The cache list is loaded, then rotated by a random amount; each time a name is taken from it, the
  front entry moves to the back.
* Asynchronous host lookups (the client's route for the seed names): any requested name that contains
  the text `winmx.com` is replaced by the next cache host name. So all nine seed names of §2.1
  resolve to community caches; the ports stay those of §2.1 (7950–7952 TCP).
* Synchronous lookups: only the special name `blocklist` is replaced (by the next cache host name);
  everything else is resolved normally.
* `ws2_32.dll` variant (for third-party programs): a forwarding stub of all Winsock exports whose
  two host-lookup functions answer `127.177.32.66` for every name containing `winmx.com` and
  leave other names alone. It contains a list of cache names and old IP addresses that the traced
  code path does not use; its behaviour was only partly traced (**UNVERIFIED**).

### 8.3 Blocklist service (wire: TCP 7930)

The patch downloads a list of banned address ranges from a cache host.

1. Resolve `blocklist` (§8.2) and connect to TCP **7930**, 5 s timeout.
2. Read a **u32 little-endian** byte count `N` (no digit, no block, no encryption), then `N` bytes of
   text, 5 s per read.
3. On any error, retry after 60 s; after a successful load, refresh after 2 h (7 200 000 ms).
4. The text consists of lines ended by `\n`. Each line is `label`, then `:`, then the first address,
   `-`, the last address (dotted quads, inclusive). Labels may contain spaces and tabs
   (e.g. `ORG-NAME  \t:12.158.234.0-12.158.234.255`). Lines in which either address
   is 0.0.0.0 or is unparseable are skipped. There is no trailing marker.
5. An address is blocked if it lies in any range (compare as 32-bit integers).

VERIFIED live: all four caches serve it on 7930 (878 or 1053 bytes; first lines are ranges labelled
with a US ISP name, e.g. `12.158.234.0-12.158.234.255`). The list's purpose (an address filter against abusive hosts) is inferred from the code
(**UNVERIFIED**); no part of the WPN protocol requires an implementation to honour it, but a
compatible client may want to.

Vector: `kind = "blocklist"` in `vectors/peer-cache.json`: `raw_stream` (length field plus text, as
received), `length_field`, `range_count`, `ranges` (`[first, last]` dotted quads). Source `live-capture`.

Effect in the patched client (local only; nothing is sent differently on the wire):

* outgoing connects and incoming accepts with a blocked address are refused/closed;
* UDP datagrams to or from a blocked address are dropped, and an incoming UDP `'N'` datagram
  (search result, `04-primary.md` §10.3) that embeds a blocked address is dropped (which field the patch
  tests inside it: **UNVERIFIED**, the patch code was read only for the type check);
* on TCP, search-result packets (WPN message `0x177A`, see `03-secondary.md` §8.5) whose source address is blocked
  are replaced by an empty packet (type `0x04D2`) before the client sees them.

### 8.4 The patch's own cache client

For comparison, it is the minimal cache client: choose a cache host (half of the time a random
`cacheN` name), connect TCP 7950, read the digit, the 16-byte block (it must carry ID `0x54`), then
132 bytes (IV and 10 records), decode with the chain cipher and use the 10 records. All reads 5 s
timeout. VERIFIED to match live behaviour (the live session is exactly 149 bytes).

### 8.5 UPnP (brief)

If enabled, the patch discovers an Internet gateway (SSDP multicast to 239.255.255.250:1900), and
adds port mappings (description `WINMX<TCP|UDP>`, permanent lease) for the client's bound TCP and UDP
ports; the mapping is renewed every `/upnpreopen` seconds. It changes nothing in the protocol.

### 8.6 Other patch behaviours

The patch can also check received WPN packets (it has its own copy of the session cipher, which is
the one of `01-crypto.md` §5) and rewrites a packet of type 400 (decimal, `0x0190`: a chat redirect, `06-chat.md` §5.13) with length ≥ 61 into type
210 (`0x00D2`, a system line, `06-chat.md` §5.11), so that the client prints a redirect instead of following it; this local filtering is a content filter for the UI and is not part of the protocol.
