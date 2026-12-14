# 03 — Secondary ↔ primary session

This file specifies the TCP session between a **secondary** (an end-user client that searches and
downloads) and a **primary** (a network node that holds the secondary's shared-file index and
answers searches). Everything here was observed against live primaries or taken from the original
client; anything not confirmed is marked **UNVERIFIED**.

Ciphers, key blocks and the stream cipher are specified in `01-crypto.md`. Transfer messages
`0x1F40`–`0x1FFF` and the whole file-transfer protocol are in `05-transfer.md`; the file hash and
the shared-file metadata semantics are also there. Channel-list messages (`0x238D`, `0x238E`) are
in `06-chat.md`. What a primary does with a search after receiving it (flooding to other primaries)
is in `04-primary.md`.

Vectors for this file: `vectors/secondary.json`. Every vector has `name`, `source`; message vectors
have `direction`, `id` (number), `payload` (hex, without the 4-byte header), `packet` (hex, header
plus payload) and, where useful, `fields` (the decoded values). The vector `session-stream-login`
carries a whole cipher session (key blocks, ciphertext and plaintext) and is the test for §2 and §3.

## 1. Terms

| Term | Meaning |
|---|---|
| secondary | the client that connects to a primary as a leaf |
| primary | the node accepting the connection; also called the secondary's *host* |
| client ID | 16-bit number the primary assigns to a secondary at login; only unique per primary |
| user name | `base name` + 3 digits + `_` + decimal client ID, e.g. `SpecProbe123_10927` (§4) |
| peer ID string | 18-character ASCII text identifying a primary: `"WinMX "` followed by 12 lowercase hex digits (§5) |
| line type | connection-speed enum of the user, 0–10 (§6) |

All integers are little-endian unless stated. Strings are byte strings terminated by a single NUL
byte (`0x00`); the character set is an unspecified 8-bit code page (high bytes occur in real user
names and file names). Treat strings as opaque bytes, compare them bytewise, and never apply any
Unicode conversion. IPv4 addresses inside messages are 4 bytes **in network order** (first octet
first) unless stated otherwise.

## 2. Connection setup

The secondary opens a TCP connection to the primary's TCP port (default **6699**). The primary is
the *acceptor* in the handshake of `01-crypto.md`:

1. The primary sends one ASCII digit immediately after accepting. Live primaries send `0x31` (`'1'`).
2. The secondary sends its 16-byte key block. A secondary uses block **ID `0x52`**.
3. The primary answers with its own 16-byte key block (ID `0x53`).
4. Both directions are encrypted from here on with the stream cipher whose keys are derived from the
   primary's block (the "acceptor block") as specified in `01-crypto.md`; the secondary uses the
   *secondary* variant of the key derivation, i.e. the one used with connector ID `0x52` /
   acceptor ID `0x53`.

A block with ID `0x57` is **not** a secondary-session handshake: it is the handshake of a chat client
(`06-chat.md` §2), accepted on the primary's port only by nodes that host a chat channel. A secondary
session always uses `0x52`.

If the handshake is not complete within **8 seconds** of connecting, the original secondary closes
the connection; a secondary SHOULD use the same limit.

A secondary does not send anything before the primary's digit and block have arrived; the first
encrypted packet it sends is `0x03E9` (§7.1). Vector `session-stream-login` shows the exact bytes.

## 3. Framing

After the handshake the TCP stream is a continuous byte stream (one cipher stream per direction, the
cipher state is never reset) carrying packets back to back:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 2 | u16le | type | message ID |
| 2 | 2 | u16le | length | number of payload bytes that follow |
| 4 | length | bytes | payload | message body, layout depends on `type` |

- The 4 header bytes and the payload are all encrypted; decrypt the stream first, then split.
  Packets may be split over TCP segments or share one; keep a reassembly buffer.
- `length` is below 4000 (`0x0FA0`). A receiver drops the connection when it sees `length >= 4000`.
  A sender MUST keep `length <= 3999` (the original sender refuses `length > 4000`).
- Messages are not acknowledged at the protocol level, except where a message below says so.
- **Unknown message IDs are silently ignored** by both sides (the payload has been consumed by the
  framing, so no resynchronisation is needed). A malformed payload of a *known* ID is either
  ignored or, for some messages (marked below), causes the receiver to close the connection.
- **Trailing bytes** (VERIFIED against the original client's and primary's parsers; answers an item
  of `QUESTIONS.md`): parsers of string-based messages read their fields in order and require only
  that the last field *ends inside* the payload; bytes after it are ignored. This holds for the
  messages checked: P→S `0x177A`, `0x138A`, `0x1BC6`/`0x1BD0` and S→P `0x1389`. A message
  with fixed-length fields demands the exact length instead: S→P `0x03E9` (`n + 5`), `0x0FA1` (`n + 35`),
  `0x1772` (24), S→P `0x038E` (`n + 7`: the string with its NUL, 4 IP bytes, 2 port bytes; a payload of any
  other length is dropped **silently**, the connection stays open), and P→S `0x0460` (2); `0x03A1` takes
  `⌊length/12⌋` records. A sender MUST send every
  message at exactly the length given in its table (no padding); a receiver SHOULD ignore trailing
  bytes on the tolerant messages and SHOULD NOT reject them on the others of this file, because
  those were not individually checked (**UNVERIFIED** for them).
- A primary processes packets of one secondary in order. Primary-side send queues treat IDs
  `0x0FA1`–`0x0FA9` (index upload) as low priority; they are only transmitted when the normal queue
  is empty, and are dropped when that low-priority queue exceeds 16384 packets. A secondary SHOULD
  throttle its index upload (§9) rather than rely on this.

Example (decrypted): `e9 03 0e 00 | 53 70 65 63 50 72 6f 62 65 00 07 00 00 00` is message
`0x03E9`, length 14 (vector `login-3e9`).

## 4. User names

The user name of a secondary is built by the **primary**, not by the secondary:

1. The secondary sends a *base name* in `0x03E9`. It MUST be at most 61 bytes (the primary closes the
   connection if longer).
2. The primary truncates the base name to 40 bytes.
3. If the name is shorter than 2 bytes the primary appends a random decimal number (in the range
   1050–9477), and goes on with step 4 on the result.
4. If the (truncated) name is at least 5 bytes long **and** its last three bytes are ASCII digits,
   the name is kept. Otherwise a random 3-digit number (105 to 956, written in decimal without
   padding) is appended to the name truncated to 40 bytes.
5. The full user name is `name` + `"_"` + decimal text of the client ID, e.g.
   `SpecProbe123_10927`, `file.share.01.346_26413`, `SHELL-ROBY000_29868`. The client ID is
   **assigned by the primary** (§7.3): a number from 10000 to 64999, i.e. always exactly five decimal
   digits; see "What a primary must assign" below.

So a base name should already end with three digits (the original client enforces this in its
settings dialog); a secondary that wants a stable name MUST do that itself, because the random
suffix would change per login. Observed: sending `SpecProbe123` yields `SpecProbe123_<id>`;
sending `SpecProbe` yields a name with 3 extra random digits between the base and `_`.

The full user name is what appears in search results (§8), whois, browse, PMs and chat. The suffix
after the last `_` identifies the connection on the primary and is the client ID in decimal.

**Shape of a full name.** Because step 4 guarantees a base name of ≥ 5 bytes ending in three digits and
step 5 appends `_` and five digits, every full name produced by the original primary has the form
`<nick ≥ 2 bytes><DDD>_<DDDDD>` (the base name is at least 5 bytes with 3 digits at its end; then
`_` and 5 digits: 11 to 49 bytes in all). Stock chat hosts in their default mode require exactly this tail
(`06-chat.md` §3.4); a name that lacks it cannot join such a channel.

**What a primary must assign** (so that its secondaries can join stock chat rooms):

1. Apply steps 2–4 so the base name ends in three ASCII digits and is ≥ 5 bytes.
2. Choose the client ID uniformly from 10000..64999 (so it has exactly five digits), different from every
   other session on that primary and from the primary's own client ID; re-draw on a collision.
   (VERIFIED against the original client: it computes 10000 + (random number mod 55000) and re-draws
   on a clash.)
3. Send the ID in `0x0460` (§7.3) and store the full name.

**Case.** Names are opaque bytes for WPN routing: a node must copy a name byte for byte wherever it
passes it on (search results, whois, PMs, browse, chat). Whether a primary's own *lookup* of a name
(whois, PM, browse, transfer routing) folds case is **UNVERIFIED**: the string-comparison routine used
there was not isolated in the original client. Chat hosts compare nick text ignoring case
(`06-chat.md` §3.4). A primary SHOULD therefore refuse or rename a login whose full name equals another
current name ignoring ASCII case, so that no ambiguity can arise whichever rule peers use.

## 5. Peer ID strings

Messages that address a user on another primary (whois, PM, browse) carry the **peer ID string** of
that user's *primary* followed by the user name. Format:

`"WinMX "` + 8 hex digits + 4 hex digits, lowercase, 18 characters in all (NUL-terminated on the wire).

- The 8 hex digits are the primary's IPv4 address read as a `u32le` and printed as hex. In other
  words the octets appear **reversed**: for the bytes `ad 19 75 4a` the text is `4a7519ad`.
- The 4 hex digits are the primary's UDP port as a `u16le`, printed as hex: port bytes `70 b1`
  (= 0xB170) give `b170`; the default UDP port 6257 gives `1871`.
- Example: `WinMX 4a7519adb170` (from vector `whois-1389`).

The IP and port come from the search result (the "primary IP" and "UDP port" fields of `0x177A`) or
from the user list that shows the user. To address a user on the secondary's own primary, use that
primary's own IP and UDP port (verified live: a secondary can whois itself that way).

## 6. Enumerations

### 6.1 Line type

| Value | Meaning |
|---|---|
| 0 | Unknown |
| 1 | 14.4K |
| 2 | 28.8K |
| 3 | 33.6K |
| 4 | 56K |
| 5 | 64K ISDN |
| 6 | 128K ISDN |
| 7 | Cable |
| 8 | DSL |
| 9 | T1 |
| 10 | T3 or faster |

Values above 10 are shown as Unknown by the original client. A line type is a `u16le` in `0x03E9`
and `0x138A`, a single byte (only the low 4 bits are significant, receivers mask with `0x0F`) in
`0x177A`. The minimum-line-type filter of a search (§8) uses the same numbers.

### 6.2 Queue status string

Each secondary publishes how many upload slots it has free, as text:

`"<9000 + free slots, 4 digits> <free> of <total> available"`

Observed: `9001 1 of 1 available`, `9002 2 of 2 available`, `9048 48 of 50 available`. The leading
number is `9000` plus the free slots (so it is above 9000 when a slot is free). When slots are
exhausted and users are waiting, the number is below 9000 (9000 minus the queue length) and the text
carries the queue length — **UNVERIFIED** exact text (the original client uses a format of the form
`"<n> in queue (<free> of <total> available)"` according to community documentation only). A primary
requires that text to be at least 12 bytes long and to end with `available` or `available)` (§7.2).

## 7. Login and session messages

### 7.1 Login sequence

```
S→P  0x03E9  name, line type, port
P→S  0x0460  client ID                      (within ~0.5 s)
S→P  0x0384  queue status                   (recommended; searching works without it)
S→P  0x038D  user name                      (optional, see §7.6)
S→P  0x0FA1 …  file index upload            (empty share: nothing)
P→S  0x03A1  alternative primaries          (first after ~30 s, then every 30 s)
```

A secondary may issue searches as soon as it has received `0x0460` (live-verified, also without
`0x0384`). The primary never sends anything else unprompted except `0x03A1`, `0x039D` (primary
renamed itself, §7.5), PM deliveries (§10) and keepalives (§7.7).

If the primary does not like the login (name longer than 61 bytes, wrong payload length) it simply
closes the TCP connection without any message.

### 7.2 `0x03E9` login — S→P

Sent once, directly after the handshake.

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n+1 | string | name | base name, NUL-terminated, n ≤ 61 (§4) |
| n+1 | 2 | u16le | line type | §6.1 |
| n+3 | 2 | u16le | port | TCP port on which the secondary accepts incoming transfer connections; 0 if it cannot accept connections (firewalled) |

Total payload length MUST be exactly `n + 5`; the primary closes the connection otherwise. A
primary treats `port == 0` as "firewalled" and tags that secondary's forwarded searches
accordingly. Example: vector `login-3e9`. A zero port was used in all live tests and was accepted.

Reaction: the primary assigns a client ID, builds the user name (§4) and answers `0x0460`.

### 7.3 `0x0460` client ID — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 2 | u16le | client ID | the ID assigned to this connection by the primary (10000–64999, §4) |

Payload length is exactly 2 (anything else is ignored by the original client). Example:
`60 04 02 00 c7 91` (client ID 0x91C7 = 37319). The client ID is the number after the final `_` of
the user name. After `0x0460` the original client sends `0x0384` and starts its index upload.
IDs seen live look random (not sequential), consistent with the uniform draw of §4.

### 7.4 `0x0384` queue status — S→P

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | bytes | status | queue-status text (§6.2), **no NUL terminator**; length = payload length |

The primary accepts at most 200 bytes. A primary that receives a `0x0384` whose text is shorter than
12 bytes or does not end with `available` / `available)` marks the connection as bogus and ignores
every later packet from it (the connection stays open) — **UNVERIFIED** live (derived from the
original primary code). The secondary resends `0x0384` whenever its slot count changes. The primary
returns the latest text to whoever whois-es the user (§9) and with every search result (§8).

Example: vector `queue-status-384` (`9001 1 of 1 available`).

### 7.5 `0x039D` primary renamed — P→S

Sent to every secondary when the primary itself changes its user name. Layout:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | string | old name | NUL-terminated, ≤ 61 bytes |
| var | var | string | new name | NUL-terminated, ≤ 61 bytes |
| var | 4 | bytes | IP | primary IPv4, network order |
| var+4 | 2 | u16le | UDP port | primary's UDP port |

Reaction of the original client: it replaces the name and address it remembers for its primary. The
message was not seen live (**UNVERIFIED**, layout from the original client).

### 7.6 `0x038D` and `0x038E` name notifications — S→P

`0x038D`: payload = a name, NUL-terminated, at most 96 bytes. The primary only stores the text in the
connection record; it sends no reply and **does not use it for the user's visible name** (that comes
solely from `0x03E9`, §4; search results, whois and chat never show the `0x038D` text). The one
consumer of the stored text is the rename notice triggered by `0x038E` (below): it is sent as the
"old full name" of that notice (`04-primary.md` §11.6). If it was never sent the stored text is empty.
A secondary therefore does **not** need `0x038D` unless it also sends `0x038E`; an implementation
should send `0x038D` only when it intends to send `0x038E` later (live-verified: logins without
`0x038D` work, searches and whois included). (original client + primary code)

`0x038E` (sent when a secondary renames itself while it is waiting in a remote upload queue):

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n+1 | string | previous full name | NUL-terminated, n ≤ 61; must contain `_` followed by the decimal client ID the user had on that other primary — the primary reads that number into the rename notice, and sends **no notice at all** if the name has no `_` |
| n+1 | 4 | bytes | IP | IPv4 of the secondary's primary, network order |
| n+5 | 2 | u16le | UDP port | UDP port of that primary |

Payload length MUST be exactly `n + 7` and ≤ 96, and `n` ≤ 61: a longer payload (trailing bytes included) is
ignored without reply (VERIFIED against the original primary's parser; unlike the tolerant messages of §3, this is an
exact-length message). The primary then rewrites the queued entries of that user
(previously announced name → new name). Not exercised live (**UNVERIFIED**).

### 7.7 Keepalive and idle handling

- Message `0xFDE8`, empty payload, either direction: pure keepalive, no reply. A live primary accepted
  one from a secondary without complaint.
- A primary closes the TCP connection when it has **not received any packet for 120 seconds**
  (live-verified: a secondary that sent only `0x03E9` was disconnected 121 s after login, while still
  receiving `0x03A1`). Therefore a secondary MUST send a packet at least every 60 s when otherwise
  idle. Live-verified: sending an empty `0xFDE8` every 60 s kept a session open for 260 s (the
  session stayed up to the end of the test), so `0xFDE8` does reset the primary's idle timer. The
  original client's own `0xFDE8` timer (300 s of silence) is longer than the primary's limit; how the
  original client avoids being dropped when idle was not determined (**UNVERIFIED**). A new
  implementation should use the 60 s interval.
- A primary sends `0xFDE8` if it has sent nothing for 90 s. Because of `0x03A1` (every 30 s) this
  does not happen in practice.
- The original secondary closes the connection if it receives nothing for 360 s; it sends `0xFDE8`
  after 300 s without sending.
- When the TCP connection drops, the secondary must reconnect (to another primary from the
  `0x03A1` list, §7.8 or the peer cache). Searches and browses in flight are lost.

### 7.8 `0x03A1` alternative primaries — P→S

Sent by the primary 30 s after login and then every 30 s (vector `alt-nodes-3a1`: 8 records).
The payload is a plain array of 12-byte records; the count is `⌊length / 12⌋`. A receiver processes
that many records and **ignores any remainder** of fewer than 12 bytes (VERIFIED against the original
client's handler, which divides the length by 12 and reads no further). It does not cap the count on
receipt. The primary sends up to 8 in one packet (96 bytes; `04-primary.md` §8.3); a sender SHOULD NOT
send more than 8 because nothing larger was ever observed.

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | bytes | IP | primary IPv4, network order |
| 4 | 2 | u16le | UDP port | usually 6257, but any value occurs |
| 6 | 2 | u16le | TCP port | usually 6699 |
| 8 | 1 | u8 | spare primary slots | free primary-link slots of that primary (observed 0 and 2). VERIFIED against the original client: it stores this byte in its node table's spare-primary field |
| 9 | 1 | u8 | spare secondary slots | free secondary slots (observed 1 to 4); same table, spare-secondary field |
| 10 | 2 | u16le | reserved | always 0 in captures |

Example record: `47 ac a3 35 | 2b 1a | 2b 1a | 00 04 | 00 00` = 71.172.163.53, UDP 6699, TCP 6699.
Purpose: a secondary keeps these as fallback primaries when its primary disappears. The record
has the same shape as a peer-cache node record (`02-peer-cache.md`). Meaning of the last four bytes
is **UNVERIFIED** (no reaction in the original client was found).

## 8. Search

### 8.1 `0x1771` keyword search — S→P

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | u32le | search ID | chosen by the secondary, echoed in every result |
| 4 | 1 | u8 | min line type | results from users with a lower line type (§6.1) are dropped; 0 = no restriction |
| 5 | 1 | u8 | reserved | 0 |
| 6 | 1 | u8 | media code | §8.3; 0 = any file |
| 7 | 1 | u8 | reserved | 0 |
| 8 | n+1 | string | keywords | search words, NUL-terminated (§8.4) |
| n+9 | m+1 | string | second string | NUL-terminated; empty (a single `00`) for a normal search |

Both strings must be at most 400 bytes; the primary closes the connection otherwise. A search with
an empty keyword string is pointless and may be dropped.

Limits the primary applies to one secondary connection (original primary code; the cap numbers
for results are in `04-primary.md` §10.2):

- **Throttle.** The primary keeps **10** timestamped slots per connection, each holding a checksum of the
  query bytes (the strings, XOR-folded into 32 bits). A search is **silently dropped** when no slot
  is older than 60 s, or when the same checksum already sits in 4 slots younger than 60 s. So: at
  most 10 searches per minute in total and at most 4 identical queries per minute (VERIFIED against the
  original primary's limiter; an earlier draft of this file said 50, which was wrong). Both `0x1771`
  and `0x1772` pass through this check.
- **Active searches.** Only 8 searches per connection are tracked at a time (the table is keyed by
  the search ID you sent). When a 9th search arrives the whole table is emptied and restarted, so
  results of older searches that are still arriving are no longer relayed (they are dropped by the
  primary). A client should therefore keep at most 8 searches open, and treat the newest as live.
- **Result volume.** The primary does not cap what it relays to a secondary. Each responding
  primary contributes at most 40 results per query (`04-primary.md` §10.2) and a keyword search
  reaches many primaries, so thousands of results from hundreds of users can arrive within the 15–20 s
  window (observed by an implementer: 3789 results from 245 users). A search that "stops early"
  is therefore not a cap on the secondary session: it is the stop list (§8.4: silently nothing), the
  throttle above, the 16 s lifetime of the query in the network, or the table of active searches.

Community documentation shows an additional `00` byte in front of "min line type"; **that is not
what live primaries accept**: with the 4-byte layout above, setting the first byte to 10 returned
only line-type-10 users and setting the media byte to 3 returned only `.avi` files (live). Example:
vector `search-keyword-1771`: `02 00 00 00 | 00 00 00 00 | 6c 69 6e 75 78 00 | 00`.

Reaction: the primary searches its own index, forwards the search to other primaries (see
`04-primary.md`; in that forwarding the search is marked "secondary can accept connections" or not,
depending on whether the `0x03E9` port was nonzero) and sends results as they arrive as `0x177A`
(§8.5). The primary limits query rate per secondary (10 per 60 s, see the throttle rule above); a client MUST NOT send
more than 10 searches in any 60 s window, or the excess is lost without notice.
There is **no end-of-search message**: results simply stop; searches in the original client time out
on the client side, in practice after about 15–20 s. Live: results arrived between 0.5 s and 7 s
after the query. The primary discards queued remote queries older than 16 s.

### 8.2 `0x1772` hash search — S→P

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | u32le | search ID | |
| 4 | 1 | u8 | min line type | as above |
| 5 | 1 | u8 | reserved | 0 |
| 6 | 1 | u8 | media code | 0 |
| 7 | 1 | u8 | reserved | 0 |
| 8 | 16 | bytes | digest | the 16-byte file digest (first 16 bytes of the file hash, `05-transfer.md`) |

Payload length is exactly 24. The result is the same `0x177A` stream. Live: sending only the
16-byte digest of a file found by a previous search returned that file again, from the same owner
(vector `search-hash-1772`).

### 8.3 Media code (byte 6 of `0x1771`)

This is the **only** table of file-type codes in the protocol: the media code is a byte of the search
request (and, unchanged, of the `S`/`T` frames that carry it between primaries, `04-primary.md` §10.1).
There is no separate "file type" field in the shared-file index (§12) or in results; the primary decides
from the extension of each indexed name. `05-transfer.md` §7 refers here.

Derived from the original primary's matcher; only codes 0, 1 and 3 were exercised live (marked
**live**). "ext" means the file name's extension, compared case-insensitively **UNVERIFIED** (case
handling not tested).

| Code | Selects |
|---|---|
| 0 | any file (**live**) |
| 1 | any file whose extension is not `mp3` (**live**: pdf and txt were returned) |
| 2 | `mp3` only |
| 3 | video: `avi`, `asf`, `mpg`, `mpeg` (**live**: only `.avi` returned) |
| 4 | pictures: `jpg`, `jpeg`, `gif`, `png` |
| 5 | `htm`, `html` |
| 6 | `txt`, `rtf` |
| 7–11 | not defined; the original primary matches nothing |
| 12 | audio: `wav`, `au`, `aif`, `aiff`, `mpc`, `mid`, `midi` |
| 13–26 | `mp3` with bitrate **at least** L[k] where k = code − 13 |
| 27–40 | `mp3` with bitrate **equal to** L[k], k = code − 27 |
| 41–54 | `mp3` with bitrate **at most** L[k], k = code − 41 |
| 55 | extension `wsx` |
| 56 | extension `clr` |
| 57 | `mp3` or `ogg`, any bitrate |
| 58 | archives: `iso`, `exe`, `zip`, `rar`, `r00`–`r99` |
| 59 | `ogg`, any bitrate |
| 60–73 | `mp3` or `ogg` with bitrate at least L[code − 60] |
| 74–87 | `mp3` or `ogg` with bitrate equal to L[code − 74] |
| 88–101 | `mp3` or `ogg` with bitrate at most L[code − 88] |
| 102–115 | `ogg` with bitrate at least L[code − 102] |
| 116–129 | `ogg` with bitrate equal to L[code − 116] |
| 130–143 | `ogg` with bitrate at most L[code − 130] |

Bitrate ladder L (kbit/s, 14 entries): 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320.
Bitrate comparisons use the bitrate in the file's metadata (§11). The groups from 13 on are
**UNVERIFIED** in detail (read from the original matcher; the `ogg`-only groups in particular have
irregularities in the code that could not be resolved), but the code values are the ones the
original UI sends. Unknown codes select nothing.

### 8.4 Keyword syntax

What was observed live: a plain word matches when it occurs in the file's full stored path (shared
folder name, sub folders and file name), ignoring case (the word `linux` matched
`Books\Networks & computers\Advanced Linux Networking.pdf`). Everything else in this section was read
from the original primary's matcher and is **UNVERIFIED** (the matcher is long and was not exercised
beyond plain words; a primary written from this text will accept every query that the original
accepts, but may differ on exotic input):

- The primary lower-cases ASCII `A`–`Z` in the query before matching (a letter directly after a byte
  ≥ 0x80 is left alone). Indexed paths are compared in lower case.
- The query is split into terms at **spaces**. Double quotes group a phrase: the text between a
  pair of `"` is one term including its spaces. A term may start with `-` (the term must **not**
  occur) or with `~` (match as a plain substring, no word-boundary rule); a lone `-` is an ordinary
  term. A term whose first byte is ≥ 0x80 is also matched as a plain substring.
- Default term matching is by word: the term must start at the beginning of an alphanumeric run of the
  path (the byte before it is not a letter or digit) and must end there or be followed by at most one
  more letter/digit and then a non-alphanumeric byte (so `network` finds `Networks`, but `net` does not
  find `Networks`). The original checks terms in the order typed, each starting where the previous one
  ended; an implementation SHOULD accept any order.
- At most 8 terms are collected from a query when the media code byte of the search frame is `0xFF`
  (an internal mode; the frame the client sends carries a code from §8.3 and is not affected). For
  all codes ≤ 0xFE, nothing in the original bounds the term count other than the 400-byte string
  limit.
- **Stop list.** A query is evaluated only if at least one term is two or more bytes long and is
  not on the built-in stop list; otherwise the primary silently returns nothing. The stop list does
  **not** remove the stop words from the match: a query `the linux` still requires `the` in the path.
  The list (all lower case, 82 entries): `albu album an as asf at av avi bm bmp cl clr do doc documen
  document documents dr ex exe ft ftp gi gif he ht htm html htt http in is iso it its jp jpe jpeg jpg
  liv live mo mov mp mp1 mp2 mp3 mp3s mpe mpeg mpg mr musi music my of og ogg on ra rar rt rtf th the ti
  tif tiff to tx txt winm winmx wm wma wmv ws wsx xl xls zi zip`. (Several entries are truncated forms
  of other entries; the original lists both. An implementation SHOULD use the list as given.)
  A secondary that sends only such words gets no results and no error.
- Results per query are capped at 40 (`04-primary.md` §10.2).
- The second string is not used by the primary for ordinary searches (send it empty).
- The original client's search dialog also accepts the text form `HASH>` followed by 32 hex digits;
  the client turns this into `0x1772` before sending — the wire never carries that text.
- There are no wildcards and no boolean operators on the wire. (The text "AT LEAST … BITRATE …"
  that the original UI shows is a display convention only.)

### 8.5 `0x177A` search result — P→S

One packet per matching file.

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | u32le | search ID | the ID from the query |
| 4 | 4 | bytes | primary IP | IPv4 (network order) of the primary the file's owner is attached to |
| 8 | 2 | u16le | primary UDP port | UDP port of that primary |
| 10 | 5 | bytes | relay tag | the byte `'N'` (0x4E) followed by the 4-byte sequence number (u32le) of the P-frame that carried the search to the primary that answered (`04-primary.md` §10.3). Receivers ignore it; a primary generating `0x177A` copies it from the result datagram. Live values look like `4e xx 04 00 yy`: the counter bytes (24 bit) then a random byte |
| 15 | p+1 | string | path | file path with `\` as separator, e.g. `Books\Networks & computers\x.pdf`; NUL-terminated |
| 16+p | 20 | bytes | file hash | `05-transfer.md`: 16-byte digest followed by the file size as u32le |
| 36+p | 4 | u32le | size | **available size** in bytes (the `size` of `0x0FA1`, §12.1; equals the size inside the file hash for a complete file) |
| 40+p | 1 | u8 | meta length | number of bytes between this byte and the line-type byte: 0 = none, 11 = a metadata block |
| 41+p | meta length | bytes | metadata | when meta length is 11 and the first byte is `'M'`, the block below; any other length is skipped unread |
| next | 1 | u8 | line type | low 4 bits = owner's line type (§6.1); receivers mask with `0x0F`; high bits 0 in all captures |
| next+1 | 4 | bytes | owner IP | IPv4 (network order) of the owner, used for pings |
| next+5 | q+1 | string | user name | owner's full user name (§4), NUL-terminated |
| var | r+1 | string | queue status | owner's current `0x0384` text (§6.2), NUL-terminated |

(`p` is the path length without the NUL, so offsets after the path assume the NUL at `15+p`.)

Metadata block (meta length = 11):

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | tag | `0x4D` (`'M'`) |
| 1 | 2 | u16le | bitrate | kbit/s |
| 3 | 4 | u32le | frequency | Hz |
| 7 | 4 | u32le | duration | seconds |

**Receiver rules** (VERIFIED against the original client's result parser; answers `QUESTIONS.md` items
on meta length, line-type bits and trailing bytes):

- The meta-length byte *v* says how many bytes lie between it and the line-type byte. A receiver
  always skips exactly *v* bytes, whatever *v* is. If the packet ends before those *v* bytes, the
  result is dropped.
- The metadata is read only if *v* is 11 **and** the first of those bytes is `'M'`; otherwise
  (including every other value of *v*) the file takes the defaults 24 kbit/s, 16000 Hz, 600 s (the values
  a secondary uploads for non-audio files, §9.2).
- Line type: only the low 4 bits are used (`byte & 0x0F`); the high 4 bits are ignored and are 0 in all
  captures. A sender sends 0 there. Implementations need not keep the high bits.
- If the packet ends before the queue-status string is complete (before its NUL), the result is
  dropped. Bytes after the queue-status string are ignored; a primary relaying a result passes the
  bytes through unchanged.

The primary rewrites the leading search ID into the ID the secondary chose; one query yields
results from the primary's own index as well as from remote primaries (remote results carry that
remote primary's own IP and port). Results for IDs the secondary does not know SHOULD be ignored.
Duplicates can occur across primaries. The "primary IP/port" and "user name" pair is exactly what
a later whois, PM, browse or download request must carry (§5, `05-transfer.md`).

Example (vector `search-result-177a-1`, decoded): searchID 1; primary 173.25.117.74, UDP 0xB170;
tag `4e de 04 00 c1`; path `Specialshares\[Tool]WinMX and Utatane on Ubuntu Linux.txt`; hash
`fcf684db6da7ccdd101721f6d9e0bfd2d1150000`; size 5585; meta length 0; line type 7; owner IP
84.77.42.37; user name bytes `ab a4 a3 ef` + `zard-` + `a3` + `ix` + `a4 bb` + `666_19222` (non-ASCII bytes kept as they are); queue status
`9002 2 of 2 available`.

### 8.6 `0x1775` stop search — S→P

Payload: the search ID (u32le), 4 bytes. The primary stops forwarding results for it. Sent by the
original client when its Stop button is pressed. Not exercised live (**UNVERIFIED** reaction beyond
the layout). Results that arrive after it SHOULD be ignored.

## 9. Information about users

### 9.1 `0x1389` whois — S→P

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 19 | string | peer ID | the target's primary, 18 characters + NUL (§5) |
| 19 | n+1 | string | user name | target's full user name (§4), NUL-terminated |

Limits (primary closes the connection on violation): peer ID string at most 64 bytes, user name at
most 61 bytes. If the two strings do not fit inside the payload the packet is ignored. The primary
does not keep the peer ID *text*: it parses it into the primary's IP and UDP port, keeps those and the
user name with the pending request, and sends the query on the primary link (`04-primary.md` §11.2).
At most 128 whois requests are outstanding per primary; further ones are ignored.

**Peer ID in replies.** The reply's peer ID string is **regenerated** by the primary from the IP and
UDP port it contacted, in the canonical format of §5 (lowercase, 8+4 hex digits); the user name is the
byte string of the query. It therefore equals the query's string only when the query already used
the canonical format. The same applies to the timeout/failure `0x138B`. For PM (`0x13ED`) and
browse the pending requests have the same shape (address plus name), but that was not checked
individually (**UNVERIFIED**). A secondary that matches replies to requests SHOULD key them by
(canonical peer ID, user name) rather than by name alone: the client ID inside a name is unique only
per primary (`04-primary.md` §8.2), so equal names on different primaries are possible, and both
answers would carry different peer IDs. Parse both strings of every reply; do not rely on the name.

### 9.2 `0x138A` whois reply — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 19 | string | peer ID | echo of the query, NUL-terminated (≤ 63 bytes) |
| 19 | n+1 | string | user name | echo, NUL-terminated (≤ 61 bytes) |
| var | 2 | u16le | line type | §6.1 |
| var+2 | 4 | u32le | online time | seconds since the user connected to its primary |
| var+6 | 2 | u16le | file count | number of files in the user's shared index |
| var+8 | m+1 | string | queue status | §6.2, NUL-terminated (≤ 63 bytes) |

Example (vector `whois-reply-138a`): line type 7, online 17088 s, 827 files, status
`9002 2 of 2 available`. The online-time string shown by the original client is `ss`, `m:ss` or
`h:mm:ss` (UI only).

### 9.3 `0x138B` whois failure — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | string | peer ID | echo, NUL-terminated |
| var | var | string | user name | echo, NUL-terminated |
| var | var | string | message | text, NUL-terminated, ≤ 256 bytes |

Live example (vector `whois-failed-138b`): message `User offline or switched hosts.` for a user name
that does not exist. The original client shows the message in the user's window. The same shape is
used by the original client for `Whois query failed`.

## 10. Private messages

### 10.1 `0x13EC` send PM — S→P

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | string | peer ID | recipient's primary (§5), NUL-terminated |
| var | var | string | user name | recipient's user name, NUL-terminated |
| var | var | string | text | message text, NUL-terminated |

### 10.2 `0x13F6` PM delivery — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 12 | bytes | message ID | opaque, chosen by the primary, to be echoed in the ack |
| 12 | var | string | peer ID | **sender's** primary (§5), NUL-terminated, ≤ 63 bytes |
| var | var | string | user name | sender's full user name, NUL-terminated, ≤ 61 bytes |
| var | var | string | text | message, NUL-terminated, ≤ 900 bytes |

The receiving secondary MUST answer with `0x144F`.

### 10.3 `0x144F` PM acknowledge — S→P

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | string | peer ID | the sender's primary, copied from `0x13F6`, NUL-terminated |
| var | var | string | user name | the sender's user name, copied, NUL-terminated |
| var | 12 | bytes | message ID | copied from `0x13F6` |
| var+12 | var | string | status | `SENT` (NUL-terminated); other texts such as "User is ignoring you" were reported by community documentation (**UNVERIFIED**) |

### 10.4 `0x13ED` PM status — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | string | peer ID | the recipient's primary (as sent in `0x13EC`), NUL-terminated |
| var | var | string | user name | the recipient's user name, NUL-terminated |
| var | var | string | status | `SENT` or a failure text, NUL-terminated, ≤ 63 bytes |

It is the delivery result for a `0x13EC`. In a live test (a PM to the secondary's own name) the
status arrived after the recipient's `0x144F`, not directly after the `0x13EC`.
Vectors `pm-browse-13ec`, `pm-browse-13f6`, `pm-browse-144f`, `pm-browse-13ed` (one exchange).

## 11. Browsing a user's files

Sequence: `0x1B59` → zero or more `0x1BBC` → `0x1BC6` (or `0x1BD0`) → `0x1B5A`.

### 11.1 `0x1B59` browse request — S→P

Payload: peer ID string (§5) and user name, both NUL-terminated (same layout as §9.1).

### 11.2 `0x1BBC` browse entry — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | string | peer ID | ≤ 63 bytes, NUL-terminated |
| var | var | string | user name | ≤ 61 bytes, NUL-terminated |
| var | var | string | path | file path, `\` separated, NUL-terminated |
| var | 20 | bytes | file hash | `05-transfer.md` |
| var+20 | 4 | u32le | size | bytes |
| var+24 | 1 | u8 | meta length | 0 or 11 |
| var+25 | 11 | bytes | metadata | as §8.5, only when meta length is 11 |

One packet per file. Layout from the original client only (**UNVERIFIED** live: browsing an empty
share produced no entries).

### 11.3 `0x1BC6` / `0x1BD0` browse finished — P→S

Payload begins with peer ID and user name (NUL-terminated each); the original client handles both
IDs identically (it marks the browse of that user complete) and ignores any further bytes.
`0x1BD0` was returned live for browsing the secondary's own empty share, followed by 7 opaque bytes
(`71 5a 5e 95 c4 82 00`, **UNVERIFIED** meaning). When to use which is **UNVERIFIED**; treat both as
"no more entries".

### 11.4 `0x1B5A` browse end — S→P

Payload: peer ID and user name as in `0x1B59`. Sent by the original client when it has processed the
end message (or the user closes the browse window). The primary stops any state for it.

## 12. Shared-file index upload (S→P)

A secondary uploads a description of its shared files so that the primary can answer searches
(`0x177A` results come from this index). Content of a file is never sent here. All index messages
travel in the low-priority class (§3). With an empty share nothing is uploaded.

### 12.1 `0x0FA1` add one file

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n+1 | string | path | virtual path of the file: shared-folder name, sub folders and file name joined with `\`; NUL-terminated; n ≤ 1024 (longer: the primary closes the connection) |
| n+1 | 20 | bytes | file hash | 16-byte digest then file size u32le; `05-transfer.md` |
| n+21 | 4 | u32le | size | **available size**: bytes currently on disk (`05-transfer.md` §7.1); equal to the size part of the file hash for a complete file. A primary returns it in `0x177A` unchanged |
| n+25 | 2 | u16le | bitrate | kbit/s; for files without media metadata the original client sends 24 |
| n+27 | 4 | u32le | frequency | Hz; 16000 when there is no metadata |
| n+31 | 4 | u32le | duration | seconds; 600 when there is no metadata |

Payload length MUST be exactly `n + 35`; otherwise the primary silently ignores the packet. The
primary presumably reports a file whose three media fields equal the no-metadata defaults as one
without metadata (`meta length` 0 in `0x177A`): observed for `.pdf` and `.txt` files; **UNVERIFIED**
beyond that. The path is the string later returned in searches and browses. Not sent to a live
primary by the author (the empty-share rule); layout from the original client and primary.

### 12.2 `0x0FA2` remove one file

Payload: the same path string that was used in `0x0FA1`, **including its terminating NUL** (length
`n + 1`). A sender MUST include the NUL: the original primary hands the payload to its entry-removal
routine as a C string and compares bytewise up to the NUL, with no use of the payload length
(VERIFIED against the original primary's handler). A primary implementation SHOULD also accept a path
without NUL by taking the end of the payload as its end. The primary deletes that one entry of this
secondary. The original client
sends this when a file is removed from the library or a folder is un-shared.

### 12.3 `0x0FA3` add a folder (batch)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | f+1 | string | folder | shared folder path, NUL-terminated, f ≤ 500 |
| f+1 | var | records | files | repeated until the end of the payload: file name (NUL-terminated, ≤ 500) followed by the same 34 bytes as the tail of `0x0FA1` (hash 20, size 4, bitrate 2, frequency 4, duration 4) |

Each record is stored under `folder + "\" + file name`. The primary accepts it, but the original
client 3.54 does not send it (it uses one `0x0FA1` per file) — **UNVERIFIED** live; implement the
sender with `0x0FA1` only.

### 12.4 `0x0FA4`

Accepted by the primary; the payload is a path and the primary removes that folder's entries of this
secondary. The original client 3.54 never sends it. **UNVERIFIED** details; do not send.

### 12.5 Upload order

The original client sends, after `0x0460`, one `0x0FA1` per shared file, in library order, in the
low-priority queue; when a folder or the whole library is refreshed it removes obsolete entries
with `0x0FA2` and adds new ones with `0x0FA1`. There is no "index complete" message. The primary
indexes entries as they arrive; files become searchable immediately.

## 13. Messages not covered here

- `0x1F40`–`0x1FFF` (transfer: `0x1F41`, `0x1F4A`, `0x1F54`, `0x1F5E`, `0x1F68` S→P, `0x1FA4`, `0x1FAE`,
  `0x1FB8`, `0x1FC2`, `0x1FCC`, `0x1FD6` P→S): `05-transfer.md`.
- `0x238D` (S→P, channel list request, 4 zero bytes, at most one per 300 s) and `0x238E`
  (P→S, channel list): `06-chat.md`.

## 14. Summary tables

S→P message IDs this file defines (maximum payload accepted by the original primary where known):

| ID | Name | Section |
|---|---|---|
| `0x03E9` | login | 7.2 |
| `0x0384` | queue status (≤ 200) | 7.4 |
| `0x038D` | name announce (≤ 96) | 7.6 |
| `0x038E` | rename while queued (≤ 96) | 7.6 |
| `0x0FA1`–`0x0FA4` | index upload | 12 |
| `0x1389` | whois | 9.1 |
| `0x13EC` | send PM | 10.1 |
| `0x144F` | PM ack | 10.3 |
| `0x1771` | keyword search | 8.1 |
| `0x1772` | hash search (24) | 8.2 |
| `0x1775` | stop search (4) | 8.6 |
| `0x1B59` | browse request | 11.1 |
| `0x1B5A` | browse end | 11.4 |
| `0xFDE8` | keepalive (0) | 7.7 |

P→S: `0x0460` (7.3), `0x039D` (7.5), `0x03A1` (7.8), `0x138A` (9.2), `0x138B` (9.3), `0x13ED` (10.4),
`0x13F6` (10.2), `0x177A` (8.5), `0x1BBC` (11.2), `0x1BC6` / `0x1BD0` (11.3), `0xFDE8` (7.7).

## 15. Notes for implementing the primary side

- On accept: send the digit, read the secondary's block, send the primary block, start the cipher
  (`01-crypto.md`); expect `0x03E9` first.
- Validate payload lengths as given above and close the connection on the marked violations; ignore
  unknown IDs.
- Assign a unique 16-bit client ID per live connection, send `0x0460`, build the name per §4.
- Send `0x03A1` every 30 s with the primary's best known live primaries (up to 8 records).
- Close a connection that has been silent for 120 s.
- Searches: look up the secondary's index, forward as described in `04-primary.md`, relay results as
  `0x177A` with the secondary's own search ID substituted, and mark the forwarded search with the
  secondary's firewalled flag (port 0 in `0x03E9`).
- Whois, PM and browse for a user on another primary are forwarded over the primary links
  (`04-primary.md`) and the answers relayed as `0x138A`/`0x138B`, `0x13F6`/`0x13ED`, `0x1BBC`/`0x1BC6`.
