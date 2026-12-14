# 05 - File transfer, transfer signalling, file hash and shared-file metadata

Scope: everything between "I found a file in a search result" and "the bytes arrived", plus the data that
describes a shared file.

- §1 actors, naming, notation used in this file.
- §2 the S↔P transfer-signalling messages `0x1F41 … 0x1FD6` (what a secondary or the local client exchanges with its primary).
- §3 how a primary carries those messages to the other side (the P↔P "M" exchange over UDP).
- §4 the direct TCP transfer connection (plain text, Napster-style).
- §5 uploader behaviour: request admission, slots, queue.
- §6 the file hash.
- §7 shared-file metadata and the file-index entry.
- §8 the "obsolete '100' command" setting.
- §9 test vectors and what is verified.

Byte order: unless a layout says otherwise, multi-byte integers on the WPN side are little-endian
(see 00-conventions.md). The only big-endian numbers in this file are inside MP3 files (§7.3).
All strings in §2/§3 are NUL-terminated 8-bit strings with no length prefix.

Status words: **VERIFIED** = read from the original client's code (3.54) and cross-checked as stated; **UNVERIFIED** =
inferred or not reachable; the reason is given.

## 1. Actors and names

```
 D = downloading client        PD = D's primary (D itself may be a primary: then D = PD for signalling)
 U = uploading client          PU = U's primary
```

* A **user name** is an opaque string (the name seen in search results; for a primary's own client it is
  `<login name>_<decimal number>`; the number is the client's identifier on the network, not a TCP port you can rely on).
  Names never contain a space (the direct protocol in §4 splits on spaces). Maximum 61 characters.
* A **node id string** names a primary's UDP endpoint: the six characters `WinMX`, one space, then 8 lowercase hex digits
  (the 32-bit IPv4 value) and 4 lowercase hex digits (the UDP port): `"WinMX %.8x%.4x"`, 18 characters plus NUL. Maximum 63
  characters accepted. Search results (0x177A, see 03) carry the same two numbers in binary; a client builds the string from them.
  A client receiving a UDP datagram builds the string from the datagram's source address in the same way and passes it up as
  "the other side's node id". Because the string is only ever echoed back to the node that produced it, an implementation can
  treat it as opaque on the S↔P interface; it needs the numeric form only to decide where to send a UDP datagram
  (§3). The byte order is fixed by `03-secondary.md` §5 and `04-primary.md` §3.3 (peer ID string): the 32-bit value is the
  `u32le` of the four IPv4 octets in order, so the octets appear reversed in the printed digits (VERIFIED against the
  original parser; a live secondary's string `WinMX 4a7519adb170` is 173.25.117.74, UDP 45424). This file's "node id string" is
  that same peer ID string. The 4-byte `ip` fields inside the S↔P messages of §2 and the M bodies of §3 are in network
  order (first octet first, the same bytes as in `0x177A`), the order the sockets layer hands over (VERIFIED by the
  code path that copies them unchanged; no live capture of those messages).
* A **path** (a "virtual path") is the string the uploader shared, exactly as it appeared in the search result and in its
  own file-index entry (§7.4): the file's location with the drive prefix (`X:\`) removed, backslash separated, e.g. `share\wpnptest-sample.mp3`
  (VERIFIED by capture: the same bytes appear in the index upload, the search result, 0x1F41, 0x1FB8, 0x1F68, 0x1FC2 and the GET line).
  Maximum 900 characters. Every party treats it as an opaque string and compares it byte for byte. The direct protocol (§4) forbids a
  double quote inside it.
* The **transfer port**: the TCP port on which a client accepts direct transfer connections (default 6699, shared with
  WPN sessions, §4.1). Port 0 means "firewalled: nobody can connect to me".

Names/ids/paths longer than the limits above are a protocol violation; a primary that receives such an S→P message **closes the
secondary connection** (VERIFIED); a secondary/client silently drops the message.

## 2. S↔P messages

All carry the usual WPN message header (id, length; 03). The "prefix" shown in every layout is the first string of
the body; each S→P message names the *peer's* node id, each P→S message carries the node id of the primary that sent
the datagram (see §3). Field names: `NODE` = node id string, `NAME` = user name, `PATH` = path.

Sequence overview (normal case, U reachable, D asks):

```
D→PD  0x1F41 request           PD→PU  (M subtype 1)     PU→U  0x1FB8 upload request
U→PU  0x1F68 ready             PU→PD  (M subtype 4)     PD→D  0x1FC2 start download (ip,port of U)
D ──TCP──► U   direct transfer connection (§4)
```

### 2.1 0x1F41 request a file (D→PD)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | node id of U's primary (from the search result), ≤63 |
| … | n2 | str | NAME | U's user name (from the search result), ≤61 |
| … | n3 | str | PATH | the file path, ≤900 |
| … | 1 | u8 | option | 0 = normal request; non-zero = "enter the queue if busy" |

PD handler: store requester = the secondary's login name and its line-type; then send an M subtype 1 (§3.3) to the UDP
endpoint named by NODE. The line-type is the value the secondary sent at login (u16, 03); when D is the primary's own client
it is the client's configured line type. Only the low byte travels (§3.3).
VERIFIED (handler and builder read from the client).

### 2.2 0x1F4A request an incoming push (D→PD)

Sent by D when it learned (0x1FC2 with port 0, §2.7) that U cannot accept connections, and D itself has a non-zero transfer port.

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | node id of U's primary (as given in the 0x1FC2) |
| … | n2 | str | NAME | U's user name |
| … | n3 | str | PATH | path |

PD adds D's address: the IPv4 address of the TCP connection from the secondary (or the primary's own address when D is the primary's
client) and D's announced transfer port; it sends M subtype 2 (§3.4). VERIFIED.

### 2.3 0x1F54 upload refused / busy (U→PU)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | node id of D's primary (from the 0x1FB8 that asked) |
| … | n2 | str | NAME | D's user name |
| … | n3 | str | PATH | path |
| … | 4 | u32le | status | low 16 bits = queue length N; bits 16–23 = code X; bits 24–31 = 0 |

X = 2 means "Busy (N in queue)"; any other value means "File not shared". PU turns this into the text status string of §2.5
(`Busy (%d in queue)` with the decimal N, or `File not shared`) and carries it in M subtype 3 (§3.5). VERIFIED (the primary's mapping).
The 3.54 uploader sends status 0 ("not shared") when the file is unknown, not shareable, or ≥ 2 GiB, and `0x20000 + N`
when a normal request finds no free slot (§5.2). VERIFIED.

### 2.4 0x1F5E queue status (U→PU)

Same three strings as 0x1F54, then:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| … | 4 | u32le | position | 1-based place in U's queue of this request |

PU carries it in M subtype 5 (§3.6); D receives 0x1FCC (§2.8). VERIFIED. The uploader recomputes the position as "1 + number of
queued requests that are earlier in its list" and sends it when the request is queued and again when the position changes
(**UNVERIFIED** exactly when it re-sends; it sends at least when the entry is created).

### 2.5 0x1FA4 failure / busy text (P→D)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | node id of U's primary (datagram source) |
| … | n2 | str | NAME | U's user name |
| … | n3 | str | PATH | path |
| … | n4 | str | status | text, ≤256 |

Receiver (D): only acts on a download currently in "request sent" or "waiting for push" state matching NAME and PATH.
If `status` starts with the five characters `Busy ` followed by `(`, the integer after `(` is the queue length N;
D shows "busy, N in queue" and may retry later with option 1 (§5.2). Any other text (e.g. `File not shared`, `Request timed
out.`) is shown to the user as the failure reason and the download attempt ends. Texts used: `File not shared`, `Busy (%d in queue)`,
`Request timed out.` (locally generated, §3.7). VERIFIED.

### 2.6 0x1FAE upload cancelled (P→U)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | D's node id |
| … | n2 | str | NAME | D's user name |
| … | n3 | str | PATH | path |

U: if it holds an upload record for exactly this (NAME, PATH) that is queued or waiting for D to connect, it discards
it ("cancelled by remote"). The 3.54 primary generates this message **locally** only, when its attempt to deliver a "ready"
(§3.6) to the downloader timed out; it is never sent over the network. VERIFIED.

### 2.7 0x1FB8 upload request (P→U)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | D's primary's node id (datagram source) ≤63 |
| … | n2 | str | NAME | D's user name ≤61 |
| … | n3 | str | PATH | path ≤900 |
| … | 2 | u16le | line type | D's line type (value 0–10; high byte 0) |
| … | 1 | u8 | option | 0 normal, non-zero = queue entry request |

Receiver: the uploader logic of §5. The strings are remembered verbatim (they must come back byte-identical in the answer and in
the direct connection, §4). VERIFIED.

### 2.8 0x1FC2 start download (P→D) and 0x1FD6 start upload (P→U)

Four strings then an address; the two messages share the shape:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | LOCAL | the receiving client's own user name, ≤61 |
| … | n2 | str | NODE | the other side's primary node id, ≤63 |
| … | n3 | str | NAME | the other side's user name, ≤61 |
| … | n4 | str | PATH | path, ≤900 |
| … | 4 | bytes | ip | the other side's IPv4 address, 4 bytes in the order the sender wrote them (use as-is to connect) |
| … | 2 | u16le | port | TCP transfer port; 0 = unreachable |

* **0x1FC2** (to D): U is ready. D must have a pending request for (NAME, PATH) in "request sent" or "queued" state. If `port ≠ 0` D
  opens the direct connection to `ip:port` (§4.2). If `port = 0` and D's own transfer port is non-zero D sends 0x1F4A (§2.2)
  and waits for U to connect to it (§4.3); otherwise the download fails ("cannot connect").
* **0x1FD6** (to U): D asked for a push. U must hold an upload record for (NAME, PATH) in "ready, waiting for D" state; it then
  connects to `ip:port` (§4.3). If `port = 0` it fails the record.
* The ip/port are the sender-side values: for a primary's own client the primary's address and transfer port; for a secondary the
  address of the secondary's TCP connection and the transfer port it announced at login (03). VERIFIED.
* In the 3.54 relay the 4 address bytes are copied between primaries unchanged. **UNVERIFIED:** their numeric order vs dotted quad
  (copy unchanged).

### 2.9 0x1FCC queue position (P→D)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | NODE | node id of U's primary |
| … | n2 | str | NAME | U's user name |
| … | n3 | str | PATH | path |
| … | 4 | u32le | position | 1-based queue position; 0 behaves like "busy" |

D (download in "request sent" or "queued" state): position 0 → treated as `Busy` without a number; otherwise the download
becomes "remotely queued at position N", and the downloader waits for 0x1FC2 (U will send it when a slot frees up). VERIFIED.

### 2.10 Captured exchange (original clients, VERIFIED by capture)

D = `foxtrot106_56610` (a secondary of primary 198.18.77.14), U = `echo105_32934` (a secondary of primary 198.18.77.11, whose transfer port is 6699 and address
198.18.77.15). Payloads are the bodies after the 4-byte WPN message header; `00` = NUL. The node id strings are `WinMX 0b4d12c61871` (= 198.18.77.11, UDP 6257) and
`WinMX 0e4d12c61871` (= 198.18.77.14, UDP 6257).

| # | Direction | Id | Body (hex) |
|---|---|---|---|
| 1 | D→PD | 0x1F41 | `57696e4d5820306234643132633631383731 00 6563686f3130355f3332393334 00 73686172655c77706e70746573742d73616d706c652e6d7033 00 00` = `WinMX 0b4d12c61871`, `echo105_32934`, `share\wpnptest-sample.mp3`, option 0 |
| 2 | PU→U | 0x1FB8 | `WinMX 0e4d12c61871`, `foxtrot106_56610`, `share\wpnptest-sample.mp3`, then `08 00 00` (line type 8 as u16le, option 0) |
| 3 | U→PU | 0x1F68 | `WinMX 0e4d12c61871`, `foxtrot106_56610`, `share\wpnptest-sample.mp3`, **nothing after the third NUL** |
| 4 | PD→D | 0x1FC2 | `foxtrot106_56610`, `WinMX 0b4d12c61871`, `echo105_32934`, `share\wpnptest-sample.mp3`, then `c6 12 4d 0f` (198.18.77.15) and `2b 1a` (port 6699, u16le) |

So the answer to "what is the layout of the message that starts a download": the **start-download message is 0x1FC2** (§2.8: four strings, then 4+2 address bytes);
**0x1F68 is U's "ready" message** (three strings, no tail, §2.8's three-string family with 0x1F4A). In both cases the node id string in a message refers to the *other* side's
primary (rows 1, 2, 3: the receiving primary's peer; row 4: the uploader's primary). The first string of 0x1FC2 is the receiving client's own name.
The messages for steps 1-4 reached the other primary through the M exchange of §3 (UDP; not captured in detail here).

## 3. P↔P carriage: the "M" message exchange (UDP)

The five relayed messages travel **directly between the two primaries in UDP datagrams**, not flooded through the mesh. The UDP
datagram framing/encryption is defined in 04 (payload after decryption: first byte = type letter). This section specifies the
payload of type `M` (0x4D). It is a small reliable-delivery scheme: a sender offers a message, the receiver answers with
a token pair, the sender then transmits the message, the receiver confirms.

This section is the **one authoritative description** of the exchange; `04-primary.md` §11.4 only points here.
The message carried is selected by the **subtype** byte of the `C` packet (this file says "subtype"; no other name is used):

| Subtype | S→P message at the sending primary (§2) | P→S message at the receiving primary (§2) | Body | Local failure if never delivered (§3.7) |
|---|---|---|---|---|
| 1 | `0x1F41` request a file | `0x1FB8` upload request (to U) | §3.3 | `0x1FA4` `Request timed out.` to D |
| 2 | `0x1F4A` request an incoming push | `0x1FD6` start upload (to U) | §3.4 | `0x1FA4` `Request timed out.` to D |
| 3 | `0x1F54` refused / busy | `0x1FA4` failure / busy text (to D) | §3.5 | none |
| 4 | `0x1F68` ready | `0x1FC2` start download (to D) | §3.6 | `0x1FAE` cancel to U |
| 5 | `0x1F5E` queue position | `0x1FCC` queue position (to D) | §3.6 | none |

Every subtype has the same envelope and timers; the packets are the UDP `M` family (`04-primary.md` §7.0, §11.1).

### 3.1 Packet forms

All forms start with `4D <letter>`. `tokA` and `tokB` are 6 random bytes.

| Letter | Total length | Layout after the two letter bytes | Sent by |
|---|---|---|---|
| `A` 0x41 | 8 | tokA (6) | sender: "I have a message for you" |
| `B` 0x42 | 14 | tokA (6, echo), tokB (6) | receiver: challenge/ack |
| `C` 0x43 | ≥ 17 | tokA (6), tokB (6), subtype (1), body (see §3.3–3.6) | sender: the message |
| `D` 0x44 | 14 | tokA (6), tokB (6) | receiver: delivered |

Packets whose length does not match the table are ignored (`A`: exactly 8; `B` and `D`: exactly 14; `C`: ≥ 17).
The datagram goes to the UDP endpoint of the destination primary, derived from the node id string (§1).

### 3.2 State machine

Sender (per outgoing message; at most 0x400 = 1024 outstanding, more are dropped):
1. Choose a random tokA; send `A`.
2. On `B` whose tokA matches an outstanding record (the record must be in state "sent A" or "sent C") and whose tokB passes
   the UDP token validity check of `01-crypto.md` §9 (VERIFIED: the length-14 `B` branch of the original client runs that
   validator on the second token and drops the packet if it fails): store tokB, send `C` with the message. So **both**
   tokens MUST be generated with the §9 procedure by whoever creates them (tokA by the sender, tokB by the receiver); a
   random 6-byte value is rejected with probability 1 − 2⁻¹⁶.
3. On `D` with matching tokA and tokB: the record is finished and removed.
4. Retransmission: if no progress for 8 s, resend the last packet (`A` or `C`), at most **2** retransmissions (3 transmissions in
   total); after that the message has failed → the local failure action of §3.7.

Receiver:
* On `A` (length 8): look in its table of "challenges" for the same (source address, tokA); if found, resend `B`. Otherwise create one
  (at most 0x200 entries, otherwise ignore), invent a random tokB, send `B`.
* On `C`: find the challenge entry with the same source, tokA and tokB. If found and the entry is in state `B`: deliver the
  message (§3.3–3.6), set the entry to state `D`, send `D`. If found in state `D` (duplicate `C` caused by a lost `D`): send `D` again
  without delivering again. If not found: ignore.
* Challenge entries expire 28 s after their last use (the receiver sweeps its tables about every second).

VERIFIED for lengths, record fields, 8 s / 2 retries / 28 s / 1024 / 512 limits; the receiver's state-letter bookkeeping as described.
**UNVERIFIED:** whether the receiver also checks that the `C` source address equals the `A` source (the table lookup compares source
address and port; treat as required).

### 3.3 Subtype 1 – file request (0x1F41 relay)

Body (after the subtype byte):

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | option | 0/1 copy of 0x1F41 option (normalised to 0 or 1 by the sender) |
| 1 | 1 | u8 | line type | requester's line type, low byte |
| 2 | n1 | str | SRC | requester's (D's) user name |
| … | n2 | str | DST | U's user name |
| … | n3 | str | PATH | path |

Receiving primary: if DST equals the primary's own client's name (`<login>_<number>`) deliver to its own transfer manager, else find the
attached secondary with exactly that name and send it 0x1FB8 (§2.7) with NODE = node id of the datagram source, NAME = SRC,
PATH, line type (as u16), option. If no such secondary exists the message is dropped silently (D's primary will eventually give up
with "Request timed out." (§3.7)). VERIFIED.

### 3.4 Subtype 2 – push request (0x1F4A relay)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | bytes | ip | D's IPv4 address as determined by PD (§2.2) |
| 4 | 2 | u16le | port | D's transfer port |
| 6 | n1 | str | SRC | D's user name |
| … | n2 | str | DST | U's user name |
| … | n3 | str | PATH | path |

Receiver delivers 0x1FD6 to DST (§2.8) with LOCAL = DST, NODE = datagram source, NAME = SRC. VERIFIED.

### 3.5 Subtype 3 – failure / busy (0x1F54 relay)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n1 | str | SRC | U's user name |
| … | n2 | str | DST | D's user name |
| … | n3 | str | PATH | path |
| … | n4 | str | status | `File not shared` or `Busy (<N> in queue)` |

Receiver delivers 0x1FA4 to DST with NODE = datagram source, NAME = SRC, PATH, status. VERIFIED.

### 3.6 Subtypes 4 and 5

* **Subtype 4 – ready (0x1F68 relay).** Body: ip (4 bytes), port (u16le), SRC (U's name), DST (D's name), PATH. ip/port are U's: for a
  primary's own client its own address and transfer port; for a secondary, the secondary's connection address and announced
  transfer port. Receiver delivers 0x1FC2 to DST: LOCAL = DST, NODE = datagram source, NAME = SRC, PATH, ip, port. VERIFIED.
* **Subtype 5 – queue position (0x1F5E relay).** Body: SRC (U's name), DST (D's name), PATH, then position (u32le). Receiver
  delivers 0x1FCC to DST with NODE = datagram source, NAME = SRC, PATH, position. VERIFIED.

### 3.7 Delivery failures produced locally

When a sender record exhausts its retransmissions the originating primary reports to its own client:
subtype 1 or 2 → a 0x1FA4 with status `Request timed out.` to D; subtype 4 → a 0x1FAE cancel to U. Subtype 3 and 5 failures
are silent. **The notice is produced only if the record is still in state "sent A"**, i.e. the receiver never answered with
`B`. If the receiver did answer and the exchange stalls later (a lost `C`, a lost `D`), the record is dropped silently and
no notice is produced. VERIFIED.

Notes for a primary implementation: the same primary may be the destination (D and U on the same primary) – then no datagram is sent,
the delivery step is invoked directly. **UNVERIFIED** (the code path compares DST with local names; the loop-back case itself was not exercised).

## 4. Direct transfer connection (TCP, no encryption)

### 4.1 Port sharing and greeting

The transfer port is the same TCP port as the WPN listening port. The accepting side classifies the connection by reading:

1. As soon as the connection is accepted, the **accepting side sends one ASCII byte `1` (0x31)**. (One byte, once; sent from a periodic tick,
   so it can be delayed by up to about one second.)
2. The connecting side's first bytes decide the protocol: read 3 bytes – if they are `GET`, it is a download request (§4.2); else read 1
   more byte – if the four bytes are `SEND`, it is a push delivery (§4.3); else read 12 more bytes: 16 bytes in total are a WPN session key block
   (see 01/03/04).
3. For `GET` / `SEND` the acceptor then performs one read of up to 2048 bytes for the request line (§4.2); the whole line must be in
   that read. The keyword and the line may arrive in separate TCP segments with a delay between them (VERIFIED by capture: the original
   downloader sent `GET` 0.4 ms after the `1`, and the line 2.6 s later; the uploader waited). Send the line in a single `send`.

The *connecting* side, whichever role it has, waits for the `1`: it reads one byte which must be an ASCII digit, then writes
the keyword (`GET` or `SEND`) and the request line. VERIFIED (code and capture).

### 4.2 Normal download: D connects to U

D→U request line (after `GET`, a single run, no terminator, no CR/LF):

```
<NAME_D> "<PATH>" <offset>      offset mode:  decimal start offset in bytes
<NAME_D> "<PATH>" M              range mode:   literally the letter M
```

* `NAME_D`: D's own user name (the name U saw in 0x1FB8 NAME), no spaces; terminated by the first space.
* A double quote follows; PATH is everything up to the next double quote (so no quotes inside paths); one space; then the decimal offset
  or `M`.
* Wire example, range mode (**captured from the original client**): `GET` then `foxtrot106_56610 "share\wpnptest-sample.mp3" M`
  (`47 45 54 | 66 6f 78 74 72 6f 74 31 30 36 5f 35 36 36 31 30 20 22 73 68 61 72 65 5c 77 70 6e 70 74 65 73 74 2d 73 61 6d 70 6c 65 2e 6d 70 33 22 20 4d`).
  Offset-mode form (code only): `alice_1234 "share\a.mp3" 0`.
* D uses **offset mode when it does not know the file's content hash** (hash all zero, code reading) and **range mode when it does**
  (VERIFIED by capture for range mode: the file had a hash). Offset mode was **not observed live** (UNVERIFIED on the wire). An implementation
  that always uses range mode works with the original; it must accept both modes as an uploader.

U's checks (state: U holds an upload record for this requester that is waiting for the connection): NAME_D and PATH must be **byte-identical** to the
strings of the 0x1FB8 that created the record (case-sensitive). Offset ≥ file size → refuse. Refusal: the ASCII text `INVALID REQUEST` (15 bytes, no
terminator) then close; the same text answers every failure (unknown record, mismatch).

U's answer: the file size in **ASCII decimal, no terminator** (no separator, no newline). In offset mode the data follows immediately; in range mode
the data follows only after request records arrive (§ captured sequence below). The size is the
number of bytes the file currently has on U's disk (for a complete file the real size). D verifies that the text equals the decimal of the size it
expects (from the search result's 20-byte hash tail, §6.3); if not it drops the connection. D therefore must read exactly as many characters as
the expected size has digits.

Data phase, offset mode: U seeks to the offset and sends raw bytes to the end of file (in 4096-byte pieces). D writes them at the
requested offset. A mismatch between received bytes and data already on disk (overlap check on resume) ends the transfer. No framing, no
trailer: the transfer is complete when D has received `size − offset` bytes; U closes afterwards.

Data phase, range mode: after U's size text, D sends a list of 8-byte records; the connection then carries, per record in the order requested, an
8-byte header followed by the bytes:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | u32le | start | first byte |
| 4 | 4 | u32le | end | one past the last byte (exclusive) |

D→U request records have the same two fields (start, end). Rules (VERIFIED):

* U sends a record's data as `{start,end}` header then `end−start` bytes. `end` is clamped to U's current file length; if `start` ≥ length U closes.
* A request record (0xFFFFFFFE, 0xFFFFFFFE) is ignored. A request (0,0) clears all outstanding requests. At most 512 outstanding records.
* D rejects a response header with `end ≤ start` (connection dropped), reads at most 4096 bytes at a time, and expects the bytes in request order.
* The original downloader keeps roughly 2.3× its average speed worth of bytes outstanding (minimum 1016 bytes) and discards ranges not answered within 8 s.
  Chunking policy is not part of the contract.

**Captured sequence (original downloader → original uploader, 200 000-byte file, VERIFIED by capture).** Times are relative to the
uploader's `1`:

| t | Direction | Bytes |
|---|---|---|
| 0 | U→D | `31` (`1`) |
| 0.0004 s | D→U | `47 45 54` (`GET`) |
| 2.606 s | D→U | the request line, 46 bytes, ending in ` M` |
| 2.607 s | U→D | `32 30 30 30 30 30` (`200000`: the size, 6 digits, no terminator) |
| 3.606 s | D→U | first request record `00000000 f8070000` = {0, 2040}; ~100 further records follow within 40 ms |
| 3.606 s | U→D | header `00000000 f8070000` then 2040 data bytes; then the next headers/data, in request order |
| 3.64 s | D→U | last two records: `feffffff feffffff` twice (see below) |
| 3.64 s | D→U | TCP FIN from D (U then closes) |

* The uploader sends the size text at once but **no data until the first request record arrives** (the original downloader waited about 1 s before sending it).
* The original downloader's range ends advance by 2040 bytes and **each range after the first starts 32 bytes before the previous one's end**: {0,2040}, {2008,4080}, {4048,6120}, …
  (so all but the first are 2072 bytes long); the last range is clamped to the file size ({199888, 200000}). The responses repeat exactly the requested `{start,end}` pair as header, so 99
  responses carried 203 136 data bytes for a 200 000-byte file (the 32-byte overlaps are sent twice). The downloader writes the overlap on top of
  data it already has (whether it compares it is UNVERIFIED on the wire; the code has an overlap-mismatch error). Request/response pairs matched one to one.
* After the last real range the downloader appended **two records `{0xFFFFFFFE, 0xFFFFFFFE}`** (an "end of requests" marker; the uploader skips
  such a record, §rule above). The downloader closes the connection as soon as it has all bytes; no message from U marks the end.
* The uploader's TCP writes were 2048 bytes (first) and 2080 bytes (afterwards) each; the pacing is not part of the contract.
* Total size sent U→D: 1 + 6 + 99×8 + 203 136 = 203 935 bytes (matches the capture).

**Resume (offset mode, request line ends in a decimal offset).** The contract is only the number: U answers with the size text, then sends
bytes `[offset, size)` raw. Offset ≥ size is refused with `INVALID REQUEST`. How D chooses the offset is D's business; the original keeps a
partial file and requests from its current length (**UNVERIFIED on the wire**). An implementation may re-request a few KiB before its
current end and compare them with the stored bytes. A downloader that knows the hash may instead use range mode and request any
set of ranges (the same effect). There is no hash check on the wire; whether the original verifies the hash after completion is UNVERIFIED.

**Bytes after the request line.** An uploader should treat bytes that arrive after the request line (in the same read) as the beginning of
the request-record stream (range mode) – the original downloader never sends them early, so the original behaviour for early bytes is
UNVERIFIED; a downloader must not rely on early records being accepted.

There is **no rule that any byte follows a plain offset request line**: in offset mode the line ends with the
decimal offset and the downloader sends nothing else until the transfer is over. In range mode (`M`) the only
bytes that ever follow are the 8-byte records, and the original sends the first one only after it has read the size
text (about 1 s later in the capture). The line has no terminator, so the uploader cannot see its end from the stream;
how the original delimits it when line and records share a segment is **UNVERIFIED** (reason: the uploader's
line splitter was not traced for that case; the capture only shows the line alone in its segment). A tolerant
uploader (what `wpnp-transfer` does) may read `M` followed by at least 8 bytes as "records follow"; a downloader
MUST NOT send records before it has the size text.

**Overlap mismatch.** If bytes of an overlapping range differ from bytes already received, the original ends the
transfer with an error (VERIFIED: the error exists in the original's code). Whether it also deletes its partial
file is **UNVERIFIED** (reason: the cleanup after that error was not followed). The partial file is local state
and not part of the wire contract: an implementation MAY keep it and report an interrupted download, or
delete it; keeping it when the mismatch is against bytes of the *same* connection and discarding it when the
mismatch is against an earlier session's tail (resume compare) is acceptable.

Idle limits (U side): no progress for 150 s in an active state → close; a waiting record that nobody connected to for 720 s is dropped.
Finished/failed records are cleared after a configurable delay (default 300 s each for completed and incomplete uploads).

### 4.3 Firewalled uploader: U connects to D ("push")

Triggered by 0x1FD6 (§2.8) at U when D was reachable. Steps:

1. U opens TCP to `ip:port` of the 0x1FD6.
2. D accepts and sends the single byte `1`. U checks it is an ASCII digit.
3. U sends the keyword `SEND` and the line `<NAME_U> "<PATH>" <size>`: U's own name, the path exactly as in the 0x1FD6, the decimal size U has on disk (no terminator).
4. D matches the line against a download in "waiting for push" state: both name and path must match byte-for-byte. Otherwise it closes.
5. D answers:
   * offset mode: the resume offset as ASCII decimal (no terminator), then the data follows exactly like §4.2 from that offset (offset ≥ size → U closes);
   * range mode: the single letter `M`, after which D sends request records (§4.2). U begins sending once its list is non-empty.
6. Idle/timeouts as in §4.2.

If U's `connect` fails U drops the record and D times out its waiting state.

### 4.3a Cancelling

There is **no D→U cancel message** in 3.54. A downloader cancels by closing the TCP connection (or by never connecting after a 0x1FC2). U's
record is freed when it sees the close; a record still waiting for D's connection lapses after 720 s (a queued request is not withdrawn: U
eventually sends 0x1F68; what D does with the resulting 0x1FC2 when it has no matching pending download is UNVERIFIED, and it must simply not connect). 0x1FAE exists only
as the locally generated notification of §2.6.

### 4.4 Port-0 clients and both firewalled

If both sides have port 0 the transfer cannot happen: D fails with "cannot connect" on receiving 0x1FC2 with port 0 (§2.8).

## 5. Uploader behaviour (what U does with 0x1FB8)

### 5.1 Path mapping

* The path is the virtual path announced in the file index (§1, §7.4): the full location of the file with the drive prefix removed. The uploader
  looks it up **byte for byte** in its own index of shared files (there is one flat index; "library root" is not a wire concept). An implementation
  that indexes `<root name>\<relative path>` with its own root names is interoperable, because the strings only ever round-trip. Reject paths
  containing `..`, a leading separator or forward slashes (not shared).
* **UNVERIFIED legacy rule:** the original also special-cases a request path that starts with `C:\` (it strips that prefix and prefixes `Library\`
  before the lookup, an old-version convention). Do not rely on it; do not send `C:\`-prefixed paths.
* A library entry is eligible only if it is flagged shareable and its total size is below 2^31. Not found/not eligible → 0x1F54 with status 0 (`File not shared`).

### 5.2 Slots and queue

* U counts uploads in progress and per-requester uploads. The original refuses a **normal request (option 0)** when all slots are in use (or the requester already holds
  its per-user maximum): it answers 0x1F54 with status `0x20000 + N` (N = number of requests currently in U's queue) – "Busy (N in queue)". Small files (below 32 768 bytes) may use up to twice the slot count. **UNVERIFIED:** the
  exact slot/queue conditions beyond this (the decision involves a per-user cap and the slot setting; the numbers are user settings).
* A **queue entry request (option 1)** that would be refused is instead appended to the queue and U sends 0x1F5E with the 1-based position; when a slot frees up U sends 0x1F68 (ready) to
  that requester and the sequence continues as in §2.
* Free slots: U immediately creates the upload, answers 0x1F68 and waits for D's TCP connection (up to 720 s), or – if its transfer port is 0 – waits for the 0x1FD6 push request (§4.3).
* Status text sent for a remote queue: `Busy (%d in queue)`.
* **Refusal reasons on the wire.** There are exactly two: `Busy (N in queue)` and `File not shared` (§2.3: the
  status word of `0x1F54` has only these two meanings; any code other than 2 becomes `File not shared`). No
  other text can reach the downloader from the uploader, and on the TCP connection the only refusal is the bare
  `INVALID REQUEST` of §4.2. A policy that denies a request ("not allowed", banned, over a per-user cap) therefore
  answers `File not shared`, or `Busy` when it wants the downloader to retry later (VERIFIED for the two status meanings; no "not
  allowed" string exists among the original's strings). The downloader's own failure texts (`Request timed out.`) are generated locally (§3.7).

0x0384 / 0x038E (03) report the client's slot state to the network; the numbers they carry follow the same counters but are
not needed for transfers to work.

## 6. File hash

Used by hash searches (0x1772), by the 20-byte hash field of search results and file-index entries, and by range-mode downloads.

### 6.1 Inputs

The file is cut into blocks of 131 072 (0x20000) bytes, numbered from 0; the last block may be shorter. Let `nb = floor(size / 131072)` and
`step = max(5, floor(nb / 10))`. **Only blocks whose index is a multiple of `step` take part**; all others are skipped.

### 6.2 Block function

State: 16 bytes `s[0..15]`, all zero before the first participating block. For each participating block `d` of length `n` (bytes
`d[0..n-1]`), run:

1. `c = 0xC9`.
2. For group `k = 0, 1, 2, …` while `16·(k+1) < n` (strictly less; so a block of `n ≤ 16` bytes contributes nothing, and when `n` is a multiple of 16 the last
   full group is skipped):
   1. `prev = c`.
   2. For `i = 0..15`: `s[i] = ((s[i] + d[16k+i]) mod 256) XOR prev`; then `prev = s[i]`.
   3. `c = (k + s[15]) mod 256`; then rotate `c` left by one bit within 8 bits.

The state after the last participating block is the 16-byte **content hash**. Nothing is finalised (no length mixing). Result for an empty file
or one with fewer than 17 bytes in each participating block: sixteen zero bytes – the client refuses to share such a file (§7.2).

### 6.3 20-byte hash

On the wire and in the file index the "hash" is 20 bytes: the 16-byte content hash followed by the **total file size as u32le** (the size the file will have when complete; equal to the
on-disk size for complete files). Hash search compares all 20 bytes. Text form used in the UI and chat links: `HASH>` + 32 lowercase hex digits of the 16-byte hash
(+ `-<size>` decimal optional). (The client keeps the 16 bytes as four 32-bit little-endian words internally; the wire order is simply the 16 bytes in order.)

Partially downloaded files carry total size and hash in their temporary file name; that naming is local (not interoperability-relevant).

### 6.4 Vectors

`vectors/transfer.json`:

* `kind:"block_step"`, `source:"original-client"`: fields `state_in` (hex, 16 bytes), `data` (hex block), `state_out` (hex). Produced by running the client's block routine in an
  emulator; they exercise lengths 0,1,16,17,18,32,33,48,49,100.
* `kind:"file_hash"`, `source:"derived"` (computed with the block function above, which the previous vectors validate): fields `size`, `generator` (the byte at offset `i` of the
  test file is `(i*131 + (i>>8)) & 0xFF`), `hash16`, `index_hash20`, `hashed_blocks`.
* `kind:"file_hash_real"`, `source:"original-client"`: the 200 000-byte file `vectors/transfer-sample-200000.bin` (random bytes), shared by an original
  client in the test bed: fields `file`, `size`, `hash16`, `index_hash20`, `fa1_entry` (the 0x0FA1 file-index entry exactly as the original uploaded it, hex) and
  `meta` (`bitrate`, `sample_rate`, `duration`, as the original computed them for this file with the §7.3 analyser). The same `hash16` was seen in the
  original's 0x0FA1 upload and in the 0x177A search result for this file (VERIFIED: the algorithm of §6.2 reproduces it; with 200 000 bytes `nb = 1`,
  `step = 5`, so only block 0 (131 072 bytes) is hashed).
* `kind:"transfer_exchange"`, `source:"original-client"`: the S↔P payloads and direct-connection bytes of that transfer (fields `msg_id`/`payload_hex`/`direction`,
  `get_line`, `ranges`).

## 7. Shared-file metadata and the file-index entry

### 7.1 What is sent per shared file

In the file-index messages (0x0FA1 / 0x0FA3 family, 03 owns framing) each file is:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | n | str | path | the virtual path (§1; e.g. `share\wpnptest-sample.mp3`), NUL-terminated |
| n | 16 | bytes | hash | §6.2 content hash |
| +16 | 4 | u32le | total size | the size when complete (forms the tail of the 20-byte hash) |
| +20 | 4 | u32le | available size | bytes currently on disk (equals total for complete files) |
| +24 | 2 | u16le | bitrate | kbit/s |
| +26 | 4 | u32le | sample rate | Hz |
| +30 | 4 | u32le | duration | seconds |

(The 20-byte hash field of a search result 0x177A is hash ‖ total size, then the size field of the result is the available size.)

### 7.2 Eligibility and defaults (VERIFIED)

A file is not announced if any of: total size is 0 or available size is 0; it is a partial file (available < total) and available < 262 144 bytes; total size is above 2 147 483 648 (2^31; the index builder's check is
"high dword non-zero or total > 0x80000000"); the hash is all zero. A file of **exactly** 2^31 bytes passes that index check but the uploader's own check
(§5.1) refuses it (`≥ 2^31`), so for practical purposes **files of 2^31 bytes or more are never served**; an implementation should not share them.
Range records and the size field of the 20-byte hash are 32-bit, which is the root of the limit.
If the analyser produced no metadata, or the bitrate is 0: bitrate = 24, sample rate = 16 000, and duration = 600 when the analyser's duration was 0 (a non-zero analysed duration is kept).

### 7.3 Where the numbers come from

The analyser is selected by file extension (case-insensitive): `mp3` MPEG audio analyser; `avi` and `mpg`/`mpeg` have their own analysers (**UNVERIFIED**: not decoded; treat as: bitrate/duration may be 0 → defaults of §7.2; implementers may fill them from container headers). Other extensions get no metadata.

MPEG audio analyser (VERIFIED by reading the code; the CBR path is also VERIFIED against the original client's output: for the 200 000-byte
random-content sample file of §6.4 the original produced bitrate 151, sample rate 37 138, duration 9, and this procedure reproduces all three
(random data yields many accidental "frames" of mixed rates, which is why the average is odd). The Xing/VBR path is read from code only; **UNVERIFIED** live):

* It looks only at the **first 131 072 bytes** of the file (or the whole file if shorter), and only if the buffer is at least about 2 000 bytes long.
* *Frame scan.* Position `p` advances byte by byte; `p` is a frame start when: `b[p] = 0xFF`; `(b[p+1] & 0xF0) = 0xF0` (so MPEG-2.5 is not recognised);
  `(b[p+1] & 0x06) ≠ 0` (layer field non-zero); `(b[p+2] & 0xF0)` is neither `0x00` (free format) nor `0xF0`; `(b[p+2] & 0x0C) ≠ 0x0C`. Scanning stops
  when fewer than 2 100 bytes (0x834) remain after `p`.
* Fields of a header: `vb = (b[p+1] >> 3) & 1` (1 = MPEG-1, 0 = MPEG-2), `layer = (b[p+1] >> 1) & 3` (1 = Layer III, 2 = Layer II, 3 = Layer I), `bi = b[p+2] >> 4`, `si = (b[p+2] >> 2) & 3`, `pad = (b[p+2] >> 1) & 1`, `ch = b[p+3] >> 6` (3 = mono).
* Sample rate (Hz) = table `[22050, 24000, 16000, 16000, 44100, 48000, 32000, 32000][si + 4·vb]`. Bitrate (kbit/s) = row `(3·vb − layer)` of
  `data/mpeg-bitrate-table.hex` at column `bi` (rows −3…2; see §7.5).
* For every accepted frame add its bitrate and sample rate to running sums and count it. The first accepted frame's offset `off0` is remembered.
* Next candidate `p`: Layer II/III: `p + floor(bitrate·144000 / samplerate) + pad − 1`; Layer I: `p + 4·(pad + floor(bitrate·12000 / samplerate)) − 1` (the `−1` is
  intentional; the scan then resumes at that byte). (The 144000 constant is used for MPEG-2 too, i.e. frames are *not* halved.)
* **Xing/VBR header:** on the first frame only, look at offset `x` from the frame start where `x = 36` (MPEG-1 stereo), 21 (MPEG-1 mono or MPEG-2 stereo), 13 (MPEG-2 mono). If the four bytes there are `Xing` and `(byte[x+7] & 3) ≠ 0`:
  `frames = u32be at x+8`, `bytes = u32be at x+12`, `sr` = first frame's sample rate. If `sr = 0`, `frames = 0` or `bytes = 0` the analysis fails (no metadata).
  `spf = 384` for Layer I, else `1152` (not 576 for MPEG-2 Layer III – a quirk). `T = floor(spf·frames / sr)` seconds.
  `duration = trunc(T · (total_size − off0) / bytes)` using floating-point division; if 0 the analysis fails. `bitrate = floor(floor(total_size·8 / duration) / 1000)`, clamped into [8, 448]. Sample rate field = **1** (a quirk of the original: the VBR branch stores the constant 1).
* **CBR/other path:** when scanning ends with at least one frame: `avg = floor(sum_bitrate / count)` clamped to [8, 448]; `duration = floor((total_size − off0) / (avg·125))`;
  `bitrate = avg`; `sample rate = floor(sum_samplerate / count)`.
* No accepted frame → analysis fails (defaults §7.2 apply).

### 7.4 The path string

Shared paths are sent as the file's location without its drive prefix, backslash separated (VERIFIED by capture: a file at `Z:\share\wpnptest-sample.mp3`
was announced, searched, requested and served as `share\wpnptest-sample.mp3`, no `C:\`). Whether a Windows original with a `C:` library announces `Music\a.mp3` or something
else is UNVERIFIED (only a wine library was observed). Names are not case-folded when matched.

### 7.5 Data file

`data/mpeg-bitrate-table.hex` – 6 rows × 16 columns of 32-bit little-endian integers (rows for index `3·vb − layer` = −3, −2, −1, 0, 1, 2; 384 bytes; 32 bytes per hex line; row 0 is MPEG-1 Layer I). Columns 0 and 1 hold the same value and columns 14 and 15 hold the same value (index 15 is excluded by the frame scan, index 0 (free format) too).

## 8. "Send files using obsolete '100' command"

An option in the dialog that defines an **OpenNap** network entry (next to the server address, login name, "report a random client version"). It is
a property of the OpenNap network connections only: it chooses an older Napster command (id 100) instead of the newer one when the client offers a
file to an OpenNap peer. It has **no effect on WPN transfers** and nothing in §2–§6 depends on it. For the OpenNap wire behaviour (WinMX 3.54b4 sent command 100 per file with the option on and off; no difference observed) and the OpenNap data-connection differences see `07-opennap.md` §9.4, §9.5, §14.2.

## 9. Verification summary

* **VERIFIED by capture of two original secondaries transferring a 200 000-byte file** (bed capture, internal network): the S↔P sequence 0x1F41 / 0x1FB8 / 0x1F68 / 0x1FC2 with exact
  bytes (§2.10); node id string byte order; ip bytes in network order and port u16le in 0x1FC2; virtual path form; the whole direct connection in range mode (§4.1, §4.2: greeting, `GET`, request
  line, size text, request records, response headers, overlap of 32 bytes, end markers, close by the downloader); the file hash and the 0x0FA1 entry on a real file (§6.4, §7.1); the MPEG CBR analysis result (§7.3).
* VERIFIED against the original client's code only: the other §2 messages (0x1F4A, 1F54, 1F5E, 1FA4, 1FAE, 1FCC, 1FD6) and caps, M exchange packet forms/states/timers and subtype bodies (§3), offset mode and
  push (`SEND`) of §4, §5.1/5.2 main branches, the Xing path of §7.3.
* UNVERIFIED: live interoperation of §3 on the real network (nothing was sent to the live network); exact queue/slot rules; offset-mode and push flows on the wire; the `INVALID REQUEST` text for every failure path; M receiver
  source-address check (§3.2); AVI/MPEG analysers; the obsolete-100 wire effect; the early-bytes behaviour of §4.2; whether D compares the overlapping 32 bytes.
* File-type values: there is no file-type field in this file's messages. The only type codes on the wire are the media codes of the search request, one table in `03-secondary.md` §8.3.
