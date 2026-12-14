# 07 — OpenNap (Napster-protocol) client, server and server links

Scope: the plain-text, centrally indexed **OpenNap / Napster** protocol: a client ↔ server protocol (framed
messages over one TCP connection), the client ↔ client data connection, and the OpenNap server ↔ server link
protocol. WinMX 3.5x speaks it as a *client* (the "OpenNap Protocol Networks" tab); this file also specifies what a
server must do for WinMX 3.54 and other clients to work. It is **not** the WPN protocol (`03`/`04`); only the direct
transfer connection is shared with WPN (`05-transfer.md` §4).

Conventions as in `00-conventions.md`: all multi-byte integers are stated with their byte order; directions are
`C→S` (client to server), `S→C`, `S↔S` (between linked servers), `C→C` (data connection). "Field" means a
space-separated text token inside the payload. Anything not marked otherwise was observed on the wire against a local
black-box **opennap-ng 0.50-beta2** and the original WinMX 3.54 beta 4 (peer tag `ng-local`), or is taken from the
public documents in §17 and cross-checked by reading the opennap-ng behaviour. Items I could not exercise are marked
**UNVERIFIED** with the reason (collected in §16). Message numbers are decimal.

Vector file: `vectors/opennap.json` (§15).

## 1. Transport and framing

A client connects over TCP to the server's listening port (default **8888**; some servers use 7777, others
publish a list). Each message in either direction is one frame:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 2 | u16le | `len` | number of payload bytes that follow (not counting this 4-byte header) |
| 2 | 2 | u16le | `type` | message number |
| 4 | `len` | bytes | `payload` | ASCII/Latin-1 text, no terminator (a trailing NUL is never sent) |

- A frame with `len = 0` is valid and common (end markers, requests with no argument).
- Servers cap the payload they accept per command (opennap-ng default **2048** bytes, configurable); longer frames are
  dropped and the connection may be closed. WinMX itself refuses to build a payload above **2044** bytes. Senders MUST
  keep payloads ≤ 2044; a 100/870 share batch must be split to fit.
- Bytes are treated as 8-bit characters; no UTF-8 awareness. File names are passed through unchanged.
- The server may close the connection at any time after an error 0/404 (with or without a preceding 316 `0`).

### 1.1 Payload text rules

- Fields are separated by exactly one space (0x20); servers tolerate runs of spaces between fields.
- A field that may contain spaces (file name, text, client string, topic) is wrapped in double quotes `"…"` **or** is the
  last field of the payload and unquoted (see each message). There is **no escape mechanism**: a double quote or
  backslash inside a quoted field is sent raw, and receivers read a quoted field up to the next `"` followed by a space
  or the end. A file name containing `"` is therefore ambiguous; senders SHOULD not share such names.
- Numbers are decimal ASCII, unsigned unless noted. IP addresses in server-to-client messages are **decimal u32
  numbers whose little-endian byte order is the dotted address**: for `a.b.c.d` the number is
  `a + b·2⁸ + c·2¹⁶ + d·2²⁴` (198.18.78.12 is `206443206`). The server stores the address as received from the socket
  byte-swapped, so the decimal form is the *byte-reversed* network order. Clients decode by writing the number as 4
  little-endian bytes and reading them as `a.b.c.d`.
- File names in this protocol are **Windows-style paths with backslashes**: `C:\dir\sub\name.mp3` (§3.2). Servers
  index the *words* of the whole path (the last two path components, see §11.4), not only the base name.
- Hashes are 32 lowercase hexadecimal characters (an "MD5 field"; §3.3 for what clients put there).

### 1.2 Link-speed enum

Every message that carries a "speed" uses this small integer: `0` unknown, `1` 14.4 kbps, `2` 28.8, `3` 33.6,
`4` 56.7 (56k), `5` 64k ISDN, `6` 128k ISDN, `7` cable, `8` DSL, `9` T1, `10` T3 or faster. Servers reject any other
value at login (error 0 `"<n>: invalid speed"`). WinMX sends its "connection type" setting through unchanged (the
captured login carried `8`).

### 1.3 Levels

Users have a level: **Leech (0), User (1), Moderator (2), Admin (3), Elite (4)**. Names are used verbatim in whois (604),
level changes (606) and user-mode messages. Leeches may not share, search, browse or download (§11.3).

## 2. Connection setup, login and registration

### 2.1 Normal login (2) and automatic registration

After connect the client sends:

`C→S 2 <nick> <password> <port> "<client-info>" <speed> [<build> …]`

| Field | Meaning |
|---|---|
| `nick` | case-insensitive key; rules in §11.1 |
| `password` | plain text. For an unregistered nick servers that auto-register store it; the server compares it for registered nicks |
| `port` | TCP data port the client listens on for transfers; **0 means "firewalled": cannot accept inbound** (§9.3) |
| `client-info` | quoted free text, e.g. `"WinMX v3.54 beta 4"`; the server truncates it (default 32 chars) and keeps statistics by this string |
| `speed` | enum §1.2 |
| further fields | Napster for Windows appends a build number; servers accept ≥5 fields and ignore the rest |

Server answers:

- Success: `S→C 3 <email>` (for an unregistered nick the dummy `anon@<server-name>`; for registered nicks the stored
  address, sometimes quoted). Immediately afterwards (this order was captured) a sequence of `S→C 621 <line>` MOTD
  lines (§2.5), then `S→C 214 <users> <files> <gigs>` (§2.6). If the level is above User the server also sends a
  `404` notice ("…set your user level to …"), and joins nothing automatically.
- Failure: `S→C 0 <text>` (generic), bad-nick `S→C 10 Invalid nick: <nick>` (tag 10, text unquoted; captured for a nick that was too long or began with `-`) or `404`; then the server closes. Reasons seen in
  the reference server: too few parameters, invalid nick, invalid speed/port, bad password (`Invalid Password`),
  nick already active, server full, banned, reconnecting too fast, too many clones (`Exceeded maximum connections`),
  restricted server (`this is a restricted server`), client banned, registration disabled.
- If the nick is already logged in the reference server either refuses the new connection (`<nick> is already active`)
  or, with ghost-kill enabled and same IP/registered nick, disconnects the old session (sending it `748` then a
  `404` "Someone else is logging in as you") and lets the new one in. `748` (empty/any) therefore means "another
  login attempted/succeeded for your nick" — WinMX shows it as an unknown message.

A client MUST wait for `3` before sending anything else; an unregistered nick on a server that has automatic
registration enabled is registered by this same command (the server internally treats it as message 6). WinMX sends
nothing before `2` and reads `0` before the ack as a login error (text containing "full"/"busy" is retried; other
text is a hard failure).

### 2.2 New-user login (6) and nick check (7)

`C→S 6 <nick> <password> <port> "<client-info>" <speed> <email>` registers the nick **and** logs in. Servers with
`restrict_registration` answer `0 "Automatic registration is disabled, contact server admin"`; if the nick exists:
`0 "Nick registered to another user"`; too frequent registrations: `0 "reregistering too fast"`.
Success is the same `3 <email>` flow. `<email>` is stored and returned by later logins.

`C→S 7 <nick>` pre-checks a nick before login (allowed only before login): `S→C 8` (empty: free), `S→C 9` (empty:
registered), `S→C 10` (empty or free text: invalid nick). WinMX does not use 7; the "Register user name on next login
using the following email address" option makes it send **6** instead of **2** on the next login.

`C→S 4 <version>` (client version check) is answered by the reference server with an empty `4`; some Napster
clients hang without it. A server MAY send `5 <version> <host:file>` ("auto-upgrade"): clients MUST ignore it; the
`GET http://…` upgrade method of the original service is a security hole and is not part of this spec.

`C→S 14 <profile text>` (login options) is accepted and ignored. `C→S 11 <nick> <pass>` / `S→C 12` and `S→C 13`
(echo before login) exist in old documents; the reference server answers 11 with "parameters are unparsable" and
never sends 13: do not rely on them.

### 2.3 Account changes after login

`C→S 700 <speed>` change linespeed; `701 <password>`; `702 <email>`; `703 <port>` change the data port (0 =
firewalled). These apply immediately and are relayed to linked servers. Out-of-range speed ⇒ `404`.
`300 <port>` ("optional ports") is accepted and ignored.

### 2.4 Disconnect

The client simply closes TCP. The server sends `S→C 316 0` before it drops a client (flood, kill, server shutdown).
Clients do not need to send anything on exit (the original Napster `316`/`0` is not required).

### 2.5 MOTD (621)

`S→C 621 <text>` is one MOTD line (one frame per line, blank lines are zero-length frames). The first lines the
reference server sends are `VERSION <name> <version>`, `SERVER <server-name>`, `Welcome <nick>!`, blank, `You are user N
out of M.`, blank, connection and search counters, then the contents of the MOTD file (or `No MOTD set.`). Clients
that want a server-version string take it from the line starting `VERSION ` (e.g. `VERSION opennap-ng
0.50-beta2.poll.thread`; classic servers send `VERSION opennap 0.44`, SlavaNap `VERSION SlavaNap 2.0.0`).
`C→S 621` (empty) asks for the MOTD again. A server MUST send MOTD lines of ≤ 2044 bytes.

### 2.6 Server statistics (214)

`S→C 214 <users> <files> <gigs>` after login and whenever the totals change (the reference server re-sends it to every
client periodically, about every 60 s and on large changes): number of users online, number of shared files, total
size in whole gigabytes (the library size is kept in KiB and divided by 1048576). opennap-ng sends the three numbers
**unquoted** (`1 2 0` captured); some servers quote the whole payload: parse by stripping quotes, then splitting on spaces. **A server MUST send it unquoted**: WinMX 3.54 does not parse the quoted form and shows `0 users, 0 files, 0 gigs` (interop test: the same WinMX showed `2 users, 5 files, 0 gigs` for the unquoted `2 5 0` of opennap-ng; vectors `interop_mx_214_quoted_wrong`, `interop_ng_214_unquoted`). `C→S 214` (empty) requests it. WinMX shows
"Ready (N users, N files, N gigs)" from it.

### 2.7 Ping, pong, who-is-where

- `C→S 751 <nick> [text]` ping a user; `S→C 751 <sender> [text]` delivered to the target, which replies `C→S 752
  <sender> [text]`; the server delivers `S→C 752 <responder> [text]`. Unknown target ⇒ `404 "ping failed, <nick> is not online"`.
  An ignoring target causes `404 "<nick> is ignoring you"`.
- `C→S 750 [server]` pings the server (or a linked server) and returns an empty `750` echo; servers use it to measure
  round-trip and clients as keep-alive. Unsolicited server `750`/`751` are possible: answer 751 with 752.

## 3. Sharing files

Only users above Leech may share; a server may disable sharing entirely. A share is *per connection*: it disappears
when the connection closes. A user can share at most `max_shared` files (reference default 5000); above that the first
overflow is answered `404 "You may only share N files"` once and further adds are ignored silently.

### 3.1 Commands

| Msg | Dir | Payload | Meaning |
|---|---|---|---|
| 100 | C→S | `"<path>" <md5> <size> <bitrate> <freq> <duration>` | add one file (legacy, universal) |
| 870 | C→S | `"<dir>" "<name>" <md5> <size> <bitrate> <freq> <duration> [ "<name>" <md5> … ]` | add many files in one directory (repeat the 6-tuple after the dir); the server joins `dir` + `\` + `name` |
| 10300 | C→S | `"<path>" <size> <md5> <type>` | add a non-MP3 file; `type` ∈ `audio` `video` `application` `image` `text` (case-insensitive) |
| 102 | C→S | `<path>` or `"<path>"` | remove one file; ignored if not shared |
| 110 | C→S | (empty) | unshare all; server replies `S→C 110 <count>` of files removed |

100/870 describe MP3s: bitrate in kbps, frequency in Hz, duration in seconds. The reference server **quantizes** both
to tables on receipt and reports the table value back: bitrate becomes the smallest value in
`{8,16,24,32,40,48,56,64,80,96,112,128,144,160,192,224,256,320,512}` that is ≥ the sent one (151 → 160); frequency the
first in `{16000,24000,22050,32000,44100,48000}` that is ≥ the sent one (37138 → 44100); values above the table
collapse to the first entry (8 / 16000). Clients that want exact values must send table values. Non-MP3 files are
shared with 100/870 using bitrate 24, frequency 16000, duration 600 (the Napster-compatible filler) or with 10300 (no
audio metadata). Search `TYPE` (§4) only distinguishes files shared via 10300 from MP3s (100/870 always creates type
"mp3").

Rejections (404 text): `duplicate file` (same path already shared), `filename too long` (> ~260 bytes), `Sorry, unable to
parse '<path>'` (path has no usable name, or tokens), `Size <n> too small (<min> min)` (server minimum), `invalid size`
(870 size < 1), `<type> is not a valid type`, `parameters are unparsable`, `You may only share N files`. Files whose
name matches the server's block list are silently dropped (the reference server can ban or log the user).
Paths are limited to 255 bytes; names are indexed up to 31 words.

### 3.2 Path form

Clients send **backslash-separated** paths. The folder portion is a *virtual* path chosen by the client. WinMX sends
`C:\<virtual path>` (e.g. `C:\share\artist - title.mp3`): the drive prefix is always `C:\`, whatever the real location;
this is different from the WPN protocol (which has no drive; `05` §7.4). Other clients send arbitrary paths.
The same exact string must be used in later 203/608 messages.

### 3.3 The hash field

The field is 32 hex characters. The original service used the MD5 of a prefix of the file ("first 299008 bytes after the
ID3v2 tag", 300000 for Linux clients) with `-<size>` appended by some clients; **opennap/opennap-ng do not verify it**
and treat it as an opaque lowercase key (used for resume matching, §10.2). Observed senders:

- WinMX 3.54: four **u32 words of its own 16-byte content hash, each printed as 8 hex digits with `%08x` (i.e. the hash
  bytes byte-reversed inside each 4-byte word), followed by `-<size>`**: `db2f5df4a83809fbf232507d946c9a61-200000` for the
  WPN hash `f45d2fdbfb0938a87d5032f2619a6c94` of the 200000-byte test file. The `-size` suffix keeps the field longer
  than 32 characters; the reference server stores it (lowercased, truncated at its field length) and returns **only
  zeros** in search results when it does not retain it. Servers MUST accept values of any length up to ~64 chars.
- Others send `00000000000000000000000000000000` or `AAAAAA…` (FileNavigator) as "no hash".

A server MAY return the stored string in 201/212 or zeros; clients MUST NOT treat it as authenticated.

### 3.3.1 SlavaNap / OpenNap-NG notes

SlavaNap adds `8112` (set queue length) / `8113` (get) (undocumented here) and the search qualifiers `SHOW_QUEUE`,
`SHOW_SOFTWARE`; OpenNap-NG accepts and ignores unknown commands with `404`. These are optional extensions and
UNVERIFIED locally.

## 4. Search (200 → 201 … 202)

`C→S 200 <clause> [<clause> …]` where clauses (keywords case-insensitive, order free, repeats allowed) are:

| Clause | Meaning |
|---|---|
| `FILENAME CONTAINS "<words>"` | all words must occur in the indexed path; several clauses AND together. Words starting with `-` inside the quoted text (Napster 2.0b8 convention) are exclusions |
| `FILENAME EXCLUDES "<words>"` | none of these words may occur (needs a CONTAINS clause) |
| `MAX_RESULTS <n>` | result cap; `0` or above the server limit is clamped to it (reference default **100**) |
| `LINESPEED <cmp> <speed>` | owner's speed class (enum §1.2) |
| `BITRATE <cmp> "<kbps>"`, `FREQ <cmp> "<hz>"`, `SIZE <cmp> <bytes>`, `DURATION <cmp> <seconds>` | numeric constraints; quotes around the number are optional |
| `TYPE <audio|video|application|image|text|mp3|any>` | media class (default **mp3**: only files shared with 100/870) |
| `LOCAL_ONLY` (also `LOCAL`) | do not forward to linked servers |
| `WMA-FILE` | Napster 2.0 clause; opennap-ng rejects it as unknown (`404 "invalid search request"`); do not send |

`<cmp>` is one of `"EQUAL TO"`, `"AT LEAST"`, `"AT BEST"` (quoted, case-insensitive). The reference server applies it to the
quantized values of §3.1. Words are tokenized: alphanumerics, apostrophe and bytes ≥ 0x80 are word characters,
everything else separates words; matching is case-insensitive and whole-word (no substring), duplicates collapse,
and a server-side stop-word list (files `filter`/learned dynamically for very common words) drops words from both the
index and the query. A query that reduces to zero usable words is answered `404 "search failed: request contained no
valid words"` followed by `202`.

WinMX's "MP3 Audio – Any Bitrate/Any Connection" search is `FILENAME CONTAINS "<w1>"` per word (two words ⇒ two
CONTAINS clauses) **without** `MAX_RESULTS` or the constraints. Other media types use `TYPE`.

Results: for each match `S→C 201 "<path>" <md5> <size> <bitrate> <freq> <duration> <nick> <ip> <speed>`
(`<md5>`: §3.3; `<ip>`: §1.1 decimal; `<speed>` of the owner; Napster also allowed an extra weight field, SlavaNap
queue/software fields; ignore extras). Then `S→C 202` (empty) always terminates, including for empty/failed searches.
Matching rules in the reference server: a user's own files are never returned; **a pair where both users have data
port 0 never matches**; the user's speed is the owner's login speed; the result limit counts across linked servers;
one pending search at a time is expected: more than `max_searches` (reference 3) concurrent ⇒ `404 "search failed: too
many pending searches"`; a repeated-search flood detector (default more than 2 searches per minute after 100 searches
or 120 s) ⇒ `404 "search failed: Your client is thrashing on the network …"` (and eventual disconnect).
Leeches get an empty `202`.

When linked, the server searches itself, then forwards the remaining quota to peers (§12.4) and sends `202` only after
all peers answered or the search timed out (reference 180 s).

## 5. Browse

### 5.1 Server browse (211 → 212 … 213)

`C→S 211 <nick> [<max>]`. Server answers one `S→C 212 <nick> "<path>" <md5> <size> <bitrate> <freq> <duration>` per
file, then `S→C 213 <nick> [<ip>]`. For a nick that is not online: `S→C 210 <nick>` (signoff) then `213 <nick>`. Limits: the
reference server caps non-moderators at `max_browse_result` (500) and for a leech the answer is `213 <nick> 0`. The `<ip>`
in 213 is the target's address (decimal, §1.1) when it shares files, else `0`. The reference server sends, before the
result, a nag as private messages (205 from the target's nick, eight lines) urging clients to use direct browse; they are
harmless text and clients may hide them.

### 5.2 Direct (client-to-client) browse (640/641/642)

Not in the old documents; it follows Napster 2.0 beta 8 and is implemented by the reference server.

1. `C→S 640 <nick>` (browser asks the server). Errors (`S→C 642 <nick> "<text>"`): leech, both parties firewalled
   (`Both you and <nick> are firewalled; you cannot browse or download from them.`), target not sharing, target offline.
2. `S→C 640 <browser>` to the target (target not firewalled), or `S→C 640 <browser> <ip> <port>` (target firewalled:
   its connection details for a back-connect). Ignored browsers get 642 "is not online". A `640` for a nick that is not logged in at all (captured) is answered `404 User is not currently online.`, not 642.
3. The target accepts with `C→S 641 <browser>`; the server tells the browser `S→C 641 <target> <ip> <port>`.
4. The browser connects TCP to the target's data port, reads the byte `1`, sends `GETLIST`; the target replies with its
   nick + LF in **one write**, then one share line per file (`"<path>" <md5> <size> <bitrate> <freq> <duration>` + LF),
   then an extra LF and closes. If the target is firewalled it connects to the browser's data port and sends `SENDLIST
   <nick>` + LF, then the same list.
**Observed**: WinMX 3.54 does not answer step 2. A server forwarded `640 <browser>` to a logged-in WinMX user twice and no `641` came back within 20 s, so the browser's direct browse timed out (vector `interop_mx_640_to_wmx`). Treat a WinMX peer as not direct-browsable; use the server browse (§5.1, `211`), which WinMX does answer with its share list. Steps 3–4 remain **UNVERIFIED** against a real client (a scripted peer and an `mx` client implementing them were interoperable with each other and with the reference server's relay, nothing more); whether other clients (Lopster, TekNap) answer was not tested. Step 1–2 server behaviour is from the reference source.

## 6. Hotlist, ignore, whois, private messages

- Hotlist: `C→S 207 <nick>` (or `208 <nick>`: add, same effect) ⇒ `S→C 301 <nick>` (ack) and, if online, `S→C 209 <nick>
  <speed>`; if the nick is unknown/invalid ⇒ `S→C 302 <nick>`. Later sign-ons/offs: `S→C 209 <nick> <speed>` /
  `S→C 210 <nick>`. `C→S 303 <nick>` removes (no answer). Limit `max_hotlist` (32).
- Ignore: `C→S 322 <nick>` ⇒ `S→C 322 <nick>` (ack) or `325 <nick>` (already); `323 <nick>` ⇒ `323 <nick>` or `324 <nick>`
  (not ignored, captured); `320` ⇒ `321 <nick>` per entry then `320 <count>`; `326` clears and answers `326 <count>`. Max
  32. An ignored sender's private messages and pings are dropped and **the sender is told** `404 "<nick> is ignoring
  you"`. The reference server may disconnect/ban a *low-level* user who ignores a higher-level one.
- Private message: `C→S 205 <nick> <text>` ⇒ `S→C 205 <sender> <text>` at the target (text is the rest of the line,
  unquoted, truncated to 180 chars for DoS protection); unknown nick ⇒ `404 "user <nick> is not a known user"`-style
  text (`404 "User is not currently online."`); target with PM mode off ⇒ `404 "<nick> is unavailable"`.
  Special nicks handled by the server: `NickServ`, `ChanServ`, `OperServ` (moderators+); the server's own replies come
  back as `205 <ServiceNick> <text>`.
- WinMX uses `205 <nick> //WantQueue` (no trailing space) as a private-message **queue probe** before 203 when its
  download mode is "queue"; some servers drop those PMs (reference option `break_mx_queue` and `block_winmx`, the latter
  demotes the sender to Leech): treat as optional.
- Whois: `C→S 603 <nick>` ⇒ `S→C 604 <nick> "<Level>" <seconds-online> "<channels, space separated, with a space on both
  ends>" "<status>" <shared> <downloads> <uploads> <speed> "<client-info>"` where status is `Active` (only when
  nothing else applies) or the flags `Friend`, `Muzzled`, `Criminal`, `Cloaked` each followed by a space (so the string
  may end in a space; trim). Moderators and above additionally get, appended as bare tokens in this order,
  `<total-down> <total-up> <ip> <conn-port> <data-port> <email>` where **`<ip>` is dotted-quad text here** (not the decimal
  form of §1.1), and admins and above also get `<server-name>`. Captured at User level: `604 bob "User" 28 " #wmxtest "
  "Active" 2 0 0 5 "bobprobe 0.1"`. Offline registered nick ⇒ `S→C 605 <nick> "<Level>"
  <last-seen-unix>`; unknown nick ⇒ `404 "user <nick> is not a known user"` and `404 "User is not currently online."`
  (captured). Moderators+ are told `404 "<nick> has requested your info"` when whois'd (user-mode dependent).
- User speed: `C→S 600 <nick>` ⇒ `S→C 601 <nick> <speed>`.

## 7. Channels

Channel names: with the default `irc_channels` they must start with `#` or `&`, then 1..`max_channel_length` (32)
characters from `!`..`~` except `% $ * ? " ,`. Names are case-insensitive; a user may be in `max_user_channels` (5). A
channel exists while it has members or is predefined by the server's `channels` file (name, level, limit, topic). The
first user of a new channel becomes its operator (`404 "Server <name> set you as operator on channel <ch>"`, captured).

| Msg | Dir | Payload | Meaning |
|---|---|---|---|
| 400 | C→S | `<channel>` | join (creates) |
| 405 | S→C | `<channel>` | join accepted |
| 408 | S→C | `<channel> <nick> <shared> <speed>` | one per member (including you), after 405 |
| 409 | S→C | `<channel>` | end of member list |
| 410 | S→C | `<channel> <topic>` | current topic (after 409); also sent when changed |
| 406 | S→C | `<channel> <nick> <shared> <speed>` | someone joined |
| 401 | C→S | `<channel>` | part; server echoes `401 <channel>` to the leaver |
| 407 | S→C | `<channel> <nick> <shared> <speed>` | someone left (also on kick/disconnect) |
| 402 | C→S | `<channel> <text>` | public message (rest of payload) |
| 403 | S→C | `<channel> <nick> <text>` | public message to **every member including the sender** |
| 824 | C→S | `<channel> "<text>"` | emote (/me); server relays `824 <channel> <nick> "<text>"` |
| 410 | C→S | `<channel> <topic>` | set topic (restrictions per channel mode); length ≤ `max_topic` (64) |
| 617 | C→S | (empty) | list channels; replies `618 <channel> <count> <topic>` each, then `617` (empty) |
| 827 | C→S | (empty) | extended list; replies `828 <channel> <users> <flag> <level> <limit> "<topic>"`, then `827`; `<flag>` is `1` for a channel that is **not** server-registered (user-created) and `0` for a predefined one, `<level>` is the **numeric** minimum level 0–4, `<limit>` the user limit; private channels are shown only to admins |
| 830 | C→S | `<channel>` | list members: `825 <channel> <nick> <shared> <speed>` each, then `830` (empty) |
| 829 | C→S | `<channel> <nick> ["<reason>"]` | kick (channel op or moderator+) |
| 820 | C→S | `<channel> ["<reason>"]` | clear channel (everyone parted) |
| 823 | C→S | `<channel> [<level>]` | set/ask minimum level to join (level names §1.3) |
| 826 | C→S | `<channel> [<limit>]` | set/ask user limit |
| 420 | C→S | `<channel>` | ban list; replies `421 <target> <setter> "<reason>" <time> <timeout>` each then `420` empty |
| 422/423/424 | C→S | `<channel> <nick|nick!ip> ["<reason>"]` / `<channel>` | ban / unban / clear bans |
| 10204/10205/10211/10212/10213/10214 | C→S | `<channel> <nick>…` | op / deop / voice / unvoice / channel-muzzle / unmuzzle |
| 10208 | C→S | `<channel> <text>` | channel wallop (to ops) |
| 10209 | C→S | `<channel> [<±MODE>…]` | modes `PRIVATE MODERATED INVITE TOPIC REGISTERED` |
| 10210 | C→S | `<channel> <nick>` | invite |
| 10206/10207 | C→S | … | op list / drop channel (ng-only; UNVERIFIED) |

Join refusals are `S→C 404 "channel join failed: <reason>"` with reasons `you may only join N channels`, `invalid
channel`, `already joined channel`, `requires level <Level>`, `banned: <reason>`, `invite only`, `channel full`,
`can't join channels while muzzled`, `permission denied`. Public/emote refusals: `You are muzzled`, `You are not a
member of that channel`, `permission denied: channel is moderated`, `permission denied: muzzled on channel`.
Cloaked moderators speak as `Operator` to normal users. WinMX sends `/list` as 617, `/join` as 400, `/part` as 401,
public lines as 402, `/me` as 824 and decodes 403/824/405/406/407/408/409/410/618/617/404 (captured).

### 7.1 Text formatting

Channel text on a Napster-protocol server is plain bytes: the protocol defines no colour, bold or emote markup, and the
manual of the reference server describes none. What a client does with control bytes is client policy.

WinMX 3.54 as a client (original client; all VERIFIED by code analysis unless marked):

| Message | Limits | Bytes < 20h in nick/text | Drawn as |
|---|---|---|---|
| 403 public line | channel ≤ 61, nick ≤ 61, text ≤ 470 | **deleted** | same room view as WPN chat: `<nick> text` with slots 02/01 (`06-chat.md` §7.3) |
| 824 emote | same | deleted | action line (slot 03) |
| 410 topic | ≤ 250 | not stripped | topic line (slot 07), so a `03 X` in a topic is coloured |
| 205 private message | nick ≤ 61, text ≤ 900 | no stripping seen | PM window; whether it honours `03 X` is UNVERIFIED |
| 621 MOTD | | not examined | OpenNap server-messages window; UNVERIFIED |
| unknown type | | | printed as `<type>> <payload>` |

Consequences: mIRC-style `02` (bold), `03nn,nn` (colour), `0F`, `16`, `1F` are not interpreted; the control bytes vanish
and any digits or commas after them are shown as ordinary text. ANSI escapes are not interpreted either (the `1B` is
deleted, the rest shows). There are no emoticons, no link detection and no bold/italic in the view. A text length of
470 bytes bounds one line. The nick and text on the wire are single-byte ANSI (system code page).

Behaviour of other Napster-protocol clients and servers (Napster 2.x, Lopster, TekNap, opennap-ng filters on control
bytes) was **not found documented** in public sources reached in this pass: UNVERIFIED. Servers relay the text bytes
untouched in the traces captured here [INFERENCE for control bytes: no capture contained any].

Recommendation for a client: on 402/403/824/205 strip bytes below 20h (keep `\n` only as a break if you accept it),
draw the rest as plain text in a fixed-width-capable view, do not parse mIRC codes unless a user setting opts in (then
document it as a client extension, `06-chat.md` §7.5), and on 410/621 parse the `03 X` escape of `06-chat.md` §7.1 only if
you want WinMX parity. A server should pass text through without recoding and may strip bytes below 20h.

Vectors: `vectors/opennap.json` entries with `"kind": "format"` (`render` as in `06-chat.md` §7.11).

## 8. Moderator and administrator commands

All require a level; otherwise `404 "permission denied"` (or the command's own text). Format `[`:`sender] …` is used
only between servers (§12). Client-visible forms:

| Msg | Min level | Payload | Effect |
|---|---|---|---|
| 606 | admin | `<nick> <Level>` | set level (`Leech User Moderator Admin Elite`), persisted for registered nicks |
| 610 | mod | `<nick> ["<reason>"]` | disconnect user (`404 "You were killed by <…>: <reason>"` then `316 0`) |
| 611/624 | admin | `<nick> ["<reason>"]` / `<nick>` | nuke (delete registration and disconnect) / un-nuke |
| 612/614 | mod | `<nick|ip|nick!ip> ["<reason>" [<seconds>]]` | ban / unban a nick or an IP pattern (`a.b.c.`, wildcard forms) |
| 615 | mod | (empty) | ban list: `616 <ip> <setter> "<reason>" <time> <timeout>` per IP ban, `629 <nick>` per nick ban, then `615` empty |
| 622/623 | mod | `<nick> ["<reason>"]` | muzzle / unmuzzle (cannot speak in channels) |
| 613 | mod | `<nick> <port> ["<reason>"]` | force a user's data port (target receives `613 <port>`) |
| 625 | mod | `<nick> <speed>` | override a user's speed |
| 627 | mod | `[<text>]` | message to all moderators; delivered as `627 <nick> <text>` |
| 628 | admin | `[<text>]` | global announcement; delivered as `628 <nick> <text>` |
| 652 | mod | `[0|1]` | cloak (hide channel membership/name) |
| 753 | admin | `<nick> <password> ["<reason>"]` | change another user's password |
| 800 | admin | `<var>` | reset a config variable to its default (reload from file) |
| 801 | any | (empty) | server version text as `404`/`621`-style line |
| 810 | admin | `[<var> [<value>]]` | list / read / set a configuration variable (`404` lines carry the answer) |
| 821/822 | admin | `<nick> <host> <port>` / `<nick> <host>` | redirect a client to another server / make it restart login through a metaserver; target receives `821 <host> <port>` / `822 <host>` |
| 10050 | mod | `<nick> <flags>` | user flags (`Friend`, …); level ≥ `level_to_set_flags` |
| 10100/10101 | admin | `<server> [<via>]` / `<server> ["<reason>"]` | link / unlink a server (§12) |
| 10110/10111/10112 | admin | … | kill server / remove server entry / list links |
| 10115 10116 10117 10118 10119 10120 10121 10122 10123 10125 | mod+ | various | usage stats, search-cache stats, rehash, client version statistics, which-server (`10119 <nick>`), ping all servers, who-was (`10121 <nick>` → `10121 <nick> <ip> <server> <time> "<client>"`), mass kill by IP, histograms |
| 10200 | admin | `<nick> <pass> <email> [<Level>]` | register an account |
| 10203 | any | `[<mode>…]` | user-mode (which notices to receive: ERROR BAN CHANGE KILL LEVEL SERVER MUZZLE PORT WALLOP CLOAK FLOOD PING MSG WHOIS ABUSE; `ALL`) |

Moderators and above receive `404` notices for ban/kill/level/muzzle events subject to their user mode. The details of
the ng-only (`10xxx`) commands and the exact `404` texts were read from the reference server and **not all exercised**;
an implementation needs only 606, 610–615, 622–623, 627–628, 652 and 800–810 to administer a server for WinMX.
`10112` from a normal user answered `404 "permission denied"` (captured).

## 9. Download and upload

### 9.1 Message summary

| Msg | Dir | Payload | Meaning |
|---|---|---|---|
| 203 | C→S | `<nick> "<path>"` | request a file from `nick` (path exactly as in 201/212) |
| 607 | S→C (uploader) | `<downloader> "<path>" [<speed>]` | someone wants this file (a request relayed over a server link carries the downloader's speed as an extra last field; single-server captures had none; ignore extras) |
| 608 | C→S (uploader) | `<downloader> "<path>"` | accept: tells the server to let the downloader connect |
| 204 | S→C | `<uploader> <ip> <port> "<path>" <md5> <speed>` | where to fetch the file |
| 206 | S→C | `<nick> "<path>"` | cannot download (offline user/unshared file) |
| 500 | C→S | `<nick> "<path>"` | firewalled-uploader push request |
| 501 | S→C (uploader) | `<downloader> <ip> <port> "<path>" <md5> <speed>` | connect to this downloader and push |
| 609 | C→S | `<downloader> "<path>"` | accept failed (uploader could not honour the request) |
| 619 | C→S (uploader) | `<downloader> "<path>" <limit>` | "you have hit my per-user limit of N simultaneous downloads" |
| 620 | S→C (downloader) | `<uploader> "<path>" <size> <limit>` | the same, delivered |
| 626 | C→S | `<nick>` | "could not connect to that user's data port"; the server sends `626 <sender>` to the nick |
| 218 / 219 | C→S | (empty) | begin / end of a download (+1 / −1 on the server's download counter) |
| 220 / 221 | C→S | (empty) | begin / end of an upload |

### 9.2 Normal (both can accept) — observed flow with opennap-ng and WinMX 3.54

1. Downloader → `203 <uploader> "<path>"`.
2. Server → uploader `607 <downloader> "<path>"`. (Classic documentation shows the server answering the downloader with 204
   immediately; in the reference server a 204 is only sent after step 3 for a non-firewalled uploader.)
3. Uploader → server `608 <downloader> "<path>"`. The file must be shared by the uploader (`404 "Not sharing that file"`).
4. Server → downloader `204 <uploader> <ip> <port> "<path>" <md5> <speed>` (`<md5>` 32 zeros when the server does not
   keep it).
5. Downloader connects TCP to `ip:port` (the *data port*), §9.4 conversation. While the transfer runs it sends `218`; at
   the end `219`. The uploader sends `220`/`221` (counters are only informational; the reference server counts them for
   whois and abuse detection and may kick clients that spam 218/219).

The server enforces: leech may not download (`404 "permission denied: you are a leech"`); missing user ⇒ `206 <nick> "<path>"`;
a target that ignores the downloader ⇒ `404 "<nick> is ignoring you"`.

### 9.3 Firewalled uploader (port 0)

`203` to a firewalled uploader is answered immediately with `204 <uploader> <ip> 0 "<path>" 00…0 <speed>`: the **port 0**
tells the downloader to ask for a push. The downloader then sends `500 <uploader> "<path>"`; the server sends `607` to the
uploader (same as step 2 above); the uploader, instead of accepting with a plain 608, receives from the server
`501 <downloader> <ip> <port> "<path>" <md5> <speed>` (after it sent 608 in the reference server; or directly after
500 in classic servers). The uploader connects to the downloader's data port and pushes (§9.5). If the downloader is not
firewalled but sends 500 to a **non**-firewalled uploader: `404 "<nick> is not firewalled"`. If both are firewalled the server refuses (direct-browse text `Both you and <nick> are firewalled; you cannot browse or download from them.`, 404-class for 203/500). A push needs the downloader's port to be non-zero.

**Order (captured, scripted peers, uploader and downloader on different linked servers):** `203` → `204 … 0 …` (port 0) to the
downloader at once, no 607 to the uploader yet; downloader `500` → `607 <downloader> "<path>"` to the uploader (with the
downloader's speed appended when it lives on another server); only when the uploader answers `608 <downloader> "<path>"`
does it receive `501 <downloader> <ip> <port> "<path>" <md5> <speed>`. Without the 608 no 501 is sent. So the order is
**607 (after 500), 608, 501**; nothing more goes to the downloader. A firewalled *downloader's* port in 501 would be 0 (not
exercised; both-firewalled is refused). **Re-test (original WinMX 3.54 set to "unable to accept incoming TCP connections"; it logs in with port 0):** as a firewalled uploader it answered `607` with `608`, received `501 <downloader> <ip> <port> "<path>" <md5>-<size> <speed>`, connected to that port and sent `SEND<own nick> "<path>" <size>` followed by the bytes (the acceptor answered `1` on connect and `0`, the offset, after the SEND line); as a firewalled downloader from a direct sharer it connected to the `204` port and pulled the file. **Both ends firewalled:** the reference answers the `203` with `204 … 0 "<path>" 000…0 <speed>` as for any firewalled uploader and the downloader's client, knowing it is firewalled too, gives up without sending `500`; a server that answers the `203` with a `404` text instead leaves a client that does not parse that text waiting for its own timeout (about 60 s in `mx nap get`). Servers SHOULD answer as the reference does.

### 9.4 Data connection: downloader connects (Napster GET) — differences from `05-transfer.md` §4

The conversation is the same text exchange as in `05` §4.1: acceptor sends ASCII `1`; connector sends `GET` and
immediately (no space, no newline) `<NAME> "<path>" <offset>`; reply is the file size as ASCII decimal digits with no
terminator, immediately followed by the bytes. Differences for OpenNap:

- `<NAME>` is the **downloader's OpenNap nick** (as logged in at the server), and `<path>` is the *exact* string from
  201/204 (backslashes and `C:\` for WinMX). WPN uses the user's WPN name and a WPN virtual path.
- Offset is a decimal byte offset (`0` = whole file); **there is no `M` range mode and no 8-byte range records** (those
  are WPN-only, `05` §4.2). The captured WinMX request was `GETnwmxuser "C:\bobmusic\…mp3" 0`, no trailing newline.
- Error replies in OpenNap: `INVALID REQUEST`, `FILE NOT SHARED`, `FILE NOT FOUND` (text, no terminator) or a quick close.
  **Observed from the original WinMX 3.54 as uploader:** offset ≥ file size → `INVALID REQUEST` (15 bytes, then close);
  a file it does not share → close with no reply at all; a request with no live reservation → close with no reply (§18 Q3).
  Resume: the announced size is the **total** file size, then the bytes `[offset, size)` follow (§18 Q2). **Original WinMX 3.54 as the downloader** with a 500,000-byte partial file asked for offset `495904`, that is the partial size minus 4096: it re-reads the last 4096 bytes it already has and compares them with the first 4096 bytes received; with matching data the file completed byte-identical, with different data it reset the connection after about 96 KiB and cut its partial file back. WinMX sends the `GET` line and the rest of the request possibly in **separate TCP segments**: an uploader must accumulate until the offset field is complete (the request has no terminator, so read until the closing digits or a short idle).
- There is **no WPN hash, no `HASH>` request, no query string** in the OpenNap conversation; integrity is the client's
  own business.
- After the size, the data is the raw file; the uploader closes after the last byte. A queue limit is expressed with
  619/620 (§9.1), not in the data connection.
- The downloader tells the server `218` after the size arrived and `219` after it finished/aborted (WinMX captured both).

### 9.5 Data connection: uploader pushes (Napster SEND) — differences from `05` §4.3

Uploader connects to the downloader's data port; the downloader sends `1`; the uploader sends `SEND` then `<NAME> "<path>"
<size>` where `<NAME>` is the **uploader's** nick; the downloader replies `<offset>` as ASCII digits (or `INVALID REQUEST`);
the uploader then sends the bytes from that offset. As in `05` §4.3 the offset replaces the `M` mode: **there is no `M`
answer and no 8-byte range records for OpenNap**.

### 9.6 Advertising the data port

The login (2/6) `port` field, later `703`, and the server's `204`/`501` carry the data port; `0` means "I cannot accept
connections" (firewalled). The server also tests nothing by itself (a connection-test `900/901` push exists in old
servers; ignore). A downloader that cannot connect sends `626 <uploader>`.

### 9.7 What WinMX 3.54 adds

WinMX's download mode "queue" sends `205 <nick> //WantQueue` before 203; it sends 218/219 per transfer. As an **uploader** it
answers `607` with `608` automatically, serves `GET` on its data port only for a live reservation, announces the **total**
size on resume, and refuses offset ≥ size with `INVALID REQUEST` (§9.4, §18; captured with a scripted downloader). Whether it sends 220/221 and
619/620 when uploading was not captured (UNVERIFIED).

## 10. Resume and counters

### 10.1 Counters 218–221

No payload; they only change per-user counters in whois and let the server rate-limit abusive clients. Send 218 when the
size is received, 219 after the transfer ends (also on error). Same for 220/221 on the uploader. The reference server
relays them to peers as `:<nick>` messages and disconnects clients that send many 218/219 without matching traffic.

### 10.2 Resume search (215 → 216 … 217)

`C→S 215 <md5> <size>`; the server returns `S→C 216 <nick> <ip> <port> "<path>" <md5> <size> <speed>` for each user sharing a
file with the same stored hash and size, then `S→C 217` (empty). Matching is by the stored hash string and size, so
it only works for clients that share the same hash string; WinMX's hashes are tied to its own algorithm. 216/217 are
**UNVERIFIED** locally (only the code path was read).

### 10.3 New-style browse (10301/10302) and 10303/10304

Defined in ng headers (browse by media type); UNVERIFIED and not needed for compatibility. 10303/10304 are
resync/desync commands for the reference server's "protnet" feature.

## 11. Server behaviour model

### 11.1 User registry and nick rules

- Nicks are unique, case-insensitive, 1..`max_nick_length` (reference 19) bytes, characters `!`..`~` excluding `% $ * ? . ! " , \`;
  they cannot start with `#`, `&`, `:` or `-`; the names `operserv`, `chanserv`, `operator`, `nickserv`, the local server
  name and any alias of a peer server are reserved.
- Users are "registered" (stored with password hash/level/email/last-seen/flags, in a database file) or transient.
  Registered entries expire after `nick_expire` (31 days) of inactivity. Passwords are compared on every login of a
  registered nick (the reference server only enforces password for registered nicks).

### 11.2 Login-time checks (order)

Ban check; connection limits (`max_connections`, clones per IP `max_clones`, login interval); new-user overload limit;
registered-only mode; nick in use / ghost handling; clone check; registration (tag 6); then `3`, MOTD, `214`, hotlist
sign-on notices to watchers (`209 <nick> <speed>`). Moderators and "friends" bypass several limits.

### 11.3 Levels

Leech: can talk and join channels but cannot share, search (gets empty 202), browse, download or direct-browse. User:
everything normal. Moderator: kill, ban/unban, muzzle, channel kick/ban anywhere, cloak, whois details, global browse limits
lifted. Admin: levels, nuke, link control, config. Elite: not subject to ghost timers and similar protections.
Changing level of an online user is announced to him: `404 "Server <name> set your user level to <Level> (<n>)."`.

### 11.4 File index and matching

Per user, the server keeps the path→record table (`path`, `size`, quantized bitrate/frequency, duration, type, hash)
and a global word index. For each file the base word list comes from the **last `index_path_depth` (2) path components**
(file name and its folder) with the suffix removed (`index_ignore_suffix`), keeping at most 31 words (dropping the
leading ones). A query's words are matched against that list; evaluation iterates the smallest posting list and checks
the rest, then applies the numeric/type filters, skips own files and firewalled-both pairs (§4), and stops at
`max_results`. Words that occur in more than `file_count_threshold` (5000) files are added to the stop-word list.

### 11.5 Limits and flood control (reference defaults)

| Item | Default | Message affected |
|---|---|---|
| payload per command | 2048 | all |
| nick length / channel length / topic / reason / client string | 19 / 32 / 64 / 96 / 32 | login, channels, bans |
| shared files per user | 5000 | 100, 870, 10300 |
| hotlist / ignore entries | 32 / 32 | 207, 322 |
| channels per user | 5 | 400 |
| results per search | 100 | 200 |
| pending searches / searches per minute | 3 / 2 | 200 |
| browse results | 500 | 211 |
| private message text | 180 | 205 |
| login timeout | 60 s | idle before login |
| ping interval | 600 s | keep-alive |
| flood: `flood_commands` per `flood_time` | off | all except 100/102/207/208/870 (exempt) |

On limit violations the server answers with a `404` text and may disconnect (`316 0`). Per-command rate limits are
implementation policy; a compatible server needs none, but SHOULD cap payload sizes and `max_shared`.

### 11.6 What is sent at login (summary)

`3 <email>`; `621 …` MOTD burst; `214 <users> <files> <gigs>`; optional `404` level/flags notices; `209` for
hotlist watchers of this nick go to those watchers. Nothing else (no channel join, no list).

## 12. Server-to-server linking (opennap-ng 0.50-beta2)

Verified in this pass by running **two linked opennap-ng instances** (names `nap-s1`, `nap-s2`) on an isolated network
and decoding the link stream, with the default compression level and with level 0. Items outside what those runs
exercised are marked UNVERIFIED. The link is a plain TCP connection to the peer's normal listening port using the
framing of §1; there is no separate link port. (Classic opennap 0.3x/0.4x and OpenNap-NG use the same 10010/10011
handshake; other servers such as SlavaNap use a different, proprietary link protocol that this spec does not cover.)

### 12.1 Configuration

Each server has a peer file with lines `<peer-name> <password-to-verify-peer> <password-to-authenticate-to-peer>
<port> [<alias>]`, and a unique `server_name`. The peer name must be a DNS name resolving to the address the peer
connects from (and which we connect to). With two servers A and B the file on A lists B as `B passB2A passA2B 8888`
and the file on B lists A as `A passA2B passB2A 8888` (A's authenticating password is B's verifying password and vice
versa). A link is started by an admin (`C→S 10100 <peer-name>`, §8) or by the `auto_link` option; the server that
receives the admin command connects out. Admin-side notices then reach moderators with `404` lines: `<nick>
requested server link from <A> to <B>:<port>`, `Server <B> requested link`, `Server <B> has joined`, `Server <B> - sync end`,
`Server <B> sync end ack`; unlinking (`10101 <peer>`) gives `Server <B> has quit:  (<nick>)`.

### 12.2 Handshake (10010 / 10011)

All of this is plain text frames, then compression starts (§12.3).

1. The connecting side (initiator I) sends `10010 <its-server-name> <nonce> <level>`. `nonce` is **16 uppercase hexadecimal
   characters** (8 random bytes); `level` is its configured compression level 0–9 (the reference default is **1**).
2. The accepting side (acceptor A) checks that it is not already linked to that name, that the name is in its peer
   file, the alias rule, and the address match, then replies **`10010 <its-name> <its-nonce> <its-level>`** and
   immediately **`10011 <digest>`**.
3. On receiving A's `10010`, I replies **`10011 <digest>`** (it does not send a second 10010).
4. `digest` = **uppercase hexadecimal MD5** (32 characters) of the ASCII string
   `<verifier-nonce><prover-nonce><prover-password>`, where the *prover* is the side sending this 10011, the *verifier*
   is the side that receives it, `<prover-password>` is the password the prover is configured to authenticate with
   toward the verifier, and the nonces are the 16-character strings exactly as sent in the 10010 frames. Captured
   (level 0 run): I nonce `37F8F32632F05E13`, A nonce `A00BFD42B52B6A7D`, I's password `pwB`, A's password `pwA`;
   I sent `D537AE4FD7B2CE42E300308303651A96` = MD5(`A00BFD42B52B6A7D37F8F32632F05E13pwB`) and A sent
   `F0AC6C838AF17279631A22A14F7171E3` = MD5(`37F8F32632F05E13A00BFD42B52B6A7DpwA`). Vectors: `link_digest_initiator`, `link_digest_acceptor`, and the whole captured byte streams `link_stream_*`.
5. Errors are sent as `0 "link failed: <reason>"` and the connection closes (reasons: already linked, not in servers
   file, wrong `server_name`, IP address does not match, bad password, invalid parameters, reregistration
   unsupported, must log in first).
6. The negotiated compression level is the smaller of the two `level` values. Independent of the level (including 0),
   **everything after the second 10011 frame in each direction is a zlib stream** (§12.3). A peer that sends level 0
   still wraps its data in zlib stored blocks, so a receiver MUST always inflate.
7. After both digests are accepted each side sends `10019 <name> <local-port> <peer-name> <peer-port> 2` to its *other*
   peers (not seen in a two-server run: UNVERIFIED) and begins synchronisation.

### 12.3 Stream compression (verified)

After the last handshake frame each direction is one continuous **zlib (RFC 1950) stream**, produced by a deflater initialised
with the negotiated level (header `78 01` for levels 0 and 1) and **flushed with a sync flush after every batch of
frames** that the sender had queued. The receiver inflates incrementally and parses frames (§1) out of the output; a
frame may straddle two inflate calls. The decoder used for the vectors is a streaming `inflate` with no dictionary. The
10010/10011 frames before it are *not* compressed.

A reference server configured with level 0 offers `10010 <name> <nonce> 0` (captured, vectors in `link_stream_*`; the `mx` server at `--link-compression 0` offered the same and the reference answered level 0, both directions still being zlib streams, vector `interop2_mx_link_10010_level0`); a peer that only ever sends level 1 still linked to it and traffic flowed both ways (the exact negotiation rule is **UNVERIFIED**). The test peer with a fixed level 1 linked and carried traffic against reference level 0, 1 and 9 (a level-0 stream from the reference was never sent by an implementation under test: an implementation that must emit level 0 is **UNVERIFIED**).

**Deferred share counts (observed).** The reference server does not forward `10012 <nick> <files> <kb>` for a freshly logged-in sharer at once; it sends it when that user's next non-share command arrives. Until then a remote server shows the nick with `0` files, and a direct browse of it (§5.2 step 1) is refused with "not sharing any files". Another implementation should send `10012` immediately and must not rely on the reference doing so.

**Same-IP results.** Both the reference server and the `mx` server returned no search results for files of a client on the same IP address as the searcher; the cause is **UNVERIFIED** (it looks like a deliberate rule; test sharers and searchers on distinct addresses).

**Indexed words.** The file-name extension (`mp3`) is not an indexed word on either server: `FILENAME CONTAINS "mp3"` finds nothing while `share`/`one` hit. A `TYPE` of `audio` also finds nothing for files shared with plain `100` on the reference (it types them `mp3`).

### 12.4 Synchronisation (observed order)

Right after the handshake **each side independently** sends the following to the other, in this order, all inside the
compressed stream:

1. `10023 :<server> <unix-time>` — clock check (peers warn when the skew exceeds `warn_time_delta` 30 s and refuse at
   `max_time_delta` 90 s).
2. One extended login for every user connected to or learned by this server **except users behind that peer**:
   `2 <nick> <pass-hash> <port> "<client>" <speed> <email> <connect-time> <ip> <server> <conn-port>`. `<pass-hash>` is the
   password **exactly as the user typed it at login** (captured: `cpw` for a registered user, `epw` for an anonymous one);
   it is *not* a hash and it is not `*`. A receiver that has the nick registered locally checks it and, on a mismatch,
   kills the user and sends back a registration update (§12.8); `<email>` is `unknown`; `<connect-time>` unix seconds; `<ip>` decimal §1.1 (a server stores the origin
   server address for the user and exposes its own address; the test showed the client container address); `<server>` the
   origin server name; `<conn-port>` the source port of the client connection. The speed is written **unquoted** in
   the sync burst and **quoted** (`"5"`) in live relays (`2 carol pw 0 "carolc 1.0" "5" unknown …`): parsers MUST accept both.
3. Follow-ups per user: `606 :<server> <nick> <Level>` when not `User`; `652 :<nick> 1` when cloaked; `10012 <nick>
   <shared-count> <library-kb>` when sharing; `622 :<server> <nick>` when muzzled.
4. Per channel the users are announced as `400 :<nick> <channel>`, followed for operators by
   `10204 :<server> <channel> <nick> :<channel-created-unix>` (also `10211`/`10213` for voice/muzzle in the same
   shape). Then, for each channel that has non-default settings, **captured**:
   `826 :<server> <channel> <limit> <unix>` (limit), `823 :<server> <channel> <Level> <unix>` (level, only when not `User`),
   `10209 :<server> <channel> <+MODE…> :<n>` (modes; `<n>` is an opaque number that differed between servers for the same
   channel, not a time: ignore it) and one `422 :<server> <channel> <mask> "<reason>"` per channel ban. **The channel topic
   is not synced** (a joiner on the other server learns it only from later `410` relays). Then the server ban list,
   one `612 :<server> <mask> "<reason>" <timeout-seconds> <set-unix>` per ban (captured, §12.8).
5. `10262` (sync end, empty). The receiver acknowledges with `10263` (empty); both sides announce it to moderators
   (`Server <peer> - sync end`, `… sync end ack`). In the capture the initiator sent `10262` and `10263` back-to-back, the
   acceptor sent `10262` then more sync lines then `10263`; the two directions are independent.

After a successful sync, changes are relayed live (§12.5). A user added by the sync appears in the receiver's 214 counts
(`2 1 0` after linking) and in channel member lists (`408` for a join into a channel that has remote members).

### 12.5 Relayed messages (verified formats)

Every relayed message is the client message with the originating user prefixed as `:<nick>` as the first token.
A frame whose first token starts with `:` is a *relayed* message; its sender must be a known user or server.

| Message | Relayed form | Notes |
|---|---|---|
| 400 join | `400 :<nick> <channel>` | peers add the member; local members get `406` |
| 401 part | `401 :<nick> <channel>` | local members get `407` |
| 402 public | `402 :<nick> <channel> <text>` | delivered as `403` to local members |
| 824 emote | `824 :<nick> <channel> "<text>"` | |
| 410 topic | `410 :<nick> <channel> <topic>` | local members get `410 <channel> <topic>` and a `404 "<nick> set topic on <channel>: <topic>"` notice |
| 205 private | `205 :<sender> <target> <text>` | only toward the target's server; delivered `205 <sender> <text>` |
| 751 / 752 | `751 :<sender> <target>` / `752 :<responder> <target>` | |
| 211 browse | `211 :<requester> <target> <max>` | answered by encapsulated 212/213 plus the nag PMs |
| 607 | `607 :<downloader> <uploader> "<path>"` | the receiving server tells the uploader `607 <downloader> "<path>" [<speed>]`; speed may be appended |
| 603 whois | answered locally from the synced user record (whois of a remote user works) | `10024 :<sender> <nick>`: sent by the server that answers the whois, toward the link of the **target** when the target is a remote user of level Moderator or higher (and is not the requester); the requester's own level does not matter. The target's server delivers it as a `404` notice `<sender> has requested your info` only if that user's modes include the whois log mode (source-read) |
| 610 kill | `610 :<killer> <victim> "<reason>"` | also used for collisions |
| 606 / 622 / 623 | `606 :<setter> <nick> <Level>`, `622 :<setter> <nick> "<reason>"` | local target gets the `404` notice |
| 700–703 | `<code> :<nick> <value>` | source-read in the reference: `701 :<nick> <new-password>` and `702 :<nick> <email>` are **flooded to every peer** (except the one they came from) even when the sender's own server holds no account; each server that has an account for the nick applies the change (`701` carries the new password in clear). `700`/`703` follow the same `:<nick> <value>` form. Not captured on the wire |
| 10000 | `10000 <nick>` | user quit/disconnect (observed for a user leaving the remote server); hotlist watchers get `210` |
| 2 | extended login (§12.4) | a new user connecting later is relayed with the **quoted** speed |
| 10012 | `10012 <nick> <shared> <library-kb>` | share totals |
| 10021 | `10021 :<server> <loglevel> "<message>"` | server notice to moderators |
| 10101 | `10101 [:<nick>] <server> ["<reason>"]` | peer unlink (10020 is a deprecated alias with the same meaning); captured as `10101 :root2 nap-s3 ""` |
| 203 (firewalled target) | `203 :<downloader> <uploader> "<path>"` | used when the uploader has port 0; the uploader's server answers with an encapsulated 204 (port 0) |
| 500 | `607 :<downloader> <uploader> "<path>"` | the push request travels as a 607; the uploader's server sends the final `607` and later `501` locally |
| 640 / 641 | `640 :<browser> <target>` / `641 :<target> <browser>` | the *browser's* server builds the client `641 <target> <ip> <port>` itself (port 0 for a firewalled target); a `640` for an offline nick is answered locally by `404` |
| 626 | `626 :<sender> <target>` | data-port-error notice; moderators of the target's server see a `404 "Notification from …: unreachable"` |
| 829 kick | `829 :<kicker> <channel> <nick> "<reason>"` | |
| 823 / 826 live | `823 :<setter> <channel> <Level> <unix>` / `826 :<setter> <channel> <limit> <unix>` | local members get `404` notices |
| 612 ban | `612 :<setter> <mask> "<reason>" <timeout> <set-unix>` | |
| 10117 | `10117 :<nick> <server>` | rehash notification |

**Download requests.** The *downloader's* server relays `607 :<downloader> <uploader> "<path>"`; the uploader's `608`
is consumed by the uploader's server, which then sends the downloader's server the final `204` as an **encapsulated**
message (below). Likewise the browse results.

**Encapsulation (10018).** `10018 :<server> <target-nick> <raw-frame>` carries one complete client frame — the 4-byte frame header (u16le len, u16le type) followed by the payload — that the
receiving server must write unchanged to its local client `<target-nick>`. Example from the capture: the raw frame
`57 00 cc 00 "alice 508433094 7001 …"` (type 0xcc = 204) inside a 10018 to carol. Captured for **204, 212, 213 and 620**
(answers the origin server produces for a user behind the peer). The rule: **anything the server holding the data must
tell a remote client directly is encapsulated (10018); an action whose effect is performed by the owner of the target
(205, 607, 640, 641, 751, 752, 626, kicks, kills, level and mute changes) is relayed in the `:<nick>` form, and the target's own
server then writes the client message.** Notices (`404`) about remote users are generated by each server itself. 501 and
the client `641` are likewise built locally. Multi-hop (client on A, target behind B behind C): the middle server forwards
10018 and relayed frames unchanged except that it re-serialises them (a forwarded `607` gains the speed field, an operator
`10204` line may gain an empty field, i.e. two spaces: split on runs of spaces). The raw frame is binary (it contains NULs), so the 10018 payload is not text.

**Remote search.** `10015 <nick> <id> <clauses>` with an 8-character uppercase id and the clause list the reference
server rebuilds (`FILENAME CONTAINS "linksong " MAX_RESULTS 100`; the words end with a space). Each match is answered
`10016 <id> <owner-nick> "<path>" <md5> <size> <bitrate> <freq> <duration>` (owner's speed/ip come from the already
synced user record) and the search ends with `10017 <id>`. The searching server turns these into `201` and the final `202`.
Remote results are returned only for a user whose server is linked and who is not the searcher.

**Hotlist.** A watcher on one server is told `209 <nick> <speed>` when a user logs in on the other server (the login relay
triggers it) and `210 <nick>` when that user quits.

### 12.6 Nick collisions (verified)

Setup: `alice` was logged in on A (connected earlier) and on B (connected 4 s later); the link was then made.
Rule observed: **the older connection wins.** Both servers compared connect times; the younger session (the B-side
login) was killed with `404 "You were killed by server <name>: Someone else is logging in as you (connected<)"` followed by
`316 0` and close. The surviving side re-announced its user with a relayed kill `610 :<server> alice "nick collision
(<peerA> <peerB>)(connected>)"` and then a fresh extended login for the winner. Moderators see `Server <x> killed alice:
nick collision (… ) (connected<)` on both servers. There is **no trailing stamp field** on the `610`. Equal connect times kill both (source-read; not captured): the peers get
`610 :<server> <nick> "nick collision (<remote-server> <this-server>) (connected=)"` and the incoming side gets `610 :<server> <nick> "nick collision (connected=)"`; the older-wins case sends the younger side
`610 :<server> <nick> "nick collision (<a> <b>)(connected>)"` (no space before the parenthesis, captured) and the other peers
`… (connected<)` with a space. When a
second login for an already-present nick arrives *locally* from the same address within the ghost timer, the new
connection is refused with `0 "Connecting too fast"`.

### 12.7 Three servers, 10019 (captured)

Chain `s1 — s2 — s3`, s1–s2 linked first, then s2 initiated the link to s3. After the second link s2 sent each side the
other side's world: s3 received `10019 nap-s2 8888 nap-s1 58883 2`, and s1 received (live) `10019 nap-s2 56233 nap-s3 8888 2`.
Fields: `<reporting-server> <its-end-of-link-port> <far-server> <far-end-port> <hops>`; the ports are those of the TCP
connection that joins the two servers (the connecting side has the ephemeral port, the accepting side 8888). `hops` was
`2` in every observation, matching the distance of `<far-server>` from the receiver; semantics beyond that are **UNVERIFIED**.
A directly attached peer is not announced to itself. Users of the third server are flooded as ordinary logins through
the middle server (`2 …` with the **quoted** speed), and quitting of a whole server is seen by the far side as a
`10000 <nick>` per user plus the moderator notice `Server <x> has quit:  (<operator>)`. `10101` is relayed to the far side
(`10101 :root2 nap-s3 ""`). Split-horizon behaviour and loops (a ring) were not tried: UNVERIFIED.

*Interop with a second implementation (mx in the middle and at the ends).* In the chain `ng — mx — ng — mx` every link formed and relayed correctly. Observed `10019` frames: an mx peer announced `nap-m1 8888 nap-s3 8888 2` and the reference forwarded it onward as `... 3` (hops+1; `interop_ng_link_10019_forwarded`). When the reference is the **acceptor**, it reports the far end of that link with the connecting peer's *ephemeral* source port, e.g. `nap-s3 8888 nap-m2 40320 2` (`interop_ng_link_10019_inbound_port`); consumers must treat the port fields as informational only.

**Relayed 404 must be encapsulated.** A server that refuses a request for a user of *another* server (for example the both-firewalled `203`) must tell that user with a `10018` frame wrapping a plain `404` frame (see §12.5). A bare `404 :<server> <nick> <text>` on the link is silently dropped by the reference, so the downloader waits out its own timeout (about 60 s) instead of failing at once (`interop_mx_link_404_relayed_dropped`).

**Channel level stamps (`823`) and loops (captured, chain ng - mx - ng).** **The older stamp wins:** a reference server that receives an `823` whose stamp is newer than its own keeps its level and answers the sender with its own `823` value. A hub that forwards each `823` with its *own* newer time instead of the original `<unix>` makes every reference server reject, answer, and have the answer re-stamped again: 36 round trips were seen before it stopped. A server MUST forward `823` (and `826`) verbatim (original server name and stamp) and MUST NOT answer back an update that arrived over a link. Which of the two (re-stamping or answering back) is the decisive cause: **UNVERIFIED**. **Channel burst tolerance.** The reference accepts a `823 :<server> <channel> User` burst line with the default level and without a stamp; it sends `823` itself only for non-default levels and with a unix time. **Topic.** A topic set on a predefined channel by a non-operator is accepted by an `mx` server but a relayed `410` from a non-operator is dropped by the reference (its topic flag is off), so the two ends can disagree; which behaviour is right is **UNVERIFIED**.

### 12.8 Bans and registration exchange (captured)

- Ban sync: `612 :<server> <mask> "<reason>" <timeout> <set-unix>` for every active ban in the burst, and the same frame live
  when a ban is added on any server (`612 :root3 x!1.2.3.4 "ban3" 600 <unix>`); moderators on every server see
  `<setter> banned <mask> for <n> seconds: <reason>`. The reference server has a routine that writes its ban list to disk (source-read).
- Registration exchange: a link login for a nick that the *receiver* has registered, carrying a password that does not
  match, makes the receiver send `610 :<server> <nick> "Invalid Password"` (the user is killed everywhere) **and**
  `10014 :<server> <nick> <password-hash> <email> <Level> <created-unix> 0`, e.g.
  `10014 :nap-s2 zed 1,0LT7Z+fN,NcPLa6D/RJq/FwdSi2coLA unknown User 1797193816 0`. The hash is the origin server's own
  salted hash (reference format `1,<salt>,<base64>`); `<email>` is `unknown` in this build. A server that receives 10014
  for a nick it has registered locally with an **older** creation time than the received one keeps its record and re-announces it with
  its own 10014; otherwise it adopts the received record (source-read). A user
  registered on only one server stays unknown to the others, so an implementation that never sends 10014 and stores no
  foreign passwords works with the reference server as long as it relays logins with the typed password. Sending `*` as the
  password is wrong for any nick the receiver has registered (it counts as a mismatch).
- **Which record wins** (source-read, with the reference's own rules): the receiver compares the `created` value of
  the received record with its own. If its own is **strictly older** (received `created` larger) it keeps its
  record and answers with its own `10014`; if the two are equal or the received one is older it adopts the received
  record (nick, password hash copied verbatim, email, level, created) and floods it on to its other peers. So
  "older wins" is what the reference does, and a tie goes to the received record. A nick it does not know is added
  after the nick check. The reference copies the hash without verifying it; an implementation that cannot verify a
  foreign hash format may decline to adopt it (a local deviation: it then keeps the old record and the two servers stay
  out of step for that nick). An email of `unknown` replaces the stored address in the reference; keeping the old
  one is a local choice.
- **Passwords without clear text.** There is no link form that announces a user without the typed password. The
  reference stores the typed password in the user's session and sends it in every link login. A server that no longer
  has it (the user logged in before the peer was configured) can only send a placeholder such as `*`: a peer that
  has an account for that nick treats it as a wrong password, kills the user and answers with its `10014`; a peer
  with no account ignores it. The server can instead hold the user back from links until it learns the password, or
  send its own `10014` for the account first so the peer's record is compared by age.
- `10262`/`10263` bracket the sync; the receiver's reply to a mismatch (the `610` and `10014`) can arrive between them.

## 13. Meta-servers and server lists (informational)

A "meta" (redirect) server listens (default **8875**) and answers a new connection with one line of text
`<host>:<port>` (a server to use), then closes; WinMX stores such entries with the `META` option and a default port
of 8875 (8888 for normal). Other list formats: `.WSX` files exported/imported by WinMX (§14.4). **UNVERIFIED** locally:
the metaserver conversation was not captured.

## 14. WinMX 3.54 beta 4 as an OpenNap client

All captured against opennap-ng 0.50-beta2 (peer tag `ng-local`).

### 14.1 Server entry options (Add New OpenNap Server dialog)

Network name, address[:port] (default **8888**; **8875** for a "Meta Redirect Server"), login name, password, "Register
user name on next login using the following email address", "Report a random client version", "Report the following
client version" (default `WinMX v3.54 beta 4`), "Send files using obsolete '100' command". The entry list is stored in
`opennapconfig.dat`.

### 14.2 What it sends

- Login: `2 <login> <password> <TCP port> "WinMX v3.54 beta 4" <connection-type>` (captured: `nwmxuser secret 6699 "WinMX v3.54
  beta 4" 8`). **A blank password makes WinMX generate a random 7-character alphanumeric password** (so it registers a new
  random-password nick on servers with auto-registration; you cannot get that nick back). No build number is appended.
  The client string was the literal default with the version options at their defaults; the effect of "random client
  version" on the wire was **not observed** (UNVERIFIED).
- Shares: after login WinMX sends **`100 "C:\<virtual path>" <hash>-<size> <size> <bitrate> <freq> <duration>`** for each
  shared file, one frame per file (captured: `"C:\share\wpnp test artist - napsample one.mp3"
  db2f5df4a83809fbf232507d946c9a61-200000 200000 151 37138 9`). The hash is the WinMX content hash printed as four
  `%08x` words (§3.3). Metadata default for files without audio info is **24 / 16000 / 600**. New files added later are
  announced immediately with a new 100; removals use `102 "C:\<virtual path>"` (static analysis; not captured).
  **The "obsolete '100' command" option did not change the command (still 100) in the build tested**; no 870 or 10300 was
  seen with the option on or off. UNVERIFIED whether any other build/mode sends 870.
- Search: `200 FILENAME CONTAINS "<word>"` per word (§4), no MAX_RESULTS.
- Download: `203 <nick> "<path>"`; on 204 it connects to the data port (or sends `500` when port is 0), then sends the GET
  line `GET<name> "<path>" 0` (offset 0 on a fresh start, or the resume offset), then `218`, finally `219`.
- Channels `/list` → `617`, `/join <ch>` → `400`, `/part` → `401`, public text → `402`, `/me` → `824`, `/msg <n> <t>` → `205`,
  `/whois` → `603`, `/ignore` → `322`, `/unignore` → `323`, `/motd` → `621`. Whois replies are shown as "Reported by OpenNap
  server:"; unknown message types from the server are printed in the Server Messages window as `<type>> <text>`.
- It handles: 0 (login error), 3, 201/202, 204, 205, 206, 209/210, 212/213, 214 (statistics), 403, 404, 405–410, 604/605, 607, 609,
  617/618, 620, 621, 824; unknown numbers are displayed.

### 14.3 Server requirements for WinMX 3.54

- Reply to 2 with `3` and the MOTD/`214` burst; WinMX shows the server as "Ready" only after `214`.
- Accept 100 frames with a quoted path, hash string longer than 32 characters, and a `C:\` prefix.
- Return `201` rows with a quoted path (backslashes), IP in the decimal-LE form (§1.1), and send `202`.
- Implement the 203 → 607/608 → 204 flow (§9.2), and `500/501`.
- Send `214` unquoted (§2.6).
- Keep the 100-line hash field (`<md5>-<size>`) verbatim and return it as is in `201` and `204`.
- Do not expect WinMX to answer `640` (§5.2).
- **Verified end to end with a server implementation under test (WinMX 3.54 beta 4 against `mx`):** login `2 <nick> <pw> 6699 "WinMX v3.54 beta 4" 8` with auto-registration, `100` share of two files, search `200 FILENAME CONTAINS "<word>"` (no `MAX_RESULTS`, no `TYPE`), `201` rows listed, `203` → `204 <nick> <ip> 6699 "<path>" <md5>-<size> 8` direct download (WinMX connects, sends `GET<nick> "<path>" 0`, the server-side file arrives; byte-identical), `204 … 0` push to a downloading WinMX (it listened on 6699, the firewalled uploader connected and sent `SEND`; byte-identical), WinMX as uploader to a direct and a firewalled `mx` client, `211` browse of WinMX shares, whois, a private message delivered to it. **Re-test additions:** resume (§9.4), a WinMX-initiated PM (`205`), whois (`604`, every field shown) and WinMX set to data port 0 (§9.3) were driven and passed. WinMX's channel UI for OpenNap (none found), hotlist, queue limits, `//WantQueue` (never sent in a plain download) and the "random client version" / "obsolete 100" options were **not** driven.
- Do not require the optional extra login fields. WinMX works with a server that answers 4 with empty `4`.

### 14.4 .WSX import/export

WinMX exports and imports server lists as `.WSX` files and serialises per-server options with keywords `META` (meta
server) and `USE_100_COMMAND` or `NORMAL`. The file format itself was not analysed (UNVERIFIED).

## 15. Test vectors

`vectors/opennap.json` is an array of cases. Fields: `name`, `source` (`original-client` for bytes produced by WinMX 3.54
beta 4 in the bed, `live-capture` for bytes produced by the local opennap-ng and our scripted peer, `derived` for hand
constructed), `peer` (for live captures: `ng-local`), `dir` (`C2S`/`S2C`/`S2S`/`C2C`), `type` (decimal), `payload_ascii` (the payload text;
backslashes are JSON-escaped) and `frame_hex` (lowercase hex of the complete frame: `len` u16le, `type` u16le, payload).
Cases with `dir` `C2C` (data connection) have `acceptor_sends_hex`/`connector_sends_*` and, for the resume cases, `reply_head_ascii` and `reply_total_bytes` instead of a frame; `link_stream_*` cases hold a whole directional link stream (`stream_hex`, a plain prefix of `plain_prefix_len` bytes, then zlib) and the frames it inflates to; the digest cases give the nonces, password and digest. Decoders MUST reproduce `frame_hex` from `type` + `payload_ascii` and vice versa.

## 16. UNVERIFIED list

1. Server rings/loops and split-horizon behaviour, `10019` hop semantics, compression levels above 1, ACL sync (§12.7).
2. Direct browse accept/transfer (§5.2 steps 3–4) and 642 wording.
3. ~~WinMX itself as a firewalled uploader/downloader~~ **verified in the re-test** (§9.3; the 607 → 608 → 501 → `SEND` order with the original client).
4. 216 resume results (a 215 is answered `217` at once; it is not forwarded over a link) (the *protocol* of resuming a transfer, 215–217 aside, is verified in §18), 10301/10302 (opennap-ng answers `404 Unknown command code 10301`), SlavaNap `8112/8113`, queue qualifiers.
5. WinMX behaviour with the "random client version" and "obsolete 100" options on other paths; WinMX upload-side messages
   (220/221/619) and `//WantQueue` timing; remove command `102`.
6. Metaserver conversation on 8875; `.WSX` format.
7. The behaviour of real public OpenNap servers (none were reachable/tested: a client-only probe of public servers was not
   performed in this pass).
8. Quantization tables and limits are those of opennap-ng 0.50-beta2 (other servers may keep exact values or other caps).

## 17. Sources

Facts were taken from these public documents and the reference server behaviour (never copied):
- napster.txt in https://github.com/sbcas/opennap/blob/master/napster.txt (opennap 0.36 protocol note) — message list and the
  4.x client-client sections; the older revision mirrored at http://static.userland.com/gems/mausnews/napster.txt differs by
  lacking 13/316/425, 617 end-of-list and 640–642, 821–823, 870 and by labelling 609 as the generic get-error.
- https://github.com/sbcas/opennap and https://opennap.sourceforge.net/ (server source and docs, protocol reference by
  drscholl; v0.44 reference mirrored at winmxworld `opennap_protocol_ref_3.html`).
- OpenNap-NG: https://github.com/khaytsus/opennap-ng (moved to https://gitlab.com/khaytsus/opennap-ng), manual
  https://opennap-ng.sourceforge.net/opennap-ng-0.49-manual.html, split story https://opennap-ng.sourceforge.net/split_story.html
  — this is the black-box server I ran locally (0.50-beta2).
- WinMX World: https://www.winmxworld.com/tutorials/napster_protocol_info.html, `opennap_protocol_ref_1.html`,
  `opennap_protocol_ref_2.html` (adds SlavaNap extensions and 10200), `opennap_protocol_ref_3.html`,
  `ourmx_opennap_protocol.html` (WinMX-side notes: FileNavigator hash, 931 blocked-file, 8112/8113, 331-333) and
  `xy_nap_200.html`.
- Original WinMX 3.54 beta 4 under wine against the local server (login, share, search, download, channels, whois).

## 18. Answers to implementer questions (from `QUESTIONS.md`, "ImplNapClient")

**Q1. Size reply has no terminator; a file may start with a digit.** ANSWERED. The ambiguity is inherent: the reply is
`<size digits><data>`, and nothing marks the end of the digits. The original WinMX 3.54 uploader demonstrates it: asked
for offset 199999 of a 200000-byte file it sent `200000` immediately followed by the single data byte `3` (bytes
`2000003`). Receiver algorithm: if the total size `S` is known (from 201/204/212/216 or a previous attempt) read exactly
`len(decimal(S))` digits and accept them only if they equal `S` (a resumed transfer also announces the total, Q2); if the
size is unknown read digits greedily up to 10 digits and accept that a data file whose first byte is an ASCII digit is
split too early (unavoidable; prefer sources whose size you know). If the first byte is not a digit the reply is an error
text (`INVALID REQUEST`, …) or the connection closed.

**Q2. Resume: is the announced size the total?** ANSWERED. **Yes, total.** Observed with the original WinMX 3.54 as the
uploader (`GETbob "C:\share\…one.mp3" 100000` after a valid 203): it announced `200000` (the full file) and then sent exactly
100000 bytes, the tail `[100000, 200000)`. Offset 199999 → announced 200000, then 1 byte. Offset 200000 (= size) →
`INVALID REQUEST`. This is the same contract as `05` §4.2. A downloader therefore compares the announced size to the
*total* and expects `size − offset` further bytes. How WinMX behaves as a *downloader* for a server that announces the
remaining size is **UNVERIFIED** (not driven).

**Q3. Upload request without a prior 608 reservation.** ANSWERED. WinMX 3.54 as uploader **refuses it silently**: with
no live reservation (nothing from the server for that downloader and path) it accepted the TCP connection, sent the
greeting `1`, read the request line and **closed without any reply** (also for `GETLIST` and for a request with a space after `GET`); once the downloader issued `203` to
the server, WinMX answered 607 with 608 at once and then served the same GET normally, one reservation per transfer (a second GET on a
new connection needed a new 203). A compatible uploader SHOULD require a reservation (607 received/608 sent, or a
firewalled push order), SHOULD close silently or send `INVALID REQUEST` otherwise, and MUST NOT depend on the server
telling it who may connect. A downloader never needs to send anything but 203 (and 500 when the uploader's port is 0).

**Q4. 214 quoting.** ANSWERED: opennap-ng sends it **unquoted** (`1 2 0`); some servers quote. §2.6 now says so; decode both,
encode unquoted (what WinMX and the reference servers accept).

**Q5. 828 level.** ANSWERED: a decimal number 0–4 (Leech…Elite), not a name (§7). Fields: channel, user count, flag
(`1` = not server-registered), level, limit, quoted topic.

**Q6. Whois extras (604 after the client string).** ANSWERED: `<total-down> <total-up> <dotted-ip> <conn-port> <data-port>
<email>` for moderators and above, then `<server-name>` for admins and above; the IP is dotted text (§6).

**Q7. 10015 / 10019 / 10020 / 10021 / 10024.** ANSWERED and verified where marked in §12.5: `10015 <nick> <id> <clauses>`
(verified), `10019 <server> <port> <peer> <peer-port> <hops>` (source-read), `10020` = deprecated alias of `10101
[:<nick>] <server> ["<reason>"]`, `10021 :<server> <loglevel> "<message>"` (source-read), `10024 :<sender> <nick>`
(source-read).

**Q8. `GET` + `LIST` vs a download line.** ANSWERED. A download request is `GET` + `<nick> "<path>" <offset>` — the nick is
followed by a space and a quote. A direct-browse request is exactly the seven bytes `GETLIST` with nothing after them
(no space, no quote). After `GET`, if the next bytes are `LIST` and the next byte (or the end of the data received so
far, after a short wait of one read) is **not a space**, it is `GETLIST`; a nick called `LIST` is followed by a space.
The same holds for `SEND`: a push is `SEND<nick> "<path>" <size>`, a browse push is `SENDLIST <nick>` followed by LF with no quote,
so test for a `"`/LF.

**Q9. `SENDLIST`.** ANSWERED: the firewalled browse target connects to the browser's data port, which sends the greeting
`1`; the target sends `SENDLIST <its-nick>` + LF, then the same list as `GETLIST` (one share line + LF per file, then an extra LF,
then close). Treating it as `SEND` + `LIST <nick>` and handing it to a pending browse of that nick is a valid
implementation. **UNVERIFIED** against a real client (source docs only).

**Q10. 608 vs 501 order for a firewalled uploader.** ANSWERED (§9.3): `500` makes the server send the uploader a `607`;
the uploader's `608` is what triggers `501`. Captured across a server link with scripted peers (WinMX itself not driven).

**Q11. Notices as errors.** ANSWERED: `404` is free text with no machine-readable code; matching the prefixes you list is
the only option (WinMX itself just prints them). The texts seen: `channel join failed: …`, `user <nick> is not a known user`
followed by `User is not currently online.`, `ping failed, <nick> is not online`, `<nick> is ignoring you`,
`You may only share N files`, `Not sharing that file` (§3, §6, §7). For whois the second `404` (`User is not currently
online.`) always follows an unknown-user `404` and an offline-registered `605`.

**Q12. Searches have no id.** ANSWERED: correct. Results (`201`) carry no search id and `202` terminates the oldest
pending search; servers allow up to `max_searches` (reference 3) pending per client and nothing identifies which one an
answer belongs to, so a client MUST serialise searches (or accept mixed results).

## 19. Answers to implementer questions (from `QUESTIONS.md`, "ImplNapServer")

All answers come from two or three linked opennap-ng instances and scripted clients on an isolated network, plus reading
the reference source for facts that cannot be observed. Numbers match the list in `QUESTIONS.md`.

1. **404 quoting.** ANSWERED: `404 <text>` is raw, never quoted (every capture).
2. **Whois / conn-port.** ANSWERED (§6): the moderator form is `… <total-down> <total-up> <dotted-ip> <conn-port> <data-port>
   <email>` (+ server for admins). For a user on another server the conn-port is **the real source port of the client
   connection**, carried in the extended login (e.g. 50504), not 0; the email is `unknown`.
   The `<data-port>` is the user's declared port. Captured: `604 dave "User" 16 " " "Active" 1 0 0 8 "davec 1.0" 0 0 198.18.78.30 50504 7020 unknown`.
3. **Bad nick.** ANSWERED: the reference server sends **`10 Invalid nick: <nick>`** (frame type 10, unquoted text) and closes; it
   is not `0 "Invalid nick"`. Reasons are exactly the rules of §11.1 (leading `-`, too long, banned names, bad characters).
   `@`, `/`, `#` inside a nick are legal there; a space ends the nick (the rest is parsed as the next field).
4. **Firewalled uploader.** ANSWERED (§9.3): `203` → `204 … 0 …` at once. The `607` to the uploader is sent only when the
   downloader sends `500`; `501` follows the uploader's `608`. A server that sends 501 straight after 500 (stateless) is
   **not** what the reference does and a client that waits for 607 before 608 would stall; send `607` after `500`, `501`
   after `608`, and nothing without the `608`.
5. **Link formats.** ANSWERED (§12.5): your list is partly wrong. 10018 (captured): `204`, `212`, `213`, `620`; `404` notices are
   produced by each server for its own users and are not sent as 10018. **Not** 10018: `641` (relayed as `641 :<target>
   <browser>`, the browser's server builds the client's `641 <target> <ip> <port>`), `501` (built by the uploader's server
   from the synced record), `205`/`607`/`751`/`752`/`640`/`626` (relayed `:from target …`, as you have them), `211`
   (`211 :<requester> <target> <max>`, the max being the requester's browse limit: 5000 for the moderator captured, configuration dependent). `642` was not exercised (an offline nick yields a
   local `404 User is not currently online.`). `500` is relayed as a `607` (§12.5). Accepting pass-through `:<origin>
   <nick> …` frames on input is harmless.
6. **PM-mode off.** ANSWERED: the reference server has no such mode (only ignore, §6).
7. **Bans.** ANSWERED (§12.8): sync format `612 :<server> <mask> "<reason>" <timeout> <set-unix>`; your `612`/ban form without
   the trailing set-time is short by one field. The reference server has a writer for its ban list; not persisting is a legal
   simplification. Channel bans travel as `422 :<server> <channel> <mask> "<reason>"` in the burst.
8. **Flood limits.** ANSWERED: reference defaults are `flood_commands 0` and `flood_time 0` = **flood control off**. When on
   (time window > 0), reaching the count stops reading from that client until the window ends (no kill, no message; moderators get a
   `Flooding from nick!host tag` notice). Exempt commands (observed in the table): `100`, `102`, `207`, `208`, `870`, `10300`. `752` is **not**
   exempt, and `10300` and `870` are shares/directories. A lenient 200 per 10 s is a valid choice of your own.
9. **215.** ANSWERED: not forwarded over links (no 215 frame appears in any link stream); the answer for a local client is `217` at
   once when nothing matches (captured). 216 results were not captured.
10. **Link logins.** ANSWERED: your choice is **wrong for the reference server**. The extended login carries the **password as typed**;
    email is `unknown` (correct). A receiver that has the nick registered compares the password; `*` mismatches, so it kills the user with
    `610 :<server> <nick> "Invalid Password"` and sends a `10014` (§12.8). Send the password you received (or the same salted
    hash only if you never learn the clear text: that also mismatches). Unregistered users are unaffected.
11. **10115–10125, 10206/10207, 10301/10302.** ANSWERED. Black-box on the reference server (all moderator/admin local commands, nothing is relayed, no
    spec need to implement): `10115` server usage (16 numbers); `10116` cache status text (`404 SUM: …`); `10117` rehash (`404 … reloaded configuration`; relayed as
    `10117 :<nick> <server>`); `10118` one `"<client-info>" <count>` line per distinct client string, then an empty `10118`; `10119 <nick>` which server a user is on
    (missing nick → `0 which server failed: missing nick`); `10120` ping every peer (`404 Pong from server <s> [<ms> millisecs]`); `10121 <nick>` who-was; `10123` per-command
    counters `<tag> <count> <bytes>` and `10125` the same with names; `10124` unknown here; **`10206`/`10207` are unknown** to the reference server
    (`404 Unknown command code <n>`), and **`10301`/`10302` (typed browse) are not implemented** by it (same `404`). Not implementing them is therefore
    interoperable; the "follows the request's argument layout" claims cannot be checked against it.
12. **Accounts.** ANSWERED: accounts are per server; the registration exchange is `10014` (§12.8), sent only as the answer to a password mismatch or
    a stale record, not at link time (captured: no `10014` in the burst). `753`/`10200` are local.
13. **Share types.** ANSWERED: a `100` is stored with the `mp3` content type whatever the extension; its result shows `8 16000 0` when no audio data is given (captured for
    an `.avi`). `TYPE video` found only an entry added with `10300 … video`; `TYPE image` and `TYPE audio` found nothing for `100` shares (the
    type words are `mp3 audio video application image text`; `mp3` and `audio` are distinct types). Your reading is right.
14. **Channel levels.** ANSWERED: not restricted in the reference server: a Moderator operator set a channel to `Elite` (above his own level) and it
    was accepted; the limit accepts up to 5000 (`826 #x 99999` → `404 channel limit failed: invalid limit`). The rule is your own, harmless.
15. **Nick collision.** ANSWERED (§12.6): the older `connect_time` wins; the younger gets `404 You were killed by server …: Someone else is logging in as you (connected<)`
    and `316 0`; the relayed `610` has **no trailing stamp**, plain `610 :<server> <nick> "<reason>"` is what must be applied and what you may send. Equal times: both
    are killed (source-read). A same-address second login within the reconnect timer is refused locally `0 Connecting too fast` (captured, three times).
16. **Compression.** ANSWERED (§12.3): flushed per queued batch, not per frame (a capture shows 20 flush points for 34 frames); receivers must accept any boundary. The level
    in the `10010` frame is the sender's configured level (1 by default); the observed connection simply used zlib from the first frame after the handshake in both directions.
    The "smaller of both" rule is source-read, UNVERIFIED.
17. **10019 sync.** ANSWERED (§12.7): `10019 <reporter> <reporter-port> <far-server> <far-port> <hops>`; both directions were captured (3 servers). The new peer receives one per
    known link (hops 2); existing peers get one for the new link.
