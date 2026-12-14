# 06 – Chat channels

A WinMX chat channel is hosted by one peer (the *host*, `H`). A *client* (`C`) opens an ordinary TCP
connection **directly to the host**, not through the primary. The channel name tells the client where
the host is. The WPN network is used only to *find* channels (§10, §11). This file covers the client↔host
protocol, what a host must do, and channel listing.

Test vectors: `vectors/chat.json` (array of cases; fields named in each section). Status marks:
**VERIFIED live** = seen on the live network with a silent observer client; **VERIFIED (client/host code)** =
read from the original client; **UNVERIFIED** = not confirmed, reason given. All live hosts seen were
third-party host programs (not the original host), so host-side behaviour of the original host is VERIFIED
(code) only. No chat text was posted to public rooms.

## 1. Channel names and addresses

A full channel name has the form `base` + `_` + `IIIIIIII` + `PPPP`:

- `base`: the user-visible name. Any bytes (live: spaces, Latin-1 bytes, `!`, double `_`). Max 60 bytes in
  channel lists (§9), max 40 bytes in a rename message (§5.8).
- `IIIIIIII`: 8 **uppercase** hex digits of the host's IPv4 address, its four network-order octets read as a
  `u32le`. So 127.0.0.1 → `0100007F`; 84.19.186.186 → `BABA1354`.
- `PPPP`: 4 uppercase hex digits of the host's TCP port (host order): 6698 → `1A2A`.

Example: base `Lobby`, 127.0.0.1:6698 → `Lobby_0100007F1A2A`. VERIFIED live (several live names decode to real
hosts) and (client code). Vectors `channel-name-*` (fields `base`, `ip`, `port`, `channel_name`).

To join, a client parses the last 12 characters as IP and port and connects there. A host checks only that the
name it receives is at least 14 bytes and that the name minus its last 13 bytes equals its own base name
(byte compare); the suffix value is never checked. A login channel string is at most 61 bytes.
Channel names that use `FFFFFFFF` as address appear in community documentation; none seen live – UNVERIFIED.

## 2. Transport and handshake

1. Client connects TCP to the host:port from the channel name. Default: connection timeout up to the client's choice.
2. Host immediately sends one ASCII digit. Live: always `'1'`. The client ignores its value beyond requiring a digit.
   (The original host's digit is UNVERIFIED; use `'1'`.)
3. Client sends a 16-byte key block with **ID `0x57`** (`01-crypto.md` §3.2).
4. Host validates ID `0x57`, replies with a 16-byte key block with **ID `0x58`**.
5. Keys: `01-crypto.md` §4.2 row `0x57` / `0x58`, derived from the host's block; the client is the connector.
   Every byte after the two blocks is encrypted with the session stream cipher (`01-crypto.md` §5), one state
   per direction, never reset.

Note: this differs from the secondary session handshake (`0x52`/`0x53`, `03-secondary.md` §2). `0x57`/`0x58`
belongs to chat only. In the original client the chat host is built into every primary-class node and **shares
that node's TCP listener and port** (the port in the channel name is the node's WPN TCP port): the listener
passes a `0x57` block to the chat host only if the node is in primary mode with its network engine running,
hosts a named channel and has a free user slot, and otherwise closes the connection (VERIFIED against the original
client's accept code). So a primary that hosts no channel closes on `0x57`, a node hosting one answers `0x58`.
A third-party chat host program runs its own listener and always accepts. VERIFIED live: one of nine tested
primaries answered `0x58` (it presumably hosted a channel, **[INFERENCE]**), the other eight closed; five
third-party chat host programs accepted; the whole client side was reproduced bit-exactly
(vector `chat-handshake-live`: fields `connector_random`, `client_block`, `host_block`, `client_plain/_cipher`,
`host_plain/_cipher`; source `live-capture`; the host plaintext is cut after the topic frame, before the user list).

### 2.1 Framing

After the handshake the stream is a sequence of frames, same as `03-secondary.md` §3:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 2 | u16le | type | message ID |
| 2 | 2 | u16le | length | payload length |
| 4 | length | bytes | payload | layout per type |

Frame length must be < 4000. Receivers MUST use the declared length to split frames, MUST ignore trailing
bytes inside a known message, and MUST silently ignore unknown types. (One live host declares length 75 for its
first frame and nests further valid frames inside that payload, followed by separate frames; a receiver that
follows the declared length handles it.) "cstr" below = bytes terminated by `00`; receivers must also tolerate a
missing terminator at the end of the payload. Strings are single-byte (Latin-1 / the sender's ANSI page).

### 2.2 Keepalive and timeouts

- `0xFDE8` in both directions, payload empty (the original client sends 0 bytes about every 300 s). Live hosts
  send it every 30–60 s with payload `00` or `e8 fd 00 00`; receivers ignore the content.
- The original host closes a connection that is silent for about 360 s ("connection timed out"). The client treats
  ~360 s without any frame the same way.
- Vectors `h2c-0xfde8-keepalive`, `c2h-0xfde8-keepalive`.

## 3. Client → host login

All three messages are sent back to back right after the handshake (vector `chat-handshake-live` shows the exact
bytes of the first two, encrypted).

### 3.1 `0x13ED` new-client marker — C→H

Payload: 1 byte, ASCII `'1'`. The host ignores the value, but if the marker is absent it treats the client as
*legacy* and renumbers outgoing types (§4.1). Always send it first.

### 3.2 `0x13EE` redirect notice — C→H (optional)

Sent before the login when the client arrived through a redirect (§8). Payload: a cstr (the channel it was
redirected from); content is ignored. A host with "allow incoming redirects" off then closes the connection.

### 3.3 `0x0064` login — C→H

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | cstr | channel name | full name incl. suffix (§1), ≤ 61 bytes |
| n | 2 | u16le | line type | `03-secondary.md` §6.1 |
| n+2 | 4 | bytes | ip | the client's IPv4 as known to its primary; opaque to the host, echoed to other users. A client without it sends zeros (accepted live). Network byte order: live entries show e.g. `7f 00 00 01` for loopback (VERIFIED live) |
| n+6 | 2 | u16le | port | the client's WPN/TCP port |
| n+8 | 4 | u32le | files | number of files shared |
| n+12 | var | cstr | user name | §3.4, 8–61 bytes |

The payload length must equal exactly the sum implied by the two strings; otherwise the host drops the client.
Example (the one in the live vector): channel `WinMxWorld.Com_BABA1354BABE`, line 6, ip 0, port 6699, files 0,
name `wpnpobs123_43302`.

On failure the host **closes the TCP connection without any message** (no error frame exists). Reasons:
wrong channel name; user banned; name rejected or already in use; redirect not allowed; send-queue overflow;
flooding. VERIFIED live (name rejection: socket closed after the login) and (host code).

The reasons above are the complete list of refusals the original host is known to make; a per-address connection
limit is not among them (**UNVERIFIED** that none exists, reason: the host's accept path was not searched for one), so
there is no canonical refusal for it. A host that adds a cap (the clean-room host does: 5 per address, loopback exempt) refuses
the same way as every other join refusal: it closes the connection without sending anything.

### 3.4 User names

The user name used in chat is the *full WPN user name* (`03-secondary.md` §4): nick, three digits, `_`, client ID
(decimal, assigned by the primary in `0x0460`). The original client builds it as nick + `_` + ID and requires the
nick to end with three digits.

The original host has **three independent integer settings** for names. They are set when a channel object is created
and no host command changes them (a config file loaded by `/loadcfg` might; UNVERIFIED). Defaults:

| Setting | Default | Effect |
|---|---|---|
| *shape mode* | 0 | 0: strict shape (rule 1). Non-zero: relaxed shape (rule 1′). The effective value is the minimum of the three settings, so with the defaults it is 0 |
| *uniqueness mode* | 1 | number of trailing bytes ignored when comparing names (rule 2): 0 → 9, 1 → 6, ≥ 2 → 0; modes ≥ 3 additionally require the other user to have the same peer IP |
| *display mode* | 1 | number of trailing bytes the display name drops (below): 0 → 9, 1 → 6, ≥ 2 → 0 |

Validation of a login name or of the name in `0x65` (vectors `chat-username-*`, fields `user_name`, `valid`, `display_name`):

1. Strict shape: length ≥ 10 and the last 9 bytes are `DDD_DDDDD` (three digits, `_`, five digits).
   1′. Relaxed shape: length ≥ 7 and the last 6 bytes are `_DDDDD`.
2. Uniqueness: no *other* connection in the channel has a name of the **same total length** whose first
   (length − ignored) bytes are equal ignoring case, where `ignored` follows the uniqueness mode (default 6: so
   `Raps111_51899` collides with `Raps111_12345` but not with `Raps222_12345`). A collision closes the connection silently.

The comparison in rule 2 folds ASCII `A`–`Z` to `a`–`z`; the original host fills its fold table at start-up and the
static table in the program file is the identity, so whether bytes ≥ 0x80 fold is **UNVERIFIED** (the table is
filled at run time from a source not followed); a host should fold ASCII only.

VERIFIED live: `wpnpobs123_43302` accepted, `wpnpobs_43302` closed. A primary assigns client IDs from 10000 to 64999
(`03-secondary.md` §4), always exactly five digits, and guarantees three digits before `_`; the full names of its
secondaries therefore satisfy rule 1 by construction. A primary that does not follow that rule produces names that
stock hosts in default settings reject. With the default uniqueness mode rule 2 ignores the last six bytes (`_` and the
ID): two users with the same nick-plus-digits and equally long IDs collide; users differing in the three digits do not.
(Rules and defaults VERIFIED from host code; not observable live because all live hosts are third-party.)

**Display name** (what chat lines show, §5.6; user-list and join entries always carry the full name): let `drop` be the
display-mode number (default 6, see table). Let `L` = the longest common prefix (ignoring case) between the name and
any *other* user's name of the same total length, but at least `length − drop`. Let `d = length − L`. If `d ≥ 9` the
display name is the name without its last 9 bytes; else if `d ≥ 6` it is the name without its last 6 bytes; otherwise the
full name. With the defaults this is always "the name without its last 6 bytes" (the nick including its three digits,
e.g. `Raps111`), because a colliding name would already have been refused by rule 2. VERIFIED (host code).

## 4. Host → client login sequence

Sent in this order by the original host (third-party hosts add extension frames, §12):

1. `0x0066` login accepted, payload 1 byte `'1'` (live also `00`; content ignored).
2. `0x0068` payload `'1'`.
3. `0x012C` topic (§5.7).
4. `0x0072` user-list entry, one per user already present (§5.3). Mixed with legacy `0x006F` (no flags) on some hosts.
5. MOTD: `0x0078` lines on the original host (only if the MOTD is longer than 2 bytes); live third-party hosts send
   `0x00D2` lines (often right after the topic, before the user list).
6. `0x0071` for the new user itself, sent to everybody in the channel including the joiner (§5.4). The joiner treats
   receipt of its own `0x0071` as "joined".

The client displays "joined" only after it has seen frames 1 and 2; it also accepts `0x0067`/`0x006E`-style legacy
forms. Live order (VERIFIED live, E-Serv, FXServer, WCS, Ouka, RCS): `66, 68, [extensions], 12C, [D2 lines], 72…, 71`.

### 4.1 Legacy clients

If the client did not send `0x13ED`, the host rewrites outgoing types: `0x71`/`0x75`→`0x6E`, `0x72`→`0x6F`,
`0x74`→`0x70` (flags byte dropped), and system lines become action-style lines: `0xD2` text → `0xCB` with payload
`00` + text + `00` (empty name, then text), `0xD3` text → `0xCB` with payload `'>'` `00` + text + `00` (name `>`, then text).
Both payloads always carry the terminating NUL of the text. A new implementation always sends `0x13ED` and can ignore
this, but a host should implement it for old clients. VERIFIED (host code); not seen live.

`0xD3` (non-legacy clients): payload one cstr; the client shows it as a line starting with a coloured `> ` prompt
(colour `08`) followed by the text in colour `01`. The original host uses it to echo a command line to the operators
that run a command-watch (`/watchcmds`; sensitive arguments are replaced by `***hidden***`) and for the "You don't have
permission to do that." notice. A plain `0xD2` is shown in colour `08` without prompt. VERIFIED (client + host code).

## 5. Host → client messages

Receivers of malformed bodies (parsed length exceeds frame length) drop that message only.

### 5.1 Name/entry field conventions

User entry (`E`), used by `0x71`, `0x72`, `0x75`, `0x74` (new part), `0x6E`, `0x6F`, `0x70`:

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | cstr | name | full user name, ≤ 61 bytes |
| n | 4 | bytes | ip | as in the user's login, echoed |
| n+4 | 2 | u16le | port | as in login |
| n+6 | 2 | u16le | line type | as in login |
| n+8 | 4 | u32le | files | as in login |
| n+12 | 1 | u8 | flags | bit0 and bit1 are two booleans, see below. Absent in legacy forms |

Flags on the original host: 1 if the user's access level is above the *op* level (default 120), else 2 if above the
*voice* level (default 120, so never by default), else 0. The client shows bit0 as operator; exact UI meaning of
bit1 is UNVERIFIED. Live flag byte values seen: 0, 1 and 2.

### 5.2 `0x0071` user joined — H→C
Layout: `E`. Vector `h2c-0x71-join-own`. The own-join frame seen live decoded as name `wpnpobs123_43302`, ip 0,
port 6699, line 6, files 0, flags 0.

### 5.3 `0x0072` user list entry — H→C
Layout `E`. Same as `0x71` but means "already present". VERIFIED live (room with 9 users gave 9 entries).

### 5.4 `0x0075` user joined with real address — H→C
`E` followed by 4 bytes: the user's real IP (sent only to users above the "view-IP" level). Treated like `0x71`.
UNVERIFIED live; VERIFIED (code).

### 5.5 `0x0073` user left — H→C

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | cstr | name | full name |
| n | 4 | bytes | ip | |
| n+4 | 2 | u16le | port | |

The client removes the user matching name (and ip/port).

### 5.6 `0x00C9` chat line — H→C

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | var | cstr | sender | display name (§3.4), ≤ 60 bytes |
| n | var | cstr | text | message, < 901 bytes; the original client deletes `00`–`1F` (so colour escapes) from it, see §7.3 |
| m | 1 | u8 | flag | optional; `01` = the sender's access level is at least the *flagged-message threshold* (default 140, i.e. admin-ish). Appended only for recipients whose level is at least the *flagged-message viewer level* (default 40, so by default every ordinary user gets it); all other recipients get the form without it. It is **not** tied to the op level (120) or the view-IP level |

Which name is carried: recipients whose level is **above** the *long-name viewer level* (default 255, so nobody) receive the sender's
full user name (`name_DDDDD…`) instead of the display name. Each recipient gets exactly one frame per line; a host builds at
most four variants (display/full name × with/without flag).

Example: `c9 00 | 0d 00 | "Alice\0hello world\0"` (vector `h2c-0xc9-chat`, `h2c-0xc9-chat-op`).
Not observed live (rooms were quiet): VERIFIED (client + host code) only.

### 5.7 `0x012C` topic — H→C
Payload cstr, ≤ 400 bytes on the primary side and ≤ 250 shown by the client list. Sent on join and whenever the
topic changes. VERIFIED live.

### 5.8 `0x012D` channel renamed — H→C
Payload cstr: the new **base** name (≤ 40). The client rebuilds the full name as base + `_` + hex of *its own
connection's* remote IP and port (§1). UNVERIFIED live.

### 5.9 `0x0074` user updated — H→C

Layout: old key then new entry: `[name cstr][ip 4][port u16le]` + `E`. The client removes the entry matching the old
key and adds the new one. Used after a user changes name/line/files (client `0x65`) or access level changes.
`0x0070` is the same without the flags. VERIFIED live (seen when a user's level changed).

### 5.10 `0x00CB` action line — H→C
`[name cstr][text cstr]`: an emote line, shown as the name, a space and the text in the action colour (§7.3); control bytes are stripped as in chat lines.
With an empty name it is a plain line (legacy remap, §4.1). The original host emits it for `/me`, `/emote`, `/action`.

### 5.11 `0x00D2` system line — H→C
Payload one cstr, shown as a plain line; usually carries colour codes (§7). Live third-party hosts use it for MOTD,
notices and also for ordinary chat lines formatted as `03 02 <nick 03 02> 03 01 text`. VERIFIED live.

### 5.12 `0x0078` MOTD line — H→C
Payload cstr, one MOTD piece (original host); the client splits it at `\n` into several lines and draws each in the MOTD colour, escapes honoured (§7.3). VERIFIED (code); live hosts used `0xD2`.

### 5.13 `0x0190` redirect — H→C
Payload: full channel name (§1) of the channel to move to, with or without NUL (live: with; original host: without).
See §8. VERIFIED live (a host redirected the observer to another host) and (client code).

### 5.14 `0x00D3` — prompt line — H→C
Payload one cstr, shown after a `> ` prompt; see §4.1. VERIFIED (code).

## 6. Client → host messages after login

| ID | Payload | Meaning |
|---|---|---|
| `0x1450` | raw text, **no NUL** | chat line or `/` command line exactly as the original client sends it (VERIFIED live, bed, vectors `c2h-0x1450-*`) |
| `0x00C8` | text cstr | chat line (alternative form, VERIFIED from client code; the original 3.54 client was observed sending only `0x1450`) |
| `0x00CA` | text cstr | action (`/me text`) |
| `0x0065` | `[line u16le][ip 4][port u16le][files u32le][name cstr]` ≤ 450 bytes | info update (same fields as login, order differs); host re-validates the name and broadcasts `0x74` |
| `0xFDE8` | empty | keepalive |

Client behaviour (VERIFIED, client code): control bytes `01`–`1F` in the text are replaced by spaces; a leading `\`
becomes `/`; text at most 450 bytes; `/me`, `/action`, `/emote` produce `0xCA` with the prefix stripped; any other text
starting with `/` is not sent as chat: the original client reports "Unknown /command" locally unless it is a host
command (§9.2) in which case the line is sent as a normal `0xC8` and the host parses it. Vectors `c2h-*`.

**Original client wire behaviour (VERIFIED on the bed, both against the original host and a clean-room host).** Every line the user types, plain text and `/me …` or any other `/command` alike, is sent unprocessed as message `0x1450` whose payload is the text bytes without a terminating NUL (`hello mx host` is 13 bytes; `/me waves at mx` is 15 bytes). A host MUST therefore accept `0x1450` and do the work itself: plain text follows the `0xC8` rule below (broadcast `0xC9 [sender display name NUL][text NUL]` to everybody including the sender); a line starting with `/me ` is handled as `0xCA` (broadcast `0xCB [name NUL][text NUL]`); other `/command` lines go to the host-command parser (§9.2), and an unknown command is answered with `0xD3` (echo of the command) plus `0xD2` "Unknown command.". A host that ignores `0x1450` shows the original client no reaction at all to anything it types. Observed host-side quirk, harmless: the original host's `0x0066` payload is the single byte `00`, a clean-room host sends `31`; the original client accepts both.

Host reaction to `0xC8` (VERIFIED host code): ignore if the sender's level is below the *voice* level (default 50;
reply `0xD2` "You don't have a voice."); apply flood check (§9.4); broadcast `0xC9` to all users including the
sender. `0xCA` is processed as `/me text`: allowed for level ≥ voice level + 10 (else `0xD2` "You don't have permission
to do that."), then `0xCB [sender display name][text]` to all.

## 7. Text formatting

Does the text of a room need a parser? **Yes, but a very small one: colour escapes.** The original client draws a line
as runs of one colour in one font. It has no bold, underline, italic, emoticon or link handling (§7.9). Everything else
people associate with WinMX rooms (large "text pictures", coloured names, `@`/`+` badges, coloured MOTDs) is built by
hosts from plain text plus colour escapes.

### 7.1 The colour escape

A byte `03` followed by one byte `X` switches the colour of all following text until the next escape. VERIFIED (original
client; seen live from every third-party host). Receiver algorithm for one text field:

1. Current colour = the colour in force at the start of the field (§7.4).
2. Scan left to right. On `03`: if it is the last byte, or the next byte is `00`, drop only the `03`. Otherwise drop
   both bytes and set the current colour to the palette entry for `X` (§7.2).
3. Any other byte is drawn in the current colour. The colour carries over when the line wraps (§7.7).
4. Adjacent escapes (`03 02 03 01`) are legal; the later one wins. A community report says WinMX 3.53 *lost text*
   after two escapes in a row (UNVERIFIED here); senders should not emit the pattern.

There is no reset escape and no stack: to return to body colour a host sends `03 01`. `X` is a raw byte, not a decimal
number: `03 02` means slot 2, while `03 32` (ASCII `2`) means the fixed entry for `2`. Control bytes other than `03`
(`01`–`02`, `04`–`1F`, including the mIRC `02 0F 16 1D 1F` family) mean nothing to the original client (§7.5).

### 7.2 Palette

256 entries. Entries not listed here are mid grey `7F7F7F`.

**Scheme slots `01`–`08`** come from the user's colour scheme (a dark and a light default ship with the client; the
user may edit them), so their RGB differs per client. Entry `00` is the view background.

| X | Slot | Used for | Dark default | Light default |
|---|---|---|---|---|
| `01` | MessageText | chat body | FFFFFF | 000000 |
| `02` | MessageUserName | sender name | FFFF00 | FF0000 |
| `03` | ActionText | emote lines, plain system text | FF00FF | UNVERIFIED |
| `04` | JoinText | user joined | 80FF00 | 004000 |
| `05` | PartText | user left | FF8080 | 804000 |
| `06` | ChannelMOTD | MOTD lines | 80FFFF | UNVERIFIED |
| `07` | TopicChange | topic | 0000FF | UNVERIFIED |
| `08` | ServerError | system/error lines, `<` `>` of flagged senders | FF0000 | 800040 |

**Fixed entries `30`–`4B`** (ASCII `0`…`K`), identical in every scheme:

| X | RGB | X | RGB | X | RGB | X | RGB |
|---|---|---|---|---|---|---|---|
| `0` | FFFFFF | `7` | 80FF00 | `>` | C0C0C0 | `E` | 408000 |
| `1` | 000000 | `8` | FFFF00 | `?` | 404040 | `F` | 808000 |
| `2` | 0000FF | `9` | FF8000 | `@` | 000080 | `G` | 804000 |
| `3` | 0080FF | `:` | FF0000 | `A` | 004080 | `H` | 800000 |
| `4` | 00FFFF | `;` | FF0080 | `B` | 008080 | `I` | 800040 |
| `5` | 00FF80 | `<` | FF00FF | `C` | 008040 | `J` | 800080 |
| `6` | 00FF00 | `=` | 8000FF | `D` | 008000 | `K` | 400080 |

Live bytes seen from hosts (`01`–`09`, `:` `>` `?` `@` `B` `C` `D` `G` `H` `I` `J`) all fall in these two groups; `09` is
not a defined entry and draws grey [INFERENCE: hosts mean a scheme-like colour there]. Hosts advertise "40 colours" or
"1–255"; only the 28 fixed entries plus the 8 slots exist in WinMX 3.54, the rest render grey. The mapping from a host
operator's number `N` (`#c<N>#`, §7.8) to the wire byte is host-internal: values `N` < 10 were seen as the byte `N`
(`#c2#` → `03 02`, `#c1#` → `03 01`, matching the default host format below); for larger `N` the live bytes (`:` = `3A`
for `N` = 10 would fit "N + 30h") are UNVERIFIED. A client never needs the `N` table: it sees only wire bytes.

### 7.3 Where colour is honoured (original client) and line formats

The client builds each line itself and prepends an escape for its slot; text from the host is appended after it.

| Frame | Rendered as (`␣`= space, `⟨n⟩` = `03 n`) | Host text sanitised? |
|---|---|---|
| `0xC9` chat | `⟨02⟩<name>␣⟨01⟩text` | **yes**: bytes `00`–`1F` dropped from text, bytes `00`–`20` dropped from name |
| `0xC9` with flag `01` | `⟨08⟩<⟨02⟩name⟨08⟩>␣⟨01⟩text` | same |
| `0xCB` action | `⟨03⟩name␣text` | same as chat |
| `0xD2` system | text as is if it starts with `03`; otherwise `⟨08⟩` + text | **no** |
| `0x78` MOTD | each `\n`-separated piece: `⟨06⟩piece␣` | **no** |
| `0x12C` topic | `⟨07⟩` + text | **no** |
| `0xD3` prompt | `⟨08⟩>␣⟨01⟩text` | no |
| join / part (client-built) | `⟨04⟩`/`⟨05⟩` + name, address… | n/a |

The `<name>` decoration is drawn by the client, not sent by the host. Consequences:

- A chat or action line from the original client can never contain a colour: the client strips `01`–`1F` to spaces
  when sending (§6) and any receiving original client would delete the `03` from text it got anyway (the digit/letter
  after it stays as literal text, e.g. `x03Yhi` shows `Yhi`).
- Coloured chat is therefore only produced by **hosts**: they send chat as `0xD2` lines carrying their own escapes.
  Live hosts (Ouka Chat Server 5.80b, FXServer 1.3.10, WCS 1.8.8, RCS 1.3.1, E-Serv) all do: `03 02 <name 03 02> 03 01 text`
  is the default shape (see the host templates in §7.8).
- A multi-line MOTD/picture can be one `0x78` payload with `\n` between lines, or several frames.
- Third-party chat clients (RoboMX, Nushi, Rabbit, Ouka client) also honour `03 X`; they additionally have per-client
  switches to turn colour off (§7.8). No source states that they interpret other control bytes.

### 7.4 Start colour

The original client always emits an escape at the start of every line it builds, so no line starts uncoloured. A new
client should start every field at slot 01 (body text) after the line-format prefix of §7.3, and `0xD2` lines without a
leading `03` in slot 08 as the original does.

### 7.5 What to strip, what to show raw

| Input | Do |
|---|---|
| `03 X` in `0xD2`, `0x78`, `0x12C`, `0xD3` | parse (§7.1) |
| `03` in `0xC9`/`0xCB` text or name | original: drop the byte (all `00`–`1F`), keep the rest. A tolerant client may parse it as colour; this deviates from WinMX and from what colour-off clients show |
| other bytes `01`–`1F` (not `0A`/`0D`) | drop; never render as glyph boxes |
| `0D` or `0A` inside a field | line break (§7.7) |
| `09` (tab) | not expanded by the original client; show a space |
| literal `#c5#`, `#NEWLINE#` and friends | show as typed: they are host-side markup (§7.8) that a host resolves before sending; an unconverted one means the room does not support colour |
| `http://…`, smileys, `*bold*`, mIRC codes | show as plain text |

### 7.6 Limits

| Field | Limit |
|---|---|
| sender name | < 62 bytes (the host enforces ≤ 60) |
| chat/action text | ≤ 900 bytes; longer lines show "Msg overflow" in the original client and are dropped |
| topic | ≤ 250 bytes shown (primary side 400) |
| client formatting buffer | 4096 bytes per line |
| back-scroll | 16380 display lines |

Hosts split long text pictures into many short frames. Flood limits are a host matter (§9.4): hosts exempt operators
(WCS access flag `F`, Ouka "text pictures") from them.

### 7.7 Wrapping, fonts and ASCII art

1. Colour escapes are removed before text is measured. At most 800 raw bytes are measured at a time.
2. A line breaks at a CR (optionally followed by LF); otherwise at the last space that follows a non-space before the
   view width; if there is no such space, hard at the width. The active colour continues on the next display line.
3. Text is single-byte ANSI of the system code page (CP1252 on Western systems); it is drawn with `DrawText` without
   tab expansion or `&` handling. UTF-8 is not interpreted [INFERENCE: non-ASCII from a UTF-8 sender appears as mojibake].
4. The room view uses one font for everything: the user's *Large font* setting, which by default is a copy of the
   proportional "MS Sans Serif 8 pt" font. ASCII art therefore lines up only if the user picks a fixed-width font. Hosts
   publish art made for a fixed font (see sources), and tools such as KM's Large Text Maker, CLTM exist for that reason.
5. A client that wants art to align must draw room text in a fixed-width font, preserve runs of spaces and not collapse
   or trim them, and not break a line inside a picture row (a row is one `0xD2`/`0x78` piece).

### 7.8 Third-party conventions (not part of the wire protocol)

These live in host configuration and in users' typing. They are all converted to the escapes of §7.1 before leaving the
host, except where noted.

- `#c<N>#`: the in-text colour code a user or an operator types; the host template (WCS `ColourCode=#c%d#`, announced to
  clients by the extension frame `0x9904`) turns it into `03 byte`. `#c?#` is a random colour; `/colour` (WCS, "1–255")
  or `#Colour` (Ouka) lists them. RoboServer documents ~40. Seen on the host side only, therefore a client shows
  unconverted ones literally. Per-user permission (WCS access flag `C`) decides whether the host converts them at all; RoboServer
  `/disablecolors` and Ouka `#ATSCmd MctOff` turn colour off per client (for bots).
- Multi-line: `#NEWLINE#` (WCS, flag `N`), `#\r\n#` (Ouka, RoboServer, MCMA add-on). The host turns it into separate frames or `\n`.
- Name/text templates: WCS `TextFormat=#c2#<%s#c2#> #c1#%s` (default) and `TextFormat1=#c8#<%s#c8#> #c1#%s`; Ouka
  `#c2#<%NAME%#c2#> #c1#%TEXT%`, `#c10#<#c2#%NAME%#c10#> …`, `#c8#<…`. This is why live chat looks like `03 02 <nick 03 02> 03 01 text`.
- Rank badges: `@` (admin) and `+` prefixed to the name by the host (WCS flags `@`/`+`; RoboServer rank symbols).
- Variables in topic/MOTD/welcome: `%ROOMNAME% %NAME% %IP% %USERS% %TIME% %DATE%` and similar, resolved by the host.
- Fancy join: some hosts print the joiner's IP in a fixed colour.
- Compatibility: old 3.31 clients ignore colour; hosts often reject 3.31 and Nushi clients.

### 7.9 Classification

| Feature | Original WinMX 3.54 | In practice (hosts/clients) | Third-party only |
|---|---|---|---|
| `03 X` colour in system/MOTD/topic lines | **interprets** | yes, everywhere | |
| `03 X` in chat/action text | strips the `03` | hosts avoid it by using `0xD2` | |
| scheme slots `01`–`08`, fixed palette | yes | yes | |
| `#c<N>#`, `#c?#`, `#NEWLINE#`, `#\r\n#`, `TextFormat` | no (shown literally) | host config | yes |
| `@`/`+` rank prefix | no (it draws `<`/`>` in error colour for flagged senders) | yes | yes |
| ASCII art / text pictures | draws, font-dependent | yes, MOTDs and `/text` tools | |
| bold / italic / underline | **none** | none seen | none seen |
| emoticons / smileys | **none** (drawn as text) | not seen in any source | RoboMX-class clients may substitute; UNVERIFIED |
| hyperlinks | **none** (no detection, no click) | pasted URLs stay plain text | UNVERIFIED |
| timestamps | optional prefix by the client | | |

### 7.10 Recommendations

- Client: implement §7.1 with the palette of §7.2 on `0xD2`, `0x78`, `0x12C`, `0xD3`; use a fixed-width font in the room
  view; keep `0xC9`/`0xCB` text escape-free as the original does (or document the deviation). Make scheme slots themeable
  and keep the 28 fixed colours constant. Optional extras (links, emoticons) are client features, not protocol, and must
  not change what is sent.
- Host: when sending chat from others, wrap it as `0xD2` with your own escapes; strip `00`–`1F` (except your own escapes)
  from user-supplied text; convert `#c<N>#` only for users you allow; never send colour in `0xC9`/`0xCB`. Offer a
  per-user colour-off switch for bots. Keep each text-picture row in one frame ≤ 250 bytes.
- Sending: the original client strips `01`–`1F` to spaces, so a new client that wants to send colour must do it using the
  host's own `#c<N>#` template (from `0x9904`, §12), not by sending `03`.

### 7.11 Test vectors

`vectors/chat.json` cases with `"kind": "format"`: `input_hex` (the text field), `render` (list of `[colour, text]`
runs after §7.1, where colour is `slotNN`, an RGB hex, or `default`), and for line formats `frame` + `lines`.

Sources: `winmxworld.com/tutorials/large_text_makers.html`, `…/roboserver_hosting.html`, `…/ouka_server.html`,
`…/ocs_5.x_versions.html`, `…/oldwcs.html`, `winmxworld.com/help/omega_wcs.html`, `archive.winmxworld.com/KingMacro/WCS/`
(README), `forums.cricketmx.com/viewtopic.php?t=971`, `winmx4u.com/Oukahelp/oukahelp/files_language.htm`,
`winmxworld.com/goodies/chat_clients.html`; original client analysis.

## 8. Redirect

`/redirect <full channel name>` (argument ≥ 14 bytes) by an operator makes the host send `0x0190` to every user whose level
is below 210 except the issuer; the client then closes the link, opens the new channel (sending `0x13EE` first) and
shows "Channel redirecting to …" / "Connecting to new channel host…". A client that is already in the target channel
just closes the old one. A host may also redirect a *joining* client instead of letting it in (live). VERIFIED live
and (client/host code).

## 9. Host behaviour

### 9.1 State and limits

- User limit: configurable, at most 600; a full channel closes new connections silently (VERIFIED code).
- Per-connection send queue: at most 600 messages of at most 800 bytes; overflow closes the connection.
- Names unique per §3.4; a connection whose peer disconnects produces `0x73` to the others.
- Idle: §2.2.

### 9.2 Access levels and commands (original host)

Every connection has a level 0–255. A new connection gets the *default level* (65, `/setdeflevel`); the owner's own
loopback connection gets 255; levels settable by commands are 5–230. Besides those, the original host keeps about 60
threshold bytes, one per feature. Defaults, VERIFIED from the channel-object initialiser:

| Threshold | Default | Command that sets it (value 5–230 unless noted) |
|---|---|---|
| talk level: below it a user may not speak (reply "You don't have a voice.") | 50 | `/setvoicelevel` |
| op flag level: user-entry flag bit0 when level is above it | 120 | `/level_disp_op` |
| voice flag level: flag bit1 when level is above it (and not bit0) | 120 | `/level_disp_voice` |
| `/me`, `/emote`, `/action` allowed from level ≥ talk level + 10 | – | – |
| flood-kick exempt level | 190 | `/level_override_floodkick` |
| view real IP (`0x75`) / join IPs | 120 | `/level_view_joinips` |
| `/kick` | 140 | `/level_auth_kick` |
| `/ban` | 150 | `/level_auth_ban` |
| `/banip`, `/unban` | 155 | `/level_auth_banip`, `/level_auth_unban` |
| `/listbans` | 160 | `/level_auth_listbans` |
| `/clearbans` | 170 | `/level_auth_clearbans` |
| `/setlimit` | 190 | `/level_auth_setlimit` |
| `/kickall` (also `/clearchannel`), `/watchcmds` | 200 | `/level_auth_kickall`, `/level_auth_watchcmds` |
| `/redirect`, `/allowincomingredirect` | 210 | `/level_auth_redirect`, `/level_auth_allowincomingredirect` |
| `/setchannelname` | 215 | `/level_auth_setchannelname` |
| `/setchannelvisible` | 220 | `/level_auth_setchannelvisible` |
| `/clearlogins` | 225 | `/level_auth_clearlogins` |
| `/topic` | 110 | `/level_auth_topic` |
| `/setmotd` | 120 | `/level_auth_setmotd` |
| `/opmsg` (send / view) | 130 / 130 | `/level_auth_opmsg`, `/level_view_opmsg` |
| flagged `0xC9` threshold (sender) / viewer | 140 / 40 | `/level_view_adminflaggedmsgthresh`, `/level_view_adminflaggedmsg` |
| see full user names instead of display names | 255 | `/level_view_longusernames` |
| kick/ban notices: see kick, see kick with admin name, max level shown | 55, 40, 255 | `/level_view_kick`, `…kickanon`, `…kickmaxlevel` |
| ban notices: see ban, with admin name, duration, max level | 55, 40, 40, 255 | `/level_view_ban`, `…bananon`, `…banduration`, `…banmaxlevel` |
| level-change notices (own / all / max, with and without admin name) | 70/125/220, 40/55/180 | `/level_view_ownlevelchange`, `…alllevelchange`, `…maxlevelchange` and the `…anon` forms |
| channel-visible flag; incoming-redirect flag | 1; 1 | `/setchannelvisible`, `/allowincomingredirect` |

`/watchcmds` needs level 200 (the `/level_auth_watchcmds` threshold above, the same as `/kickall`). It toggles the
issuer's command watch: from then on the host echoes every command line typed by other users to the issuer as a `0xD3`
line (§4), with arguments of the login commands replaced by `***hidden***`. A host that does not implement it can answer
as for an unknown command; no other client-visible effect exists. (The default level is VERIFIED; its pairing with the command is the table's, see the note below; the `0xD3` echo is VERIFIED; the exact
set of commands whose arguments are hidden is UNVERIFIED, reason: the argument filter was not enumerated.)

The defaults and the `/level_auth_*` / `/level_view_*` command-to-threshold pairing were read from the handlers; the
pairing for the flood-exempt, op/voice flag, talk-level and view-IP rows is inferred from the default values and the
reply texts (**UNVERIFIED** pairing, defaults VERIFIED).

The `/level_…` knobs and the reply "Set … to %u" are administration conveniences of the original host; a new host
needs none of them. A reply to an unknown command is `0xD2` "Unknown /command (v3.31 host)." (the older text "Unknown
command." also exists). Other thresholds (muzzle, login database, short-stay ban, kick/ban margins) exist but their
exact defaults are not tabulated (UNVERIFIED, set freely). The commands are typed as chat text beginning with `/`;
replies are `0xD2` lines to the issuer. Command names and the defaults above are VERIFIED (original host code); most
reply texts below are exact strings from the original host:

`/kick /ban /kickban /unban /banip /muzzle /unmuzzle /setuserlevel /level /opmsg /msg /whois /ignore /unignore /me
/action /emote /motd /listusers /topic /part /join /clearbans /listbans /limit /minlevel /setmotd /redirect /kickall
/setchannelvisible /setchannelname /allowincomingredirect /clearlogins /lslogin /mklogin /rmlogin /login
/setvoicelevel /setdeflevel /watchcmds /loadcfg /savecfg /setssbmin /setssbthreshsec /setdefbanmin /setlimit /raw`.

Sample replies: "%s was kicked by %s", "Banned user %s %s for %u minutes.", "Access level set to %u", "Current limit is
%u", "Set channel user limit to %u", "Invalid syntax.  try /redirect <channelname>", "Login OK!", "Invalid login.",
"Unknown /command (v3.31 host).", "Your access level is too low to kick %s", "Can't kick host.", "%s was kicked",
"Unbanned %s", "User not found in ban list.", "Cleared all bans.", "Kicking all users with access level at or below %u.",
"Your access level is too low for this command to be effective.", "Msg overflow (7xx)" (logged only). `/setchannelname` broadcasts `0x012D`; `/topic` broadcasts `0x012C`; `/redirect` §8.
Kicking = closing the victim's connection after broadcasting `0x73`. Bans store IP and expiry minutes.

### 9.3 Settings

Name settings (§3.4), default level, talk level, flood level, op level, visible flag, redirect-allowed flag, limit,
MOTD, topic, base name are per-channel settings, saved by the original host in per-channel text files. The `CHANNEL_FAVORITES_WPNP_%.2X`
entries are the client's own saved-room list (UI only), not wire data.

**Own base name:** when the host takes its own base name from its configuration it keeps at most **40 bytes** (the rest is
cut) and replaces bytes below `0x20` by spaces; `/setchannelname` applies the same limit and control-byte replacement and
refuses an empty argument ("New channel name too short, must be 1 or more chars."). So a name the host generates is
at most 40 + 13 = 53 bytes long, well inside the 61-byte login limit. The 60-byte limit on list entries (§10, §11) is only
a receiver-side bound for third-party hosts. VERIFIED (host code).

### 9.4 Flood control

Ring of the last 30 message times per connection; too many messages in the window from a user below the flood-exempt
level → connection closed ("Flood Kick"). Thresholds UNVERIFIED. A new host may choose its own.

## 10. Listing channels from a secondary

### 10.1 `0x238D` list request — S→P
Payload 4 bytes `00 00 00 00`. Sent on the **primary** link (`03-secondary.md`), at most once per 300 s. Vector `list-request-0x238d`.

### 10.2 `0x238E` list entry — P→S

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 4 | u32le | users | current users (≤ 600) |
| 4 | 4 | u32le | max | user limit (≤ 600) |
| 8 | var | cstr | name | full channel name (§1), ≤ 61 |
| n | var | cstr | topic | ≤ 250 shown |

Example: vector `list-entry-0x238e` (frame `8e23 2700 …`). VERIFIED live: users first, max second (9 users listed, 9
entries returned on join). The primary sends entries over about 40 s (~25 rooms live) and only within 300 s after a request;
some rooms appear twice with name variants. The client may refresh once per request.

## 11. How channels are announced (hosts)

There is **no secondary→primary announce message**. Discovery is pull-based through the primary mesh and needs the
host to run as a primary-class node (`04-primary.md`):

1. A primary that receives `0x238D` (rate limit one network query per 15 s) floods a **P-frame `'N'`** (the frame
   of `04-primary.md` §6.1: payload just that letter, token = the frame's sequence number; the sender's IP and UDP
   port are in the frame header). It remembers the last 8 tokens. **There is no timer-driven `'N'`**: the original
   creates this frame only on demand when a secondary asks (VERIFIED on the bed: with no secondaries the
   only periodic frame on the mesh is `Z`, every 300 s; `04-primary.md` §6.1), so hosting nodes answer only
   when some secondary somewhere has asked in the last moments. Replies whose token is not remembered are
   dropped (step 3).
2. A node that receives a P-frame `'N'` and hosts a *visible* channel with at least 1 user, non-zero max and a
   non-empty base name answers with a **UDP `'G'`** datagram (UDP cipher `01-crypto.md` §8) to the origin's IP and
   UDP port. (Packet-type namespaces: `00-conventions.md`. A UDP `'N'` is a different packet, the search result of
   `04-primary.md` §10.3; a datagram of at least 36 bytes starting `'N'` is a result, one of at least 13 bytes
   starting `'G'` is this announcement. The 13-byte figure is only the dispatcher's coarse classification; the announce
   decoder itself needs the full 15-byte header below plus the two strings and drops any datagram in which a field
   does not fit, so a sender always emits all 15 header bytes.)

| Offset | Size | Type | Name | Meaning |
|---|---|---|---|---|
| 0 | 1 | u8 | letter | `0x47` (`'G'`) |
| 1 | 4 | u32le | token | the request's token, echoed |
| 5 | 4 | u32le | users | |
| 9 | 4 | u32le | max | |
| 13 | 2 | u16le | port | the hosting node's TCP chat port |
| 15 | var | cstr | base | base name (≤ 60), without suffix |
| n | var | cstr | topic | ≤ 400 |

   Vector `announce-G-datagram` (plaintext before the UDP cipher).
3. The requester drops it unless the token is among the last 8, the reply is within 300 s of the request, and the sizes
   in the table hold. It builds the full channel name from `base`, the **UDP datagram's source IP** and the port field
   (§1) and forwards a `0x238E` to its secondaries. The requester also lists its own hosted channel.

VERIFIED (client code); the entries seen live (all ‘third-party hosts’) are consistent. UNVERIFIED live: the P-frame `'N'` and
UDP `'G'` traffic themselves (no primary link was ever made; the P-frame is owned by `04-primary.md` §6.1, the
datagram layout is the table above and `04-primary.md` §10.5 refers here).

## 12. Third-party extension frames (ignore them)

Seen live and safe to ignore, but a host mimicking a modern host may send them: `0x3400` (1 byte `00`/`31`), `0x9900`
(1 byte), `0x9904` (`"#c%d#"`: colour-escape template), `0x9905` (`[software name cstr][version cstr]`, e.g. a server
name/version). Unknown types are skipped by the original client.

## 13. Implementer checklist

Client: connect, read digit, send `0x57` block, read block, derive keys (`01-crypto.md`), send `0x13ED` + `0x64`, accept
frames until own `0x71`, send `0xFDE8` every 300 s, handle `0x190`. Host: accept, send `'1'`, read block (ID `0x57`),
send `0x58` block, validate login, send the §4 sequence, broadcast, close silently on every error.
