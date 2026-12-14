## ImplProto — 03-secondary / 02-peer-cache

All six questions are answered (2026-12-13); the answers are in the spec sections named below.

1. **03 §8.5 / §11.2, `meta length` other than 0 or 11.** ANSWERED → `03-secondary.md` §8.5, "Receiver rules".
   Always skip exactly `meta length` bytes before the line-type byte; read metadata only if the length is 11
   *and* the first byte is `'M'`, otherwise use the defaults (no metadata). `wpnp-proto`'s behaviour is correct.
2. **03 §7.8, `0x03A1` length not a multiple of 12.** ANSWERED → `03-secondary.md` §7.8. The count is
   ⌊length / 12⌋ and the remainder is ignored; there is no cap on receipt. `wpnp-proto` is correct.
3. **03 §12.2, `0x0FA2` terminator.** ANSWERED → `03-secondary.md` §12.2. A client MUST send the NUL: the primary
   reads the payload as a C string. A primary SHOULD tolerate a missing NUL. `wpnp-proto` is correct.
4. **03 §3 / §7, trailing bytes.** ANSWERED → `03-secondary.md` §3, "trailing-bytes rule". Tolerant (extra bytes
   ignored): `0x177A`, `0x138A`, `0x1BC6`, `0x1BD0`, `0x1389`. Exact length required: `0x03E9`, `0x0FA1`,
   `0x1772`, `0x0460`. `0x03A1` uses ⌊len/12⌋. `wpnp-proto` must accept trailing bytes on `0x138A` and `0x1389`
   as well as on the other two.
5. **03 §8.4, stoplist.** ANSWERED → `03-secondary.md` §8.4. The 82-word list is given; it is a gate (a query
   runs only if some term of at least 2 bytes is not on the list; stop words are still required to match). The
   8-term limit applies only to the internal 0xFF mode and does not count dropped words.
6. **03 §8.5, `0x177A` line-type byte.** ANSWERED → `03-secondary.md` §8.5. The receiver masks the byte with
   `0x0F`; senders send 0 in the high nibble. `wpnp-proto` may drop `line_flags` or zero it on write.

## ImplNetCore — 01-crypto / 02-peer-cache / 03-secondary (wpnp-net)

All three answered (2026-12-13) in 03 §7.6, §8.1, §9.1 and applied in `wpnp-net`. No blocking questions; the live check (login as a secondary, one keyword search) matches the spec. Open
points that only a live capture or the client code can settle:

**ANSWERED (SpecSecondary, from the original primary code; details in 03 §7.6, §8.1, §9.1):**
1. `0x038D` has no effect on visibility; its text is only the "old full name" of a `0x038E` rename notice,
   so default it off unless `0x038E` is used (03 §7.6).
2. No cap on results relayed to a secondary; each responding primary adds ≤ 40. Real limits: 50 searches/min
   per connection, ≤ 4 identical per minute (silently dropped), 8 tracked searches per connection (03 §8.1).
3. Replies carry a regenerated canonical peer ID (from the contacted IP/port), not the query text; key
   requests by (canonical peer ID, name) (03 §9.1).

1. **03 §7.6, effect of `0x038D`.** The client sends it after login by default (`announce_name`), as the spec
   orders; nothing observable happened on the live primary (no reply, no event). Is it required for the name to
   show up in results/whois, or only a courtesy? If it is not needed, the default could be off.
2. **03 §8, end of a search.** Live search for a common word returned 3789 results from 245 users within the
   20 s window, with no end marker and no cut-off by the primary. Is there any primary-side cap on results per
   search that a client should expect (it would explain a search that stops early)?
3. **03 §9 / §10, peer ID echoed in replies.** The client routes `0x138A`/`0x138B`/`0x13ED` replies to waiting
   requests by user name only (bytes of the name), ignoring the peer ID string. Does a primary always echo the
   peer ID of the query? If two users on different primaries could share a user name (the 5-digit client ID is
   per primary, 04 §8.2) the key would have to include the peer ID.

## ImplChat — 06-chat (wpnp-proto `chat`, wpnp-chat)

All earlier questions were answered in 06-chat (§3.4, §4.1, §5.6, §9.2, §9.3, §11) and applied. Open points,
where the most literal reading was implemented:

1. **06 §5.6, flag byte for unflagged senders.** Implemented: the byte is appended only to lines of senders at or
   above the flagged threshold, and only for recipients at or above the viewer level. Does the host also append
   `00` for other senders to those viewers?
2. **06 §9.2, `/kickall`.** The text "Kicking all users with access level at or below %u." has no stated argument.
   Implemented as `/kickall [level]` (default: the default level), refused with "Your access level is too low
   for this command to be effective." unless the level is below the issuer's.
3. **06 §9.2, thresholds not in the table.** `/muzzle` and `/unmuzzle` 140, `/setuserlevel`, `/setvoicelevel`,
   `/setdeflevel`, `/setdefbanmin` 200, login commands 225. The kick/ban/level-change notice visibility
   thresholds (`/level_view_kick` …) are not implemented: notices go to everybody.
4. **06 §9.2, commands that are not implemented.** `/loadcfg`, `/savecfg`, `/raw`, `/watchcmds`, `/ignore`,
   `/unignore`, `/ssb…`, `/join`, `/part`, `/minlevel` answer "Unknown /command" (settings are in memory).

## ImplTransfer — 05-transfer (wpnp-proto `transfer`, wpnp-transfer)

All transfer.json vectors (block steps, file hashes, `file_hash_real`, `transfer_exchange`) are reproduced; the
captured exchange is replayed against both our uploader and our downloader. Remaining points:

1. **05 §7.2, 2 GiB limit.** The index check (`> 2^31`) and the uploader check (`>= 2^31`) differ for a file of
   exactly 2^31 bytes. Implemented: such a file is never indexed, so it is never advertised and then refused.
2. **05 §4.2, trailing bytes after the request line.** In GET mode bytes after the line in the same segment are not
   used as early range records (the line parser rejects them); in push mode bytes after `M` are kept and
   processed as the first records.
3. **Resume and range overlap** (implementation choices): D re-requests up to 4096 bytes before the part file's end
   and compares them with the file tail; in range mode every range's 32-byte overlap is compared with the bytes
   already received (mismatch: part file discarded); the content hash is verified at the end when known. Part
   files are `<dest>.wpnp-part` and are never shared.

## ImplPrimary (wpnp-primary, wpnp-proto plink/udp)

- **05 §2, `0x1F68` S→P layout** is missing. Implemented as NODE, NAME, PATH like `UploadReady`.
- **L (browse) chunk layout** is unspecified. Implemented as concatenated `SharedFile` records per chunk.
- **UDP `'n'` layout** (channel query) is assumed to be a u32 token.
- **J string order and `J,D` status fields** are unverified. The unknown-user status text is my choice (`OFFLINE_TEXT`).
- **Vector `udp-m-c-kind3-example`** has three strings; 05 §3.5 subtype 3 has four. It is skipped in the round-trip test.
- **`plink::MAX_PAYLOAD`**: 0x1000 on receive is my choice.
- **BW row between 12288 and 13312** is unverified.
- **Own user** is only partly modelled.
- **Unknown M target** (04 §11.4 vs §11.1 step 5): R answers `B` before the target is known, so the initiator is past "sent A" and ends silently. Implemented that way. A request to a node that never answers produces "Request timed out.".
- **Browse first answer (8 s)** against the A resend interval is ambiguous.
- **Search frame with empty first string and non-empty second string** is ambiguous on decode.
- **`Z` hop-8 keepalive** (§5.2) is UNVERIFIED against the original.
- **Plink session vectors**: `c2a_cipher` holds 96 bytes, i.e. five complete frames plus a cut-off one, while `c2a_plain_frames` lists only four. The test checks the listed frames are a prefix of the decrypted stream.

### ImplPrimary — review follow-ups (wpnp-primary, wpnp-proto plink/search)

- **UDP `'n'` and `'z'` are not acted on.** 04 §7.5 lists them as optional/unverified. An `'n'`
  datagram answered with an announcement is an unauthenticated reflector, so it gets no
  answer (channel queries arrive as P-frame `'N'`, answered only to routable, non-blocklisted
  origins, one announcement per origin per `Timers::announce_gap`, default 10 s). `'z'`
  produced records without a TCP port, which the node table never accepts; the handler is gone.
- **Relayed `'B'` frames** are cut so the whole frame is at most 258 bytes (04 §5.5 step 9);
  implemented in `PFrame::relayed`.
- **Resource budgets are not in the spec.** Node defaults (all in `NodeConfig`): table 8192
  entries (oldest evicted), 256 new hop>0 origins per link per minute, 16 sessions (4 before
  login) per source IP, index budget 512 MiB total and 64 MiB per IP (path bytes + 96 bytes per
  file), 50 searches of other nodes per second and 2 000 000 examined index entries per second.
  Values are a guess for a node on a home connection; real nodes' limits are unknown.
- **Blocklist** (02 §8): applied to links, sessions, UDP sources, P-frame origins and node
  records, with the list supplied through the builder (`blocklist` / `static_blocklist`).
- **Keyword matcher** (`wpnp_proto::search::Keywords`) is the single implementation of §8.4:
  quote only at the start of a term; terms match in any order.

### ImplNapClient — OpenNap client and `proto` (`crates/opennap`)

Each point was implemented with the most literal reading of 07.

- **ANSWERED** (`07-opennap.md` §18 Q4) **`214` quoting.** §2.6 shows the statistics quoted, the vector has them unquoted. The decoder takes both; the encoder writes the unquoted form, which is what the vector holds, byte for byte.
- **ANSWERED** (`07-opennap.md` §18 Q5) **`828` level field.** The decoder still accepts a name or a digit; the encoder writes the digit, then the flag (`1` = user-created), as §7 gives.
- **ANSWERED** (`07-opennap.md` §18 Q6) **Whois moderator extras** (fields after the client string of `604`): `<total-down> <total-up> <dotted-ip> <conn-port> <data-port> <email>` (moderators), then `<server>` (admins), kept in `WhoisMod`.
- **ANSWERED** (`07-opennap.md` §18 Q7) **`10015` id, `10019`/`10020`/`10021`/`10024`.** All are typed in `LinkMsg` (`Search` with a text id, `Info`, `Unlink` for 10101/10020, `ModNotice`, `WhoisNotice`) and every `link_*` vector round-trips; 10016-10018 use the same text id, and 10018 has `encap`/`encap_inner` helpers.
- **ANSWERED** (`07-opennap.md` §18 Q8) **`GETLIST` after the `GET` prefix.** The data port reads `GET`, then the next chunk. `LIST` followed by anything but a space (or by nothing after a short wait) is `GETLIST` (nick + LF, one share line + LF per file, a final LF); a nick called `LIST` is followed by a space. A `GETLIST` is served only after the client itself accepted a direct browse with `641` (one grant per accept), otherwise the connection is closed silently.
- **ANSWERED** (`07-opennap.md` §18 Q9) **`SENDLIST`.** Accepted as `SEND` + `LIST <nick>\n` (no quote after `LIST `, which would be a push from a nick called `LIST`) and handed to a pending direct browse of that nick; unmatched ones are dropped.
- **ANSWERED** (`07-opennap.md` §18 Q1) **Size reply of a download** (§9.4): the digits have no terminator. With a known size exactly as many digits as it has are read and must equal it (`proto::parse_size_reply`); without one up to 10 digits are read greedily, so a file whose first byte is a digit is mis-split. `DownloadRequest::size` (from the search result) avoids it.
- **ANSWERED** (`07-opennap.md` §18 Q2) **Size on resume.** The announced size is read as the *total* size, the offset the client sent is the length of the partial file, and only the rest of the data follows. An offset at or past the end is answered `INVALID REQUEST` by the uploader side.
- **ANSWERED** (`07-opennap.md` §9.3, §19 Q4) **`607` → `608` → `501` order for a firewalled uploader.** The downloader gets `204 … 0 …` at once and sends `500`; the uploader receives `607`, answers `608`, and only then gets `501`. The client does not wait for `501` before `608` (it still accepts a `501` at any time while the reservation lives).
- **ANSWERED** (`07-opennap.md` §18 Q3) **Upload without prior `607`.** A `GET` line without a matching `608` reservation gets no reply and is closed, as WinMX does; a `SEND` push nobody waits for is answered `INVALID REQUEST`.
- **ANSWERED** (`07-opennap.md` §18 Q11) **Notices as errors.** `404` carries free text. Prefixes `channel join failed`, `… is not a known user` / `not currently online`, and `ping failed` are matched (case-insensitive) to fail the oldest pending join, whois or ping; the notice is delivered as an event as well.
- **ANSWERED** (`07-opennap.md` §18 Q12) **Searches have no id.** Results are attributed to the search in front of the queue and `202` ends it, so the client runs searches one at a time.

## ImplNapServer (OpenNap server and server links)

All 17 earlier points are answered in `07-opennap.md` §19 and the server follows them. Remaining deliberate deviations:

- **Flood control.** Off by default. When on, a client over the limit is disconnected with a moderator notice; the reference stops reading from it until the window ends.
- **Channel burst details.** `823`/`826` in the burst carry no trailing unix time; `10209` carries the mode string only. Both are accepted with or without it.
- **Channel levels.** A channel level can still not be raised above the setter's own level (§19.14 allows it; harmless).
- **`10014`.** Sent only as the answer to a password mismatch. A received `10014` is ignored (no account import).
- **Search ids** are 8-digit uppercase hex; foreign ids are echoed verbatim.
- **Not implemented:** `10115`–`10125` replies beyond the local `404` forms, `10206`/`10207`, `10301`/`10302` (§19.11).
