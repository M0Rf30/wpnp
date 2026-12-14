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

## PubShareTransferChat (wpnp-share, wpnp-transfer, wpnp-chat)

Points where the spec is silent; the conservative behaviour is implemented.

1. **05-transfer §4.2, where the request line ends.** The line has no terminator; the bytes after the
   mode letter belong to the record stream. `wpnp-transfer` treats `M` followed by at least 8 bytes, or by
   bytes that are not padding, as "records follow in the same read". A mode letter with a shorter
   remainder is read as before. Is there a rule on how many bytes follow a plain (offset) request line?
   **ANSWERED** → `05-transfer.md` §4.2 ("Bytes after the request line"): no byte follows an offset line, and in
   range mode only 8-byte records follow, sent after the size text is read. How the original splits line and records
   in one segment is UNVERIFIED. The tolerant heuristic is acceptable; keep it.
2. **05-transfer §6, part files on a contradicting range.** When a range overlap differs from bytes the same
   connection delivered earlier, the part file is kept and the download ends as interrupted; only a mismatch
   against the bytes of an earlier session (resume tail compare) deletes it. Should a contradicting overlap
   also delete the part file?
   **ANSWERED** → `05-transfer.md` §4.2 ("Overlap mismatch"): the original ends the transfer with an error; whether it
   deletes its partial file is UNVERIFIED. Local choice; the current behaviour is acceptable.
3. **05-transfer §5.2, refusal reasons.** An upload policy can only answer "busy" or "not shared": the wire has
   no refusal text. Is there a status text a client shows for "not allowed" that a policy could use?
   **ANSWERED** → `05-transfer.md` §5.2 ("Refusal reasons on the wire"): no such text exists. Only `Busy (N in queue)`
   and `File not shared` (and the TCP `INVALID REQUEST`). Map "not allowed" to `File not shared`.
4. **06-chat §10, `/watchcmds`.** Not implemented (the host does not forward other users' commands to
   watchers); the spec describes the command but not which level it needs. Left as a known gap.
   **ANSWERED** → `06-chat.md` §9.2: level 200 (same as `/kickall`); it makes the host echo other users' command
   lines to the issuer as `0xD3` lines, with login-command arguments hidden. Implementing it is optional.
5. **06-chat §9, per-address limit.** The spec has no cap on connections per address; the host caps them
   (default 5, loopback exempt) and answers with the ordinary join refusal. Is there a canonical refusal?
   **ANSWERED** → `06-chat.md` §3.3: no canonical refusal; every refusal is a silent close, so the cap is fine as built.
   (UNVERIFIED that the original has no per-address cap.)

## PubProto (wpnp-cipher, wpnp-proto)

- **Vector `udp-m-c-kind3-example`** (see ImplPrimary above) was a three-string payload for a four-string
  subtype. The vector is corrected to four strings and the round-trip test no longer skips it; the
  ImplPrimary entry is obsolete. **ANSWERED** (2026-12-14): nothing to change; `05-transfer.md` §3.5 has four strings.
- **04 §5, `0x0F42400` wrap.** "When it would exceed 0x0F42400 it wraps": implemented inclusive
  (`SEQUENCE_MAX = 0x00F4_2400` is a valid counter, the next one is `SEQUENCE_START`). Is 0x0F42400 itself
  sent, or the first wrapped value? **ANSWERED** → `04-primary.md` §5.4: a frame takes the counter value, then the
  counter is incremented and reset to 1000 once it is larger than 0x0F42400. 0x0F42400 is sent; the next frame
  carries 1000. The implementation is correct.
- **04 §10.1, keyword frame with only the second string.** The decoder accepts it (the filter copies each
  string only when non-empty). `KeywordSearchFrame::encode` refuses an empty `keywords`, the conservative
  choice, because a sender that leaves the first string empty has no specified meaning on the receiving side.
  **ANSWERED** → `04-primary.md` §10.1: such a frame is wire-identical to a keywords-only frame, so receivers read
  the one string as the query; the use of a real second string by the original is UNVERIFIED. Refusing an empty
  first string in the encoder and accepting one or two strings in the decoder are both correct.
- **03 §7.6 `RenameQueued` length.** The message must be exactly `n+7` bytes, while 03 §3 says receivers
  should tolerate trailing bytes elsewhere. Implemented exactly (a longer payload is refused).
  **ANSWERED** → `03-secondary.md` §3 and §7.6: `0x038E` is an exact-length message in the original primary; a
  wrong length is dropped silently and the connection stays open (it is not closed). Exact is correct; on the
  primary side do not close the connection on a bad length.

## PubNap (opennap)

- **07 §12.8, `10014` received.** The older record wins (ours is kept and announced back when its
  `created` is smaller); the peer's record replaces ours otherwise. Only hashes in our own format
  (`argon2id$…`) are adopted, because a foreign hash cannot be verified here; `unknown` as email
  keeps the old address. Is "older wins" what the original does when both sides hold the nick?
  **ANSWERED** → `07-opennap.md` §12.8, "Which record wins": yes. The older `created` keeps its record (and
  re-announces it); on a tie or a newer received record the receiver adopts and re-floods it. Declining a hash
  you cannot verify and keeping the old email are local deviations, as marked there. Source-read, not captured.
- **07 §12.5, `10024` trigger.** Sent toward the link of a remote target of level Moderator or
  higher, which delivers it to the moderator if its modes include `WHOIS`; the audit wording
  ("requester is a moderator") read as imprecise against the spec text. Please confirm.
  **ANSWERED** → `07-opennap.md` §12.5 (whois row): confirmed. The condition is on the **target** (remote, level
  Moderator or higher, not the requester); the requester's level is irrelevant. The audit wording is wrong.
- **07 §12.2/§12.3, passwords in link logins.** The link `LOGIN` carries the user's plaintext
  password, so a server keeps it (zeroized) only while it has peers configured; users who logged in
  before the first peer was added are announced with `*` and refused by a server that holds an
  account of that nick. Is there a way to announce a user without the password?
  **ANSWERED** → `07-opennap.md` §12.8, "Passwords without clear text": no. The link form has only the typed
  password; a placeholder is treated as a wrong password by a peer that holds an account for the nick and ignored
  by one that does not. The implemented behaviour is as good as the reference allows; withholding such users from
  links, or sending the account's `10014` first, are the alternatives.
- **07 §8, `701`/`702` over links.** Not relayed (the spec lists no link form); each server keeps its
  own account record until the next `10014` exchange. Is a relay form expected?
  **ANSWERED** → `07-opennap.md` §12.5 (700–703 row): yes. The reference floods `701 :<nick> <password>` and
  `702 :<nick> <email>` to all peers (also when the origin server holds no account); each peer with an account
  applies it. Source-read, not captured. `opennap` should relay both and apply them to a held account.

## PubNetPrimary (wpnp-net, wpnp-primary)

- **03 §8.1 vs 04 §8.2/§10.2, search rate.** 03 §8.1 says a secondary may start 50 searches per
  60 s; 04 §8.2 and §10.2 give the primary 10 search slots per 60 s. A client that sends 50 gets
  refused by a primary that follows 04. The client default (`SecondaryConfig::max_searches_per_minute`)
  and the node limiter are 10 (the conservative value); the client value is configurable. Which is
  right?
  **ANSWERED** → `03-secondary.md` §8.1 and `04-primary.md` §10.2: **10** per 60 s (10 slots, at most 4 equal
  queries). The 50 in the old 03 text was a mistake (VERIFIED against the original limiter, which has 10 slots); it is
  corrected. The implemented 10 is right; a client must not exceed it. (The older "50 searches/min" in the
  ImplNetCore answer above is superseded.)
- **04 §7.5, seed `Q`/`T` upload: which records are "own records".** The node uploads only table
  records (at most 100, `Filter::Any`, ≤ 1200 bytes), never itself, and only to the seeds it is
  configured with (`NodeConfig::seeds`, empty by default). Should the node's own record be included?
  **ANSWERED** → `04-primary.md` §7.5: no. The original's serialiser walks the node table only and adds no
  record for the sender; the seed takes the sender's address from the UDP source. The implementation is correct.
- **04 §7.5, the `R`/`S` interval.** The divisor is used only when it is at least 1801 (default
  1801, `NodeConfig::seed_divisor`). The spec does not say what happens below that; the node then
  uses 1801.
  **ANSWERED** → `04-primary.md` §7.5: a value below 1801 is ignored and the **previous** divisor is kept;
  the original's initial divisor is **36000**, not 1801. The per-check chance is 1/divisor; the time unit of
  the check is UNVERIFIED. Change the default to 36000 and keep the previous value on a small reply.
- **The node's own local user.** 04 does not say how the node's own user is represented. It is an
  in-process `Secondary` session (`NodeHandle::local_user`), admitted outside the per-address and
  slot-full refusals, one at a time. Is a single local user the intended model?
  **ANSWERED** → `04-primary.md` §12 ("Own user"): yes, exactly one, found before secondaries in name lookups;
  admitting it outside the slot count and per-address limits is a recommended design, not a wire rule.
- **03 §10.4, private message acknowledgement.** The client acknowledges automatically with `SENT`
  unless `auto_ack_pm` is turned off, then `Secondary::ack_pm` sends the status chosen by the
  application. The spec does not say whether the acknowledgement may be delayed.
  **ANSWERED** → `04-primary.md` §11.3: it may be delayed, but the primary keeps the transaction only about 30 s,
  so send it within a few seconds and never after ~30 s (a late one is dropped and the sender gets no `0x13ED`).
  Whether the original answers instantly is UNVERIFIED. Add a deadline (about 25 s) to `ack_pm`.
