# Spec changes

Implementation started on 2026-12-13 from the first draft of every file. Any later change to a
fact in `docs/spec/` (a layout, a value, a rule, a vector) gets one entry here so implementers can
update the code. Newest first.

Format: `- <file> §<section>: <what changed> (<why: live capture / original client / review>)`

2026-12-14 (SpecChatFormat: text formatting of room text)

- 06-chat.md §7: rewritten as "Text formatting": the colour escape grammar, the full palette (28 fixed entries `30`–`4B` plus scheme slots `01`–`08`; the earlier note that the palette beyond defaults was UNVERIFIED is withdrawn), per-frame line formats, sanitising and limits, wrapping/fonts, third-party `#cN#` conventions, classification and recommendations (original client analysis; host documentation)
- 06-chat.md §5.6/§5.10/§5.12: the original client deletes `00`–`1F` from chat/action text (so colour escapes never arrive in `0xC9`/`0xCB` usefully); `0x78` is split at `\n`; the action line is name + space + text in slot 03 (original client)
- 07-opennap.md §7.1: new "Text formatting" for channels/PMs: WinMX strips bytes below 20h from 403/824, no mIRC/ANSI handling; other clients UNVERIFIED (original client)
- vectors/chat.json, vectors/opennap.json: new `"kind": "format"` cases (`fmt-*`)

2026-12-14 (SpecOpenNap: re-test of the OpenNap fixes, mx build ad6b0c85)

- 07-opennap.md §9.3: a `203` for a firewalled uploader is answered with `204 … 0` even when the downloader is firewalled too; the downloader decides (opennap-ng; a `404` text instead makes `mx nap get` wait ~60 s) (live capture, mx vs ng)
- 07-opennap.md §9.3/§14.3: WinMX set to "unable to accept incoming TCP connections" logs in with port 0; as uploader it answers `607` with `608`, receives `501` and pushes `SEND<nick> "<path>" <size>`; as downloader it pulls from a direct sharer (original client)
- 07-opennap.md §9.4: WinMX resume asks `GET<nick> "<path>" <offset>` with offset = partial size minus 4096 (overlap check); the announced size stays the total; a mismatching overlap makes WinMX reset the connection; the request can arrive in several TCP segments (original client)
- 07-opennap.md §12: `823` stamp rule of ng (older stamp wins, the loser answers with its own value) and the loop caused by re-stamping forwarded `823` through a hub: forward verbatim (live capture, chain ng - mx - ng)
- 07-opennap.md §12: `--link-compression 0` handshake (`10010 <name> <nonce> 0`) accepted by ng; both directions still zlib streams (live capture)
- 07-opennap.md §14.3: WinMX whois (`604`) and WinMX-initiated PM (`205`) verified (original client)
- vectors/opennap.json: 16 `interop2_*` entries, all taken from the re-test captures

2026-12-14 (SpecOpenNap: interop run, mx against WinMX 3.54 and opennap-ng)

- 07-opennap.md §2.6: `214` MUST be unquoted; WinMX 3.54 shows 0 users/files for the quoted form (original client, mx vs ng comparison)
- 07-opennap.md §5.2: WinMX 3.54 does not answer `640` (observed twice); steps 3-4 still unverified against any real client
- 07-opennap.md §12.3/§12.7: level-0 `10010` from the reference interoperates with a level-1-only peer; deferred `10012` and same-IP/extension search notes; 10019 forward and inbound-source-port behaviour; relayed 404 must be 10018-encapsulated; 823 default-level tolerance; topic divergence (live capture, chain ng-mx-ng-mx)
- 07-opennap.md §14.3: WinMX-verified flow list for a server implementation (original client)
- vectors/opennap.json: 16 `interop_*` cases (WinMX login/100/200/203 bytes, mx 201/204/214/640, mx and ng link frames)

2026-12-14 (SpecOpenNap: answers to ImplNapServer, three-server link run)

- 07-opennap.md new §19: answers to all 17 ImplNapServer points (link routing, bans, 10014, flood, collision, compression, 10019, typed browse etc.)
- 07-opennap.md §12.4: link-login password is the typed password (not a hash, not `*`); channel burst order `826`/`823`/`10209`/`422`; topic is not synced; ban burst format (three linked opennap-ng captures)
- 07-opennap.md §12.5: added relayed forms 203 (firewalled), 500→607, 640/641, 626, 829, 823/826/612 live, 10117; routing rule 10018 vs relayed (captured 204/212/213/620 as 10018)
- 07-opennap.md §12.6: no trailing stamp on collision `610`; exact reason strings for `connected=`/`<`/`>` (capture + source)
- 07-opennap.md §12.7 rewritten, new §12.8: three-server `10019` fields, `10101` relay, ban sync, `10014` registration exchange and the `Invalid Password` kill
- 07-opennap.md §9.3: firewalled uploader order captured (203 → 204 port 0; 500 → 607 to uploader; 608 → 501); §18 Q10 now ANSWERED; §5.2: `640` of an offline nick gets `404 User is not currently online.`; §2.2: bad nick is `10 Invalid nick: <nick>`; §16 list trimmed
- vectors/opennap.json: 31 new cases (`link3_*`, `firewalled_*`, `bad_nick_10`, `whois_604_remote_moderator_view`, …); 88 cases total
- QUESTIONS.md "ImplNapServer" block: all 17 points marked ANSWERED with pointers to §19

2026-12-14 (SpecOpenNap: answers to ImplNapClient and verified linking)

- 07-opennap.md §2.6, §1/§11 summary lines: `214` is sent **unquoted** by opennap-ng (`<users> <files> <gigs>`), earlier text said quoted (local capture)
- 07-opennap.md §6: whois moderator extras order, dotted-quad `<ip>` there; status flags each followed by a space (source + capture)
- 07-opennap.md §7: `828` fields: flag = 1 for user-created channels, level is numeric (source)
- 07-opennap.md §9.1, §9.4, §9.7, new §18: `607` may carry the downloader's speed when relayed over a link; original WinMX 3.54 as uploader: total size announced on resume, `INVALID REQUEST` for offset >= size, silent close without a reservation (original client, local)
- 07-opennap.md §12 (rewritten): server links verified with two linked opennap-ng: plain 10010/10011 then a **zlib stream even at level 0**, digest = uppercase MD5(verifier nonce || prover nonce || prover password) (earlier text had the order of the compression/framing UNVERIFIED), sync order, relayed forms, 10018 encapsulation, 10015-10017, nick-collision rule (older wins) (live capture, both levels)
- vectors/opennap.json: added `link_*` cases (digests, both directional streams, relayed frames) and WinMX uploader data-connection cases; removed the derived `link_login_10010` and `link_digest_10011`
- QUESTIONS.md "ImplNapClient" block: every point marked ANSWERED (pointers to 07 §18) except the 608/501 order (still UNVERIFIED)

2026-12-14 (SpecOpenNap: OpenNap protocol)

- 07-opennap.md: new file, OpenNap/Napster client, server, server-link and direct-transfer spec with WinMX 3.54 client behaviour (local opennap-ng 0.50-beta2 + original WinMX 3.54b4 captures, public protocol documents)
- vectors/opennap.json: new vector file (frames in hex, GET greeting, link digest)
- 00-conventions.md file table: added a row for `07-opennap.md`
- 05-transfer.md §8: cross-reference to 07 §9.4/§9.5/§14.2 for OpenNap; the "obsolete '100'" option changed the share command in no capture (always 100, 102 for removal)

2026-12-13 (WineHarness, UDP seed follow-up)

- 02-peer-cache §7 (new §7.1): a cache must also answer the UDP seed exchange on **7940/7941** (`'5'`→`'2'`, `'3'`→`'4'`, layouts of 04 §7.6) for original primaries; only primaries send it (secondaries send no UDP to caches); cadence ≈10 s unanswered, 2–4 s answered; without answers the originals never mesh and floods do not reach a clean-room primary (original client + bed A/B experiment, TCP-only vs TCP+UDP cache)
- 04-primary §7.6: last sentence changed: a cache/seed MUST answer `'5'`; a primary need not (bed)

2026-12-13 (WineHarness interop run: clean-room `mx` against original WinMX)

- 06-chat §6: **the original client sends every chat/command line as `0x1450`, raw text, no NUL** (not `0xC8`/`0xCA`); host rules added; vectors `c2h-0x1450-text`, `c2h-0x1450-me` (original client + bed). A host that ignores `0x1450` is silent to every original client
- 04-primary §11.3: J string order VERIFIED (sender, target, text); the original sends a single `J D` carrying the status string; privacy rejection text added; vectors `udp-orig-j-*` (original client + bed)
- 04-primary §11.2 / §11.5: K and L layouts confirmed; L chunk entry starts with path cstr then 16-byte hash; vectors `udp-orig-k-*`, `udp-orig-l-*` (original client + bed)
- 04-primary §11.4: subtypes 2 and 5 captured (`udp-orig-plain-m-2`, `udp-orig-plain-m-5`); subtype 3 accepted by the original (original client + bed)
- vectors/primary.json: my two plain-payload vectors were named `udp-orig-m-2` and `udp-orig-m-5`, duplicating the capture vectors of the same names; renamed to `udp-orig-plain-m-2` and `udp-orig-plain-m-5` (review)
- 02-peer-cache §6: re-test 2 confirmed that an original uses a served node only when the server drained the 16-byte client block before closing; no text change (bed)

2026-12-13 (04-primary bed verification)

- 04-primary §6.1 / §6.4 / §9 / §13: **no timer-driven `N`**. `N` is created only when a secondary sends `0x238D` (≤ 1 per 15 s); the only periodic P-frame is `Z` every 300 s. The earlier "every primary floods `N` every 15 s" was wrong (original client + bed)
- 04-primary §5.2: link idle rule rewritten: any received bytes or any completed send refresh the tick; 12.001 s without either closes the link; the original sends no keepalive of its own. New requirement: an implementation writes something to every link at least every 8 s (recommended keepalive: `Z`, payload `5a`, hop 8, not relayed — frame itself UNVERIFIED; alternative hop-0 `N` every 5 s, verified) (original client + bed)
- 04-primary §3.4 (new): own-address rule — private / loopback / link-local / 0.x / 255.255.255.255 are never adopted as own IP; adopted from `'4'` at once and from `'D'`/`'E'` after 3 equal reports; placeholder 127.0.0.1 keeps links from forming (original client + bed)
- 04-primary §7.6 (new): legacy seed exchange `'5'`(12 B, with location byte) → `'2'` → `'3'` → `'4'`, initiator side only, seeds on UDP 7940/7941; nodes with the seed marker get `'5'`, others `'A'` (original client + bed)
- 04-primary §7.3: triangle rule confirmed (original client + bed)
- 04-primary §10.1: `S`/`T` payload copies each search string only if non-empty — the normal payload is `S <minline> <media> keywords 00` with no second NUL; vector `pframe-orig-s` (bed)
- 04-primary §11.4: `M` subtypes 1 and 4 captured: string order sender, target, file confirmed; subtype 1 body = flag, line type, 3 strings; subtype 4 body = u32 IPv4, u16le port, 3 strings; peer ID strings in `0x1FB8`/`0x1FC2` come from the datagram's source address (bed)
- 04-primary §2.1: no reachability test before a node advertises itself as primary; eligibility is settings-only; proxy test confirmed (original client + bed)
- 04-primary §14 / vectors/primary.json: 22 `original-client` vectors added (`plink-handshake-idle`, `plink-handshake-frames`, `udp-orig-A/B/C/E/5/2/3/4/G`, `udp-orig-m-0..7`, `pframe-orig-n/z/s`)
- 02-peer-cache §6.2: a cache-style server (a primary with no free slot) must read the client's 16-byte `0x52` block before closing, or the reset can discard the reply (bed)
- 06-chat §11 step 1: removed "every primary sends `N` every 15 s as heartbeat"; same fact as the first entry (original client + bed)

2026-12-13 (SpecTransfer, bed capture of an original-to-original transfer)

- 05-transfer §4.2: the original downloader uses **range mode** (`... "path" M`) whenever the file has a hash; the earlier "raw bytes, no framing" description applies to offset mode only (not observed live). Added the captured sequence: size text, no data until the first `{start,end}` request record, 2040-byte range steps overlapping the previous range by 32 bytes, two `{0xFFFFFFFE,0xFFFFFFFE}` end markers, close by the downloader (live capture)
- 05-transfer §4.1: keyword (`GET`) and request line may be separate TCP segments with delay (2.6 s observed); only the line must arrive in one read (live capture; was: keyword and line must be sent together)
- 05-transfer §1 / §5.1 / §7.1 / §7.4: virtual path is the file location **without drive prefix** (`shareile.mp3`), not `C:\...`; lookup is byte-exact in a flat index; the `C:\` + `Library\` rule demoted to UNVERIFIED legacy (live capture)
- 05-transfer §7.2 / §5.1: files of 2^31 bytes or more are never served (index check `> 2^31`, uploader check `>= 2^31`); resolves the earlier contradictory wording (original client)
- 05-transfer §2.10 (new): captured bytes of 0x1F41, 0x1FB8, 0x1F68, 0x1FC2; 0x1F68 is U's "ready" (three strings, no tail), 0x1FC2 starts the download (four strings + ip4 + port u16le); ip bytes in dotted-quad order (live capture)
- 05-transfer §4.3a (new): no D→U cancel message; cancelling = closing the TCP connection (original client)
- 05-transfer §6.4 / §7.3 / vectors/transfer.json: new `file_hash_real` vector (real file `vectors/transfer-sample-200000.bin`; hash, 0x0FA1 entry, MP3 metadata 151 kbit/s, 37138 Hz, 9 s all reproduced; hash now VERIFIED live) and `transfer_exchange` vector (live capture)
- 05-transfer §4.2: resume and early-bytes rules clarified (offset ≥ size refused; early records UNVERIFIED) (review / QUESTIONS ImplTransfer)

2026-12-13 (ImplNetCore answers)

- 03-secondary §9.1: whois reply peer ID is regenerated from the contacted IP/port in canonical form, not echoed; key replies by (peer ID, name); limits 64/61 bytes and 128 pending added (original client)
- 03-secondary §8.1: added primary limits: 50 searches/min and ≤ 4 identical/min per connection (silent drop), 8 tracked searches per connection, no cap on relayed results (original client)
- 03-secondary §7.6: `0x038D` text only feeds the `0x038E` rename notice, not the visible name; `0x038E` name field is the previous full name containing `_<id>`, no notice without `_` (original client)

2026-12-14 (publish-pass questions)

- 07-opennap §12.8: record-wins rule spelled out (older `created` keeps, tie adopts and re-floods); no passwordless link login form (original source read)
- 07-opennap §12.5: `10024` condition is on the target (remote, Moderator or higher), not the requester; `701`/`702` are flooded over links as `:<nick> <value>` (original source read)
- 06-chat §3.3: no canonical refusal for a per-address cap; all refusals are silent closes (review)
- 06-chat §9.2: `/watchcmds` needs level 200 and echoes other users' commands as `0xD3` lines (original client)
- 05-transfer §5.2: only two refusal texts exist on the wire (`Busy (N in queue)`, `File not shared`) (original client)
- 05-transfer §4.2: no bytes follow an offset request line; overlap mismatch ends the transfer, part-file fate UNVERIFIED (original client + review)
- 04-primary §12: exactly one own user; looked up first (original client)
- 04-primary §11.3: PM acknowledgement must reach the primary within about 30 s (original client)
- 04-primary §10.2 / 03-secondary §8.1: search throttle is 10 slots per 60 s, not 50 (original client; corrects the 03 draft)
- 04-primary §10.1: a keyword frame with one string is read as keywords only; second-string use UNVERIFIED (original client)
- 04-primary §7.5: `Q` probability divisor starts at 36000 and a reply below 1801 leaves it unchanged; `T` carries table records only, never the sender's own (original client)
- 04-primary §5.4: sequence 0x0F42400 is sent; the following frame carries 1000 (original client)
- 03-secondary §3 / §7.6: `0x038E` needs the exact length `n + 7`; a wrong length is dropped silently, the connection stays open (original client)

2026-12-13 (reconciliation pass)

- 06-chat §3.4: name collision rule restated: rule 2 ignores the last nine bytes, so same nick text with other digits/ID collides (review)
- 06-chat §11: step 1 is the P-frame `N` (also a 15 s heartbeat), step 2 is UDP `G`; 36-byte `N` = result, 13-byte `G` = announce (original client)
- 06-chat §2: 0x57 listener shared with 0x50/0x52 dispatch; only some primaries answer 0x58 (original client + live)
- 05-transfer §9: file-type pointer replaced; no file-type field exists, media codes live only in 03 §8.3 (review)
- 05-transfer §3.7: failure notice only if record still in state "sent A"; silent afterwards (original client)
- 05-transfer §3.2: tokB must pass the 01 §9 validity check; both tokens must be §9 tokens (original client)
- 05-transfer §3: one authoritative M description with a subtype table for all five subtypes incl. 0x1F68 and 0x1F5E (review)
- 05-transfer §1: node id string byte order resolved (u32le of IPv4 octets); `ip` fields in bodies are network order (original client)
- 04-primary §15: UNVERIFIED list given reasons; M marked VERIFIED against client code (review)
- 04-primary §13: P-frame `N` vs UDP `N` qualified (review)
- 04-primary §11.4: reduced to a pointer to 05 §3; "kind" renamed "subtype"; evidence wording aligned (review)
- 04-primary §11.1 / §9: UDP transaction resend is 8 s, at most 2 re-sends (3 transmissions), not 6 sends / 30 s; `C` ≥ 14 (`M` ≥ 17); failure notice only from state "A sent" (original client)
- 04-primary §10.5: `G` is the chat-channel announce (users, max, port, base name, topic), not a primary-name directory (original client)
- 04-primary §10.3: size B is the available size; relay tag defined in 03 §8.5 (original client)
- 04-primary §10.2: removed "at most 8 words"; 8-term limit only in the internal 0xFF mode, stop list is a gate (original client)
- 04-primary §8.5: `0x0460` removed from the S→P "store" row (it is P→S) (review)
- 04-primary §8.2: client ID is assigned by the primary (10000..64999, unique), not chosen by the secondary (original client)
- 04-primary §7.5: `Q`/`R`/`S`/`T` layouts; on `S` the initiator (not the seed) sends `T`; interval word stored only if ≥ 1801 (original client)
- 04-primary §7.0: new single UDP datagram type table, letters only (review)
- 04-primary §6.1 / §6.4: P-frame `N` is heartbeat plus channel query; removed the claim that a non-primary sends `0x238D` every 15 s (original client)
- 04-primary §4: session class dispatch for 0x50/0x52/0x57 (original client)
- 03-secondary §12.2: `0x0FA2` payload must include the NUL (original client)
- 03-secondary §12.1: size field is the available size (review)
- 03-secondary §8.5: relay tag = `N` + u32le P-frame sequence; meta length semantics; line type masked `& 0x0F` (original client)
- 03-secondary §8.4: stop list is a gate; 82 words; whole-word, `-` and `~` rules; 8-word claim narrowed; unexercised parts UNVERIFIED (original client)
- 03-secondary §8.3: the only media-code table (review)
- 03-secondary §7.8: remainder after ⌊len/12⌋ records ignored; bytes 8/9 are spare primary / spare secondary slots (original client)
- 03-secondary §4 / §7.3: client ID assigned by the primary, 10000..64999 (was 0..65535 / chosen by the secondary); name shape `<nick>DDD_DDDDD`; case rule UNVERIFIED (original client + live)
- 03-secondary §3: trailing-bytes rule per message (original client)
- 03-secondary §2: 0x57 is chat only (original client)
- 02-peer-cache §8.3 / §8.6: UDP `N` and 0x177A pointer; 0x190 chat redirect clarified (review)
- 02-peer-cache §7 / 04 §7.5: `T` is sent by the initiator after `S`, not by the receiver (original client)
- 02-peer-cache §4: c1/c2 are spare primary / spare secondary slots (original client)
- 02-peer-cache §2.1 / §7, 01-crypto §9: UDP packets named by letters Q/R/S/T, A–E, J/K/L/M (review)
- 02-peer-cache §1: claim that clients never register with caches was wrong; a UDP `T` upload exists (live pool-fill UNVERIFIED) (original client)
- 01-crypto §1 / §3.1: 0x57/0x58 chat only; chat uses the stream cipher; 0x50 is the P-link, 0x52 secondary/cache client; listener dispatch (original client)
- 00-conventions: new "Identifier namespaces" section (TCP key-block ID / WPN message / P-frame / UDP type) resolving the `N` clash (review)
- 06-chat §3.4: name rules rewritten: three independent host settings (shape mode 0, uniqueness mode 1 = ignore last 6 bytes, display mode 1 = drop last 6 bytes); default display name keeps the three digits (was: strip 9) (original host code)
- 06-chat §5.6: `0xC9` trailing flag byte = sender level ≥ flagged-message threshold (default 140), delivered to recipients ≥ viewer level (default 40); recipients above the long-name level get the full user name (was: op flag / view-IP level) (original host code)
- 06-chat §4.1 / §5.14: legacy conversion of `0xD2`/`0xD3` to `0xCB` with both NULs; `0xD3` is a "> "-prompt line used for command echo (original host + client code)
- 06-chat §9.2: table of default level thresholds per command; two separate voice settings confirmed; reply strings added (original host code; flood/flag/IP pairing UNVERIFIED)
- 06-chat §9.3: host's own base name cut to 40 bytes, control bytes to spaces; generated names ≤ 53 bytes (original host code)
- 06-chat §11: announce datagram decoder needs the full 15-byte header; 13 is only the dispatcher classification (original client code)
- vectors/chat.json: `chat-username-*` display names follow the 6-byte rule (`wpnpobs123`, `Alice000`)
