# Interop test report: clean-room `mx` against original WinMX 3.54 beta 4

`mx` is the former name of the `wpnp` command-line client; this report keeps the name of the build that was tested.

Date: 2026-12-13. Isolated bed (internal network 198.18.77.0/24, no route to the live network): original
instances (primaries `wmx1`, `wmx2`; secondaries `wmx5` on the mx primary, `wmx6`, `wmx7` on originals) next
to `mx` instances (primary `mxp`; sharers; chat host; getters). Evidence is named by capture file and Unix
epoch (UTC clock of the bed). Captures: the analysis room (not published).
Timestamps below are epoch seconds. No binary addresses and no original code appear here.

## Results matrix

| # | Scenario | Result |
|---|---|---|
| 1 | `mx cache-serve` feeds an original secondary | ~~FAIL (bug 3)~~ **PASS on re-test 2** (bug 3 fixed) |
| 2a | original secondary logs in to `mx primary` | PASS |
| 2b | search: file of `mx share` found by original (same primary) | PASS |
| 2c | search: file of an original secondary on an original primary linked to the mx primary | PASS (both ways) |
| 2d | whois, original to mx user and back | PASS |
| 2e | PM both ways (original secondary on mx primary to mx secondary and back) | PASS (see note A) |
| 2f | browse across the P-link | PASS |
| 3 | `mx` secondary on an original primary: login, share, search, whois, pm, browse, get | PASS (note B) |
| 4a | `mx primary` and original primary: handshake, UDP A/B/C/E | PASS |
| 4b | link stays up more than 2 min | ~~FAIL against a quiet original (bug 2)~~ **PASS on re-test 2**: 15.8 min, 0 flaps (bug 2 fixed) |
| 4c | search flood both directions + `N` result datagrams | PASS |
| 4d | J (PM), K (whois), L (browse) bytes of the original captured | PASS (vectors added) |
| 4e | M subtypes 1, 2, 4, 5 with an original; subtype 3 built by mx and accepted by the original | PASS |
| 4f | `D` replies when full, H (rename), subtype 3 sent by an original | BLOCKED (no way to trigger on the original; see below) |
| 5a | original downloads from `mx share` (range mode), 200 kB | PASS, files identical |
| 5b | `mx get` from an original sharer (3 MB, 143 MiB) | PASS, identical |
| 5c | firewalled push, mx uploader with port 0, original downloader | PASS (1 MB, 0.8 MB) |
| 5d | firewalled push, original uploader with port 0, original downloader through the mx primary | PASS (mx builds the push notice; 0.8 MB identical) |
| 5e | firewalled push, `mx get` from an original sharer with port 0 | PASS (1 MB identical) |
| 5f | resume of an interrupted `mx get` (143 MiB, killed at 34.9 MiB) | PASS, identical after resume |
| 5g | queue/busy with one slot: original uploader | PASS (`mx get` held the slot, an original downloader was queued and served after) |
| 5h | queue/busy with one slot: `mx share --slots 1`, original downloader queued | PASS ("Remotely Queued 1", then served, 200 MB identical) |
| 6a | original joins `mx chat host` room | PASS (join, topic, MOTD); chat text ~~FAIL~~ **PASS on re-test 2** (bug 1 fixed) |
| 6b | `mx chat join` an original-hosted room, text and `/me` both ways | PASS |
| 6c | `mx chat list` sees original-hosted room through the mesh | PASS |
| 6d | original channel list sees `mx primary --host-room` (1/500, topic), original joins it | PASS for list and join; chat text ~~FAIL~~ **PASS on re-test 2** (bug 1 fixed) |

Note A: the original recipient rejects PMs by default (privacy setting); its `J D` carries `Message not
allowed due to privacy settings.` and `mx` showed it correctly. The matrix row is for a recipient set to accept.
Note B: the same privacy rejection applies when `mx pm` targets an original.

## Re-test 2 (after the fixes of bugs 1-3; new `mx` build, sha256 prefix 540188ee, same bed)

| Scenario | Result | Evidence (`captures/interop2/`, epoch seconds) |
|---|---|---|
| 1 `mx cache-serve` feeds an original secondary (served node only 198.18.77.12:6699) | **PASS** | `wmx7.pcap`: the original fetched the list from 198.18.77.2:7950, closed the connection itself (FIN from the client, no RST), and opened a TCP connection to 198.18.77.12:6699 at 1797188656.566 and logged in there (login frame `0x03e9`, user `bed7101`), i.e. to the node mx served and not to the other primary |
| 4b link to a quiet original primary (198.18.77.11) stays up | **PASS** | `mx-mxp.log`: `link up` at 19:02:54, no `link down` until the end of the run at about 19:18:42 (948 s, 15.8 min, quiet except the originals' own traffic); before the fix: 116 flaps, one per 61 s |
| 6 chat text, `mx chat host` | **PASS** | `c3.png`: the original typed `hello mx host` (shown as `<bed7101> hello mx host`), `/me waves at mx` (shown as an action line) and `/bogus arg` (shown as `> /bogus arg` plus `Unknown /command (v3.31 host).`); epoch 1797188953 |
| 6 chat text, `mx primary --host-room` | **PASS** | `c4.png`: same three lines, same results, epoch 1797189014 |
| 2 PM regression, mx secondary to original secondary on another primary, via `mx primary` and the mesh | **PASS** | `mx pm bed7101_12167@198.18.77.12 ...` printed `delivered` at 1797189043 |
| 2 PM regression, original to mx (single `J D` from the mx responder) | **NOT RE-TESTED** | the GUI PM needs a user found through search; the original's search did not reach the mx primary in this run (`searches 0 received`), so no PM could be addressed to an mx user. The single-`J D` change itself is covered by Main's unit tests only |

Note on the unknown-command reply: the clean-room host answers with the text `Unknown /command (v3.31 host).` after echoing the command; the original client displays both lines without complaint.

**Resolved by the UDP-seed follow-up** (below). Original wording of the open item:

Open item from re-test 2: an original search (`wpnptest`) issued by a secondary of 198.18.77.12 returned nothing and the mx primary logged no received search while its single P-link to 198.18.77.11 was up. Whether the original primaries had formed a flood path to mx at that moment (UDP bootstrap was answered only by the mx cache, which does not serve the UDP seed ports) was not established; the earlier run (all searches PASS, matrix rows 2b/2c/4c) used the fake cache.

## Bug reports (clean-room implementers: no WinMX knowledge needed)

All three bugs below were **fixed** by Main after run 1 and re-tested as shown above.

### Bug 1: chat hosts (`mx chat host`, `mx primary --host-room`) ignore everything an original client types

- Spec: `06-chat.md` §6 (now rewritten, see `CHANGES.md` 2026-12-13 WineHarness).
- The original client sends each line as message id `0x1450` whose payload is the raw text, no NUL.
  Frames seen (id, payload hex): `0x1450` `68656c6c6f206d7820686f7374` ("hello mx host") and `0x1450`
  `2f6d65207761766573206174206d787072696d` ("/me waves at mxprim", also `/users`). Evidence: `mxh.pcap`
  around 1797185522, `o-mxprimroom-wmx6.pcap` at 1797187757 and later; vectors `c2h-0x1450-text`, `-me`.
- What mx did: nothing, no log line, no `0xC9` back; the user sees nothing happen. Join, topic, MOTD and the user list worked.
- Correct behaviour (observed from the original host): a plain line is broadcast as `0x00C9 [sender display name NUL][text NUL]`
  to all users including the sender; `/me x` becomes `0x00CB [name NUL][text NUL]`; an unknown `/cmd` gives `0x00D3` echo and
  `0x00D2 "Unknown command."`. Handle `0x1450` the same as `0xC8` (with the `/` command parsing of `06-chat.md` §9.2).
- Minor: `mx chat host` does not take host-user chat lines from stdin (nothing is sent to users).
- Not a bug: `mx chat host` rooms are not in the original channel list because that list is built from
  primary-class nodes only (`06-chat.md` §11).

### Bug 2: mx primary closes a healthy P-link as "idle" about every 61 s when the original is quiet

- Spec: `04-primary.md` §5.2 (idle rule) and `CHANGES.md` (keepalive requirement).
- Observed in `mx-mxp.log`: `link down peer=198.18.77.12 why="idle"` then `link up ... outgoing=true` 0.2 s later, repeating at
  intervals of 61 s (18:52:22, 18:53:23, ...); 116 flaps in the run. Same for 198.18.77.11. The original sends nothing on an
  idle link (only `N` when one of its secondaries asks for channels, and `Z` every 300 s); mx's own keepalive writes (`Z`,
  payload `5a`, hop 8) are accepted by the original but are evidently not counted as activity on the mx side.
  An original link was seen up for ~5 min once (traffic present), so the handshake itself is fine.
- Correct behaviour: the original's idle tick counts any received bytes or any completed send. mx must count its own
  successful keepalive writes as activity and must not drop a link only because the peer is silent while writes succeed.
- Search flood both ways, results and every transaction worked during the flaps, so the effect is churn and lost state, not failure.

### Bug 3: `mx cache-serve` closes the connection without reading the client's key block; the original discards the reply

- Spec: `02-peer-cache.md` §6.2 (already says: read the client's 16-byte block before closing; also in `CHANGES.md`).
- mx sends digit `38`(`8`) + 16-byte block (valid, id `0x54`) + IV + one record (198.18.77.12, udp 6257, tcp 6699): 41 bytes, then
  FIN at once. The original answers with its own 16 bytes, mx replies RST (data on a closed socket). The original then ignored the
  node: no connection attempt to 198.18.77.12 (`wmx7-mxcache.pcap`, 1797187815, three tries on 7950, then 7951/7952 refused).
- Control (same node list, same original): an identical reply that first drains the client's block and then closes (`wmx7-fakecache.pcap`)
  produced a TCP connection to 198.18.77.12:6699 within seconds; the variant without draining (`wmx7-fakecache_nodrain.pcap`) did not.
- Correct behaviour: after sending the reply, shut down only the write side, read and discard until the client closes (or ~3 s), then close.
- Also note: mx serves only TCP 7950; the original also tries 7951, 7952 and the community block-list port 7930 (refused, harmless),
  and UDP 7940/7941 (not answered by mx).

## Observations (no action required)

- J: the original sends one `J D` with the status string; mx sends two (a bare 14-byte one, then the status one). The original accepts both. Spec §11.3 updated.
- M subtype 3 from mx (`Busy (0 in queue)`, then subtype 5 position 1, 136 ms later, 1797187619) was accepted; the original showed "Remotely Queued 1".
- M1 option byte: the original sends 0 when its search result showed a free slot and 1 when the user chose to wait in the queue.
- `mx get` waits indefinitely in a remote queue; `--timeout` does not bound the wait (by design).
- Search matching follows the spec's word rule: `s3` finds `s3b` but not `s3huge`; `mp3` is a stop word and returns nothing.

## Not testable here

- `D` replies when full: the only original setting found that limits a primary is bandwidth; no way found to make it refuse.
- H (rename): the original GUI offers no way to rename a user during a session.
- M subtype 3 sent by an original: needs a request with option 0 arriving at a busy original uploader; the race could not be produced (both attempts gave the original a free slot or option 1).
- Originals' 1-slot queue towards `mx get` was verified (position messages, serve order); no resume test across a queue.

## Spec changes made

`docs/spec/CHANGES.md` (2026-12-13 WineHarness block); `06-chat.md` §6; `04-primary.md` §11.3, §11.4, §11.5.
New vectors: chat `c2h-0x1450-text`, `c2h-0x1450-me`; primary `udp-orig-k-a/b`, `udp-orig-j-c/d/d-privacy`, `udp-orig-l-a..d`, `udp-orig-plain-m-2`, `udp-orig-plain-m-5`.

## UDP-seed follow-up: why the original's search did not reach the mx primary (hypothesis confirmed)

A/B on the bed (`captures/interop2/ezoff`, `ezon`, script `tools/winebed/udpseed_exp.sh`): the same three primaries
(two original, one `mx primary`) and the same node list, cache A = `mx cache-serve` (TCP 7950 only), cache B = the
bed cache that also answers UDP 7940/7941.

| | cache A (TCP only) | cache B (TCP + UDP seed) |
|---|---|---|
| original primary to cache hosts | `'5'` every ~10 s, 10 sent, **0 answered** | `'5'`/`'3'` answered by `'2'`/`'4'`, every 2-4 s at first |
| original to original links | none (0 SYN, 0 UDP) | formed (6 SYN, 244 UDP datagrams) |
| `mx primary` links | 2 (it dialled both originals) | 3 |
| `mx search wpnptest` via an original primary | **0 results**; mx primary: searches received 0 | **1 result**; searches received 1 to 2 |

So the missing UDP answers were the cause (the re-test-2 bed had `mx cache-serve` in place of the UDP-capable cache).
This is a gap of `mx cache-serve`, not of the primary. What a cache must implement: `02-peer-cache.md` §7.1.

# OpenNap interop (`mx nap`, `mx nap-server` against WinMX 3.54 and opennap-ng 0.50-beta2)

Date: 2026-12-14. Isolated internal network (198.18.78.0/24); one WinMX 3.54 beta 4 instance (wine bed, instance `nwmx`);
opennap-ng servers `s1`, `s3`; `mx` build `4c2b18a0` as servers `m1`, `m2` and as clients/sharers. Captures:
the analysis room (not published), named below; epochs are Unix seconds (bed clock).
Vectors: `docs/spec/vectors/opennap.json` (`interop_*`). Spec: `docs/spec/07-opennap.md`.

## Results matrix

| # | Scenario | Result |
|---|---|---|
| O1a | WinMX 3.54 logs in to `mx nap-server` (`2 … 6699 "WinMX v3.54 beta 4" 8`, auto-register, reconnect) | PASS |
| O1b | WinMX shares 2 files (`100`); `mx` client finds them (search, browse 211, whois) | PASS |
| O1c | `mx` client downloads from WinMX, `mx` direct and `mx` firewalled | PASS (files identical) |
| O1d | WinMX searches (`200`) an `mx` sharer and downloads it directly (`203`→`204`) | PASS (identical) |
| O1e | WinMX downloads from a firewalled `mx` sharer (`204 … 0`, mx pushes `SEND`) | PASS (identical) |
| O1f | WinMX shows the server's `214` totals | ~~FAIL (bug 1)~~ **PASS on re-test** |
| O1g | `mx` PM to WinMX | PASS (delivered, `205` reached WinMX; display not inspected) |
| O1h | `mx browse --direct` of a WinMX user (`640`) | **FAIL (WinMX never answers; see Observation 1, not an mx bug)** |
| O1i | WinMX channels, hotlist, WinMX-initiated PM/whois, resume, queue limits, "random version"/"obsolete 100" options | **not tested** (WinMX OpenNap channel UI not located; not driven) |
| O2 | `mx nap` client against opennap-ng: login, share, search (plain/exclude/size/bitrate/type), browse, whois, motd, stats, get direct and firewalled, `--from-search`, PM both ways, chat join/text/emote/topic/users | PASS (notes A-C) |
| O3a | `mx nap-server` linked to opennap-ng, initiated by mx; and by ng (ng-init needs a matching `--link` on mx) | PASS |
| O3b | cross-server matrix both ways: search (all filters), browse 211, direct browse, whois, get direct and push, PM, channel traffic, hotlist, stats | PASS (bug 2 for one case) |
| O3c | nick collision (older wins both ways), ban sync both ways (burst, live, unban), compression 0/1/9 on the ng side | PASS (mx level fixed at 1) |
| O3d | link drop and relink | PASS (mx re-dials with `--link-retry`; ~62 s after the drop, ~15 s after a fresh start) |
| O3e | both-firewalled `get` across the link | ~~FAIL (bug 2)~~ notice now delivered; **new residual R-4** (client still waits ~60 s) |
| O4 | chain `ng s1 — mx m1 — ng s3 — mx m2`: sharers on m2, tester on s1: search, browse, direct browse, whois, get direct and push, PM, chat | PASS (same bug 2) |
| O5 | public servers, read-only: `napster.sat.do:8888` from the host with `mx nap` (new throw-away account, no shares) | PASS: login, `search chiptune` (4 results, 2 users), `chat list` (6 channels), one whois; no transfer, no chat post |

## Bug reports (clean-room implementers: no WinMX knowledge needed)

### Bug 1: `214` payload is quoted (visible in WinMX): ~~open~~ **FIXED, PASS on re-test**

What `mx nap-server` sends after login: `07 00 d6 00` then the 7 bytes `"1 2 0"` (including the double quotes) for one
user and two files. What opennap-ng sends: `05 00 d6 00` then `2 5 0` (no quotes). With the quoted form the original
WinMX 3.54 showed "Ready (0 users, 0 files, 0 gigs)" for `mx` while the server held 1 user and 2 files; the same
instance on opennap-ng showed "2 users, 5 files, 0 gigs". Evidence: `caps/nwmx.pcap`, epochs about 1797197216–1797197398
(mx) and 1797197365 (ng); vectors `interop_mx_214_quoted_wrong`, `interop_ng_214_unquoted`. Fix: send unquoted
(spec §2.6; the clients we know that tolerate both lose nothing).

### Bug 2: `404` relayed over a server link is not delivered; the user's request hangs: **server side FIXED on re-test; see R-4 for what still hangs**

Scenario: tester `t` on opennap-ng asks for a file of `f` on `mx`; both are firewalled. mx answers on the link with the
frame `404 :nap-m2 ch1t Both you and ch1f are firewalled; you cannot browse or download from them.` (payload starts
`3a6e61702d6d32…`). The reference does not deliver a bare `404` from a peer to a user, so `t` waits for its own
download timeout (about 60 s, "the uploader did not answer"). The reference itself wraps such notices as `10018
:<server> <nick> <complete client frame>` (spec §12.5; `link_encapsulated_204_10018`). Fix: send the refusal
encapsulated in `10018` when the target user is on another server. Evidence: `caps/m2.pcap`, `caps/s1.pcap`/`caps/xt.pcap`
around epoch 1797195407; vector `interop_mx_link_404_relayed_dropped`. When the tester is on mx the refusal is local and
immediate.

### Bug 3 (cosmetic): `823` in the channel burst for the default level: **FIXED on re-test; but see R-5 (loop)**

`mx` bursts `823 :nap-m1 #lobby User` (no trailing unix time, and for a default level). The reference sends `823` only
for non-default levels and with a unix time. The reference accepts it, so no failure was seen; for the closest
behaviour skip default levels and append the time. Evidence: `caps/s1.pcap`; vector `interop_mx_link_823_default_level`.

### Minor deviations (not failures)

- mx lists nick bans as `629 <nick>` without the `!*` suffix the stored mask has; the reference stores `nick!*`.
- A topic set by a non-operator on a predefined channel is accepted by `mx` but a relayed `410` from such a member is
  dropped by the reference (its topic flag is off): the two sides disagree on the topic (which is right: UNVERIFIED).
- mx sends `BITRATE "AT LEAST" "128"` (number quoted, `SIZE` not quoted) in relayed searches, and decimal 8-digit search
  ids; the reference accepts both and relays its own form (`caps/s3.pcap`; `interop_mx_link_10015_quoted_bitrate`).
- A `get` of a path the sharer's index knows but whose uploader never answers fails after about 60 s; a path unknown to
  the server fails at once (`refused by server: the file is not available`). The slow case came from the bug 2 path
  and one earlier run whose capture was overwritten: UNVERIFIED as a separate bug.

## Observations (not mx faults)

1. WinMX 3.54 does not answer the server's `640 <browser>`: `mx` forwarded it twice (`caps/nwmx.pcap`, epochs 1797197416
   and 1797197435), no `641` followed within 20 s. The server browse `211` works. A client wanting to browse WinMX users
   must use `211`.
2. opennap-ng defers `10012 <nick> <files> <kb>` until the sharer sends its next non-share command; right after a login
   a remote sharer shows 0 files and `browse --direct` is refused "not sharing any files". Not an mx fault.
3. Same-IP search results are suppressed on both servers; `mp3` as a word is not indexed on either; `--type audio` finds
   nothing for `100`-shared files on opennap-ng (it types them `mp3`). The mx server and the reference behave alike.
4. Nick collision keeps the older session on both servers; ng sends `610 :nap-s1 dup "nick collision (…)(connected>)"`
   and re-announces the winner; mx answers the loser `404 …connected earlier` + `316 0`.
5. An inbound opennap-ng link from a server that mx has no `--link` entry for is refused with
   `0 "link failed: unknown server"`: this is mx working as designed (a link needs the shared password).
6. ng's `10019` uses the connecting peer's source port for inbound links (`nap-s3 8888 nap-m2 40320 2`).
7. `mx nap` has no hotlist/ignore commands (feature gap, not a protocol bug); `mx whois` reports the client string
   `WinMX v3.54 beta 4` because mx announces it, so ng's nag private messages mention WinMX.

## Not testable here

- Both WinMX firewalled variants (WinMX data port 0), `//WantQueue`/queue limits, WinMX resume, WinMX's channel,
  hotlist and ignore UI for OpenNap, the "random client version" and "obsolete `100`" server options.
- `mx` at compression level 0 (no flag; fixed at 1) ~~not testable~~: tested on re-test (flag `--link-compression`). Linked rings (loops).
- Public servers beyond the single read-only probe of `napster.sat.do:8888` (no other live server was found; the
  server runs another implementation and was not exercised with links or transfers).

## Spec changes made

`07-opennap.md` §2.6 (214 unquoted), §5.2 (WinMX ignores 640), §12 (level-0 link, deferred 10012, same-IP and word
notes, 10019 forwarding/inbound port, 404 encapsulation, 823 tolerance), §14.3 (verified WinMX flows); 16 vectors
`interop_*`. Logged in `spec/CHANGES.md` (2026-12-14, "interop run").

## OpenNap re-test (2026-12-14, `mx` build sha256 prefix ad6b0c85; same bed, fresh containers)

Captures in the analysis room (not published; names below); epochs are Unix seconds. Vectors: `interop2_*` in
`docs/spec/vectors/opennap.json`. The first-round text above is kept as history.

### Updated results

| # | Scenario | Result |
|---|---|---|
| R-1 | WinMX 3.54 on `mx nap-server`: `214` totals (**bug 1**) | **FIXED**. `caps/nwmx.pcap`: `214` is `1 0 0` (epoch 1797199144.565), `1 2 0` (…169.444), `2 5 0` (…230.444), all unquoted. WinMX's server row reads "Ready (1 users, 0 files, 0 gigs)", then "(1 users, 2 files, 0 gigs)" |
| R-2 | relayed both-firewalled refusal (**bug 2**), direct link ng s1 ↔ mx m1, tester on ng | **FIXED (server side)**. mx sends `10018 :nap-m1 r1t <404 frame>` (`caps/s1.pcap`, vector `interop2_mx_link_404_wrapped`); the ng tester prints the text less than 0.4 s after its `203` (epoch 1797198345.409) |
| R-2b | same on the chain ng s1 – mx m1 – ng s3 – mx m2, sharer on m2 | **FIXED (server side)**: `10018 :nap-m2 r2t <404 …>` reaches the tester at once |
| R-3 | `823` channel burst (**bug 3**) | **FIXED** for the default level: after a relink only `:nap-m1 #lv Moderator 1797198875` (non-default, with time) is announced, `#lobby` is not (`caps/s1.pcap`; vector `interop2_mx_link_823_nondefault`). New loop: R-5 |
| R-3b | `629 <nick>!*` | **FIXED**: the `615` list shows `629 banned1!*` and `616 1.2.3.4 mroot "ipban" <set> 600` (`caps/lk.pcap`) |
| R-3c | relayed search numbers unquoted | **FIXED**: `10015 r1t 00000002 FILENAME CONTAINS "alpha " MAX_RESULTS 3 BITRATE "AT LEAST" 128 SIZE "AT LEAST" 102400` (`caps/s3_chain.pcap`, vector `interop2_mx_link_10015_unquoted`); search ids are now 8 hex digits |
| R-4 | both-firewalled `get`, **any** server pairing with an `mx` server | **STILL FAILS SLOWLY (new, minor)**. `mx nap get` prints `server: Both you and … are firewalled …` and then waits about 60 s before `download failed: transfer failed: the uploader did not answer` (direct link r1, chain r2, and tester + sharer both on m1 r3: `elapsed=60.5`). Against opennap-ng the same client fails in 0.3 s: ng answers the `203` with `204 n1f 558764742 0 "<path>" 000…0 8` (port 0, `caps/xt.pcap`, vector `interop2_ng_204_both_firewalled`), the client notices both ends are firewalled and never sends `500`. mx answers the `203` with a `404` text instead, which the client does not treat as final. Fix on either side: preferably have the mx server answer as ng does (`204` with port 0, let the downloader decide), and/or make `mx nap get` abort when it receives that `404` text while a get is pending. Round 1's "fast when the tester is on mx" referred to `browse --direct` (0.4 s), not `get` |
| R-5 | `823` between two ng servers through an mx hub (m1 linked to s1 and s3, `#lv` set to Moderator on m1, then s1 relinked) | **NEW BUG**: loop of 36 round trips, then it stops. See bug R-5 below |
| R-6 | `--link-compression 0` against ng | **PASS**. mx offers `10010 nap-m2 811E980E369D6E5E 0`, ng answers `10010 nap-s3 779E9E452950E30C 0` (`caps/m2.pcap`, vector `interop2_mx_link_10010_level0`); both directions stayed zlib streams (stored blocks); search (2 results), direct `get` (identical by cmp), PM and whois across the link worked |
| R-7 | `mx nap` against ng, full matrix (search plain/exclude/type/size/bitrate, browse, `browse --direct`, whois, get direct, push and both-firewalled, PM, chat list, stats) | **PASS** (`caps/xt.pcap`, `it/logs/xt.log`; all 0.3–1.1 s). Both-firewalled `get` fails at once with `both you and the uploader are firewalled` |
| R-8 | cross-server matrix through mx (prefixes r1, r2, r3: ng tester ↔ mx sharer, chain, both on mx) | **PASS** except R-4: search with filters, browse, `browse --direct` of a direct sharer, whois, get direct and push (byte-identical), PM, chat list, stats. `browse --direct` of a firewalled sharer is refused at once |
| R-9 | WinMX 3.54 on `mx nap-server`: search (`200`) and direct download from an mx sharer; WinMX download from a firewalled mx sharer (push) | **PASS** for search and the direct download (WinMX at port 6699, and at port 0 in R-13b; `alpha song one.mp3` 300,000 bytes). The firewalled-mx-sharer push (round 1 O1e) was not repeated in this round |
| R-10 | WinMX whois (GUI) | **PASS**: server `604 wsa "User" 25 " " "Active" 3 0 0 8 "WinMX v3.54 beta 4"` (vector `interop2_mx_604_to_wmx`); every field shown by WinMX |
| R-11 | WinMX-initiated private message (Send Message, and the chat window opened from the result menu) | **PASS**: WinMX sends `205 wsa hello from winmx`; the mx client received `205 wmxu hello from winmx` (`caps/xa.pcap`, vector `interop2_wmx_pm_205`). The window variant sent `205 wfa chat window msg` |
| R-12 | WinMX **resume** of a partial download (500,000 of 3,000,000 bytes) | **PASS** against a scripted sharer and against `mx nap` as sharer. WinMX asks its user "Resume from the partially downloaded file", then sends `GET<nick> "<path>" 495904`: the offset is the file size minus 4096 (it re-reads 4096 bytes to compare). The uploader answers with the **total** size and bytes from the offset on; the file ended at 3,000,000 bytes, byte-identical (cmp) against the mx upload (`mx` log: `started at 484.3 KiB of 2.9 MiB`). If the data after the offset differs from the partial file, WinMX resets the connection after about 96 KiB and cuts its partial file back (to 480,000 bytes) (seen once on purpose with a different source: not an mx fault). Vector `interop2_wmx_get_resume_request` |
| R-13 | WinMX **firewalled** (setting "Unable to accept incoming TCP connections"; login `2 wmxu wmxpw 0 "WinMX v3.54 beta 4" 8`, `caps/nwmx.pcap` epoch 1797200016.738) | **PASS** for both modes: (a) WinMX as uploader to a direct `mx nap` client: `203` → `204 wmxu 1011749574 0 "<path>" <md5>-200000 8` → client `500` → `607` to WinMX → WinMX `608` → server `501 mxd 1045304006 6699 "<path>" <md5>-200000 8` → WinMX connects to the client's data port and sends `SENDwmxu "<path>" 200000` followed by the bytes; file identical (`caps/g.pcap`, vectors `interop2_mx_204_push_wmx_uploader`, `interop2_mx_501_to_wmx`, `interop2_wmx_push_to_mx_send`). (b) WinMX as downloader from a direct mx sharer: `204 wfa <ip> 6699 …` → WinMX connected and pulled 300,000 bytes. (c) both firewalled (firewalled `mx nap` ↔ firewalled WinMX): the mx server answered `404 Both you and wmxu are firewalled; …` (R-4 wait follows) |
| R-14 | whois of WinMX by an mx client; PM both ways | **PASS** (`client: WinMX v3.54 beta 4`, `shares: 2 file(s)`) |

### New and remaining findings

**R-4 (client waits, minor).** See the matrix row. Evidence for the 60 s: logs `it/logs/xt.log` (`elapsed=60.5`).
**Status: fixed in the implementation, not re-tested against ng.** The mx server now answers a `203` for a
firewalled uploader with `204 … 0 …` (port 0), as ng does, also across a link (`10018`-wrapped), so the client sees
both ends are firewalled and fails at once (`crates/opennap/tests/link.rs`,
`a_download_between_two_firewalled_users_is_answered_with_port_zero`; `tests/server.rs`,
`firewalled_uploader_gets_a_push`).

**R-5 (`823` loop through an mx hub; fix recommended).** **Status: fixed in the implementation, not re-tested
against ng.** mx forwards `823`/`826` from a link verbatim (origin name and stamp) and never back to the link it came
from; it keeps the stamp each setting was made with, applies the older-stamp-wins rule to link updates (a newer or
repeated one is dropped without an answer), and its channel burst carries the stored stamp instead of the time of the
burst (`crates/opennap/tests/link.rs`, `a_level_update_is_forwarded_verbatim_and_never_echoed`,
`the_older_level_stamp_wins_and_the_burst_keeps_it`). Setup of the original finding: ng `s1` and ng `s3` both linked to mx `m1`; an admin set
channel `#lv` to Moderator on m1 (`823 #lv Moderator`, `#lobby User`); `s1` was unlinked and relinked. Result in
`caps/s1.pcap` (m1 ↔ s1) and `caps/s3_chain.pcap` (m1 ↔ s3): 36 frames `:nap-s1 #lv User 1797198867` from s1 to m1 and 37
frames from m1 to s1 (36 × `:nap-s3 #lv Moderator 1797198875` and the first `:nap-m1 #lv Moderator 1797198875`); the
s3 side is symmetric (`:nap-s3 #lv Moderator 1797198868` from s3, `:nap-s1 #lv User 1797198875` returned by m1). Then it
stopped. Reading: ng keeps its own level if its stamp is **older** than the one received and answers with its own
level; mx forwards every `823` to the other servers with **its own newer time** (875) instead of the original
stamp (868 and 867), so each ng sees a newer stamp, rejects, answers, and the answer is re-stamped again. Fix: forward
`823` verbatim (name and stamp of the origin) and do not re-announce an update that came from a link. Which of the two
(re-stamp, answering back) is decisive is **UNVERIFIED**; vectors `interop2_ng_823_older_wins_reply`,
`interop2_mx_823_forward_restamped`.

**R-15 (ban re-sync, minor).** After unlink/relink of s1 the mx ban list shows duplicates: `629 banned1!*` twice, and
`616 *!1.2.3.4 nap-s1 "ipban" …` next to mx's own `1.2.3.4`. ng writes IP bans as `*!<ip>` and echoes bans back in its
burst; mx does not de-duplicate (compare as normalised masks). Harmless otherwise (`caps/lk.pcap`).

**Data-connection framing (WinMX).** WinMX sends the `GET<nick> "<path>" <offset>` line and, in some cases, further bytes in separate TCP segments; the
request has no terminator, so a data-connection reader must accumulate until the final offset field is complete
(the mx upload worked in every run here).

### Not tested (reasons)

- `//WantQueue` and queue limits: WinMX never sent a `//WantQueue` private message in any captured download (default
  settings, free slots); the queue-limit settings were not driven. WinMX does send `218`/`219` counters (mx handles them).
- WinMX channels: no OpenNap channel UI was found (the Chat tab and the Networks row only show the WinMX peer-network
  list); the chat window reached from a result is a private-message window (`205`). Channel join/text from WinMX: not tested.
- "Random client version" and "obsolete `100`" options: not driven (the OpenNap settings page only offers default login,
  password, attempt timeout and connection limit; the options were not located).
- Linked rings; public servers beyond the round-1 read-only probe (O5, not repeated).
- Whether mx's topic handling on predefined channels (round 1 minor) changed: not retested.
