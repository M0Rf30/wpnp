# Changelog

Each crate is versioned on its own; a release lists the crates it covers. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.2] - 2026-12-15

`wpnp-proto`, `wpnp-share`, `wpnp-chat`, `wpnp-primary`, `wpnp-transfer` and `wpnp-net` 0.2.1,
`opennap` 0.2.2; the other crates stay where they are. Hardening from a review, and APIs the
remx client needed. Every change is compatible with 0.2.0.

### Added

- `wpnp-proto`: `RawString::from_text` and `types::encode_cp1252_lossy` encode text as Windows-1252
  with `?` for characters the code page lacks; `types::encode_cp1252` and `types::decode_cp1252`
  are public. `wpnp_share::names` uses the same table (its functions are unchanged).
- `wpnp-chat`: `PasswordCheck::with_hash`, `hash` and `hashes`: with a hash hook `/mklogin` stores
  the digest of the typed password instead of the clear text.
- `wpnp-share`: `ShareFile::try_new` refuses a size of 2 GiB or more (`SkipReason::TooLarge`).
- `wpnp-primary`: `NodeConfig::flood_records` and `flood_window` (defaults 5 and 10 s, as before).
- `wpnp-transfer`: `DownloadConfig::check_origin` (signals, default on),
  `DownloadConfig::check_push_origin` (pushed `SEND`, default on) and
  `TransferManager::handle_incoming_from`. A primary that answers from an address other than
  the one asked needs `check_origin = false`; an uploader that pushes from an address that is
  neither the one the primary named nor the primary's own needs `check_push_origin = false`.
- `wpnp-transfer`: `TransferManager::set_upload_slots`, `set_upload_per_user_max`,
  `set_upload_queue_max` and `upload_limits` (`UploadLimits`) change the upload limits at run
  time; running and reserved uploads and queued requests are never cut, only new admissions
  change. `TransferManager::downloads` lists the running downloads (`DownloadInfo`,
  `DownloadState`) with their received and total bytes.
- `opennap`: `DataServer::set_max_uploads` and `set_max_uploads_per_user` (with getters) change
  the upload limits of a running client for later requests.

### Fixed

- `wpnp-chat`: `/login` runs the (slow) password check outside the channel's lock, once per
  attempt instead of once per account; attempts are counted before the check, so parallel
  attempts cannot exceed `login_attempts`. A doc comment named a type that does not exist.
- `wpnp-share`: `Snapshot::from_files` leaves out files of 2 GiB or more, and `ShareFile`'s wire
  size saturates instead of wrapping modulo 2^32.
- Docs: how `SecondaryConfig::name` is shaped at login; duplicated doc lines on the rate limiter.
- `wpnp-primary`: the flood guard no longer limits the node's own local user and no longer counts
  the answers to a request (`UploadRefused`, `UploadQueued`, `UploadReady`); those answers are
  relayed only for a file request that was delivered to that secondary and only to the node that
  asked, so a secondary cannot use them to make the node send datagrams to arbitrary hosts. A
  dropped file or push request is answered with a "server is busy" failure instead of silence.
  One source address can hold only 32 unfinished `M` challenges of the 512, so it cannot starve
  the transfer notices of every other node. A search term longer than 64 bytes counts once per
  64 bytes in the scan budget.
- `wpnp-transfer`: a download takes a failure, queue position or start notice only from the
  primary its request went to (compared by IP address), and a pushed `SEND` only from the
  address the primary named for the uploader or from the primary's own, so another node can no
  longer abort a download or point it at an address of its choosing. `Interrupted` after a
  timeout or a failed write carries the real `received` and `total`. The event pump no longer
  drops the final `Disconnected` and reports dropped events as `Lagged`, also just before the
  disconnect and at the end of the stream. The uploader reads a push reply (the offset in
  decimal) that arrives in several segments.

## [0.2.1] - 2026-12-15

`opennap` and `wpnp-cli` only; the other crates stay at 0.2.0.

### Fixed

- `opennap` server: channel level and limit (`823`/`826`) from a link follow the older-stamp-wins
  rule, and the channel burst carries the stamp a setting was made with, so a hub between two
  servers can no longer start an update loop (INTEROP R-5).

## [0.2.0] - 2026-12-14

Every crate moves to 0.2.0. Hardening after a full code review: limits on work and memory that
remote peers can cause, several protocol and lifecycle fixes, and a few breaking API changes.

### Breaking

- `wpnp-net`: `connect`, `connect_tcp`, `accept`, `accept_block` and `classify` take their options
  by value; `ConnectOutcome` is `#[non_exhaustive]`; `HandshakeOptions::local_block` needs the
  `test-vectors` feature.
- `wpnp-share`: `connect_and_greet` and `connect_greeted` take a `SocketAddrV4`; `ShareFile` and
  `mp3::Analysis` are `#[non_exhaustive]` (build them with `new`); `LineError` is
  `#[non_exhaustive]`; `send_from_offset` returns `InvalidInput` for an offset past the end; in
  range mode a range starting at or past the end ends the transfer (05-transfer §5.3).
- `opennap`: `ServerMetrics` and `ServerMetricsSnapshot` are `#[non_exhaustive]`;
  `FileStore::open` fails on an unreadable, duplicate or over-capacity `users.db` instead of
  dropping records; nick and channel arguments of the client are validated.
- `wpnp-primary`: `search_scan_budget_per_second` counts entries × search terms.
- `wpnp-proto`: more decoders enforce the spec's length limits and reject impossible counts;
  `encode` writes nothing when it fails.

### Added

- `wpnp-primary`: limits on search terms, results per search, browse snapshots, index updates,
  link frames and UDP datagrams per address (`NodeConfig`), and a search time-to-live (`Timers`).
- `wpnp-chat`: `HostConfig::max_pending` and `max_pending_per_ip`, `ChatClientConfig::max_motd_lines`,
  `RejectReason::TooManyPending`.
- `wpnp-net`: `CacheServer::max_per_ip`, `SecondaryConfig::max_browse_bytes`.
- `opennap`: `NapClientConfig::max_browse_bytes`, `ServerConfig::link_adopt_staff`,
  `ServerEvent::StoreFailed`, `UserStore::persist_failed`.
- `wpnp-transfer`: `Error::DestinationInUse`.
- `wpnp-proto`: `Error::is_limit_violation`, `secondary::limits::{PEER_ID, USER_NAME}`.

### Fixed

- `wpnp-chat`: dropping the last `ChatClient` ends the session; info updates count as flooding;
  the client's user list and MOTD are bounded; `Accepted` comes before `Joined`.
- `wpnp-transfer`: a request the upload policy queued starts once a slot is free; two downloads
  can no longer share a part file; rescan changes that failed to reach the primary are resent.
- `wpnp-net`: dropping a refused browse stream no longer cancels the running browse; a cache
  that stalls after the IV times out.
- `opennap` server: `users.db` is written with mode 0600 and retried on failure; link logins and
  new accounts no longer starve password checks; channel operators cannot muzzle staff.
- `opennap` client: data-port request lines have a deadline; a cancelled download tells the
  server; share-list pushes are bounded; a mismatching part file is kept as `.wpnp-part.bad`.
- `wpnp-primary`: a full result queue drops results instead of disconnecting the secondary; a
  limit violation after login closes the session.

### Changed

- `wpnp-cli`: `nap-server` flags that were not given no longer override the config file's
  `[nap_server.variables]` (`registered_only`, `auto_register`, `login_interval`,
  `max_accounts_per_ip`); relative `motd` and `users` paths of the config file are taken from the
  file's folder; `get --size` without `--hash` warns that the file is not verified.
- `wpnp-cli`: `chat host` reads the `op` password from `--op-password-file` or
  `WPNP_CHAT_OP_PASSWORD`; the config file and `--admin-file` are checked for permissive file
  modes like the other secret files; the warning no longer depends on the log level.
- `wpnp-cli`: the config file and hash cache are found on Windows; out-of-range durations are
  errors instead of panics, and `--retry-min` has a floor of 250 ms; a second Ctrl-C ends a stuck
  `get`; `share` limits concurrent incoming connections and keeps serving while a `get` browses.

## [0.1.1] - 2026-12-14

`wpnp-share` and `wpnp-cli` only; the other crates stay at 0.1.0.

### Fixed

- `wpnp-cli` builds on Windows (it waited for SIGTERM, which exists only on Unix).
- `wpnp-share`: on Windows, files in a shared folder that is temporarily unreadable keep their
  cached hashes instead of being hashed again when the folder returns.

## [0.1.0] - 2026-12-14

### Added

- First release of the WinMX Peer Network crates: `wpnp-cipher`, `wpnp-proto`, `wpnp-share`,
  `wpnp-net`, `wpnp-transfer`, `wpnp-chat` and `wpnp-primary`.
- `opennap`: OpenNap client, server and server-to-server linking, behind the `client` and
  `server` features.
- `wpnp`: a facade crate that re-exports the others behind features.
- `wpnp-cli`: the `wpnp` command-line client, peer cache, primary node and OpenNap server.
