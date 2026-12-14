# Architecture

A Rust implementation of the two networks WinMX speaks, the WinMX Peer Network Protocol and
OpenNap, written from `docs/spec/` only (see `CLEANROOM.md`).

## Crates

| Crate | Kind | Owns | Depends on |
|---|---|---|---|
| `wpnp-cipher` | lib, no I/O | Key blocks, handshake key derivation, session stream cipher, cache chain cipher, UDP datagram cipher, UDP token (`01-crypto.md`). The tables of `docs/spec/data/` live in the crate as const data | — |
| `wpnp-proto` | lib, no I/O | Packet framing and every message type as Rust types with `decode`/`encode` (S↔P, P↔P TCP, UDP, transfer-related IDs, chat), peer-cache node records, search query/result model, shared-file metadata model, the `ChannelAnnouncer` trait. Feature `codec` (default) adds the tokio-util codecs | — |
| `wpnp-share` | lib, tokio | What file sharing needs without a network protocol: share index (scan, query, hash cache), file hash, MP3 analysis, file-name rules (CP-1252, safe names, part files), rate limits, the direct `GET`/`SEND` connection | `wpnp-proto` (no codec) |
| `wpnp-net` | lib, tokio | Encrypted framed connections (handshake + cipher + framing), port-sharing listener classifier, peer-cache client and server, secondary client | `wpnp-cipher`, `wpnp-proto` |
| `wpnp-transfer` | lib, tokio | WPN transfers: upload hub, slots and queues, download manager, resume, firewalled (push) transfers, transfer events | `wpnp-proto`, `wpnp-net`, `wpnp-share` |
| `wpnp-chat` | lib, tokio | Chat channel client and channel host (implements `ChannelAnnouncer`) | `wpnp-cipher`, `wpnp-proto`, `wpnp-net` |
| `wpnp-primary` | lib, tokio | Primary node: secondary acceptance, primary links (P-frames), UDP transactions, node table, search/result/whois/PM/browse/transfer-notice routing, channel-list relay | `wpnp-cipher`, `wpnp-proto`, `wpnp-net` |
| `opennap` | lib, tokio | OpenNap (`07-opennap.md`). Always `proto` (framing and every message, pure). Feature `client` (session API shaped like `wpnp_net::secondary`; `DataServer` owns the data port and transfers so they outlive a session) and feature `server` (users, levels, channels, share index and search, admin commands, flood limits, and `server::link` for server-to-server linking over zlib streams); both default | `wpnp-share` (feature `client` only) |
| `wpnp` | lib, facade | Re-exports each crate above as a module behind a feature of the same name; default `net`, `transfer`, `chat`; `full` is all | all, optional |
| `wpnp-cli` | bin `wpnp` | Command-line front end over the libraries | all |

### Dependency graph

```
wpnp-cipher ─┐
             ├─> wpnp-net ──┬─> wpnp-transfer ─┐
wpnp-proto ──┤              ├─> wpnp-chat      ├─> wpnp  (facade, optional)
             │              └─> wpnp-primary   │
             └─> wpnp-share ──> wpnp-transfer  ├─> wpnp-cli  (bin `wpnp`)
                    └────────> opennap ────────┘
```

Arrows point from a dependency to its dependent. `wpnp-share` and `opennap`'s `proto` layer need
only `wpnp-proto` (or nothing). `wpnp-primary` and `wpnp-chat` do not depend on each other (the `ChannelAnnouncer` trait is in `wpnp-proto`).
`opennap` does not depend on any WPN network crate.

### Publish order

1. `wpnp-cipher`, `wpnp-proto`
2. `wpnp-share`, `wpnp-net`
3. `wpnp-transfer`, `wpnp-chat`, `wpnp-primary`, `opennap`
4. `wpnp`
5. `wpnp-cli`

All crates share one version (`[workspace.package]`); the intra-workspace requirements are in
`[workspace.dependencies]` and are bumped together. `cargo publish --workspace` orders them by
dependency.

## Rules

- `wpnp-cipher` and `wpnp-proto` are pure: no sockets, no clock, no randomness source of their
  own. Functions that need random bytes take them as arguments, so test vectors reproduce
  exactly.
- Each spec algorithm and message has a test driven by the matching file of
  `docs/spec/vectors/`. A crate's tests read their own copy under `tests/data/` (a symlink to
  the spec file in the repository, a real file in the published package), loaded with a path
  relative to `CARGO_MANIFEST_DIR`.
- Constant tables come from `docs/spec/data/*.hex`, never retyped by hand. `wpnp-cipher` embeds
  its three hex files (`data/`, symlinks to the spec files) with `include_str!` and parses
  them in `const fn`s; a unit test compares them with `docs/spec/data` when it exists. The MPEG
  bitrate grid in `wpnp-share` is a typed constant with the same kind of test.
- There are no build scripts.
- Errors: one `thiserror` enum per crate. No `unwrap`/`expect` on data from the network.
- Async runtime: tokio. Logging: `tracing`.
- `unsafe` is forbidden workspace-wide. `missing_docs` is a warning.
- Public API conventions are in [`API-GUIDELINES.md`](API-GUIDELINES.md).

## Build

    cargo build --workspace
    cargo test --workspace --all-features

`opennap` also builds and tests with `--no-default-features`, `--features client` and
`--features server`. Rust 1.91 or newer.
