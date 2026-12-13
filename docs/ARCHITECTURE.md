# Architecture

A Rust implementation of the two networks WinMX speaks, the WinMX Peer Network Protocol and
OpenNap, written from `docs/spec/` only (see `CLEANROOM.md`).

## Crates

| Crate | Kind | Owns | Depends on |
|---|---|---|---|
| `wpnp-crypto` | lib, no I/O | Key blocks, handshake key derivation, session stream cipher, cache chain cipher, UDP datagram cipher, UDP token (`01-crypto.md`) | — |
| `wpnp-proto` | lib, no I/O | Packet framing and every message type as Rust types with `decode`/`encode` (S↔P, P↔P TCP, UDP, transfer-related IDs, chat), peer-cache node records, search query/result model, shared-file metadata model | `wpnp-crypto` |
| `wpnp-net` | lib, tokio | Encrypted framed connections (handshake + cipher + framing), port-sharing listener classifier, peer-cache client and server, secondary client | `wpnp-crypto`, `wpnp-proto` |
| `wpnp-node` | lib, tokio | Primary node: secondary acceptance, primary links (P-frames), UDP transactions, node table, search/result/whois/PM/browse/transfer-notice routing, channel-list relay | `wpnp-crypto`, `wpnp-proto`, `wpnp-net` |
| `wpnp-transfer` | lib, tokio | Share index (scan, hash, metadata), direct transfer server and client, firewalled (push) transfers, upload/download queues, resume | `wpnp-proto`, `wpnp-net` |
| `wpnp-chat` | lib, tokio | Chat channel client and channel host | `wpnp-proto`, `wpnp-net` |
| `opennap` | lib, tokio | OpenNap (`07-opennap.md`): `proto` (framing and every message, pure), `client` (session API shaped like `wpnp_net::secondary`; `DataServer` owns the data port and transfers so they outlive a session), `server` (users, levels, channels, share index and search, admin commands, flood limits) and `server::link` (server-to-server linking over zlib streams) | `wpnp-transfer` (hashing, shared GET/SEND connection) |
| `mx` | bin | Command-line front end over the libraries | all |

## Rules

- `wpnp-crypto` and `wpnp-proto` are pure: no sockets, no clock, no randomness source of their
  own. Functions that need random bytes take them as arguments (or take `&mut impl RngCore`), so
  test vectors reproduce exactly.
- Each spec algorithm and message has a test driven by the matching file in
  `docs/spec/vectors/`, loaded at test time with a path relative to `CARGO_MANIFEST_DIR`.
- Constant tables come from `docs/spec/data/*.hex`, embedded at compile time
  (`include_str!` + parsing in a `build.rs` or a `const fn`), never retyped by hand.
- Errors: one `thiserror` enum per crate. No `unwrap`/`expect` on data from the network.
- Async runtime: tokio. Logging: `tracing`.
- `unsafe` is forbidden workspace-wide.

## Build

The host has no C toolchain; build inside the `dev` distrobox:

    distrobox enter dev -- cargo test --workspace
