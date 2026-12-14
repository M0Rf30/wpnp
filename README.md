# wpnp

A clean-room Rust implementation of the WinMX Peer Network Protocol (WPNP) and of OpenNap:
peer caches, secondary clients, primary nodes, file transfers and chat rooms, plus `wpnp`, a
command-line client that puts them together. Unofficial; not affiliated with WinMX or its
authors.

## Clean-room note

Everything here was written from the specification in [`docs/spec/`](docs/spec/) only, by
implementers who never saw the original software, its binaries or any other implementation of the
protocol. The rules and the process are in [`docs/CLEANROOM.md`](docs/CLEANROOM.md); the crate
layout is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and the API conventions in
[`docs/API-GUIDELINES.md`](docs/API-GUIDELINES.md).

## Crates

| Crate | What it is |
|---|---|
| [`wpnp`](crates/wpnp) | Facade: every library crate as a module behind a feature (default `net`, `transfer`, `chat`; `full` for all) |
| [`wpnp-cipher`](crates/wpnp-cipher), [`wpnp-proto`](crates/wpnp-proto) | Ciphers, framing and every message type (no I/O) |
| [`wpnp-share`](crates/wpnp-share) | Share index, file hash, MP3 analysis, file names, rate limits, direct `GET`/`SEND` |
| [`wpnp-net`](crates/wpnp-net) | Encrypted connections, peer-cache client and server, secondary client, port-sharing listener |
| [`wpnp-transfer`](crates/wpnp-transfer) | WPN uploads and downloads (direct and firewalled), queues, resume |
| [`wpnp-chat`](crates/wpnp-chat) | Chat room client and host |
| [`wpnp-primary`](crates/wpnp-primary) | Primary node |
| [`opennap`](crates/opennap) | OpenNap client and server with server-to-server linking; features `client` and `server` ([`docs/spec/07-opennap.md`](docs/spec/07-opennap.md)) |
| [`wpnp-cli`](crates/wpnp-cli) | The command-line front end, binary `wpnp` |

## Build

Rust 1.91 or newer.

```sh
cargo build --release -p wpnp-cli
./target/release/wpnp --help
```

Tests and lints:

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

## Fuzzing

[`fuzz/`](fuzz) holds [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html) targets for every
decoder of `wpnp-proto` and `wpnp-cipher` and for the `opennap::proto` messages. It is not a workspace
member, is never published, and needs a nightly toolchain:

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run session_to_primary -- -max_total_time=60
```

## Using `wpnp`

The manual of the command-line client is in [`crates/wpnp-cli/README.md`](crates/wpnp-cli/README.md).

## Status of the command-line client

"Live" = run against the real network (read-only commands only). "Original client" = tested
against the original WinMX 3.54 beta 4 on an isolated test network; details and evidence in
[`docs/INTEROP.md`](docs/INTEROP.md). "Loopback" = two or more `wpnp` processes on 127.0.0.1,
covered by `crates/wpnp-cli/tests/loopback.rs` unless noted.

| Feature | Live | Original client | Loopback |
|---|---|---|---|
| Peer cache query (`wpnp caches`), blocklist | yes | — | yes (`cache-serve`) |
| Secondary login, keyword search | yes | yes, both directions | yes |
| Hash search, browse | no | yes | yes |
| `whois` | yes | yes | yes (manual) |
| `pm` send / `--listen` | no | yes | yes |
| `chat list` | yes | yes, both directions | yes (a node hosting a room) |
| `chat join` / `chat host` | no | yes, both directions | yes |
| Download (`get`), resume, upload (`share`), firewalled push, queueing | no: never done against real users | yes, both directions | yes |
| `primary` (links, secondaries, routing, hosted room) | no: not run on the real network | yes, linked with original primaries | yes; multi-node meshes are covered by the `wpnp-primary` tests |
| `cache-serve` (TCP node lists, UDP seed exchange) | no | yes | yes |
| `nap` search (all filters), browse, `whois`, `motd`, `stats`, `pm`, `chat list` / `chat join` | read-only probe of a public server | yes: opennap-ng servers and WinMX 3.54 as OpenNap client ([`docs/INTEROP.md`](docs/INTEROP.md), "OpenNap") | yes |
| `nap get` (direct and firewalled push, resume), `nap share` (reconnect after a server restart) | no | yes: against opennap-ng and WinMX 3.54 (resume, WinMX channels and hotlist not tried; see "OpenNap") | yes |
| `nap-server`, linked servers (search and private messages across a link) | no | yes: WinMX 3.54 clients, opennap-ng clients, and linked with an opennap-ng server | yes |

The OpenNap results, including the failures and the scenarios not driven, are listed in the
"OpenNap" section of [`docs/INTEROP.md`](docs/INTEROP.md). `wpnp` has not shared files or acted as a
server on a real OpenNap network.

Not done: IPv6.
