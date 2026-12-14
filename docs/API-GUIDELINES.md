# API guidelines

Conventions for the public API of the `wpnp` crates. New code follows them; existing code is
brought in line as each crate gets its next breaking release. The crates are 0.x, so a break is
a minor-version bump.

## Verbs

| Verb | Meaning | Example |
|---|---|---|
| `connect*` | Open a session as a client and log in. Returns the handle and its event stream. | `Secondary::connect_addr`, `chat::Client::connect`, `opennap::client::Client::connect_addr` |
| `run` | Drive a server or loop on the current task until it ends. Consumes or borrows the server. | `PrimaryNode::run`, `Host::run` |
| `serve` | Handle one already accepted connection (or a stream of them). | `Host::serve`, `TransferManager::serve` |
| `spawn` | Start the work on a new task and return a handle at once. | `PrimaryNode::spawn` |
| `bind` | Open the listening sockets without serving yet. | `PrimaryNodeBuilder::bind` |

Suffixes: `_stream` takes an already open `AsyncRead + AsyncWrite`; `_addr` takes a
`SocketAddr`; `_with` is reserved for "same call with one extra collaborator" and the
collaborator is named in the doc comment.

## Configuration

- A config is a plain struct passed **by value** (`fn connect(cfg: Config)`); a function that
  needs it again clones it. A reference is accepted only on hot paths that must not clone.
- It implements `Default` (or has a `new` with the required fields), is `#[non_exhaustive]`
  when it is public and may grow, and exposes every field. Outside the crate a `#[non_exhaustive]` struct cannot be written as a
  literal or with `..base`: callers build it with `Config::new(..)` or `Default` and assign the
  fields (`let mut cfg = Config::new(name); cfg.port = 6699;`), or use the `with_*` setters when
  they are chained.
- Every timer and limit has a documented default that matches the specification.

## Handles, events, channels

- The object that issues requests to a session task is named after the thing it controls, with
  no suffix when it is the main type (`Secondary`, `Client`) and `XxxHandle` when it is a
  remote control of a task another type owns (`NodeHandle`).
- Everything the session reports on its own is an `XxxEvent` enum delivered through an `Events`
  stream or receiver. Channels between tasks and to the caller are **bounded**; a consumer that
  cannot keep up is disconnected or loses the newest event, never grows memory without limit.
- Request/answer pairs use `oneshot` internally and return `Result<T, Error>` to the caller.

## Errors

- One `Error` enum per crate, built with `thiserror`, `#[non_exhaustive]`, plus the alias
  `Result<T> = std::result::Result<T, Error>`. A second enum is allowed for a different
  audience (`DownloadError` is what a transfer reports to its owner).
- Errors on data from the network are values, never panics: no `unwrap`/`expect` on it.
- A crate wraps the errors of the crates below it with `#[from]` instead of flattening them.

## `#[non_exhaustive]`

On every public enum that a new spec message, state or failure could extend, and on every
public config or info struct that is not meant to be built by a struct literal outside the
crate. Wire-model enums that mirror a closed message family stay exhaustive; adding a message
is then a breaking change and is documented as such.

## Types

- `SocketAddrV4` (not `SocketAddr`) where the protocol is IPv4-only: node records, peer-cache
  addresses, primary links, direct transfer targets.
- Names that the wire carries as bytes in a Windows code page are `Bytes`, `RawString` or
  `&[u8]`. They are never `String`. Each has a lossy display helper (`Display`,
  `to_string_lossy`, `names::decode_cp1252`) for logs and terminals.
- Third-party types in public signatures are limited to `tokio` 1, `bytes` 1, `tokio-util` 0.7
  (codecs) and `futures-util` 0.3 (`Stream`). Everything else (`rand`, `serde`, hashes) stays
  internal.

## Names that must not collide

A name that exists in two crates forces users who import both to rename one of them. A crate
that is protocol-specific carries the protocol in the name of its entry-point types; helper
types stay short and are reached through their module path.

| Type | Defined in | Chosen name |
|---|---|---|
| `ClientConfig` | `wpnp-chat`, `opennap` | `ChatClientConfig`, `NapClientConfig` |
| `Client` | `wpnp-chat`, `opennap` | `ChatClient`, `NapClient` |
| `Event`, `Events` | `wpnp-net` (secondary), `wpnp-chat`, `opennap` | `SecondaryEvent`/`SecondaryEvents`, `ChatEvent`/`ChatEvents`, `NapEvent`/`NapEvents` |
| `Disconnect` | `wpnp-net`, `wpnp-chat`, `opennap` | `SecondaryDisconnect`, `ChatDisconnect`, `NapDisconnect` |
| `SessionInfo` | `wpnp-net`, `opennap` | `SecondarySessionInfo`, `NapSessionInfo` |
| `DownloadRequest`, `UploadInfo`, `UploadState`, `TransferEvent` | `wpnp-transfer`, `opennap` | keep in `wpnp-transfer`; `NapDownloadRequest`, `NapUploadInfo`, `NapUploadState`, `NapTransferEvent` |
| `Progress` | `opennap` (client), the CLI | `NapProgress` in the library; the CLI type is private |
| `SearchStream`, `BrowseStream` | `wpnp-net`, `opennap` | `SecondarySearchStream`, `SecondaryBrowseStream`, `NapSearchStream`, `NapBrowseStream` |
| `WhoisReply`, `Whois` | `wpnp-proto` (secondary, udp), `opennap` | `SecondaryWhoisReply`, `UdpWhois`, `NapWhois`, `NapWhoisReply` |
| `Metrics`, `MetricsSnapshot` | `wpnp-primary`, `opennap` (server) | `NodeMetrics`/`NodeMetricsSnapshot`, `ServerMetrics`/`ServerMetricsSnapshot` |
| `UserInfo`, `BanInfo`, `Account` | `wpnp-chat` (host), `opennap` (server) | `ChatUserInfo`, `ChatBan`, `ChatAccount`; `NapUserInfo`, `NapBan`, `NapAccount` |
| `Frame`, `Text`, `ShareFile`, `Query` | `wpnp-proto`, `opennap`, `wpnp-share` | `NapFrame`, `NapText`, `NapShareFile` (the wire entry), `ShareQuery` and `NapIndexQuery` |
| `Login`, `Keepalive` | several message families | reached by module path (`secondary::Login`, `chat::Login`, `opennap::proto::Login`); not re-exported at crate level |
| `Error`, `Result` | every crate | exempt: always imported by module path (`wpnp_net::Error`) |

The `Nap*` prefix is the OpenNap side; the WPN crates are named by their role (`Secondary*`,
`Chat*`, `Node*`) when a name is shared. The renames are applied in `wpnp-chat`, `wpnp-share`
(`ChatClient`, `ChatEvent`, `ChatAccount`, `ShareQuery`, …) and `wpnp-proto` (`SecondaryWhoisReply`,
`UdpWhois`; `Login` and `Keepalive` are reached by module path), in `wpnp-net` (`SecondaryEvent`,
`SecondaryEvents`, `SecondaryDisconnect`, `SecondarySessionInfo`, `SecondarySearchStream`,
`SecondaryBrowseStream`) and in `wpnp-primary` (`NodeMetrics`, `NodeMetricsSnapshot`); a type of
another crate in the table keeps its old name until that crate applies its rename.

## Documentation and lints

- `missing_docs = "warn"` workspace-wide; every public item has a doc comment that states the
  spec section it implements when there is one.
- `unsafe` is forbidden. `clippy::pedantic` is on; `must_use` on pure constructors and getters.
- Examples in README files are compiled as doctests (`#[cfg(doctest)] #[doc = include_str!]`).
