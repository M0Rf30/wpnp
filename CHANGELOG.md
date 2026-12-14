# Changelog

Each crate is versioned on its own; a release lists the crates it covers. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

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
