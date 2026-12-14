# Changelog

All crates in this workspace share one version. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- First release of the WinMX Peer Network crates: `wpnp-cipher`, `wpnp-proto`, `wpnp-share`,
  `wpnp-net`, `wpnp-transfer`, `wpnp-chat` and `wpnp-primary`.
- `opennap`: OpenNap client, server and server-to-server linking, behind the `client` and
  `server` features.
- `wpnp`: a facade crate that re-exports the others behind features.
- `wpnp-cli`: the `wpnp` command-line client, peer cache, primary node and OpenNap server.
