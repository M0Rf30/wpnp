# Changelog

Each crate is versioned on its own; a release lists the crates it covers. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
