# wpnp

A clean-room Rust implementation of the WinMX Peer Network Protocol (WPNP): peer caches,
secondary clients, primary nodes, file transfers and chat rooms, plus `mx`, a command-line
client that puts them together.

## Clean-room note

Everything here was written from the specification in [`docs/spec/`](docs/spec/) only, by
implementers who never saw the original software, its binaries or any other implementation of the
protocol. The rules and the process are in [`docs/CLEANROOM.md`](docs/CLEANROOM.md); the crate
layout is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

| Crate | What it is |
|---|---|
| `wpnp-crypto`, `wpnp-proto` | Ciphers, framing and every message type (no I/O) |
| `wpnp-net` | Encrypted connections, peer-cache client and server, secondary client, port-sharing listener |
| `wpnp-node` | Primary node |
| `wpnp-transfer` | Share index, uploads and downloads (direct and firewalled), queues, resume |
| `wpnp-chat` | Chat room client and host |
| `opennap` | OpenNap client, server and server-to-server linking ([`docs/spec/07-opennap.md`](docs/spec/07-opennap.md)) |
| `mx` | The command-line front end |

## Build

The host needs a C toolchain for some dependencies. The project builds inside the `dev`
distrobox:

```sh
distrobox enter dev -- bash -lc 'cd ~/M0Rf30/wpnp && cargo build --release -p mx'
./target/release/mx --help
```

Tests and lints for the CLI:

```sh
distrobox enter dev -- bash -lc 'cd ~/M0Rf30/wpnp && cargo test -p mx && cargo clippy -p mx --all-targets && cargo fmt -p mx --check'
```

## Using `mx`

Global options go before the subcommand:

| Option | Meaning |
|---|---|
| `--name NICK` | Base nick; three digits and the client ID are added where the protocol needs them |
| `--line-type TYPE` | Announced connection speed (`dsl`, `cable`, `t1`, ... or `0`-`10`) |
| `--port PORT` | TCP port for incoming transfers, chat and primary links. Default 6699 where a command listens, 0 elsewhere. `0` = firewalled (or an ephemeral port for servers) |
| `--udp-port PORT` | UDP port of a primary node (default 6257) |
| `--primary HOST:PORT` | Log in to this primary instead of asking the caches |
| `--primary-udp PORT` | UDP port of that primary, used to address users on it (default 6257) |
| `--cache HOST[:PORT]` | Ask this peer cache instead of the community ones (repeatable) |
| `--config FILE` | TOML file with the same keys (`name`, `line_type`, `port`, `udp_port`, `primary`, `primary_udp`, `cache`, `share`, `download_dir`) and the tables `[nap]` (`user`, `password`, `email`, `data_port`) and `[nap_server]` (`bind`, `name`, `motd`, `users`, `admin`, `link`, `link_password`, `link_compression`, `max_users`, `channel`); `~/.config/mx/config.toml` is read when it exists |
| `-v` / `-q` | More / less logging on stderr (`RUST_LOG` overrides) |

Results go to stdout, logs and status to stderr. Users are written `NAME[@IP[:UDP]]`: the
full name, and the address of their primary, which `mx search` prints for every hit. A bare
name means "on the primary I am logged in to".

### Peer caches

```sh
mx caches                      # ranked node list from the community caches
mx caches --blocklist          # plus the community blocklist
mx --cache 127.0.0.1:7950 caches --json
```

### Search, browse, whois, messages

```sh
mx search love --type mp3 --min-bitrate 192 --timeout 20s
mx search --hash 92b08247f945c494393d34e6bca10895 --json
mx browse 'someone_12345@203.0.113.9:6257'
mx whois  'someone_12345@203.0.113.9:6257'
mx pm 'someone_12345@203.0.113.9:6257' hello there
mx pm --listen                 # print incoming private messages
```

Search output columns are `USER  SIZE  KBPS  TIME  HASH  FILE`; the USER column is the form `browse`,
`whois`, `pm` and `get` accept. `--json` prints one object per line.

### Download

```sh
mx get 'someone_12345@203.0.113.9:6257' 'Music\song.mp3' -o ~/Downloads
mx get USER PATH --size 4096000 --hash HEX      # skip the browse that looks up size and digest
mx get --from-search 'artist title' --pick 2    # second hit, in arrival order
```

A progress bar is shown on a terminal. Downloads write `<file>.wpnp-part` and resume from it when
run again; Ctrl-C keeps the partial file.

### Share

```sh
mx --port 6699 share ~/Music ~/Videos --download-dir ~/Downloads
```

Scans and hashes the folders (hashes are cached in `~/.cache/mx/share-hashes`), logs in, serves
uploads and prints transfer events. Type `get USER PATH` to download while sharing, `quit` to stop.

### Chat

```sh
mx chat list                                   # channels announced by the network
mx chat join 'Some Room_46A2C86B07D0'          # lines on stdin are said; /me /nick /users /quit
mx chat host myroom --topic 'Welcome' --motd 'Be nice' --limit 100 --op-password secret
```

`chat host` prints `channel: <full name>` first; that name (base, `_`, 12 hex digits holding
the advertised address and port) is what others pass to `chat join`. Use `--advertise IP` for
the address users reach you at.

### Primary node and peer cache server

```sh
mx --port 6699 --udp-port 6257 primary --bandwidth 12288 --max-secondaries 20 --host-room myroom
mx primary --bind 127.0.0.1 --no-caches --status-interval 5s     # private test mesh
mx cache-serve --nodes nodes.txt          # IP[:TCP[:UDP]] per line
mx cache-serve --from-caches --refresh 10m
```

`primary` prints the bound addresses, node events, and a status line (links, secondaries,
searches routed) every `--status-interval`. `--host-room` hosts a chat room on the node's TCP
port and announces it to the mesh.

### OpenNap

`mx nap` is an OpenNap client, `mx nap-server` an OpenNap server. Both are independent of the
WinMX network above and share only the share index, the hash cache and the download rules.

```sh
mx nap host:8888 --user me --password-file ~/.mx-nap-password search 'some words' --type audio --bitrate '>=192' --json
mx nap host:8888 browse alice                  # alice's file list
mx nap host:8888 whois alice
mx nap host:8888 pm alice 'hello'              # or: pm --listen
mx nap host:8888 get alice 'C:\Music\song.mp3' -o ~/Downloads
mx nap host:8888 get --from-search 'some words' --pick 2
mx nap host:8888 share ~/Music --download-dir ~/Downloads --data-port 6699
mx nap host:8888 chat list
mx nap host:8888 chat join '#lobby'            # lines on stdin are said; /me /topic /users /msg /whois /quit
mx nap host:8888 motd
mx nap host:8888 stats
```

The server address is `HOST[:PORT]` (port 8888 by default). Options go before the command:
`--user` (default: `--name` and three digits, kept for the whole run), `--password`,
`--new-user` (register the nick first; needs `--password`) with `--email`, and `--data-port`
(`0` = firewalled; the default is 6699 for `share` and `get`, 0 otherwise). Servers usually
register an unknown nick at its first login: pass the same `--user` and a password next time, or
the nick is refused. Without a password the client makes one up that is good for one run. A
password given as `--password` is visible to every user of the machine (`ps`); use
`--password-file FILE` (first line) or the environment variable `MX_NAP_PASSWORD` instead.
Two firewalled users are never matched with each other by a server, so a firewalled `search` does
not see the files of firewalled sharers.

`search` takes `--exclude WORD`, `--type`, `--max-results`, `--local-only` and the filters
`--linespeed`, `--bitrate`, `--freq`, `--size` and `--duration`, each `>=N`, `<=N` or `=N` (a bare
number means "at least"; sizes accept `k`, `m` and `g`). `get` finds a file's size by browsing the
user unless `--size` is given; the file name is made harmless as for `mx get` and the file is never overwritten (a numbered name is used), a
`.wpnp-part` left by an interrupted run is resumed, and Ctrl-C keeps it. A user that cannot
accept connections is asked to send the file to the data port. `share` shares the folders with
the same index and hash cache as `mx share`, accepts `get USER PATH` and `quit` on stdin, rescans
every `--rescan` (30 minutes), and logs in again with the usual backoff when the server goes away.
The data port stays open meanwhile, and uploads in progress go on across the reconnect. A `get` whose server connection drops after the file started finishes the download anyway.

```sh
mx nap-server --bind 0.0.0.0:8888 --name nap.example.org --motd motd.txt --users users.db \
    --admin-file admins.txt --channel '#lobby:Welcome' --max-users 500
mx nap-server --name alpha.nap --link beta.nap@10.0.0.2:8888:linkpass     # two servers, one network
```

`nap-server` prints the bound address, logins, logouts and link changes, and a status line every
`--status-interval`; Ctrl-C shuts it down. Without `--users` the accounts are lost at exit.
`--link-compression 0-9` is the zlib level offered to linked servers (default 1; the lower of both
sides is used, `0` = none).

Abuse limits: `--login-interval` (1s) and `--register-interval` (30s) are the minimum times between
logins and registrations from one address, `--max-accounts-per-ip` (20) caps the accounts one
address may create, `--max-clones` the connections per address; `0` turns a limit off.

Administrators (`--admin`) are created, or an existing account is raised and its password reset,
before the server starts listening; a failure stops the start. `--admin NICK:PASSWORD` shows the
password in `ps`; use `--admin NICK` with `MX_NAP_ADMIN_PASSWORD`, or `--admin-file FILE` with
one `NICK:PASSWORD` per line. Likewise `--link-password-file FILE` or `MX_NAP_LINK_PASSWORD` for
the link password. Passwords in the config file are as readable as the file is: keep it private. A
`--link NAME@HOST:PORT[:PASSWORD]` names a peer; the server dials it (unless `--no-auto-link`)
and accepts its link, so the other server needs this one's name and the same password in its own
`--link`. `--link-password` is the password of the links that give none.

## Status

"Live" = run against the real network (read-only commands only). "Original client" = tested
against the original WinMX 3.54 beta 4 on an isolated test network; details and evidence in
[`docs/INTEROP.md`](docs/INTEROP.md). "Loopback" = two or more `mx` processes on 127.0.0.1,
covered by `crates/mx/tests/loopback.rs` unless noted.

| Feature | Live | Original client | Loopback |
|---|---|---|---|
| Peer cache query (`mx caches`), blocklist | yes | — | yes (`cache-serve`) |
| Secondary login, keyword search | yes | yes, both directions | yes |
| Hash search, browse | no | yes | yes |
| `whois` | yes | yes | yes (manual) |
| `pm` send / `--listen` | no | yes | yes |
| `chat list` | yes | yes, both directions | yes (a node hosting a room) |
| `chat join` / `chat host` | no | yes, both directions | yes |
| Download (`get`), resume, upload (`share`), firewalled push, queueing | no: never done against real users | yes, both directions | yes |
| `primary` (links, secondaries, routing, hosted room) | no: not run on the real network | yes, linked with original primaries | yes; multi-node meshes are covered by the `wpnp-node` tests |
| `cache-serve` (TCP node lists, UDP seed exchange) | no | yes | yes |
| `nap` search (all filters), browse, `whois`, `motd`, `stats`, `pm`, `chat list` / `chat join` | read-only probe of a public server | yes: opennap-ng servers and WinMX 3.54 as OpenNap client ([`docs/INTEROP.md`](docs/INTEROP.md), "OpenNap") | yes |
| `nap get` (direct and firewalled push, resume), `nap share` (reconnect after a server restart) | no | yes: against opennap-ng and WinMX 3.54 (resume, WinMX channels and hotlist not tried; see "OpenNap") | yes |
| `nap-server`, linked servers (search and private messages across a link) | no | yes: WinMX 3.54 clients, opennap-ng clients, and linked with an opennap-ng server | yes |

The OpenNap results, including the failures and the scenarios not driven, are listed in the
"OpenNap" section of [`docs/INTEROP.md`](docs/INTEROP.md). `mx` has not shared files or acted as a
server on a real OpenNap network.

Not done: IPv6.
