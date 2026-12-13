# 00 — Conventions

The implementation is written from this directory alone (see `../CLEANROOM.md`). Write so a
Rust programmer who has never seen WinMX can build an interoperable peer from it.

## Files

| File | Topic |
|---|---|
| `01-crypto.md` | Key blocks, client IDs, session keys, stream cipher, other ciphers |
| `02-peer-cache.md` | Peer cache servers: discovery, request/response, node records, community caches |
| `03-secondary.md` | Secondary ↔ primary TCP session: login, framing, every message |
| `04-primary.md` | Primary ↔ primary links (TCP and UDP), routing, node lists, limits |
| `05-transfer.md` | File transfer connections, queueing, resume, firewalled (push) transfers, file hashing, shared-file metadata |
| `06-chat.md` | Chat channels: client ↔ channel host, channel listing, hosting |
| `07-opennap.md` | OpenNap/Napster protocol: client, server, server links, direct GET/SEND transfers, WinMX 3.54 as an OpenNap client |
| `data/` | Constant tables, one file per table, hex text, 32 bytes per line |
| `vectors/` | Test vectors (see below) |
| `QUESTIONS.md` | Open questions from implementers, answered in the spec |

## Notation

- Integers are unsigned unless stated. `u16le` = 2-byte little-endian, `u16be` = big-endian,
  etc. Never leave byte order implicit.
- Message layouts are tables: `Offset | Size | Type | Name | Meaning`. Variable-length fields
  use `var` as size and say how the length is known.
- Strings: say the terminator (NUL, length prefix, end of message) and the character
  encoding seen on the wire.
- IPv4 addresses: say whether the 4 bytes are in network order or a little-endian `u32`.
- Directions: `S→P` secondary to primary, `P→S`, `P→P`, `C→H` chat client to host,
  `H→C`, `D→U` downloader to uploader, `U→D`, `X→Cache`, `Cache→X`.
- Message type IDs in hex: `0x1771`.
- Timeouts and intervals in seconds or milliseconds with units.
- For every message, give: direction, when it is sent, layout, semantics of each field,
  how the receiver reacts, and an example (hex) when one is available.
- Mark anything not confirmed by live traffic or by the original client as **UNVERIFIED**
  with the reason.

## Test vectors

`vectors/<topic>.json`: a JSON array of cases. Every case has `"name"`, `"source"`
(`"live-capture"`, `"original-client"`, or `"derived"`) and the inputs and expected outputs as
lowercase hex strings or plain numbers. Each spec section that defines an algorithm names the
vector file and the field names it uses.

## Identifier namespaces

Several different "type" fields exist. They never mix; always qualify them.

| Namespace | Written as | Where | Defined in |
|---|---|---|---|
| TCP key-block ID | `0x50`…`0x58` (hex) | first 16 bytes of a TCP connection | `01-crypto.md` §3.1 |
| WPN message ID | `0x1771` (u16le, hex) | S↔P session and chat streams | `03-secondary.md`, `06-chat.md` |
| P-frame type | ASCII letter in quotes, written "P-frame `'N'`" | first payload byte of a frame on a primary↔primary TCP link | `04-primary.md` §6.1 |
| UDP datagram type | ASCII letter(s) in quotes, written "UDP `'N'`" | first payload byte of a UDP datagram after the UDP cipher (`J`/`K`/`L`/`M` families use two letters) | `04-primary.md` §7.0 |

The same letter occurs in both letter namespaces with different meanings. The important clash: a
**P-frame `'N'`** is the 15-second heartbeat that doubles as the chat-channel query (`04-primary.md` §6.1),
while a **UDP `'N'`** is a search-result datagram (`04-primary.md` §10.3). A host answers a P-frame `'N'` with a
**UDP `'G'`** announcement (`06-chat.md` §11); there is no P-frame `'G'`. Wherever a text says just `'N'`
it means the letter of its own section's namespace; new text MUST use the qualified names. UDP packets
are never named by hex ID in this specification, and key-block IDs are never named by letter.
