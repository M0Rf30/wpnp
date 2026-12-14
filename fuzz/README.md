# wpnp-fuzz

[cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html) targets for the wire decoders of this
repository. The crate is `publish = false`, outside the workspace (`exclude = ["fuzz"]` in the root
`Cargo.toml`) and has its own `Cargo.lock`; it needs a nightly toolchain.

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz build
cargo +nightly fuzz run <target> -- -max_total_time=60
```

Every target asserts more than "does not panic": a message that decodes and re-encodes must decode
again to the same message, and the cipher targets check that encryption and decryption are inverse.

| Target | What it feeds |
|---|---|
| `frame_decode` | `wpnp_proto::Frame::decode` on a byte stream; decoded frames re-encode to the input bytes |
| `session_to_primary` | `session::ToPrimary::from_frame` (secondary, transfer and channel-list messages, S→P) |
| `session_from_primary` | `session::FromPrimary::from_frame` (P→S) |
| `chat_messages` | the chat host connection in both directions, the colour/format parser, the name rules |
| `udp_message` | `udp::UdpMessage` payloads and the `M` relay bodies |
| `plink` | primary-link `PFrame`s and their typed bodies (search frames included) |
| `direct_transfer` | the plain-text direct transfer lines, push reply, range records, size text |
| `cache_data` | node lists, cache session prefix, blocklist (merged and first-match lookups agree) |
| `search_text` | keyword parsing and matching, hash queries, media codes |
| `wpnp_cipher` | UDP cipher on arbitrary datagrams, stream cipher and chain cipher round trips |
| `cipher_keys` | key blocks (generate/id/mangle), handshake pairs, mirrored session keys, token generate/validate |
| `udp_tx_data` | the `J`/`L` data bodies: PM, browse open/opened/chunk request/chunk, chunk packing |
| `types_misc` | channel names, peer IDs, queue status, user-name assignment, file hashes, failure classification |
| `nap_client_msg`, `nap_server_msg`, `nap_link_msg` | `opennap::proto` message decoders |
| `nap_framing` | `opennap::proto` framing codec, size reply and argument reader |

A crash is saved under `fuzz/artifacts/<target>/`; turn it into a regression test in the crate it
belongs to.
