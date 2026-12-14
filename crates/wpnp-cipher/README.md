# wpnp-cipher

Obfuscation primitives of the WinMX Peer Network Protocol (WPN): key blocks, the stream cipher, the chain cipher and the UDP datagram cipher.
Pure functions only: no I/O, no clock, no randomness source (callers pass random bytes), so every test vector reproduces exactly.

## Example

```rust
use wpnp_cipher::{HandshakePair, KeyBlock, SessionKeys, block_id, udp_decode_in_place, udp_encode};

// The acceptor announces itself with a block; both sides derive the stream keys from it.
let block = KeyBlock::generate(block_id::SECONDARY_ACCEPT, [7; 16]);
assert_eq!(block.id(), Some(0x53));
let mut connector = SessionKeys::for_connector(HandshakePair::Secondary, &block).unwrap();
let mut acceptor = SessionKeys::for_acceptor(HandshakePair::Secondary, &block).unwrap();

let mut packet = *b"hello";
connector.send.encrypt_in_place(&mut packet);
acceptor.recv.decrypt_in_place(&mut packet);
assert_eq!(&packet, b"hello");

// UDP datagrams are obfuscated without a key.
let mut datagram = udp_encode([1, 2, 3, 4], b"payload").unwrap();
assert_eq!(udp_decode_in_place(&mut datagram).unwrap(), b"payload");
```

The crate is `#![no_std]` (with `alloc`) and has no dependencies. These are obfuscation routines,
not cryptography.

Spec: `01-crypto.md` in the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec).

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
