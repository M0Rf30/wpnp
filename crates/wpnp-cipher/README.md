# wpnp-cipher

Obfuscation primitives of the WinMX Peer Network Protocol (WPN): key blocks, the stream cipher, the chain cipher and the UDP datagram cipher.
Pure functions only: no I/O, no clock, no randomness source (callers pass random bytes), so every test vector reproduces exactly.

## Example

```rust
use wpnp_cipher::KeyBlock;

let block = KeyBlock::generate(0x0052, [7; 16]);
assert_eq!(block.id(), Some(0x0052));
```

Spec: `01-crypto.md` in the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec).

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
