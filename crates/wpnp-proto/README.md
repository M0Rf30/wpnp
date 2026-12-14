# wpnp-proto

Wire formats of the WinMX Peer Network Protocol (WPN): frames, secondary, primary, chat, transfer, UDP and peer-cache messages as plain Rust types.
Pure data: no sockets, no clock, no randomness.

## Example

```rust
use bytes::BytesMut;
use wpnp_proto::Frame;
use wpnp_proto::secondary::Keepalive;
use wpnp_proto::session::ToPrimary;
use wpnp_proto::types::RawString;

let nick = RawString::try_from("alice123").unwrap();
assert_eq!(nick.len(), 8);

// A message becomes a frame, the frame wire bytes, and back.
let mut wire = BytesMut::new();
ToPrimary::Keepalive(Keepalive).to_frame().unwrap().encode(&mut wire).unwrap();
let frame = Frame::decode(&mut wire).unwrap().expect("a whole frame");
assert!(matches!(ToPrimary::from_frame(&frame).unwrap(), ToPrimary::Keepalive(_)));
```

The `codec` feature (on by default) adds the tokio-util codecs that frame a decrypted stream.

Decoders take a shared `Bytes` and borrow from it (`Payload::decode_bytes`); `decode(&[u8])`
copies once. Every decoder is fuzzed: see `fuzz/` in the repository.

Spec: `02`-`06` and `08` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
