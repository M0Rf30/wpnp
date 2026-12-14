# wpnp-proto

Wire formats of the WinMX Peer Network Protocol (WPN): frames, secondary, primary, chat, transfer, UDP and peer-cache messages as plain Rust types.
Pure data: no sockets, no clock, no randomness.

## Example

```rust
use wpnp_proto::types::RawString;

let nick = RawString::try_from("alice123").unwrap();
assert_eq!(nick.len(), 8);
```

The `codec` feature adds the tokio-util codecs that frame and encrypt a stream; it is off by default.

Spec: `02`-`06` and `08` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
