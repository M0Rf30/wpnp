# wpnp-share

The parts of WinMX file sharing that do not need a network protocol: the share index with queries, the WPN file hash, MP3 analysis, Windows file-name handling (CP-1252, safe names), transfer rate limits and the direct `GET`/`SEND` connection.
Used by both `wpnp-transfer` (WPN) and `opennap` (OpenNap).

## Example

```rust
use wpnp_share::share::ShareIndex;

let index = ShareIndex::from_files([]);
assert!(index.snapshot().is_empty());
```

Spec: `05-transfer.md` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
