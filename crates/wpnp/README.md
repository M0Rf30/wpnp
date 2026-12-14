# wpnp

One dependency for the [wpnp](https://github.com/M0Rf30/wpnp) crates: the WinMX Peer Network
(WPN) protocol stack and OpenNap. Each crate is re-exported as a module behind a feature of the
same name.

```toml
[dependencies]
wpnp = { version = "0.1", features = ["primary"] }
```

| Feature | Module | Crate |
|---|---|---|
| `cipher` | `wpnp::cipher` | `wpnp-cipher` |
| `proto` | `wpnp::proto` | `wpnp-proto` |
| `share` | `wpnp::share` | `wpnp-share` |
| `net` (default) | `wpnp::net` | `wpnp-net` |
| `transfer` (default) | `wpnp::transfer` | `wpnp-transfer` |
| `chat` (default) | `wpnp::chat` | `wpnp-chat` |
| `primary` | `wpnp::primary` | `wpnp-primary` |
| `opennap` | `wpnp::opennap` | `opennap` |
| `full` | everything | |

```rust
use wpnp::net::secondary::SecondaryConfig;
use wpnp::proto::types::RawString;

let cfg = SecondaryConfig::new(RawString::try_from("mynick123").unwrap());
assert_eq!(cfg.port, 0);
```

## Status

Unofficial and not affiliated with WinMX or its authors. See the
[specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
