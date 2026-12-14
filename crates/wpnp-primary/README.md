# wpnp-primary

A WinMX primary node: serves secondary clients and other primaries over TCP and UDP, relays searches, messages and transfer notices, and runs the P-link mesh.

## Example

```rust,no_run
use wpnp_primary::{NodeConfig, PrimaryNode};
use wpnp_proto::types::RawString;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node = PrimaryNode::builder(NodeConfig::new(RawString::new("mynode")?)).bind().await?;
    node.run().await?;
    Ok(())
}
```

Spec: `04-primary.md` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
