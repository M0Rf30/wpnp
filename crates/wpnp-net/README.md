# wpnp-net

Tokio networking for the WinMX Peer Network: the encrypted connection and handshake, the listener that classifies accepted streams, the peer-cache client and server, and the secondary client (login, search, browse, whois, private messages).

## Example

```rust,no_run
use wpnp_net::cache::CacheClient;
use wpnp_net::secondary::{Secondary, SecondaryConfig};
use wpnp_proto::types::RawString;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = SecondaryConfig::new(RawString::try_from("alice123")?);
    let (client, mut events) = Secondary::connect_via_caches(&CacheClient::default(), &cfg).await?;
    println!("logged in: {:?}", client.info());
    while let Some(event) = events.recv().await {
        println!("{event:?}");
    }
    Ok(())
}
```

Spec: `02-peer-cache.md` and `03-secondary.md` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
