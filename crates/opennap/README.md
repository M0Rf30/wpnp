# opennap

OpenNap (Napster protocol) client and server with WinMX-compatible extensions.

| Feature | What |
|---|---|
| *(always)* | `proto`: framing and every message as Rust types, no I/O |
| `client` (default) | login, search, browse, chat, transfers; pulls in `wpnp-share` |
| `server` (default) | server with accounts, channels and server-to-server links |

## Example

```rust,no_run
use opennap::client::{Client, ClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (client, mut events) =
        Client::connect_addr("127.0.0.1:8888".parse()?, ClientConfig::new("alice")).await?;
    drop(client);
    while let Some(event) = events.recv().await {
        println!("{event:?}");
    }
    Ok(())
}
```

Spec: `07-opennap.md` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
