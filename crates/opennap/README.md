# opennap

OpenNap (Napster protocol) client and server with WinMX-compatible extensions.

| Feature | What |
|---|---|
| *(always)* | `proto`: framing and every message as Rust types, no I/O |
| `client` (default) | login, search, browse, chat, transfers; pulls in `wpnp-share` |
| `server` (default) | server with accounts, channels and server-to-server links |

## Example

```rust,no_run
use opennap::client::{NapClient, NapClientConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (client, mut events) =
        NapClient::connect_addr("127.0.0.1:8888".parse()?, NapClientConfig::new("alice")).await?;
    drop(client);
    while let Some(event) = events.recv().await {
        println!("{event:?}");
    }
    Ok(())
}
```

A server, with its accounts in memory:

```rust,no_run
use opennap::server::{MemoryStore, Server, ServerConfig};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut cfg = ServerConfig::default();
    cfg.bind = "127.0.0.1:8888".parse().expect("an IPv4 address");
    let server = Server::start(cfg, MemoryStore::new(1000)).await?;
    println!("listening on {}", server.local_addr());
    server.shutdown().await;
    Ok(())
}
```

More in `examples/`. Spec: `07-opennap.md` in the specification.

The client announces itself as `opennap-rs <version>`; `NapClientConfig::client_info` with
`opennap::client::WINMX_CLIENT_INFO` presents it as WinMX 3.54 for servers that check the string.
The protocol numbers addresses with 32 bits, so everything here is IPv4 only. Not implemented:
the metaserver, SlavaNap's `8112`/`8113` and `10301`-`10304`.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
