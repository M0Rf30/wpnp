# wpnp-chat

WPN chat: a client that joins a channel and a host that serves channels, with the roster, topics, moderation and the messages of the chat protocol.

## Example

```rust,no_run
use wpnp_chat::{ChatClient, ChatClientConfig};
use wpnp_proto::types::{RawString, UserName};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = ChatClientConfig::new(UserName(RawString::try_from("alice123_4567")?));
    let (client, mut events) = ChatClient::connect(b"lobby", cfg).await?;
    drop(client);
    while let Some(event) = events.recv().await {
        println!("{event:?}");
    }
    Ok(())
}
```

A host and a client in one process: `cargo run -p wpnp-chat --example chat_host`.

Events are delivered through bounded queues (see `ChatClientConfig::event_capacity` and
`HostConfig::event_capacity`): a consumer that falls behind loses events and is told with a
`Lagged` event. A host does not treat loopback as the owner unless `HostConfig::loopback_owner`
is set.

Spec: `06-chat.md` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
