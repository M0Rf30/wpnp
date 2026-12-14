# wpnp-transfer

Transfers between WPN secondaries: upload queue with slots, download with resume and multi-source ranges, bandwidth limits and the events that report them.
A `TransferManager` works beside a `wpnp-net` secondary session; file hashing, the share index and the direct connection live in `wpnp-share`.

## Example

```rust,no_run
use wpnp_proto::types::{RawString, UserName};
use wpnp_share::share::ShareIndex;
use wpnp_transfer::{TransferConfig, TransferManager};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let me = UserName(RawString::try_from("alice123_4567")?);
    let (manager, mut events) =
        TransferManager::detached(TransferConfig::default(), me, ShareIndex::from_files([]));
    drop(manager);
    while let Some(event) = events.recv().await {
        println!("{event:?}");
    }
    Ok(())
}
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
