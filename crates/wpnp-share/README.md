# wpnp-share

The parts of WinMX file sharing that do not need a network protocol: the share index with queries, the WPN file hash, MP3 analysis, Windows file-name handling (CP-1252, safe names), transfer rate limits and the direct `GET`/`SEND` connection.
Used by both `wpnp-transfer` (WPN) and `opennap` (OpenNap).

## Example

Scan a folder, then look files up. A rescan keeps the entries of a folder it cannot read, can
be cancelled by dropping the future or with `cancel_scan`, and reports skipped files with the
reason:

```rust,no_run
use wpnp_share::MediaCode;
use wpnp_share::share::{ShareConfig, ShareIndex, ShareQuery, ShareRoot};

# async fn run() -> wpnp_share::Result<()> {
let index = ShareIndex::new(ShareConfig::new(vec![ShareRoot::new("Music", "/srv/music")]))?;
let diff = index.rescan().await?;
println!("{} added, {} skipped", diff.added.len(), diff.skipped_count());
if let Some(query) = ShareQuery::new(b"never gonna", MediaCode::Any) {
    for file in index.snapshot().search(&query, 20) {
        println!("{} ({} bytes)", file.path, file.size);
    }
}
# Ok(()) }
```

A complete program is in `examples/share_index.rs`.

Spec: `05-transfer.md` in the specification.

## Status

Unofficial and not affiliated with WinMX or its authors. The protocol was documented by
black-box observation; see the [specification](https://github.com/M0Rf30/wpnp/tree/main/docs/spec) and the
[clean-room notes](https://github.com/M0Rf30/wpnp/blob/main/CLEANROOM.md). Part of the
[wpnp](https://github.com/M0Rf30/wpnp) workspace.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
