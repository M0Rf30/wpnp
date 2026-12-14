//! Share a folder and search it.
//!
//! ```text
//! cargo run -p wpnp-share --example share_index -- <folder> [keywords]
//! ```
//!
//! Scans the folder (hashes are cached in `<folder>/../.wpnp-share-example.idx`), prints what
//! was shared and what was skipped, and lists the files that match `keywords`.

use std::path::PathBuf;

use wpnp_share::MediaCode;
use wpnp_share::share::{ShareConfig, ShareIndex, ShareQuery, ShareRoot};

#[tokio::main]
async fn main() -> wpnp_share::Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(folder) = args.next().map(PathBuf::from) else {
        eprintln!("usage: share_index <folder> [keywords]");
        return Ok(());
    };
    let keywords = args.collect::<Vec<_>>().join(" ");

    let mut config = ShareConfig::new(vec![ShareRoot::from_dir(&folder)?]);
    config.cache_file = folder.parent().map(|p| p.join(".wpnp-share-example.idx"));
    let index = ShareIndex::new(config)?;

    let diff = index.rescan().await?;
    println!(
        "{} files shared ({} hashes from the cache), {} skipped",
        diff.added.len(),
        diff.cache_hits,
        diff.skipped_count()
    );
    for skipped in &diff.skipped {
        println!("  skipped {}: {:?}", skipped.path.display(), skipped.reason);
    }
    for dir in &diff.failed_dirs {
        println!("  unreadable {}: {:?}", dir.dir.display(), dir.kind);
    }

    let snapshot = index.snapshot();
    if let Some(query) = ShareQuery::new(keywords.as_bytes(), MediaCode::Any) {
        for file in snapshot.search(&query, 20) {
            println!("{}  {} bytes", file.path, file.size);
        }
    } else if !keywords.is_empty() {
        println!("those keywords would not run as a search (too short or only stop words)");
    }
    Ok(())
}
