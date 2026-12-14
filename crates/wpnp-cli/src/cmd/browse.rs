//! `wpnp browse`.

use anyhow::{Context, Result};

use crate::cli::BrowseArgs;
use crate::cmd::search::{file_json, table_header, table_row};
use crate::net;
use crate::settings::Settings;

pub async fn run(s: &Settings, a: BrowseArgs) -> Result<()> {
    let cfg = net::secondary_config(s, 0)?;
    let (sec, _events) = net::connect(s, &cfg).await?;
    let user = net::parse_user(&a.user, &sec)?;
    let files = sec
        .browse(&user)
        .await
        .with_context(|| format!("cannot browse {}", a.user))?;
    if !a.json {
        println!("{}", table_header());
    }
    for f in &files {
        if a.json {
            println!("{}", file_json(f));
        } else {
            println!("{}", table_row("", f));
        }
    }
    if !s.quiet {
        eprintln!("{} file(s)", files.len());
    }
    sec.shutdown().await;
    Ok(())
}
