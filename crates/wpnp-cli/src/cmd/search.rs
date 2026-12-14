//! `wpnp search`.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Result, bail};
use futures_util::StreamExt;
use serde_json::{Value, json};
use wpnp_net::secondary::{SearchOptions, Secondary, SecondarySearchStream};
use wpnp_proto::search::MediaCode;
use wpnp_proto::secondary::SearchResult;
use wpnp_proto::types::{LineType, SharedFile};

use crate::cli::SearchArgs;
use crate::net;
use crate::settings::Settings;
use crate::util::{clean, clock, shutdown_signal, wire_text};

/// Start a keyword search, or a hash search when `hash` is given.
pub fn start(
    sec: &Secondary,
    terms: &[String],
    hash: Option<[u8; 16]>,
    media: MediaCode,
    min_line_type: LineType,
    timeout: Duration,
) -> Result<SecondarySearchStream> {
    let opts = SearchOptions::new()
        .min_line_type(min_line_type)
        .media(media)
        .timeout(timeout);
    if let Some(digest) = hash {
        return Ok(sec.search_hash(digest, opts)?);
    }
    let query = wire_text(&terms.join(" "));
    if query.iter().all(u8::is_ascii_whitespace) {
        bail!("the search terms are empty");
    }
    Ok(sec.search(query, opts)?)
}

/// The client-side bitrate filter.
pub fn bitrate_ok(r: &SearchResult, min: Option<u16>) -> bool {
    match min {
        None => true,
        Some(min) => r.file.media.is_some_and(|m| m.bitrate >= min),
    }
}

/// `name@ip:udp` of a result's owner, the form the other subcommands accept.
pub fn owner_label(r: &SearchResult) -> String {
    net::user_label(&r.user, r.primary_ip, r.primary_udp_port)
}

pub fn file_json(f: &SharedFile) -> Value {
    let m = f.media;
    json!({
        "path": clean(&f.path),
        "size": f.size,
        "bitrate": m.map(|m| m.bitrate),
        "frequency": m.map(|m| m.frequency),
        "duration": m.map(|m| m.duration),
        "hash": hex::encode(f.hash.digest),
    })
}

pub fn result_json(r: &SearchResult) -> Value {
    let mut v = file_json(&r.file);
    if let Value::Object(map) = &mut v {
        map.insert("user".into(), clean(&r.user).into());
        map.insert(
            "peer".into(),
            format!("{}:{}", r.primary_ip, r.primary_udp_port).into(),
        );
        map.insert("user_spec".into(), owner_label(r).into());
        map.insert("owner_ip".into(), r.owner_ip.to_string().into());
        map.insert("line_type".into(), r.line_type.to_string().into());
        map.insert("queue".into(), clean(&r.queue_status).into());
    }
    v
}

pub fn table_header() -> String {
    format!(
        "{:<38} {:>10} {:>4} {:>7} {:<32} FILE",
        "USER", "SIZE", "KBPS", "TIME", "HASH"
    )
}

/// One table line for a file; `user` is empty for a browse listing.
pub fn table_row(user: &str, f: &SharedFile) -> String {
    let (kbps, time) = f.media.map_or_else(
        || ("-".to_owned(), "-".to_owned()),
        |m| (m.bitrate.to_string(), clock(m.duration)),
    );
    format!(
        "{user:<38} {:>10} {kbps:>4} {time:>7} {} {}",
        f.size,
        hex::encode(f.hash.digest),
        clean(&f.path)
    )
}

pub async fn run(s: &Settings, a: SearchArgs) -> Result<()> {
    let cfg = net::secondary_config(s, 0)?;
    let (sec, _events) = net::connect(s, &cfg).await?;
    let mut stream = start(
        &sec,
        &a.terms,
        a.hash,
        a.media,
        a.min_line_type.unwrap_or_default(),
        a.timeout,
    )?;
    if !a.json {
        println!("{}", table_header());
    }
    let mut seen = HashSet::new();
    let mut users = HashSet::new();
    let mut count = 0usize;
    let interrupted = {
        let ctrl_c = shutdown_signal();
        tokio::pin!(ctrl_c);
        loop {
            tokio::select! {
                () = &mut ctrl_c => break true,
                next = stream.next() => {
                    let Some(r) = next else { break false };
                    if !bitrate_ok(&r, a.min_bitrate)
                        || !seen.insert((r.user.clone(), r.file.path.clone()))
                    {
                        continue;
                    }
                    count += 1;
                    users.insert(r.user.clone());
                    if a.json {
                        println!("{}", result_json(&r));
                    } else {
                        println!("{}", table_row(&owner_label(&r), &r.file));
                    }
                }
            }
        }
    };
    stream.halt();
    sec.shutdown().await;
    if !s.quiet {
        eprintln!(
            "{count} result(s) from {} user(s){}",
            users.len(),
            if interrupted { " (interrupted)" } else { "" }
        );
    }
    Ok(())
}
