//! `wpnp nap search`.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Result, bail};
use opennap::client::NapClient;
use opennap::proto::{MediaType, NapText, SearchHit, SearchRequest};
use serde_json::Value;

use super::{Login, file_json, open};
use crate::cli::NapSearchArgs;
use crate::settings::Settings;
use crate::util::{clean, clock, shutdown_signal, wire_text};

fn words(list: &[String]) -> Vec<NapText> {
    list.iter()
        .flat_map(|t| t.split_whitespace())
        .map(|w| NapText::from(wire_text(w)))
        .collect()
}

/// The `200` request of the command line.
fn request(a: &NapSearchArgs) -> Result<SearchRequest> {
    let contains = words(&a.terms);
    if contains.is_empty() {
        bail!("the search terms are empty");
    }
    Ok(SearchRequest {
        contains,
        excludes: words(&a.exclude),
        max_results: a.max_results,
        linespeed: a.linespeed,
        bitrate: a.bitrate,
        freq: a.freq,
        size: a.size,
        duration: a.duration,
        media: Some(a.media),
        local_only: a.local_only,
    })
}

fn hit_json(h: &SearchHit) -> Value {
    let mut v = file_json(&h.file);
    if let Value::Object(map) = &mut v {
        map.insert("user".into(), clean(&h.nick).into());
        map.insert("ip".into(), h.ip.to_string().into());
        map.insert("line_type".into(), h.speed.to_string().into());
    }
    v
}

fn header() -> String {
    format!(
        "{:<19} {:<15} {:>10} {:>4} {:>7} {:<9} FILE",
        "USER", "ADDRESS", "SIZE", "KBPS", "TIME", "SPEED"
    )
}

fn row(h: &SearchHit) -> String {
    format!(
        "{:<19} {:<15} {:>10} {:>4} {:>7} {:<9} {}",
        clean(&h.nick),
        h.ip,
        h.file.size,
        h.file.audio.bitrate,
        clock(h.file.audio.duration),
        h.speed.to_string(),
        clean(&h.file.path)
    )
}

pub async fn run(s: &Settings, l: &Login, a: &NapSearchArgs) -> Result<()> {
    let req = request(a)?;
    let conn = open(l).await?;
    let mut stream = conn.client.search(req)?;
    if !a.json {
        println!("{}", header());
    }
    let mut seen = HashSet::new();
    let mut users = HashSet::new();
    let mut count = 0usize;
    let deadline = tokio::time::Instant::now() + a.timeout;
    let ctrl_c = shutdown_signal();
    tokio::pin!(ctrl_c);
    let interrupted = loop {
        tokio::select! {
            () = &mut ctrl_c => break true,
            next = tokio::time::timeout_at(deadline, stream.recv()) => {
                let Ok(Some(hit)) = next else { break false };
                if !seen.insert((hit.nick.clone(), hit.file.path.clone())) {
                    continue;
                }
                count += 1;
                users.insert(hit.nick.clone());
                if a.json {
                    println!("{}", hit_json(&hit));
                } else {
                    println!("{}", row(&hit));
                }
            }
        }
    };
    drop(stream);
    conn.client.shutdown().await;
    if !s.quiet {
        eprintln!(
            "{count} result(s) from {} user(s){}",
            users.len(),
            if interrupted { " (interrupted)" } else { "" }
        );
    }
    Ok(())
}

/// The `nth` (1-based) distinct result of a search for `terms`.
pub async fn pick(
    client: &NapClient,
    terms: &str,
    limit: Duration,
    nth: usize,
) -> Result<SearchHit> {
    if nth == 0 {
        bail!("--pick counts from 1");
    }
    let contains = words(&[terms.to_owned()]);
    if contains.is_empty() {
        bail!("the search terms are empty");
    }
    let req = SearchRequest {
        contains,
        media: Some(MediaType::Any),
        ..SearchRequest::default()
    };
    let mut stream = client.search(req)?;
    let mut seen = HashSet::new();
    let deadline = tokio::time::Instant::now() + limit;
    let mut found = 0usize;
    while let Ok(Some(hit)) = tokio::time::timeout_at(deadline, stream.recv()).await {
        if !seen.insert((hit.nick.clone(), hit.file.path.clone())) {
            continue;
        }
        found += 1;
        if found == nth {
            return Ok(hit);
        }
    }
    bail!("the search found only {found} result(s), cannot pick #{nth}")
}
