//! The subcommands.

mod browse;
mod cache_serve;
mod caches;
mod chat;
mod get;
mod nap;
mod nap_server;
mod pm;
mod primary;
mod search;
mod share;
mod whois;

use anyhow::Result;

use crate::cli::{ChatCmd, Command};
use crate::settings::Settings;

pub async fn run(s: &Settings, command: Command) -> Result<()> {
    match command {
        Command::Caches(a) => caches::run(s, a).await,
        Command::Search(a) => search::run(s, a).await,
        Command::Browse(a) => browse::run(s, a).await,
        Command::Whois(a) => whois::run(s, a).await,
        Command::Pm(a) => pm::run(s, a).await,
        Command::Get(a) => get::run(s, a).await,
        Command::Share(a) => share::run(s, a).await,
        Command::Chat(ChatCmd::List(a)) => chat::list(s, a).await,
        Command::Chat(ChatCmd::Join(a)) => chat::join(s, a).await,
        Command::Chat(ChatCmd::Host(a)) => chat::host(s, a).await,
        Command::Primary(a) => primary::run(s, a).await,
        Command::CacheServe(a) => cache_serve::run(s, a).await,
        Command::Nap(a) => nap::run(s, a).await,
        Command::NapServer(a) => nap_server::run(s, a).await,
    }
}
