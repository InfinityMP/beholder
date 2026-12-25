//! `beholder`: serve the directory for every configured game.
//!
//! Environment: `BEHOLDER_BIND` (default `0.0.0.0:7100`), `BEHOLDER_TRUST_CF_CONNECTING_IP`
//! (`true` only behind a Cloudflare tunnel), `BEHOLDER_GAMES` (a games.toml, see `games.example.toml`; needed unless
//! `BEHOLDER_APPS` says which games there are),
//! `BEHOLDER_RELAY_ADDR` (`ip:port` of beholder-relay's control socket) with `BEHOLDER_RELAY_KEY_FILE`
//! (the pass-signing seed `beholder-relay keygen` wrote) or `BEHOLDER_RELAY_KEY` (that seed inline):
//! both or neither. `BEHOLDER_POLICY`: the operator's policy file (bans, official addresses, community
//! names; see `beholder_core::policy`), re-read within 10 s of a change; a bad edit keeps the last good one.
//! `BEHOLDER_APPS`: the address of the network's Identity Provider, whose apps are games here too
//! (`beholder_core::apps`), read every minute, with `BEHOLDER_APPS_FILE`, where the last good list is kept: both or neither.

use std::time::Duration;

use beholder_core::http::{serve, system_clock, AppState, Relay};
use beholder_core::policy::Policy;

fn fail(e: &str) -> ! {
    eprintln!("beholder: {e}");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let bind = std::env::var("BEHOLDER_BIND").unwrap_or_else(|_| "0.0.0.0:7100".into());
    let trust_cf = std::env::var("BEHOLDER_TRUST_CF_CONNECTING_IP").is_ok_and(|v| v == "true");
    let games = match std::env::var("BEHOLDER_GAMES") {
        Ok(path) => std::fs::read_to_string(&path)
            .map_err(|e| format!("{path}: {e}"))
            .and_then(|s| beholder::games_from_toml(&s).map_err(|e| format!("{path}: {e}"))),
        Err(_) if std::env::var("BEHOLDER_APPS").is_ok() => Ok(Vec::new()),
        Err(_) => Err("which ones? BEHOLDER_GAMES names a games.toml, or BEHOLDER_APPS a network with apps".into()),
    };
    let games = games.unwrap_or_else(|e| {
        eprintln!("beholder: games: {e}");
        std::process::exit(2);
    });
    let mut state = AppState::new(games, trust_cf, system_clock());
    // The seed inline (BEHOLDER_RELAY_KEY, for hosts that pass secrets as environment) or in a file.
    let key = match (std::env::var("BEHOLDER_RELAY_KEY"), std::env::var("BEHOLDER_RELAY_KEY_FILE")) {
        (Ok(seed), _) => Ok(("BEHOLDER_RELAY_KEY".to_string(), beholder::relay_key_from(&seed))),
        (_, Ok(file)) => Ok((file.clone(), std::fs::read_to_string(&file).map_err(|e| e.to_string()).and_then(|t| beholder::relay_key_from(&t)))),
        (Err(e), _) => Err(e),
    };
    match (std::env::var("BEHOLDER_RELAY_ADDR"), key) {
        (Ok(addr), Ok((file, key))) => match key {
            Ok(key) if addr.parse::<std::net::SocketAddrV4>().is_ok() => {
                eprintln!("beholder: relay at {addr}");
                state = state.with_relay(Relay { addr, key });
            }
            Ok(_) => fail(&format!("BEHOLDER_RELAY_ADDR {addr}: not ip:port")),
            Err(e) => fail(&format!("{file}: {e}")),
        },
        (Err(_), Err(_)) => {}
        _ => fail("set both BEHOLDER_RELAY_ADDR and BEHOLDER_RELAY_KEY(_FILE), or neither"),
    }
    if let Ok(path) = std::env::var("BEHOLDER_POLICY") {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
        let policy = Policy::from_toml(&text).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
        eprintln!("beholder: policy {path}: {}", policy.summary());
        state.dir().set_policy(policy);
        tokio::spawn(watch_policy(path, text, state.clone()));
    }
    match (std::env::var("BEHOLDER_APPS"), std::env::var("BEHOLDER_APPS_FILE")) {
        (Ok(identity), Ok(file)) if beholder::apps::address_ok(&identity) => {
            let source = beholder::apps::Source { identity, file: file.into(), every: Duration::from_secs(60) };
            beholder::apps::follow(source, state.clone());
        }
        (Ok(identity), Ok(_)) => fail(&format!("BEHOLDER_APPS {identity}: https://host, or http:// on this computer")),
        (Err(_), Err(_)) => {}
        _ => fail("set both BEHOLDER_APPS and BEHOLDER_APPS_FILE, or neither"),
    }
    if let Err(e) = serve(&bind, state).await {
        eprintln!("beholder: {e}");
        std::process::exit(1);
    }
}

/// Re-read the policy file every 10 s; apply it when its text changes and it parses.
async fn watch_policy(path: String, mut last: String, state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tick.tick().await;
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                if !last.is_empty() {
                    eprintln!("beholder: policy {path}: {e}; keeping the last one");
                    last.clear();
                }
                continue;
            }
        };
        if text == last {
            continue;
        }
        match Policy::from_toml(&text) {
            Ok(p) => {
                eprintln!("beholder: policy {path} changed: {}", p.summary());
                state.dir().set_policy(p);
            }
            Err(e) => eprintln!("beholder: policy {path}: {e}; keeping the last one"),
        }
        last = text;
    }
}
