//! `beholder`: serve the directory for every configured game.
//!
//! Environment: `BEHOLDER_BIND` (default `0.0.0.0:7100`), `BEHOLDER_TRUST_CF_CONNECTING_IP`
//! (`true` only behind a Cloudflare tunnel), `BEHOLDER_GAMES` (a games.toml replacing the built-in one),
//! `BEHOLDER_RELAY_ADDR` (`ip:port` of beholder-relay's control socket) with `BEHOLDER_RELAY_KEY_FILE`
//! (the pass-signing seed `beholder-relay keygen` wrote) or `BEHOLDER_RELAY_KEY` (that seed inline):
//! both or neither.

use beholder_core::http::{serve, system_clock, AppState, Relay};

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
        Err(_) => Ok(beholder::games()),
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
    if let Err(e) = serve(&bind, state).await {
        eprintln!("beholder: {e}");
        std::process::exit(1);
    }
}
