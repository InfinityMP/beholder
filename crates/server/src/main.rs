//! `beholder`: serve the directory for every configured game.
//!
//! Environment: `BEHOLDER_BIND` (default `0.0.0.0:7100`), `BEHOLDER_TRUST_CF_CONNECTING_IP`
//! (`true` only behind a Cloudflare tunnel), `BEHOLDER_GAMES` (a games.toml replacing the built-in one).

use beholder_core::http::{serve, system_clock, AppState};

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
    if let Err(e) = serve(&bind, AppState::new(games, trust_cf, system_clock())).await {
        eprintln!("beholder: {e}");
        std::process::exit(1);
    }
}
