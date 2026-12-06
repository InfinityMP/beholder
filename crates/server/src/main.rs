//! `beholder`: serve the directory for every supported game.
//!
//! Environment: `BEHOLDER_BIND` (default `0.0.0.0:7100`), `BEHOLDER_TRUST_CF_CONNECTING_IP`
//! (`true` only behind a Cloudflare tunnel).

use beholder_core::http::{serve, system_clock, AppState};

#[tokio::main]
async fn main() {
    let bind = std::env::var("BEHOLDER_BIND").unwrap_or_else(|_| "0.0.0.0:7100".into());
    let trust_cf = std::env::var("BEHOLDER_TRUST_CF_CONNECTING_IP").is_ok_and(|v| v == "true");
    if let Err(e) = serve(&bind, AppState::new(beholder::games(), trust_cf, system_clock())).await {
        eprintln!("beholder: {e}");
        std::process::exit(1);
    }
}
