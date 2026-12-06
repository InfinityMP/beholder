//! `beholder-relay`: run the relay, or `beholder-relay keygen <seed-file>` to make Beholder's
//! pass-signing key (the seed goes to Beholder's BEHOLDER_RELAY_KEY_FILE; print the public key for
//! the relay's BEHOLDER_RELAY_PUBKEY).
//!
//! Environment: `BEHOLDER_RELAY_CONTROL` (default `0.0.0.0:7710`), `BEHOLDER_RELAY_PORTS` (default
//! `50000-50199`), `BEHOLDER_RELAY_PUBKEY` (base64, required).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use beholder_relay::{keygen, log, parse_ports, run, Config};

fn fail(e: &str) -> ! {
    log(e);
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("keygen") {
        let Some(path) = args.get(2) else { fail("usage: beholder-relay keygen <seed-file>") };
        if std::path::Path::new(path).exists() {
            fail(&format!("{path} exists; not overwriting"));
        }
        let (seed, public) = keygen();
        write_private(path, &seed).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
        println!("{public}");
        return;
    }
    let control = std::env::var("BEHOLDER_RELAY_CONTROL").unwrap_or_else(|_| "0.0.0.0:7710".into());
    let control: std::net::SocketAddr = control.parse().unwrap_or_else(|_| fail("BEHOLDER_RELAY_CONTROL: not ip:port"));
    let ports = std::env::var("BEHOLDER_RELAY_PORTS").unwrap_or_else(|_| "50000-50199".into());
    let ports = parse_ports(&ports).unwrap_or_else(|| fail("BEHOLDER_RELAY_PORTS: not low-high"));
    let key = std::env::var("BEHOLDER_RELAY_PUBKEY").unwrap_or_else(|_| fail("BEHOLDER_RELAY_PUBKEY is required"));
    let key = B64
        .decode(key.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
        .unwrap_or_else(|| fail("BEHOLDER_RELAY_PUBKEY: not a base64 Ed25519 public key"));
    let sock = tokio::net::UdpSocket::bind(control).await.unwrap_or_else(|e| fail(&format!("{control}: {e}")));
    let mut cfg = Config::new(control, ports, key);
    let port_count = usize::from(ports.1 - ports.0) + 1;
    cfg.max_sessions = cfg.max_sessions.min(port_count / 2);
    log(&format!("control {control}, ports {}-{}, up to {} sessions", ports.0, ports.1, cfg.max_sessions));
    tokio::select! {
        r = run(cfg, sock) => if let Err(e) = r { fail(&e.to_string()) },
        _ = shutdown() => log("stopping"),
    }
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

fn write_private(path: &str, s: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(format!("{s}\n").as_bytes())
}
