//! The game list the `beholder` binary serves: games.toml (built in, or `BEHOLDER_GAMES`), with
//! `builtin` entries mapped to the game crates.

use std::collections::HashSet;
use std::sync::Arc;

use beholder_core::defined::{Defined, GamesFile};
use beholder_core::game::Game;

pub const DEFAULT_GAMES: &str = include_str!("../games.toml");

pub fn games_from_toml(s: &str) -> Result<Vec<Arc<dyn Game>>, String> {
    let f: GamesFile = toml::from_str(s).map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let mut out: Vec<Arc<dyn Game>> = Vec::new();
    for d in &f.game {
        if !seen.insert(d.id.clone()) {
            return Err(format!("game `{}` is defined twice", d.id));
        }
        let g: Arc<dyn Game> = match d.builtin.as_deref() {
            Some("mkwmp") => Arc::new(beholder_mkwmp::Mkwmp),
            Some(other) => return Err(format!("game `{}`: unknown builtin `{other}`", d.id)),
            None => Arc::new(Defined::new(d)?),
        };
        if g.id() != d.id {
            return Err(format!("game `{}`: builtin `{}` has id `{}`", d.id, d.builtin.as_deref().unwrap_or(""), g.id()));
        }
        out.push(g);
    }
    if out.is_empty() {
        return Err("no games defined".into());
    }
    Ok(out)
}

/// The built-in games.toml (always valid: a test checks it).
pub fn games() -> Vec<Arc<dyn Game>> {
    games_from_toml(DEFAULT_GAMES).expect("built-in games.toml")
}

/// The relay pass-signing key: a file holding the 32-byte seed in base64 (`beholder-relay keygen`).
pub fn relay_key(path: &str) -> Result<ed25519_dalek::SigningKey, String> {
    use base64::Engine;
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let seed: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("not a base64 32-byte seed")?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}
