//! The games that the `beholder` binary serves: the operator's games.toml, and the network's apps ([`apps`]).

pub mod apps;

use std::collections::HashSet;
use std::sync::Arc;

use beholder_core::defined::{Defined, GamesFile};
use beholder_core::game::Game;

pub fn games_from_toml(s: &str) -> Result<Vec<Arc<dyn Game>>, String> {
    let f: GamesFile = toml::from_str(s).map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let mut out: Vec<Arc<dyn Game>> = Vec::new();
    for d in &f.game {
        for id in std::iter::once(&d.id).chain(&d.aliases) {
            if !seen.insert(id.clone()) {
                return Err(format!("game id `{id}` is defined twice"));
            }
        }
        out.push(Arc::new(Defined::new(d)?));
    }
    if f.game.iter().filter(|d| d.v1.is_some()).count() > 1 {
        return Err("only one game can have the first API (v1)".into());
    }
    if out.is_empty() {
        return Err("no games defined".into());
    }
    Ok(out)
}

/// The relay pass-signing key from its seed in base64 (what `beholder-relay keygen` writes).
pub fn relay_key_from(text: &str) -> Result<ed25519_dalek::SigningKey, String> {
    use base64::Engine;
    let seed: [u8; 32] = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("not a base64 32-byte seed")?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}
