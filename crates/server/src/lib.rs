//! The game list the `beholder` binary serves: games.toml (built in, or `BEHOLDER_GAMES`), with
//! `builtin` entries mapped to the game crates.

use std::collections::HashSet;
use std::sync::Arc;

use beholder_core::defined::{aliases_of, Defined, GamesFile};
use beholder_core::game::{Game, Kind};
use beholder_core::http::AppState;
use beholder_core::wire::Meta;

pub const DEFAULT_GAMES: &str = include_str!("../games.toml");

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
        let g: Arc<dyn Game> = match d.builtin.as_deref() {
            Some("mkwmp") => aliased(Arc::new(beholder_mkwmp::Mkwmp), aliases_of(&d.id, &d.aliases)?),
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

/// A builtin game with the aliases its games.toml entry gives it (none: the game as it is).
fn aliased(game: Arc<dyn Game>, aliases: Vec<&'static str>) -> Arc<dyn Game> {
    if aliases.is_empty() { game } else { Arc::new(Aliased { game, aliases }) }
}

/// A builtin game plus aliases from games.toml; everything else is the game's own.
struct Aliased {
    game: Arc<dyn Game>,
    aliases: Vec<&'static str>,
}

impl Game for Aliased {
    fn id(&self) -> &'static str {
        self.game.id()
    }
    fn title(&self) -> &'static str {
        self.game.title()
    }
    fn aliases(&self) -> &[&'static str] {
        &self.aliases
    }
    fn kind(&self) -> Kind {
        self.game.kind()
    }
    fn max_capacity(&self) -> u32 {
        self.game.max_capacity()
    }
    fn version_ok(&self, v: &str) -> bool {
        self.game.version_ok(v)
    }
    fn check_meta(&self, meta: &Meta) -> Result<(), &'static str> {
        self.game.check_meta(meta)
    }
    fn compatible(&self, host_version: &str, joiner_version: &str) -> bool {
        self.game.compatible(host_version, joiner_version)
    }
    fn routes(&self, state: AppState) -> Option<axum::Router> {
        self.game.routes(state)
    }
}

/// The built-in games.toml (always valid: a test checks it).
pub fn games() -> Vec<Arc<dyn Game>> {
    games_from_toml(DEFAULT_GAMES).expect("built-in games.toml")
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
