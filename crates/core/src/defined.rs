//! Games defined in configuration (games.toml) instead of code: id, title, kind, capacity, the
//! version rule and the `meta` keys a listing may carry.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::game::{Game, Kind};
use crate::wire::{Meta, MetaValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KindDef {
    Server,
    Room,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VersionRule {
    /// Joiners must run exactly the host's version (lockstep, size-checked packets...).
    #[default]
    Exact,
    /// Any version may join (the game sorts it out).
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetaType {
    String,
    Int,
    Bool,
}

/// One `[[game]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameDef {
    pub id: String,
    #[serde(default)]
    pub title: String,
    /// More URL ids for this game, e.g. its new id after a rename (or the old one). Same list.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub kind: Option<KindDef>,
    #[serde(default = "default_capacity")]
    pub max_capacity: u32,
    #[serde(default)]
    pub version: VersionRule,
    /// Allowed `meta` keys and their types. Absent: any meta within the generic rules.
    #[serde(default)]
    pub meta: Option<BTreeMap<String, MetaType>>,
    /// The server game whose released servers and mods still speak the first API: the first line of what they sign there
    /// (`crate::v1`). One game at most.
    #[serde(default)]
    pub v1: Option<String>,
}

fn default_capacity() -> u32 {
    64
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GamesFile {
    #[serde(default)]
    pub game: Vec<GameDef>,
}

pub fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 24 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Another name for a game. Unlike an id it may have single hyphens inside: `star-blazer`.
fn alias_ok(alias: &str) -> bool {
    alias.len() <= 24 && alias.split('-').all(id_ok)
}

/// A games.toml entry's `aliases`, checked (at most 4, each valid and other than the game's own id) and leaked once
/// at start, like the other strings the trait hands out.
fn aliases_of(id: &str, aliases: &[String]) -> Result<Vec<&'static str>, String> {
    if aliases.len() > 4 || aliases.iter().any(|a| !alias_ok(a) || a == id) {
        return Err(format!("game `{id}`: at most 4 aliases, each 1-24 of [a-z0-9], with single hyphens inside if you like, and not its own id"));
    }
    Ok(aliases.iter().map(|a| &*Box::leak(a.clone().into_boxed_str())).collect())
}

/// A configured game. The strings are leaked once at start (the trait hands out `&'static str`).
pub struct Defined {
    id: &'static str,
    title: &'static str,
    aliases: Vec<&'static str>,
    kind: Kind,
    max_capacity: u32,
    version: VersionRule,
    meta: Option<BTreeMap<String, MetaType>>,
    v1: Option<&'static str>,
}

impl Defined {
    pub fn new(d: &GameDef) -> Result<Self, String> {
        if !id_ok(&d.id) {
            return Err(format!("game id `{}`: 1-24 of [a-z0-9]", d.id));
        }
        let kind = match d.kind {
            Some(KindDef::Server) => Kind::Server,
            Some(KindDef::Room) => Kind::Room,
            None => return Err(format!("game `{}`: kind = \"server\" or \"room\"", d.id)),
        };
        if d.title.trim().is_empty() || d.title.len() > 48 {
            return Err(format!("game `{}`: a title of 1-48 chars", d.id));
        }
        if d.max_capacity == 0 {
            return Err(format!("game `{}`: max_capacity ≥ 1", d.id));
        }
        let aliases = aliases_of(&d.id, &d.aliases)?;
        if let Some(m) = &d.meta {
            if m.len() > crate::wire::MAX_META || m.keys().any(|k| k.is_empty() || k.len() > 24 || !k.bytes().all(|b| b.is_ascii_alphanumeric())) {
                return Err(format!("game `{}`: at most {} meta keys of [A-Za-z0-9]{{1,24}}", d.id, crate::wire::MAX_META));
            }
        }
        if d.v1.as_ref().is_some_and(|v| kind != Kind::Server || v.is_empty() || v.len() > 64 || !v.bytes().all(|b| b.is_ascii_graphic())) {
            return Err(format!("game `{}`: v1 is the first line that a server game's v1 announcements sign", d.id));
        }
        Ok(Self {
            id: Box::leak(d.id.clone().into_boxed_str()),
            title: Box::leak(d.title.clone().into_boxed_str()),
            aliases,
            kind,
            max_capacity: d.max_capacity,
            version: d.version,
            meta: d.meta.clone(),
            v1: d.v1.as_ref().map(|v| &*Box::leak(v.clone().into_boxed_str())),
        })
    }
}

impl Game for Defined {
    fn id(&self) -> &'static str {
        self.id
    }
    fn title(&self) -> &'static str {
        self.title
    }
    fn aliases(&self) -> &[&'static str] {
        &self.aliases
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn max_capacity(&self) -> u32 {
        self.max_capacity
    }
    fn check_meta(&self, meta: &Meta) -> Result<(), &'static str> {
        let Some(allowed) = &self.meta else { return Ok(()) };
        for (k, v) in meta {
            let ok = matches!(
                (allowed.get(k), v),
                (Some(MetaType::String), MetaValue::Str(_)) | (Some(MetaType::Int), MetaValue::Int(_)) | (Some(MetaType::Bool), MetaValue::Bool(_))
            );
            if !ok {
                return Err("meta");
            }
        }
        Ok(())
    }
    fn compatible(&self, host_version: &str, joiner_version: &str) -> bool {
        match self.version {
            VersionRule::Exact => host_version == joiner_version,
            VersionRule::Any => true,
        }
    }
    fn routes(&self, state: crate::http::AppState) -> Option<axum::Router> {
        self.v1.map(|domain| crate::v1::router(state, self.id, domain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_defined_room_game_checks_its_meta() {
        let f: GamesFile = toml::from_str(
            r#"
            [[game]]
            id = "roomgame"
            title = "Room Game"
            kind = "room"
            max_capacity = 4
            [game.meta]
            gameVersion = "string"
            ingame = "bool"
            "#,
        )
        .unwrap();
        let g = Defined::new(&f.game[0]).unwrap();
        assert_eq!((g.id(), g.kind(), g.max_capacity()), ("roomgame", Kind::Room, 4));
        let ok = Meta::from([("ingame".into(), MetaValue::Bool(true))]);
        assert_eq!(g.check_meta(&ok), Ok(()));
        let bad = Meta::from([("ingame".into(), MetaValue::Str("yes".into()))]);
        assert_eq!(g.check_meta(&bad), Err("meta"));
        assert!(!g.compatible("0.2.0", "0.2.1"));
    }

    #[test]
    fn an_alias_may_have_hyphens_and_an_id_may_not() {
        let with = |id: &str, alias: &str| {
            let f: GamesFile = toml::from_str(&format!("[[game]]\nid = \"{id}\"\ntitle = \"x\"\nkind = \"server\"\naliases = [\"{alias}\"]")).unwrap();
            Defined::new(&f.game[0]).map(|g| g.aliases().to_vec())
        };
        assert_eq!(with("blazer", "star-blazer-2"), Ok(vec!["star-blazer-2"]));
        for no in ["-blazer", "blazer-", "star--blazer", "-", "", "star_blazer", "a-very-long-name-of-a-game"] {
            assert!(with("blazer", no).is_err(), "{no}");
        }
        assert!(with("star-blazer", "blazer").is_err());
    }

    #[test]
    fn bad_definitions_are_refused() {
        for t in [
            r#"[[game]]
id = "Bad"
title = "x"
kind = "room""#,
            r#"[[game]]
id = "x"
title = "x""#,
            r#"[[game]]
id = "x"
title = "x"
kind = "room"
max_capacity = 0"#,
            r#"[[game]]
id = "x"
title = "x"
kind = "room"
aliases = ["x"]"#,
            r#"[[game]]
id = "x"
title = "x"
kind = "room"
aliases = ["Bad-Id"]"#,
            r#"[[game]]
id = "x"
title = "x"
kind = "room"
v1 = "x-announce-v1""#,
            r#"[[game]]
id = "x"
title = "x"
kind = "server"
v1 = "two\nlines""#,
        ] {
            let f: GamesFile = toml::from_str(t).unwrap();
            assert!(Defined::new(&f.game[0]).is_err(), "{t}");
        }
        assert!(toml::from_str::<GamesFile>("[[game]]\nid = \"x\"\nwhat = 1").is_err());
    }
}
