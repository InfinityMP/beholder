//! What a game crate provides.

use crate::wire::{default_version_ok, Meta};

/// The two shapes a game can take on Beholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A dedicated server with a public endpoint (MKWMP, ForzaMP). Listed with its endpoint;
    /// players connect to it directly.
    Server,
    /// A game hosted by a player, usually behind a home router (BountyHunterMP, SpyAgentMP).
    /// Listed without any address; a joiner asks Beholder to introduce it to the host, and the
    /// two punch through their NATs (or meet at the relay).
    Room,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Server => "server",
            Kind::Room => "room",
        }
    }
}

/// One supported game. Everything but `id`, `title` and `kind` has a default.
pub trait Game: Send + Sync + 'static {
    /// URL id: `[a-z0-9]{1,24}` (`/v2/<id>/...`).
    fn id(&self) -> &'static str;
    /// Display name.
    fn title(&self) -> &'static str;
    /// More URL ids for the same game (a renamed game keeps its old id). They share the game's list; every
    /// signature is checked over the id the client sent.
    fn aliases(&self) -> &[&'static str] {
        &[]
    }
    fn kind(&self) -> Kind;
    /// Highest `capacity` a listing may claim.
    fn max_capacity(&self) -> u32 {
        64
    }
    /// The `version` rule (default: 1-32 chars of `[A-Za-z0-9.+-]`).
    fn version_ok(&self, v: &str) -> bool {
        default_version_ok(v)
    }
    /// Game-specific checks on `meta`, after the generic rules. `Err(field)` refuses it.
    fn check_meta(&self, _meta: &Meta) -> Result<(), &'static str> {
        Ok(())
    }
    /// Whether a joiner on `joiner_version` can play in a room on `host_version`.
    fn compatible(&self, host_version: &str, joiner_version: &str) -> bool {
        host_version == joiner_version
    }
    /// Extra routes (MKWMP keeps its v1 API this way).
    fn routes(&self, _state: crate::http::AppState) -> Option<axum::Router> {
        None
    }
}
