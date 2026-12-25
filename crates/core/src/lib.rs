//! Beholder core: the game-agnostic directory behind beholder.anarqz.dev (docs/API.md).
//!
//! - [`apps`]: the games of a network with apps, by its Identity Provider's list.
//! - [`game`]: what a game provides (`Game`), and the two kinds of listing.
//! - [`defined`]: games defined in games.toml instead of code.
//! - [`wire`]: request bodies, field rules and the Ed25519 signatures.
//! - [`directory`]: listings, room join mailboxes and every limit, in memory.
//! - [`policy`]: the operator's bans, and which servers keep their names.
//! - [`http`]: the v2 HTTP API, plus any routes a game adds.
//! - [`v1`]: the first API, for the one game whose released servers and mods speak it.

pub mod apps;
pub mod defined;
pub mod directory;
pub mod game;
pub mod http;
pub mod limits;
pub mod policy;
pub mod time;
pub mod v1;
pub mod wire;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
