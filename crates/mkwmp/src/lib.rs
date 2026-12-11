//! MKWMP: dedicated seat servers (`server` listings).
//!
//! Besides the v2 API, MKWMP keeps the v1 API every released seat server and mod speaks
//! (`POST /beholder/v1/announce`, `GET /beholder/v1/servers`, mkwmp docs/contracts/BEHOLDER_API.md):
//! a v1 announce lands in the same directory as a v2 one, so both APIs list the same servers.

pub mod v1;

use beholder_core::game::{Game, Kind};
use beholder_core::http::AppState;
use beholder_core::wire::{Meta, MetaValue};

pub struct Mkwmp;

pub const ID: &str = "mkwmp";

impl Game for Mkwmp {
    fn id(&self) -> &'static str {
        ID
    }
    fn title(&self) -> &'static str {
        "MKWRecompMP"
    }
    fn kind(&self) -> Kind {
        Kind::Server
    }
    /// A seat server's capacity counts players across its lobbies.
    fn max_capacity(&self) -> u32 {
        100_000
    }
    /// `queued` (players waiting for a seat) is the only detail, optional.
    fn check_meta(&self, meta: &Meta) -> Result<(), &'static str> {
        for (k, v) in meta {
            match (k.as_str(), v) {
                ("queued", MetaValue::Int(n)) if (0..=100_000).contains(n) => {}
                _ => return Err("meta"),
            }
        }
        Ok(())
    }
    fn routes(&self, state: AppState) -> Option<axum::Router> {
        Some(v1::router(state))
    }
}
