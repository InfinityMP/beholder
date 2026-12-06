//! MetroidCoop: player-hosted co-op rooms (`room` listings), up to 4 players.
//!
//! `version` is the mod's version; joiners must match it. `meta` may carry `gameVersion` (the
//! recompilation's game version, e.g. `2.1.0`) and `ingame` (bool: playing or at the menu).

use beholder_core::game::{Game, Kind};
use beholder_core::wire::{Meta, MetaValue};

pub struct MetroidCoop;

impl Game for MetroidCoop {
    fn id(&self) -> &'static str {
        "metroidcoop"
    }
    fn title(&self) -> &'static str {
        "MetroidCoop"
    }
    fn kind(&self) -> Kind {
        Kind::Room
    }
    fn max_capacity(&self) -> u32 {
        4
    }
    fn check_meta(&self, meta: &Meta) -> Result<(), &'static str> {
        for (k, v) in meta {
            match (k.as_str(), v) {
                ("gameVersion", MetaValue::Str(_)) | ("ingame", MetaValue::Bool(_)) => {}
                _ => return Err("meta"),
            }
        }
        Ok(())
    }
}
