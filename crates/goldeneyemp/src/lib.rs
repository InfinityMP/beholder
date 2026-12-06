//! GoldeneyeMP: player-hosted lockstep rooms (`room` listings), up to 4 players.
//!
//! Lockstep needs identical builds, so `version` is the netcode build id and joiners must match it
//! exactly. `meta` may carry `mode` and `level` (strings), shown in the list.

use beholder_core::game::{Game, Kind};
use beholder_core::wire::{Meta, MetaValue};

pub struct GoldeneyeMp;

impl Game for GoldeneyeMp {
    fn id(&self) -> &'static str {
        "goldeneyemp"
    }
    fn title(&self) -> &'static str {
        "GoldeneyeMP"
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
                ("mode" | "level", MetaValue::Str(_)) => {}
                _ => return Err("meta"),
            }
        }
        Ok(())
    }
}
