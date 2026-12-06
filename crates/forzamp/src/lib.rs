//! ForzaMP (Infinity Horizon): self-hosted nodes, listed as `server`s with their public endpoint.

use beholder_core::game::{Game, Kind};

pub struct ForzaMp;

impl Game for ForzaMp {
    fn id(&self) -> &'static str {
        "forzamp"
    }
    fn title(&self) -> &'static str {
        "ForzaMP"
    }
    fn kind(&self) -> Kind {
        Kind::Server
    }
    /// A node runs many lobbies.
    fn max_capacity(&self) -> u32 {
        10_000
    }
}
