//! The game list the `beholder` binary serves.

use std::sync::Arc;

use beholder_core::game::Game;

pub fn games() -> Vec<Arc<dyn Game>> {
    vec![
        Arc::new(beholder_mkwmp::Mkwmp),
        Arc::new(beholder_forzamp::ForzaMp),
        Arc::new(beholder_metroidcoop::MetroidCoop),
        Arc::new(beholder_goldeneyemp::GoldeneyeMp),
    ]
}
