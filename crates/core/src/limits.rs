//! Fixed-window rate counters.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub max: u32,
    pub window_ms: u64,
}

pub const MINUTE: u64 = 60_000;

/// What the limits count an address as: a home or a server has a whole IPv6 /64, and one IPv4 address.
pub fn household(ip: &str) -> String {
    match ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) => {
            let s = ip.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Ok(ip) => ip.to_string(),
        Err(_) => ip.to_string(),
    }
}

/// Rate-limit keys tracked at once; past it, new keys wait for the next sweep.
const MAX_COUNTERS: usize = 100_000;

/// (window start, hits) per key.
#[derive(Default)]
pub struct Counters(HashMap<String, (u64, u32)>);

impl Counters {
    /// Count one hit; `Err(ms)` = over the limit, retry after `ms`.
    pub fn take(&mut self, key: &str, l: Limit, now: u64) -> Result<(), u64> {
        if !self.0.contains_key(key) && self.0.len() >= MAX_COUNTERS {
            return Err(1_000);
        }
        let c = self.0.entry(key.to_string()).or_insert((now, 0));
        if now.saturating_sub(c.0) >= l.window_ms {
            *c = (now, 0);
        }
        if c.1 >= l.max {
            return Err((c.0 + l.window_ms).saturating_sub(now).max(1));
        }
        c.1 += 1;
        Ok(())
    }

    pub fn sweep(&mut self, now: u64) {
        self.0.retain(|_, (start, _)| now.saturating_sub(*start) < MINUTE);
    }
}
