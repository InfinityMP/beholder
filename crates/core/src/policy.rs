//! What Beholder lists, and under which names: the operator's policy file (`BEHOLDER_POLICY`, re-read
//! when it changes). Without one, every listing keeps its own name and nothing is banned.
//!
//! ```toml
//! hide_community_names = true
//! official_keys = ["<listing id>"]       # the operator's own servers: announces signed with these keys
//!
//! [[ban]]
//! address = "198.51.100.20"              # the address a listing announces from, or its endpoint's host
//! key = "<listing id>"                   # or its key (the listing id), or both
//! note = "why, for whoever reads this file"
//! ```

use std::net::IpAddr;

use serde::Deserialize;

/// What a server that isn't official is listed as, with `hide_community_names`.
pub const COMMUNITY_NAME: &str = "Community server";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Servers (not player-hosted rooms) that aren't official are listed as [`COMMUNITY_NAME`]: their
    /// own names are never shown.
    #[serde(default)]
    pub hide_community_names: bool,
    /// The operator's own servers, by key: the listing ids (URL-safe base64 of the public key) whose
    /// signed announces make a server official, wherever it runs. Only the holder of the private key
    /// can sign one, so neither the name nor the flag can be faked, and no address is tied to it.
    #[serde(default)]
    pub official_keys: Vec<String>,
    /// Older form, by address: the client addresses the operator's own servers announce from. Prefer
    /// `official_keys`, which follows a server that moves.
    #[serde(default)]
    pub official_addresses: Vec<String>,
    /// Listings refused at announce (403 `BANNED`) and never listed.
    #[serde(default)]
    pub ban: Vec<Ban>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ban {
    /// The address a listing announces from, or its endpoint's host.
    #[serde(default)]
    pub address: Option<String>,
    /// The listing id (its key, URL-safe base64): the same server after a move.
    #[serde(default)]
    pub key: Option<String>,
    /// Why, for whoever reads the file. Never shown.
    #[serde(default)]
    pub note: String,
}

impl Policy {
    pub fn from_toml(s: &str) -> Result<Self, String> {
        let p: Policy = toml::from_str(s).map_err(|e| e.to_string())?;
        for b in &p.ban {
            let blank = |v: &Option<String>| v.as_deref().is_none_or(|v| v.trim().is_empty());
            if blank(&b.address) && blank(&b.key) {
                return Err("a [[ban]] needs an address or a key".into());
            }
        }
        Ok(p)
    }

    /// The operator's own server: listing `id` (its signed key) is in `official_keys`, or it announced
    /// from one of `official_addresses`.
    pub fn official(&self, id: &str, ip: &str) -> bool {
        self.official_keys.iter().any(|k| k.trim() == id) || self.official_addresses.iter().any(|a| same_address(a, ip))
    }

    /// Listing `id`, announced from `ip` with `endpoint`, is banned.
    pub fn banned(&self, id: &str, ip: &str, endpoint: Option<&str>) -> bool {
        let host = endpoint.and_then(endpoint_host);
        self.ban.iter().any(|b| {
            b.key.as_deref().is_some_and(|k| k.trim() == id)
                || b.address.as_deref().is_some_and(|a| same_address(a, ip) || host.is_some_and(|h| same_address(a, h)))
        })
    }

    /// The name a listing is shown under.
    pub fn shown_name<'a>(&self, name: &'a str, room: bool, id: &str, ip: &str) -> &'a str {
        if room || !self.hide_community_names || self.official(id, ip) { name } else { COMMUNITY_NAME }
    }

    /// One line for the log: never an address or a name.
    pub fn summary(&self) -> String {
        format!(
            "{} ban(s); {} official key(s), {} official address(es); community server names {}",
            self.ban.len(),
            self.official_keys.len(),
            self.official_addresses.len(),
            if self.hide_community_names { "hidden" } else { "shown" }
        )
    }
}

/// The host of `http(s)://host[:port]`.
fn endpoint_host(e: &str) -> Option<&str> {
    let rest = e.strip_prefix("https://").or_else(|| e.strip_prefix("http://"))?;
    let rest = rest.split(['/', '?', '#']).next()?;
    match rest.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => Some(h),
        _ => Some(rest),
    }
}

/// The same IP address (an IPv4-mapped IPv6 address is its IPv4 one), or the same host name.
fn same_address(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim().trim_matches(['[', ']']), b.trim().trim_matches(['[', ']']));
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => x.to_canonical() == y.to_canonical(),
        _ => a.eq_ignore_ascii_case(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy::from_toml(
            r#"
            hide_community_names = true
            official_addresses = ["203.0.113.5", "127.0.0.1"]
            [[ban]]
            address = "198.51.100.20"
            note = "a server"
            [[ban]]
            key = "KEYID"
            [[ban]]
            address = "Bad.Example.NET"
            "#,
        )
        .unwrap()
    }

    #[test]
    fn bans_match_the_key_the_sender_or_the_endpoint_host() {
        let p = policy();
        assert!(p.banned("x", "198.51.100.20", None), "announced from it");
        assert!(p.banned("x", "::ffff:198.51.100.20", None), "IPv4-mapped");
        assert!(p.banned("x", "192.0.2.1", Some("http://198.51.100.20:7000")), "listed at it");
        assert!(p.banned("x", "192.0.2.1", Some("https://bad.example.net")), "host names ignore case");
        assert!(p.banned("KEYID", "192.0.2.1", Some("http://192.0.2.1:7000")), "the same key after a move");
        assert!(!p.banned("y", "192.0.2.1", Some("http://192.0.2.1:7000")));
        assert!(!p.banned("y", "198.51.100.2", Some("http://198.51.100.200:7000")), "whole addresses only");
        assert!(!Policy::default().banned("KEYID", "198.51.100.20", None));
    }

    #[test]
    fn only_official_servers_keep_their_names() {
        let p = policy();
        assert_eq!(p.shown_name("Infinity Official", false, "k1", "203.0.113.5"), "Infinity Official");
        assert_eq!(p.shown_name("Infinity Official", false, "k1", "198.51.100.7"), COMMUNITY_NAME, "a faked name");
        assert_eq!(p.shown_name("Bob's room", true, "k1", "198.51.100.7"), "Bob's room", "rooms keep theirs");
        assert_eq!(Policy::default().shown_name("Bob's", false, "k1", "198.51.100.7"), "Bob's", "no policy: names shown");
    }

    #[test]
    fn an_official_key_is_official_from_any_address() {
        let p = Policy::from_toml("hide_community_names = true\nofficial_keys = [\"OFFICIALKEY\"]").unwrap();
        assert!(p.official("OFFICIALKEY", "198.51.100.7"), "wherever it announces from");
        assert!(p.official("OFFICIALKEY", "192.0.2.44"), "after a move");
        assert!(!p.official("OTHERKEY", "198.51.100.7"), "same address, another key");
        assert_eq!(p.shown_name("Infinity Official", false, "OFFICIALKEY", "192.0.2.44"), "Infinity Official");
        assert_eq!(p.shown_name("Infinity Official", false, "OTHERKEY", "192.0.2.44"), COMMUNITY_NAME, "a faked name");
        assert!(!Policy::default().official("OFFICIALKEY", "198.51.100.7"), "no policy: nobody is official");
    }

    #[test]
    fn a_ban_needs_something_to_match() {
        assert!(Policy::from_toml("[[ban]]\nnote = \"nothing\"").is_err());
        assert!(Policy::from_toml("[[ban]]\naddress = \" \"").is_err());
        assert!(Policy::from_toml("bans = []").is_err(), "unknown fields are typos");
        assert_eq!(Policy::from_toml("").unwrap(), Policy::default());
    }
}
