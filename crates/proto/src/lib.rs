//! Beholder's wire format: request bodies, field rules and the signatures (docs/API.md §2).
//! Shared by the server (`beholder-core`) and the game-side client (`beholder-client`).
//!
//! Every write is signed with the sender's Ed25519 key: the `Beholder-Signature` header holds the
//! base64 signature of [`signing_message`], which covers the action, the game, the subject (a
//! room id for joins and polls) and the exact body bytes. Keys are self-certifying: any key may
//! list itself, and only that key can refresh, withdraw or read the joins of its listing.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};


/// First line of every signed message.
pub const DOMAIN: &str = "beholder-v2";
/// Largest request body.
pub const MAX_BODY: usize = 4096;
/// How far `issuedAt` (or a poll's `Beholder-Time`) may be from Beholder's clock.
pub const SKEW_SECS: u64 = 120;
/// Most `candidates` in an announce or a join.
pub const MAX_CANDIDATES: usize = 4;
/// Most `meta` entries.
pub const MAX_META: usize = 8;

/// Small, flat, game-defined details shown in the list (map, mode, build...).
pub type Meta = BTreeMap<String, MetaValue>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MetaValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

/// What the sender learned about its own NAT (from two STUN servers on one socket).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Nat {
    /// Reachable without punching (public address, UPnP mapping or a forwarded port).
    Open,
    /// Same mapped port towards every peer: hole punching works.
    Restricted,
    /// A new mapped port per peer: punching usually fails, the relay carries the game.
    Symmetric,
    Unknown,
}

/// `POST /v2/<game>/announce`. List or refresh the sender's listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Announce {
    pub public_key: String,
    pub issued_at: u64,
    pub name: String,
    #[serde(default)]
    pub region: String,
    pub version: String,
    pub players: u32,
    pub capacity: u32,
    #[serde(default)]
    pub meta: Meta,
    /// Server games: `http(s)://host[:port]`, public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Room games: the host's game socket as `ip:port`, public (STUN) and LAN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    /// Room games.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<Nat>,
}

/// `POST /v2/<game>/withdraw`. Remove the sender's listing now (host closed the room).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Withdraw {
    pub public_key: String,
    pub issued_at: u64,
}

/// `POST /v2/<game>/rooms/<id>/join`. Signed with a key of the joiner's (a fresh one is fine).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Join {
    pub public_key: String,
    pub issued_at: u64,
    /// The joiner's player name, shown to the host (optional).
    #[serde(default)]
    pub name: String,
    pub version: String,
    pub candidates: Vec<String>,
    pub nat: Nat,
}

/// Why a request is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    /// The field that breaks its rule (`body` for a body that isn't the JSON shape).
    Invalid(&'static str),
    Signature,
    Stale,
}

/// The bytes that are signed: `beholder-v2\n<action>\n<game>\n<subject>\n` then the body.
pub fn signing_message(action: &str, game: &str, subject: &str, body: &[u8]) -> Vec<u8> {
    let mut m = format!("{DOMAIN}\n{action}\n{game}\n{subject}\n").into_bytes();
    m.extend_from_slice(body);
    m
}

pub fn public_key_b64(key: &SigningKey) -> String {
    B64.encode(key.verifying_key().as_bytes())
}

/// Base64 signature of [`signing_message`].
pub fn sign(key: &SigningKey, action: &str, game: &str, subject: &str, body: &[u8]) -> String {
    B64.encode(key.sign(&signing_message(action, game, subject, body)).to_bytes())
}

pub fn decode_key(s: &str) -> Option<VerifyingKey> {
    let b: [u8; 32] = B64.decode(s).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&b).ok()
}

/// Check `sig_b64` by `public_key` over the message.
pub fn verify(public_key: &str, sig_b64: &str, action: &str, game: &str, subject: &str, body: &[u8]) -> Result<(), Reject> {
    let key = decode_key(public_key).ok_or(Reject::Invalid("publicKey"))?;
    let sig: [u8; 64] = B64.decode(sig_b64.trim()).ok().and_then(|b| b.try_into().ok()).ok_or(Reject::Signature)?;
    key.verify(&signing_message(action, game, subject, body), &Signature::from_bytes(&sig)).map_err(|_| Reject::Signature)
}

/// A listing's public id: its key, URL-safe base64 without padding.
pub fn listing_id(public_key: &str) -> Option<String> {
    let b: [u8; 32] = B64.decode(public_key).ok()?.try_into().ok()?;
    Some(B64URL.encode(b))
}

pub fn fresh(issued_at: u64, now_secs: u64) -> Result<(), Reject> {
    if issued_at.abs_diff(now_secs) > SKEW_SECS {
        return Err(Reject::Stale);
    }
    Ok(())
}

pub fn default_version_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 32 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
}

pub fn name_ok(n: &str, max: usize, allow_empty: bool) -> bool {
    let c = n.chars().count();
    (allow_empty || c > 0) && c <= max && n.trim() == n && !n.chars().any(char::is_control)
}

pub fn region_ok(r: &str) -> bool {
    r.len() <= 16 && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn meta_ok(m: &Meta) -> bool {
    m.len() <= MAX_META
        && m.iter().all(|(k, v)| {
            !k.is_empty()
                && k.len() <= 24
                && k.bytes().all(|b| b.is_ascii_alphanumeric())
                && match v {
                    MetaValue::Str(s) => name_ok(s, 48, true),
                    _ => true,
                }
        })
}

/// `ip:port` (`[v6]:port`) a peer could send to: no loopback, unspecified, multicast or port 0.
/// Private addresses are fine (players on the same LAN use them).
pub fn candidate_ok(c: &str) -> bool {
    let Ok(sa) = c.parse::<SocketAddr>() else { return false };
    if sa.port() == 0 || c.len() > 64 {
        return false;
    }
    match sa.ip() {
        IpAddr::V4(ip) => !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()),
        IpAddr::V6(ip) => !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()),
    }
}

pub fn candidates_ok(c: &[String]) -> bool {
    !c.is_empty() && c.len() <= MAX_CANDIDATES && c.iter().all(|x| candidate_ok(x))
}

/// `http(s)://host[:port]`: no path (a lone `/` is not allowed either), query or user info; the
/// host a dotted ASCII DNS name or a public IPv4 literal.
pub fn valid_endpoint(e: &str) -> bool {
    let Some(rest) = e.strip_prefix("https://").or_else(|| e.strip_prefix("http://")) else { return false };
    if e.len() > 200 || rest.is_empty() || rest.bytes().any(|b| b"/?#@\\ ".contains(&b) || b.is_ascii_control()) {
        return false;
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) || !matches!(p.parse::<u32>(), Ok(1..=65535)) {
            return false;
        }
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return !(ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_documentation()
            || ip.octets()[0] == 0);
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() >= 2
        && host.len() <= 253
        && labels.iter().all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && !labels.last().unwrap().bytes().all(|b| b.is_ascii_digit())
}

