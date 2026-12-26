//! The first API (`POST /beholder/v1/announce`, `GET /beholder/v1/servers`), from when a Beholder had one game. That game's released
//! servers and mods still speak it, so its entry in games.toml says `v1`: the first line of the text they sign. What comes in here
//! lands in the same list as v2's, and both show the same servers.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::directory::Op;
use crate::http::{invalid, refused, rejected, AppState};
use crate::time::rfc3339;
use crate::wire::{self, Meta, MetaValue, Reject, MAX_BODY, SKEW_SECS};

pub const KIND_SERVER: &str = "server";
pub const MAX_COUNT: u32 = 100_000;

/// `POST /beholder/v1/announce` body. Unknown fields are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Announce {
    pub kind: String,
    pub public_key: String,
    pub endpoint: String,
    pub name: String,
    pub region: String,
    pub version: String,
    pub capacity: u32,
    pub seated: u32,
    pub queued: u32,
    pub issued_at: u64,
    pub signature: String,
}

impl Announce {
    /// The signed text: the domain (the game's `v1`) and every field but the signature, one per line.
    pub fn message(&self, domain: &str) -> String {
        [
            domain,
            &self.kind,
            &self.public_key,
            &self.endpoint,
            &self.name,
            &self.region,
            &self.version,
            &self.capacity.to_string(),
            &self.seated.to_string(),
            &self.queued.to_string(),
            &self.issued_at.to_string(),
        ]
        .join("\n")
    }

    /// Sign (tests and tools; seat servers sign with their own copy of this layout).
    pub fn signed(domain: &str, key: &SigningKey, mut a: Announce) -> Announce {
        a.public_key = wire::public_key_b64(key);
        a.signature = B64.encode(key.sign(a.message(domain).as_bytes()).to_bytes());
        a
    }

    /// The v1 rules, then the clock, then the signature.
    pub fn check(&self, domain: &str, now_secs: u64) -> Result<(), Reject> {
        if self.kind != KIND_SERVER {
            return Err(Reject::Invalid("kind"));
        }
        let key = wire::decode_key(&self.public_key).ok_or(Reject::Invalid("publicKey"))?;
        if !wire::valid_endpoint(&self.endpoint) {
            return Err(Reject::Invalid("endpoint"));
        }
        if !wire::name_ok(&self.name, 48, false) {
            return Err(Reject::Invalid("name"));
        }
        if !wire::region_ok(&self.region) {
            return Err(Reject::Invalid("region"));
        }
        if !wire::default_version_ok(&self.version) {
            return Err(Reject::Invalid("version"));
        }
        if self.capacity == 0 || self.capacity > MAX_COUNT {
            return Err(Reject::Invalid("capacity"));
        }
        if self.seated > self.capacity {
            return Err(Reject::Invalid("seated"));
        }
        if self.queued > MAX_COUNT {
            return Err(Reject::Invalid("queued"));
        }
        if self.issued_at.abs_diff(now_secs) > SKEW_SECS {
            return Err(Reject::Stale);
        }
        let sig: [u8; 64] = B64.decode(&self.signature).ok().and_then(|b| b.try_into().ok()).ok_or(Reject::Invalid("signature"))?;
        key.verify(self.message(domain).as_bytes(), &Signature::from_bytes(&sig)).map_err(|_| Reject::Signature)
    }

    /// The same listing in v2 terms.
    pub fn to_v2(&self) -> wire::Announce {
        wire::Announce {
            public_key: self.public_key.clone(),
            issued_at: self.issued_at,
            name: self.name.clone(),
            region: self.region.clone(),
            version: self.version.clone(),
            players: self.seated,
            capacity: self.capacity,
            meta: Meta::from([("queued".to_string(), MetaValue::Int(i64::from(self.queued)))]),
            endpoint: Some(self.endpoint.clone()),
            identity: None,
            candidates: Vec::new(),
            nat: None,
        }
    }
}

/// What a v1 list shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    pub public_key: String,
    pub name: String,
    pub endpoint: String,
    pub region: String,
    pub version: String,
    pub capacity: u32,
    pub seated: u32,
    pub queued: u32,
    pub first_seen: String,
    pub last_seen: String,
}

/// Whose API it is: the game's id, and its domain.
struct First {
    game: &'static str,
    domain: &'static str,
}

type Shared = (AppState, Arc<First>);

pub fn router(state: AppState, game: &'static str, domain: &'static str) -> Router {
    let first = Arc::new(First { game, domain });
    Router::new().route("/beholder/v1/announce", post(announce)).route("/beholder/v1/servers", get(servers)).with_state((state, first))
}

async fn announce(State((s, first)): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Body) -> Response {
    let ip = s.ip(peer, &h);
    let now = s.now();
    if let Err(r) = s.dir().admit(Op::Announce, &ip, now) {
        return refused(r);
    }
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return crate::http::error(StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", "the body is over 4 KiB");
    };
    let Ok(a) = serde_json::from_slice::<Announce>(&bytes) else { return invalid("body") };
    if let Err(r) = a.check(first.domain, now / 1000) {
        return rejected(r);
    }
    let key = wire::listing_id(&a.public_key).expect("checked key");
    match s.dir().announce(first.game, &key, &a.to_v2(), false, &ip, now) {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(r) => refused(r),
    }
}

async fn servers(State((s, first)): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let ip = s.ip(peer, &h);
    let now = s.now();
    let items: Vec<Listing> = {
        let mut d = s.dir();
        if let Err(r) = d.admit(Op::List, &ip, now) {
            return refused(r);
        }
        d.list(first.game, now)
            .into_iter()
            .map(|e| Listing {
                public_key: e.ann.public_key.clone(),
                name: e.name.clone(),
                endpoint: e.ann.endpoint.clone().unwrap_or_default(),
                region: e.ann.region.clone(),
                version: e.ann.version.clone(),
                capacity: e.ann.capacity,
                seated: e.ann.players,
                queued: match e.ann.meta.get("queued") {
                    // what the first API promises, whatever a v2 announce said
                    Some(MetaValue::Int(n)) => (*n).clamp(0, i64::from(MAX_COUNT)) as u32,
                    _ => 0,
                },
                first_seen: rfc3339(e.first_seen / 1000),
                last_seen: rfc3339(e.last_seen / 1000),
            })
            .collect()
    };
    (
        [(header::CACHE_CONTROL, "public, max-age=10"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
        Json(json!({"items": items})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact layout that released servers sign.
    #[test]
    fn the_signed_text_stays_as_it_is() {
        let a = Announce {
            kind: "server".into(),
            public_key: "PK".into(),
            endpoint: "https://play.example.net".into(),
            name: "Example São Paulo".into(),
            region: "sa-east".into(),
            version: "1.3.0".into(),
            capacity: 50,
            seated: 3,
            queued: 0,
            issued_at: 42,
            signature: String::new(),
        };
        assert_eq!(a.message("agame-announce-v1"), "agame-announce-v1\nserver\nPK\nhttps://play.example.net\nExample São Paulo\nsa-east\n1.3.0\n50\n3\n0\n42");
    }
}
