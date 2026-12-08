//! The field rules that depend on the game (the bodies and signatures live in `beholder-proto`).

pub use beholder_proto::*;

use crate::game::{Game, Kind};

/// Every field rule for `game`, generic first, then the game's own.
pub fn check_announce(a: &Announce, game: &dyn Game) -> Result<(), Reject> {
    decode_key(&a.public_key).ok_or(Reject::Invalid("publicKey"))?;
    if !name_ok(&a.name, 48, false) {
        return Err(Reject::Invalid("name"));
    }
    if !region_ok(&a.region) {
        return Err(Reject::Invalid("region"));
    }
    if !game.version_ok(&a.version) {
        return Err(Reject::Invalid("version"));
    }
    if a.capacity == 0 || a.capacity > game.max_capacity() {
        return Err(Reject::Invalid("capacity"));
    }
    if a.players > a.capacity {
        return Err(Reject::Invalid("players"));
    }
    if !meta_ok(&a.meta) {
        return Err(Reject::Invalid("meta"));
    }
    match game.kind() {
        Kind::Server => {
            if !a.endpoint.as_deref().is_some_and(valid_endpoint) {
                return Err(Reject::Invalid("endpoint"));
            }
            if a.identity.as_deref().is_some_and(|i| !valid_endpoint(i)) {
                return Err(Reject::Invalid("identity"));
            }
            if !a.candidates.is_empty() || a.nat.is_some() {
                return Err(Reject::Invalid("candidates"));
            }
        }
        Kind::Room => {
            if a.endpoint.is_some() {
                return Err(Reject::Invalid("endpoint"));
            }
            if a.identity.is_some() {
                return Err(Reject::Invalid("identity"));
            }
            if !candidates_ok(&a.candidates) {
                return Err(Reject::Invalid("candidates"));
            }
            if a.nat.is_none() {
                return Err(Reject::Invalid("nat"));
            }
        }
    }
    game.check_meta(&a.meta).map_err(Reject::Invalid)
}

pub fn check_join(j: &Join, game: &dyn Game) -> Result<(), Reject> {
    decode_key(&j.public_key).ok_or(Reject::Invalid("publicKey"))?;
    if !name_ok(&j.name, 32, true) {
        return Err(Reject::Invalid("name"));
    }
    if !game.version_ok(&j.version) {
        return Err(Reject::Invalid("version"));
    }
    if !candidates_ok(&j.candidates) {
        return Err(Reject::Invalid("candidates"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    struct Room;
    impl Game for Room {
        fn id(&self) -> &'static str {
            "room"
        }
        fn title(&self) -> &'static str {
            "Room"
        }
        fn kind(&self) -> Kind {
            Kind::Room
        }
        fn max_capacity(&self) -> u32 {
            4
        }
    }

    fn room() -> Announce {
        Announce {
            public_key: public_key_b64(&SigningKey::from_bytes(&[1; 32])),
            issued_at: 100,
            name: "Samus' room".into(),
            region: "sa-east".into(),
            version: "0.2.0".into(),
            players: 1,
            capacity: 4,
            meta: Meta::from([("map".into(), MetaValue::Str("Artaria".into()))]),
            endpoint: None,
            identity: None,
            candidates: vec!["203.0.113.5:27100".into(), "192.168.1.20:27100".into()],
            nat: Some(Nat::Restricted),
        }
    }

    #[test]
    fn signatures_cover_action_game_subject_and_body() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let pk = public_key_b64(&key);
        let sig = sign(&key, "join", "metroidcoop", "abc", b"{}");
        assert_eq!(verify(&pk, &sig, "join", "metroidcoop", "abc", b"{}"), Ok(()));
        assert_eq!(verify(&pk, &sig, "join", "metroidcoop", "abd", b"{}"), Err(Reject::Signature));
        assert_eq!(verify(&pk, &sig, "join", "goldeneyemp", "abc", b"{}"), Err(Reject::Signature));
        assert_eq!(verify(&pk, &sig, "announce", "metroidcoop", "abc", b"{}"), Err(Reject::Signature));
        assert_eq!(verify(&pk, &sig, "join", "metroidcoop", "abc", b"{ }"), Err(Reject::Signature));
    }

    #[test]
    fn room_rules() {
        assert_eq!(check_announce(&room(), &Room), Ok(()));
        let mut a = room();
        a.candidates = vec!["127.0.0.1:27100".into()];
        assert_eq!(check_announce(&a, &Room), Err(Reject::Invalid("candidates")));
        let mut a = room();
        a.endpoint = Some("https://x.example.net".into());
        assert_eq!(check_announce(&a, &Room), Err(Reject::Invalid("endpoint")));
        let mut a = room();
        a.capacity = 5;
        assert_eq!(check_announce(&a, &Room), Err(Reject::Invalid("capacity")));
        let mut a = room();
        a.nat = None;
        assert_eq!(check_announce(&a, &Room), Err(Reject::Invalid("nat")));
        let mut a = room();
        a.meta.insert("bad key".into(), MetaValue::Int(1));
        assert_eq!(check_announce(&a, &Room), Err(Reject::Invalid("meta")));
        let mut a = room();
        a.identity = Some("https://id.example.net".into());
        assert_eq!(check_announce(&a, &Room), Err(Reject::Invalid("identity")));
    }

    struct Server;
    impl Game for Server {
        fn id(&self) -> &'static str {
            "server"
        }
        fn title(&self) -> &'static str {
            "Server"
        }
        fn kind(&self) -> Kind {
            Kind::Server
        }
        fn max_capacity(&self) -> u32 {
            100
        }
    }

    #[test]
    fn a_server_may_name_its_identity_provider() {
        let mut a = room();
        (a.candidates, a.nat, a.endpoint) = (vec![], None, Some("https://play.example.net:8000".into()));
        assert_eq!(check_announce(&a, &Server), Ok(()));
        a.identity = Some("https://id.example.net:7999".into());
        assert_eq!(check_announce(&a, &Server), Ok(()));
        for bad in ["https://id.example.net/", "http://192.168.1.5:7999", "https://localhost", "id.example.net"] {
            a.identity = Some(bad.into());
            assert_eq!(check_announce(&a, &Server), Err(Reject::Invalid("identity")), "{bad}");
        }
    }

    #[test]
    fn candidates() {
        for ok in ["203.0.113.5:27100", "192.168.1.20:1", "[2001:db8::1]:27077"] {
            assert!(candidate_ok(ok), "{ok}");
        }
        for bad in ["203.0.113.5", "203.0.113.5:0", "0.0.0.0:1", "127.0.0.1:5", "[::1]:5", "224.0.0.1:5", "host:5"] {
            assert!(!candidate_ok(bad), "{bad}");
        }
    }

    #[test]
    fn ids_are_url_safe() {
        let id = listing_id(&public_key_b64(&SigningKey::from_bytes(&[0xfb; 32]))).unwrap();
        assert_eq!(id.len(), 43);
        assert!(id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }

    #[test]
    fn endpoint_rules() {
        assert!(valid_endpoint("https://mkw.anarqz.dev"));
        assert!(valid_endpoint("http://216.128.169.210:7000"));
        for bad in ["https://mkw.anarqz.dev/", "http://192.168.1.5:7000", "https://localhost", "ftp://a.b"] {
            assert!(!valid_endpoint(bad), "{bad}");
        }
    }
}
