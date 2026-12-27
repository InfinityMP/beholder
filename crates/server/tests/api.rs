//! The whole API through the router: the first API next to v2, and a room join end to end.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use beholder_core::game::Game;
use beholder_core::http::{router, AppState, Relay};
use beholder_core::wire::{self, Announce, Join, Meta, Nat};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const NOW_S: u64 = 1_800_000_000;

/// games.example.toml's: made up.
fn games() -> Vec<Arc<dyn Game>> {
    beholder::games_from_toml(include_str!("../games.example.toml")).unwrap()
}

fn relay_key() -> SigningKey {
    SigningKey::from_bytes(&[11; 32])
}

fn app() -> Router {
    let t = Arc::new(AtomicU64::new(NOW_S * 1000));
    let state = AppState::new(games(), false, Arc::new(move || t.load(Ordering::Relaxed)))
        .with_relay(Relay { addr: "203.0.113.9:7710".into(), key: relay_key() });
    router(state).layer(MockConnectInfo(SocketAddr::from(([198, 51, 100, 7], 4000))))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let st = res.status();
    let b = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn post(uri: &str, body: Vec<u8>, sig: Option<String>) -> Request<Body> {
    let mut r = Request::post(uri).header("content-type", "application/json");
    if let Some(s) = sig {
        r = r.header("beholder-signature", s);
    }
    r.body(Body::from(body)).unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

#[tokio::test]
async fn v1_and_v2_list_the_same_servers() {
    let app = app();
    let key = SigningKey::from_bytes(&[3; 32]);
    let a = beholder_core::v1::Announce::signed("firstgame-announce-v1",
        &key,
        beholder_core::v1::Announce {
            kind: "server".into(),
            public_key: String::new(),
            endpoint: "https://play.example.net".into(),
            name: "Example Official".into(),
            region: "sa-east".into(),
            version: "1.8.0".into(),
            capacity: 50,
            seated: 7,
            queued: 2,
            issued_at: NOW_S,
            signature: String::new(),
        },
    );
    let (st, _) = send(&app, post("/beholder/v1/announce", serde_json::to_vec(&a).unwrap(), None)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, v1) = send(&app, get("/beholder/v1/servers")).await;
    assert_eq!(st, StatusCode::OK);
    let s = &v1["items"][0];
    assert_eq!((s["name"].as_str(), s["seated"].as_u64(), s["queued"].as_u64()), (Some("Example Official"), Some(7), Some(2)));
    assert_eq!(s["endpoint"], "https://play.example.net");

    let (_, v2) = send(&app, get("/v2/firstgame/listings")).await;
    assert_eq!(v2["kind"], "server");
    assert_eq!(v2["items"][0]["players"], 7);
    assert_eq!(v2["items"][0]["meta"]["queued"], 2);

    // A tampered v1 announce is refused.
    let mut bad = a.clone();
    bad.seated = 8;
    let (st, _) = send(&app, post("/beholder/v1/announce", serde_json::to_vec(&bad).unwrap(), None)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

/// A renamed game: a v2 announce through its new id is in the same list, which the first API shows too.
#[tokio::test]
async fn the_first_apis_game_takes_its_alias_and_v1_lists_it() {
    let app = app();
    let key = SigningKey::from_bytes(&[23; 32]);
    let body = seat_announce(&key, "https://new.example.net", None);
    let (st, _) = send(&app, post("/v2/renamedfirst/announce", body.clone(), Some(wire::sign(&key, "announce", "firstgame", "", &body)))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "signed over the other id");
    let (st, r) = send(&app, post("/v2/renamedfirst/announce", body.clone(), Some(wire::sign(&key, "announce", "renamedfirst", "", &body)))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    for game in ["firstgame", "renamedfirst"] {
        let (_, list) = send(&app, get(&format!("/v2/{game}/listings"))).await;
        assert_eq!((list["game"].as_str(), list["kind"].as_str()), (Some(game), Some("server")));
        assert_eq!(list["items"][0]["endpoint"], "https://new.example.net", "{game}");
    }
    let (st, v1) = send(&app, get("/beholder/v1/servers")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v1["items"][0]["endpoint"], "https://new.example.net");
    // The first API's clients were promised a count from 0 to 100000, whatever a v2 announce says.
    for (at, queued, shown) in [(1, 4_000_000_000i64, 100_000), (2, -1, 0), (3, 12, 12)] {
        let mut v: Value = serde_json::from_slice(&body).unwrap();
        (v["issuedAt"], v["meta"]["queued"]) = ((NOW_S + at).into(), queued.into());
        let body = serde_json::to_vec(&v).unwrap();
        let (st, r) = send(&app, post("/v2/firstgame/announce", body.clone(), Some(wire::sign(&key, "announce", "firstgame", "", &body)))).await;
        assert_eq!(st, StatusCode::OK, "{r}");
        let (_, v1) = send(&app, get("/beholder/v1/servers")).await;
        assert_eq!(v1["items"][0]["queued"], shown);
    }
    let (_, games) = send(&app, get("/v2/games")).await;
    let items = games["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    let m = items.iter().find(|g| g["id"] == "firstgame").unwrap();
    assert_eq!((m["title"].as_str(), m["aliases"][0].as_str(), m["listed"].as_u64()), (Some("The First Game"), Some("renamedfirst"), Some(1)));
}

#[tokio::test]
async fn a_room_is_listed_without_addresses_and_a_join_reaches_the_host() {
    let app = app();
    let host = SigningKey::from_bytes(&[5; 32]);
    let ann = Announce {
        public_key: wire::public_key_b64(&host),
        issued_at: NOW_S,
        name: "Ann".into(),
        region: "sa-east".into(),
        version: "0.2.0".into(),
        players: 1,
        capacity: 4,
        meta: Meta::new(),
        endpoint: None,
        identity: None,
        candidates: vec!["203.0.113.5:27100".into(), "192.168.1.20:27100".into()],
        nat: Some(Nat::Restricted),
    };
    let body = serde_json::to_vec(&ann).unwrap();
    // Unsigned, then signed for another game: refused.
    assert_eq!(send(&app, post("/v2/roomgame/announce", body.clone(), None)).await.0, StatusCode::UNAUTHORIZED);
    let wrong = wire::sign(&host, "announce", "plaingame", "", &body);
    assert_eq!(send(&app, post("/v2/roomgame/announce", body.clone(), Some(wrong))).await.0, StatusCode::UNAUTHORIZED);
    // A room game refuses an endpoint-less server shape the other way round too.
    assert_eq!(send(&app, post("/v2/firstgame/announce", body.clone(), Some(wire::sign(&host, "announce", "firstgame", "", &body)))).await.0, StatusCode::BAD_REQUEST);

    let sig = wire::sign(&host, "announce", "roomgame", "", &body);
    let (st, r) = send(&app, post("/v2/roomgame/announce", body, Some(sig))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let id = r["id"].as_str().unwrap().to_string();

    let (_, list) = send(&app, get("/v2/roomgame/listings")).await;
    let item = &list["items"][0];
    assert_eq!(item["id"], id.as_str());
    assert!(item.get("candidates").is_none() && item.get("publicKey").is_none(), "{item}");
    assert_eq!(send(&app, get("/v2/plaingame/listings")).await.1["items"].as_array().unwrap().len(), 0);

    // The host waits for joins...
    let poll = {
        let app = app.clone();
        let host = host.clone();
        let id = id.clone();
        tokio::spawn(async move {
            let t = NOW_S.to_string();
            let req = Request::get(format!("/v2/roomgame/rooms/{id}/joins?wait=5"))
                .header("beholder-key", wire::public_key_b64(&host))
                .header("beholder-time", &t)
                .header("beholder-signature", wire::sign(&host, "joins", "roomgame", &id, t.as_bytes()))
                .body(Body::empty())
                .unwrap();
            send(&app, req).await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // ...a joiner on another version is turned away, the right one gets the host's candidates...
    let joiner = SigningKey::from_bytes(&[6; 32]);
    let mut j = Join {
        public_key: wire::public_key_b64(&joiner),
        issued_at: NOW_S,
        name: "Bob".into(),
        version: "0.1.9".into(),
        candidates: vec!["198.51.100.7:40001".into()],
        nat: Nat::Restricted,
    };
    let jb = serde_json::to_vec(&j).unwrap();
    let uri = format!("/v2/roomgame/rooms/{id}/join");
    let (st, r) = send(&app, post(&uri, jb.clone(), Some(wire::sign(&joiner, "join", "roomgame", &id, &jb)))).await;
    assert_eq!((st, r["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("INCOMPATIBLE")));
    j.version = "0.2.0".into();
    let jb = serde_json::to_vec(&j).unwrap();
    let (st, r) = send(&app, post(&uri, jb.clone(), Some(wire::sign(&joiner, "join", "roomgame", &id, &jb)))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["host"]["candidates"][0], "203.0.113.5:27100");

    // ...and the waiting poll wakes with the joiner's candidates.
    let (st, got) = poll.await.unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["items"][0]["joinId"], r["joinId"]);
    assert_eq!(got["items"][0]["candidates"][0], "198.51.100.7:40001");
    assert_eq!(got["items"][0]["name"], "Bob");
    assert_eq!(got["items"][0]["key"], wire::listing_id(&wire::public_key_b64(&joiner)).unwrap().as_str());

    // Both sides got a relay pass for the same session, each for its own role.
    let rk = relay_key().verifying_key();
    let pass = |v: &Value| {
        assert_eq!(v["addr"], "203.0.113.9:7710");
        wire::relay::check(v["token"].as_str().unwrap(), &rk, NOW_S).expect("valid pass")
    };
    let (jp, hp) = (pass(&r["relay"]), pass(&got["items"][0]["relay"]));
    assert_eq!((jp.role, hp.role), (wire::relay::JOINER, wire::relay::HOST));
    assert_eq!(jp.sid, hp.sid);
    assert_eq!(jp.exp, NOW_S + 120);

    // Only the host's key may poll.
    let t = NOW_S.to_string();
    let req = Request::get(format!("/v2/roomgame/rooms/{id}/joins"))
        .header("beholder-key", wire::public_key_b64(&joiner))
        .header("beholder-time", &t)
        .header("beholder-signature", wire::sign(&joiner, "joins", "roomgame", &id, t.as_bytes()))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::FORBIDDEN);

    // Withdrawn: gone from the list.
    let w = serde_json::to_vec(&serde_json::json!({"publicKey": wire::public_key_b64(&host), "issuedAt": NOW_S})).unwrap();
    let (st, _) = send(&app, post("/v2/roomgame/withdraw", w.clone(), Some(wire::sign(&host, "withdraw", "roomgame", "", &w)))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(send(&app, get("/v2/roomgame/listings")).await.1["items"].as_array().unwrap().len(), 0);
    let (_, games) = send(&app, get("/v2/games")).await;
    assert_eq!(games["items"].as_array().unwrap().len(), 5);
}

/// A room with much to say: `<version>+<mode>`, up to 64 places, its key, its code (a launcher joins by it) and six 48-char
/// pieces of details.
#[tokio::test]
async fn a_room_lists_with_its_key_and_details() {
    let app = app();
    let host = SigningKey::from_bytes(&[31; 32]);
    let mut meta = Meta::from([
        ("key".into(), wire::MetaValue::Str("k".repeat(43))),
        ("code".into(), wire::MetaValue::Str("ABCD-1234".into())),
    ]);
    for i in 0..6 {
        meta.insert(format!("r{i}"), wire::MetaValue::Str("A".repeat(48)));
    }
    let mut ann = Announce {
        public_key: wire::public_key_b64(&host),
        issued_at: NOW_S,
        name: "Host".into(),
        region: "sa-east".into(),
        version: "0.1.0+classic".into(),
        players: 1,
        capacity: 64,
        meta,
        endpoint: None,
        identity: None,
        candidates: vec!["203.0.113.5:28960".into()],
        nat: Some(Nat::Restricted),
    };
    let announce = |a: &Announce| {
        let body = serde_json::to_vec(a).unwrap();
        let sig = wire::sign(&host, "announce", "bigrooms", "", &body);
        post("/v2/bigrooms/announce", body, Some(sig))
    };
    let (st, r) = send(&app, announce(&ann)).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let (_, list) = send(&app, get("/v2/bigrooms/listings")).await;
    assert_eq!((list["kind"].as_str(), list["items"][0]["version"].as_str()), (Some("room"), Some("0.1.0+classic")));
    assert_eq!(list["items"][0]["meta"]["r5"].as_str().map(str::len), Some(48));
    assert_eq!(list["items"][0]["meta"]["code"], "ABCD-1234");

    // More places than the game allows, a key it doesn't know (there is no r6), or a piece over 48: refused.
    ann.capacity = 65;
    assert_eq!(send(&app, announce(&ann)).await.0, StatusCode::BAD_REQUEST);
    ann.capacity = 64;
    ann.meta.remove("code");
    ann.meta.insert("r6".into(), wire::MetaValue::Str("A".into()));
    assert_eq!(send(&app, announce(&ann)).await.0, StatusCode::BAD_REQUEST);
    ann.meta.remove("r6");
    ann.meta.insert("code".into(), wire::MetaValue::Str("ABCD-1234".into()));
    ann.meta.insert("r0".into(), wire::MetaValue::Str("A".repeat(49)));
    assert_eq!(send(&app, announce(&ann)).await.0, StatusCode::BAD_REQUEST);
}

/// The body a seat server sends, plus `identity` when given.
fn seat_announce(key: &SigningKey, endpoint: &str, identity: Option<&str>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "publicKey": wire::public_key_b64(key),
        "issuedAt": NOW_S,
        "name": "EXAMPLE OFFICIAL",
        "region": "sa-east",
        "version": "0.1.1",
        "players": 3,
        "capacity": 50,
        "meta": {"queued": 0},
        "endpoint": endpoint,
    });
    if let Some(i) = identity {
        v["identity"] = Value::from(i);
    }
    serde_json::to_vec(&v).unwrap()
}

#[tokio::test]
async fn one_server_lists_several_games_with_its_identity_provider() {
    let app = app();
    let key = SigningKey::from_bytes(&[7; 32]);
    let idp = "https://id.example.net:7999";
    for (game, endpoint) in [("firstgame", "https://play.example.net:8000"), ("seatgame", "https://play.example.net:8001")] {
        let body = seat_announce(&key, endpoint, Some(idp));
        let (st, r) = send(&app, post(&format!("/v2/{game}/announce"), body.clone(), Some(wire::sign(&key, "announce", game, "", &body)))).await;
        assert_eq!(st, StatusCode::OK, "{game}: {r}");
        let (_, list) = send(&app, get(&format!("/v2/{game}/listings"))).await;
        let item = &list["items"][0];
        assert_eq!((item["name"].as_str(), item["endpoint"].as_str(), item["identity"].as_str()), (Some("EXAMPLE OFFICIAL"), Some(endpoint), Some(idp)), "{game}");
    }

    // A server without an Identity Provider is listed without the field, as before.
    let other = SigningKey::from_bytes(&[8; 32]);
    let body = seat_announce(&other, "https://own.example.net", None);
    let (st, _) = send(&app, post("/v2/seatgame/announce", body.clone(), Some(wire::sign(&other, "announce", "seatgame", "", &body)))).await;
    assert_eq!(st, StatusCode::OK);
    let (_, list) = send(&app, get("/v2/seatgame/listings")).await;
    let plain = list["items"].as_array().unwrap().iter().find(|i| i["endpoint"] == "https://own.example.net").expect("listed");
    assert!(plain.get("identity").is_none(), "{plain}");

    // An identity that is not a public http(s)://host[:port] is refused.
    let body = seat_announce(&other, "https://own.example.net", Some("http://192.168.1.5:7999"));
    let (st, r) = send(&app, post("/v2/seatgame/announce", body.clone(), Some(wire::sign(&other, "announce", "seatgame", "", &body)))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");
}

/// A new id is an alias of the old one: one list under both, and each signature covers the id the client sent.
#[tokio::test]
async fn an_alias_is_the_same_game_and_signs_its_own_id() {
    let app = app();
    let new = SigningKey::from_bytes(&[21; 32]);
    let old = SigningKey::from_bytes(&[22; 32]);

    // Signed over the other id: refused.
    let body = seat_announce(&new, "https://new.example.net", None);
    let (st, _) = send(&app, post("/v2/renamedseat/announce", body.clone(), Some(wire::sign(&new, "announce", "seatgame", "", &body)))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // One server through each id: both lists show both, and each answer names the id it was asked by.
    let (st, r) = send(&app, post("/v2/renamedseat/announce", body.clone(), Some(wire::sign(&new, "announce", "renamedseat", "", &body)))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let body = seat_announce(&old, "https://old.example.net", None);
    let (st, r) = send(&app, post("/v2/seatgame/announce", body.clone(), Some(wire::sign(&old, "announce", "seatgame", "", &body)))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    for game in ["seatgame", "renamedseat"] {
        let (st, list) = send(&app, get(&format!("/v2/{game}/listings"))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(list["game"], game);
        let mut endpoints: Vec<&str> = list["items"].as_array().unwrap().iter().map(|i| i["endpoint"].as_str().unwrap()).collect();
        endpoints.sort();
        assert_eq!(endpoints, ["https://new.example.net", "https://old.example.net"], "{game}");
    }
    let (_, games) = send(&app, get("/v2/games")).await;
    let items = games["items"].as_array().unwrap();
    assert_eq!(items.len(), 5, "an alias is not a game of its own");
    let sf = items.iter().find(|g| g["id"] == "seatgame").unwrap();
    assert_eq!((sf["aliases"][0].as_str(), sf["listed"].as_u64()), (Some("renamedseat"), Some(2)));

    // Withdrawn through the old id, gone from the new one too.
    let w = serde_json::to_vec(&serde_json::json!({"publicKey": wire::public_key_b64(&new), "issuedAt": NOW_S})).unwrap();
    let (st, _) = send(&app, post("/v2/seatgame/withdraw", w.clone(), Some(wire::sign(&new, "withdraw", "seatgame", "", &w)))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(send(&app, get("/v2/renamedseat/listings")).await.1["items"].as_array().unwrap().len(), 1);
}

/// The network's apps: read from its Identity Provider, listed by the usual rules, and kept for the next start.
#[tokio::test(flavor = "multi_thread")]
async fn the_networks_apps_are_games_too() {
    use beholder::apps::{follow, Source};
    use std::time::Duration;
    let host = SigningKey::from_bytes(&[41; 32]);
    let ours = SigningKey::from_bytes(&[42; 32]);
    let list = |state: &str| {
        let key = wire::listing_id(&wire::public_key_b64(&ours)).unwrap();
        serde_json::json!({"apps": [
            {"id": "newgame", "kind": "game", "state": state, "rooms": true, "servers": "none", "serverKeys": [], "name": "New Game", "records": "https://records.example.net"},
            {"id": "servergame", "kind": "game", "state": "test", "rooms": false, "servers": "listed", "serverKeys": [{"publicKey": key, "shared": true}]},
            {"id": "renamedseat", "kind": "game", "state": state, "rooms": false, "servers": "anyone", "serverKeys": [], "name": "Another Name", "records": "javascript:alert(1)"},
            {"id": "scoresalone", "kind": "game", "state": state, "rooms": false, "servers": "none", "serverKeys": [], "name": "Scores", "records": "https://scores.example.net"},
            {"id": "nothing", "kind": "game", "state": state, "rooms": false, "servers": "none", "serverKeys": [], "name": "Nothing"},
        ]})
        .to_string()
    };
    let sent = Arc::new(std::sync::Mutex::new(Some(list("public"))));
    let empties = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (answer, seen) = (sent.clone(), empties.clone());
    let provider = Router::new().route(
        "/identity/v1/apps",
        axum::routing::get(move || async move {
            let text = answer.lock().unwrap().clone();
            seen.fetch_add(text.as_ref().is_some_and(|t| t.len() < 20) as u32, std::sync::atomic::Ordering::SeqCst);
            text.ok_or(StatusCode::BAD_GATEWAY)
        }),
    );
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let identity = format!("http://{}", tcp.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(tcp, provider).await });
    let file = |name: &str| std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_file(file("apps.json"));
    let start = |name: &str| {
        let state = AppState::new(games(), false, Arc::new(|| NOW_S * 1000));
        follow(Source { identity: identity.clone(), file: file(name), every: Duration::from_millis(20) }, state.clone());
        router(state).layer(MockConnectInfo(SocketAddr::from(([198, 51, 100, 7], 4000))))
    };
    let until = |app: Router, uri: &'static str, want: StatusCode| async move {
        for _ in 0..500 {
            if send(&app, get(uri)).await.0 == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{uri} never answered {want}");
    };
    let room = serde_json::to_vec(&serde_json::json!({
        "publicKey": wire::public_key_b64(&host), "issuedAt": NOW_S, "name": "Ann", "region": "", "version": "1.0.0", "players": 1,
        "capacity": 4, "meta": {}, "candidates": ["203.0.113.5:1000"], "nat": "open",
    }))
    .unwrap();
    let announce = || post("/v2/newgame/announce", room.clone(), Some(wire::sign(&host, "announce", "newgame", "", &room)));

    let app = start("apps.json");
    until(app.clone(), "/v2/newgame/listings", StatusCode::OK).await;
    let (st, r) = send(&app, announce()).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(send(&app, get("/v2/newgame/listings")).await.1["items"][0]["name"], "Ann");
    let records = async |at: &'static str| send(&app, get(at)).await.1.get("records").cloned();
    assert_eq!(records("/v2/newgame/listings").await, Some("https://records.example.net".into()));
    for none in ["/v2/servergame/listings", "/v2/renamedseat/listings", "/v2/firstgame/listings"] {
        assert_eq!(records(none).await, Some("".into()), "{none}");
    }
    let (st, r) = send(&app, get("/v2/scoresalone/listings")).await;
    assert_eq!((st, r), (StatusCode::OK, serde_json::json!({"game": "scoresalone", "kind": "server", "items": [], "records": "https://scores.example.net"})));
    assert_eq!(send(&app, get("/v2/nothing/listings")).await.0, StatusCode::NOT_FOUND);
    let alone = router(AppState::new(games(), false, Arc::new(|| NOW_S * 1000))).layer(MockConnectInfo(SocketAddr::from(([198, 51, 100, 7], 4000))));
    assert_eq!(send(&alone, get("/v2/firstgame/listings")).await.1.get("records"), None, "it knows of no app");
    let (_, games) = send(&app, get("/v2/games")).await;
    let items = games["items"].as_array().unwrap();
    assert_eq!(items.len(), 6, "the one in test isn't shown, and the configured game is there once");
    assert_eq!((&items[0]["title"], &items[5]["title"]), (&Value::from("The First Game"), &Value::from("New Game")));

    // A server with the app's secret is official; another is told why it isn't listed.
    for (key, want) in [(&ours, StatusCode::OK), (&host, StatusCode::FORBIDDEN)] {
        let body = seat_announce(key, "https://play.example.net", None);
        let (st, r) = send(&app, post("/v2/servergame/announce", body.clone(), Some(wire::sign(key, "announce", "servergame", "", &body)))).await;
        assert_eq!(st, want, "{r}");
        assert!(st == StatusCode::OK || r["error"]["code"] == "SERVER_NOT_REGISTERED", "{r}");
    }
    // The same secret is on a second one, which stands beside it until it closes.
    let announce_at = |at: &str| {
        let body = seat_announce(&ours, at, None);
        post("/v2/servergame/announce", body.clone(), Some(wire::sign(&ours, "announce", "servergame", "", &body)))
    };
    let second = "https://play2.example.net";
    let (st, r) = send(&app, announce_at(second)).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let listed = async || send(&app, get("/v2/servergame/listings")).await.1["items"].as_array().unwrap().clone();
    let items = listed().await;
    assert!(items.len() == 2 && items.iter().all(|i| i["official"] == true) && items.iter().any(|i| i["id"] == r["id"] && i["endpoint"] == second), "{items:?}");
    let bye = serde_json::to_vec(&serde_json::json!({"publicKey": wire::public_key_b64(&ours), "issuedAt": NOW_S, "endpoint": second})).unwrap();
    send(&app, post("/v2/servergame/withdraw", bye.clone(), Some(wire::sign(&ours, "withdraw", "servergame", "", &bye)))).await;
    let items = listed().await;
    assert!(items.len() == 1 && items[0]["endpoint"] == "https://play.example.net", "{items:?}");
    let body = seat_announce(&ours, "https://play.example.net", None);
    let (st, r) = send(&app, post("/v2/newgame/announce", body.clone(), Some(wire::sign(&ours, "announce", "newgame", "", &body)))).await;
    assert_eq!((st, r["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("APP_LISTS_ROOMS")), "a server of a game with rooms");

    // The Identity Provider is away: the list stays, for a Beholder that starts now too.
    *sent.lock().unwrap() = None;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(send(&app, get("/v2/newgame/listings")).await.1["items"].as_array().unwrap().len(), 1);
    std::fs::copy(file("apps.json"), file("apps-next.json")).unwrap();
    let app = start("apps-next.json");
    assert_eq!(send(&app, announce()).await.0, StatusCode::OK);

    // Paused: its rooms go, and none come. A game of games.toml is closed the same way, under any of its ids.
    let closed = |app: Router, want: Value| async move {
        for _ in 0..500 {
            if send(&app, get("/v2/newgame/listings")).await.1["closed"] == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the list is never {want}");
    };
    *sent.lock().unwrap() = Some(list("paused"));
    closed(app.clone(), "APP_PAUSED".into()).await;
    assert_eq!(send(&app, get("/v2/newgame/listings")).await.1["items"], serde_json::json!([]));
    let (st, r) = send(&app, announce()).await;
    assert_eq!((st, r["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("APP_PAUSED")));
    let join = serde_json::to_vec(&serde_json::json!({
        "publicKey": wire::public_key_b64(&ours), "issuedAt": NOW_S, "name": "Bob", "version": "1.0.0",
        "candidates": ["203.0.113.6:1000"], "nat": "open",
    }))
    .unwrap();
    let (st, r) = send(&app, post("/v2/newgame/rooms/x/join", join.clone(), Some(wire::sign(&ours, "join", "newgame", "x", &join)))).await;
    assert_eq!((st, r["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("APP_PAUSED")));
    assert_eq!(send(&app, get("/v2/seatgame/listings")).await.1["closed"], "APP_PAUSED");
    let (_, games) = send(&app, get("/v2/games")).await;
    let ids: Vec<&str> = games["items"].as_array().unwrap().iter().map(|g| g["id"].as_str().unwrap()).collect();
    assert!(ids.len() == 4 && !ids.contains(&"seatgame") && !ids.contains(&"newgame"), "{ids:?}");

    // The end of the pause. And an empty list isn't believed until it keeps coming.
    *sent.lock().unwrap() = Some(list("public"));
    closed(app.clone(), Value::Null).await;
    assert_eq!(send(&app, announce()).await.0, StatusCode::OK);
    *sent.lock().unwrap() = Some(r#"{"apps":[]}"#.into());
    until(app, "/v2/newgame/listings", StatusCode::NOT_FOUND).await;
    assert!(empties.load(std::sync::atomic::Ordering::SeqCst) >= 5);
}

#[test]
fn games_config() {
    let games = games();
    let ids: Vec<&str> = games.iter().map(|g| g.id()).collect();
    assert_eq!(ids, ["firstgame", "seatgame", "plaingame", "roomgame", "bigrooms"]);
    assert!(beholder::games_from_toml("[[game]]\nid = \"a\"\ntitle = \"A\"\nkind = \"room\"\n[[game]]\nid = \"a\"\ntitle = \"A\"\nkind = \"room\"").is_err());
    // The first API has one game.
    let v1 = |id: &str| format!("[[game]]\nid = \"{id}\"\ntitle = \"A\"\nkind = \"server\"\nv1 = \"{id}-announce-v1\"\n");
    assert!(beholder::games_from_toml(&v1("a")).is_ok() && beholder::games_from_toml(&(v1("a") + &v1("b"))).is_err());
    // An alias may not be another game's id.
    assert!(beholder::games_from_toml("[[game]]\nid = \"a\"\ntitle = \"A\"\nkind = \"room\"\naliases = [\"b\"]\n[[game]]\nid = \"b\"\ntitle = \"B\"\nkind = \"room\"").is_err());
}

/// The operator's policy: servers not announced from an official address are listed as "Community server" on v2 and
/// v1 alike, and a banned server is refused and never listed.
#[tokio::test]
async fn the_policy_hides_community_names_and_bans_servers() {
    use beholder_core::policy::Policy;
    let t = Arc::new(AtomicU64::new(NOW_S * 1000));
    let state = AppState::new(games(), false, Arc::new(move || t.load(Ordering::Relaxed)));
    let app = router(state.clone()).layer(MockConnectInfo(SocketAddr::from(([198, 51, 100, 7], 4000))));
    let policy = |extra: &str| Policy::from_toml(&format!("hide_community_names = true\nofficial_addresses = [\"203.0.113.5\"]\n{extra}")).unwrap();
    state.dir().set_policy(policy(""));

    let key = SigningKey::from_bytes(&[21; 32]);
    let body = seat_announce(&key, "http://play.example.net:7000", None);
    let sig = wire::sign(&key, "announce", "firstgame", "", &body);
    let (st, _) = send(&app, post("/v2/firstgame/announce", body.clone(), Some(sig.clone()))).await;
    assert_eq!(st, StatusCode::OK);
    let (_, v2) = send(&app, get("/v2/firstgame/listings")).await;
    assert_eq!(v2["items"][0]["name"], "Community server", "it calls itself EXAMPLE OFFICIAL");
    assert!(v2["items"][0].get("official").is_none(), "a community server carries no official field");
    let (_, v1) = send(&app, get("/beholder/v1/servers")).await;
    assert_eq!(v1["items"][0]["name"], "Community server");

    // From the official address, the same server keeps its name.
    state.dir().set_policy(Policy::from_toml("hide_community_names = true\nofficial_addresses = [\"198.51.100.7\"]").unwrap());
    let (_, v2) = send(&app, get("/v2/firstgame/listings")).await;
    assert_eq!(v2["items"][0]["name"], "EXAMPLE OFFICIAL");
    assert_eq!(v2["items"][0]["official"], true, "the operator's own server says so");

    // By its signed key, from any address: the operator authorizes keys, not machines.
    let id = v2["items"][0]["id"].as_str().unwrap().to_string();
    state.dir().set_policy(Policy::from_toml(&format!("hide_community_names = true\nofficial_keys = [\"{id}\"]")).unwrap());
    let (_, v2) = send(&app, get("/v2/firstgame/listings")).await;
    assert_eq!((v2["items"][0]["name"].as_str(), v2["items"][0]["official"].as_bool()), (Some("EXAMPLE OFFICIAL"), Some(true)));
    state.dir().set_policy(Policy::from_toml("hide_community_names = true\nofficial_keys = [\"someone-else\"]").unwrap());
    let (_, v2) = send(&app, get("/v2/firstgame/listings")).await;
    assert_eq!(v2["items"][0]["name"], "Community server", "another key isn't official");
    assert!(v2["items"][0].get("official").is_none());

    // Banned by the address it announces from: gone at once, and refused on v2 and v1.
    state.dir().set_policy(policy("[[ban]]\naddress = \"198.51.100.7\""));
    assert_eq!(send(&app, get("/v2/firstgame/listings")).await.1["items"].as_array().unwrap().len(), 0);
    let (st, err) = send(&app, post("/v2/firstgame/announce", body, Some(sig))).await;
    assert_eq!((st, err["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("BANNED")));
    let v1a = beholder_core::v1::Announce::signed("firstgame-announce-v1",
        &key,
        beholder_core::v1::Announce {
            kind: "server".into(),
            public_key: String::new(),
            endpoint: "https://play.example.net".into(),
            name: "Renamed".into(),
            region: "eu-west".into(),
            version: "2.0.4".into(),
            capacity: 50,
            seated: 1,
            queued: 0,
            issued_at: NOW_S,
            signature: String::new(),
        },
    );
    let (st, _) = send(&app, post("/beholder/v1/announce", serde_json::to_vec(&v1a).unwrap(), None)).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "the same sender over v1");
    assert_eq!(send(&app, get("/beholder/v1/servers")).await.1["items"].as_array().unwrap().len(), 0);
}
