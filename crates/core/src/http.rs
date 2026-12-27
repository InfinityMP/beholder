//! The v2 HTTP API (docs/API.md), plus each game's own routes.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::directory::{Directory, Entry, Op, PendingJoin, Refusal, ROOM_TTL_MS, TTL_MS};
use crate::game::{Game, Kind};
use crate::time::rfc3339;
use crate::wire::{self, Announce, Join, Reject, Withdraw, MAX_BODY};

/// Longest `wait` a host's join poll may ask for (well under Cloudflare's 100 s).
pub const MAX_WAIT_SECS: u64 = 25;
/// How often a listing should announce (a third of its TTL).
pub const ANNOUNCE_EVERY_SECS: u64 = 30;
/// How long both sides should keep punching after a join.
pub const PUNCH_SECS: u64 = 30;

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64)
}

#[derive(Clone)]
pub struct AppState {
    dir: Arc<Mutex<Directory>>,
    /// Believe `CF-Connecting-IP` (only behind a Cloudflare tunnel, where every peer is the tunnel).
    trust_cf: bool,
    clock: Clock,
    games: Arc<Vec<Arc<dyn Game>>>,
    relay: Option<Arc<Relay>>,
}

/// Beholder's relay (docs/API.md §7): where it listens, and the key its passes are signed with.
pub struct Relay {
    /// `ip:port` of the relay's control socket, public.
    pub addr: String,
    pub key: ed25519_dalek::SigningKey,
}

/// How long a relay pass stays good for allocating and binding (the session then lives on traffic).
pub const RELAY_PASS_SECS: u64 = 120;

impl AppState {
    pub fn new(games: Vec<Arc<dyn Game>>, trust_cf: bool, clock: Clock) -> Self {
        Self { dir: Arc::new(Mutex::new(Directory::default())), trust_cf, clock, games: Arc::new(games), relay: None }
    }

    /// Hand out relay passes with every room join.
    pub fn with_relay(mut self, relay: Relay) -> Self {
        self.relay = Some(Arc::new(relay));
        self
    }

    /// The joiner's and the host's passes for one join, each `{"addr","token"}`.
    fn relay_passes(&self, now_ms: u64) -> Option<(Value, Value)> {
        let r = self.relay.as_ref()?;
        let mut sid = [0u8; 16];
        getrandom::getrandom(&mut sid).ok()?;
        let exp = now_ms / 1000 + RELAY_PASS_SECS;
        let joiner = wire::relay::issue(&r.key, sid, wire::relay::JOINER, exp);
        let host = wire::relay::issue(&r.key, sid, wire::relay::HOST, exp);
        Some((json!({"addr": r.addr, "token": joiner}), json!({"addr": r.addr, "token": host})))
    }

    /// Milliseconds since the Unix epoch.
    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    pub fn dir(&self) -> MutexGuard<'_, Directory> {
        self.dir.lock().unwrap()
    }

    /// The configured game with this id or alias, else the app's.
    pub fn game(&self, id: &str) -> Option<Arc<dyn Game>> {
        let configured = self.games.iter().find(|g| g.id() == id || g.aliases().contains(&id)).cloned();
        configured.or_else(|| self.dir().apps().game(id))
    }

    /// The configured games.
    pub fn games(&self) -> &[Arc<dyn Game>] {
        &self.games
    }

    /// The client address the limits count against.
    pub fn ip(&self, peer: SocketAddr, h: &HeaderMap) -> String {
        if self.trust_cf {
            if let Some(ip) = h.get("cf-connecting-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<std::net::IpAddr>().ok()) {
                return ip.to_string();
            }
        }
        peer.ip().to_string()
    }
}

pub fn router(state: AppState) -> Router {
    let mut r = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v2/games", get(games))
        .route("/v2/:game/announce", post(announce))
        .route("/v2/:game/withdraw", post(withdraw))
        .route("/v2/:game/listings", get(listings))
        .route("/v2/:game/rooms/:id/join", post(join))
        .route("/v2/:game/rooms/:id/joins", get(joins))
        .with_state(state.clone());
    for g in state.games() {
        if let Some(extra) = g.routes(state.clone()) {
            r = r.merge(extra);
        }
    }
    r
}

pub fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(json!({"error": {"code": code, "message": message}}))).into_response()
}

pub fn invalid(field: &str) -> Response {
    let body = json!({"error": {"code": "REQUEST_INVALID", "message": format!("{field} breaks its rule"), "field": field}});
    (StatusCode::BAD_REQUEST, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

pub fn rejected(r: Reject) -> Response {
    match r {
        Reject::Invalid(field) => invalid(field),
        Reject::Signature => error(StatusCode::UNAUTHORIZED, "SIGNATURE_INVALID", "the signature does not verify"),
        Reject::Stale => error(StatusCode::UNAUTHORIZED, "STALE", "issuedAt is more than 120 s from Beholder's clock"),
    }
}

pub fn refused(r: Refusal) -> Response {
    match r {
        Refusal::RateLimited(ms) => {
            let mut res = error(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED", "too many requests");
            res.headers_mut().insert(header::RETRY_AFTER, ms.div_ceil(1000).max(1).to_string().parse().unwrap());
            res
        }
        Refusal::Replayed => error(StatusCode::CONFLICT, "REPLAYED", "older than this listing's latest announce"),
        Refusal::TooManyKeys => error(StatusCode::FORBIDDEN, "TOO_MANY_LISTINGS", "this address already lists the most allowed for this game"),
        Refusal::Full => {
            let mut res = error(StatusCode::SERVICE_UNAVAILABLE, "DIRECTORY_FULL", "the directory is full; try later");
            res.headers_mut().insert(header::RETRY_AFTER, "60".parse().unwrap());
            res
        }
        Refusal::NotFound => error(StatusCode::NOT_FOUND, "NOT_FOUND", "no such listing (it expired or was withdrawn)"),
        Refusal::NotYours => error(StatusCode::FORBIDDEN, "NOT_YOURS", "this listing belongs to another key"),
        Refusal::Banned => error(StatusCode::FORBIDDEN, "BANNED", "Beholder doesn't list this server"),
        Refusal::Closed(why) => {
            let (code, message) = why.says();
            error(StatusCode::FORBIDDEN, code, message)
        }
    }
}

fn unknown_game() -> Response {
    error(StatusCode::NOT_FOUND, "UNKNOWN_GAME", "Beholder doesn't list this game")
}

fn signature(h: &HeaderMap) -> Option<String> {
    h.get("beholder-signature").and_then(|v| v.to_str().ok()).map(str::to_string)
}

async fn read_body(body: Body) -> Result<Bytes, Response> {
    axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| error(StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", "the body is over 4 KiB"))
}

async fn games(State(s): State<AppState>) -> Response {
    let d = s.dir();
    let items: Vec<Value> = s
        .games()
        .iter()
        .filter(|g| d.apps().closed(g.id()).is_none())
        .cloned()
        .chain(d.apps().shown())
        .map(|g| {
            let mut v = json!({"id": g.id(), "title": g.title(), "kind": g.kind().as_str(), "listed": d.count(g.id())});
            if !g.aliases().is_empty() {
                v["aliases"] = json!(g.aliases());
            }
            v
        })
        .collect();
    ([(header::CACHE_CONTROL, "public, max-age=10"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(json!({"items": items}))).into_response()
}

async fn announce(State(s): State<AppState>, Path(game): Path<String>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Body) -> Response {
    let Some(g) = s.game(&game) else { return unknown_game() };
    let ip = s.ip(peer, &h);
    let now = s.now();
    if let Err(r) = s.dir().admit(Op::Announce, &ip, now) {
        return refused(r);
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(a) = serde_json::from_slice::<Announce>(&bytes) else { return invalid("body") };
    if g.kind() == Kind::Room && a.endpoint.is_some() && s.dir().apps().game(g.id()).is_some() {
        return error(StatusCode::FORBIDDEN, "APP_LISTS_ROOMS", "this game has rooms, so its servers aren't listed: players need the address");
    }
    if let Err(r) = wire::check_announce(&a, g.as_ref()).and_then(|_| wire::fresh(a.issued_at, now / 1000)) {
        return rejected(r);
    }
    let Some(sig) = signature(&h) else { return rejected(Reject::Signature) };
    if let Err(r) = wire::verify(&a.public_key, &sig, "announce", &game, "", &bytes) {
        return rejected(r);
    }
    let key = wire::listing_id(&a.public_key).expect("checked key");
    let room = g.kind() == Kind::Room;
    let ttl = if room { ROOM_TTL_MS } else { TTL_MS };
    match s.dir().announce(g.id(), &key, &a, room, &ip, now) {
        Ok(id) => (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"id": id, "ttlSecs": ttl / 1000, "announceEverySecs": ANNOUNCE_EVERY_SECS})),
        )
            .into_response(),
        Err(r) => refused(r),
    }
}

async fn withdraw(State(s): State<AppState>, Path(game): Path<String>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap, body: Body) -> Response {
    let Some(g) = s.game(&game) else { return unknown_game() };
    let ip = s.ip(peer, &h);
    let now = s.now();
    if let Err(r) = s.dir().admit(Op::Announce, &ip, now) {
        return refused(r);
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(w) = serde_json::from_slice::<Withdraw>(&bytes) else { return invalid("body") };
    let Some(key) = wire::listing_id(&w.public_key) else { return invalid("publicKey") };
    if let Err(r) = wire::fresh(w.issued_at, now / 1000) {
        return rejected(r);
    }
    let Some(sig) = signature(&h) else { return rejected(Reject::Signature) };
    if let Err(r) = wire::verify(&w.public_key, &sig, "withdraw", &game, "", &bytes) {
        return rejected(r);
    }
    match s.dir().withdraw(g.id(), &key, w.endpoint.as_deref(), w.issued_at) {
        Ok(()) | Err(Refusal::NotFound) => StatusCode::NO_CONTENT.into_response(),
        Err(r) => refused(r),
    }
}

/// One listing as the list shows it. Rooms never show their addresses.
pub fn listing_json(kind: Kind, e: &Entry) -> Value {
    let a = &e.ann;
    let mut v = json!({
        "id": e.id,
        "name": e.name,
        "region": a.region,
        "version": a.version,
        "players": a.players,
        "capacity": a.capacity,
        "meta": a.meta,
        "firstSeen": rfc3339(e.first_seen / 1000),
        "lastSeen": rfc3339(e.last_seen / 1000),
    });
    match kind {
        Kind::Server => {
            v["publicKey"] = json!(a.public_key);
            v["endpoint"] = json!(a.endpoint);
            if let Some(identity) = &a.identity {
                v["identity"] = json!(identity);
            }
            // The operator's own (the policy), or one with the secret of the game's app; absent for every other one.
            if e.official {
                v["official"] = json!(true);
            }
        }
        Kind::Room => v["nat"] = json!(a.nat),
    }
    v
}

async fn listings(State(s): State<AppState>, Path(game): Path<String>, ConnectInfo(peer): ConnectInfo<SocketAddr>, h: HeaderMap) -> Response {
    let g = s.game(&game);
    // One that keeps scores and lists nothing is told where they are, all the same.
    let (id, kind) = g.as_ref().map_or((game.as_str(), Kind::Server), |g| (g.id(), g.kind()));
    let ip = s.ip(peer, &h);
    let now = s.now();
    let mut answer = json!({"game": game, "kind": kind.as_str()});
    {
        let mut d = s.dir();
        if g.is_none() && d.apps().records(id).is_none_or(str::is_empty) {
            return unknown_game();
        }
        if let Err(r) = d.admit(Op::List, &ip, now) {
            return refused(r);
        }
        answer["items"] = d.list(id, now).into_iter().map(|e| listing_json(kind, e)).collect();
        if let Some(why) = d.apps().closed(id) {
            answer["closed"] = json!(why.says().0);
        }
        if let Some(at) = d.apps().records(id) {
            answer["records"] = json!(at);
        }
    }
    ([(header::CACHE_CONTROL, "public, max-age=10"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(answer)).into_response()
}

async fn join(
    State(s): State<AppState>,
    Path((game, id)): Path<(String, String)>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(g) = s.game(&game) else { return unknown_game() };
    if g.kind() != Kind::Room {
        return error(StatusCode::NOT_FOUND, "NOT_A_ROOM_GAME", "this game lists servers; connect to their endpoint");
    }
    let ip = s.ip(peer, &h);
    let now = s.now();
    if let Err(r) = s.dir().admit(Op::Join, &ip, now) {
        return refused(r);
    }
    let bytes = match read_body(body).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(j) = serde_json::from_slice::<Join>(&bytes) else { return invalid("body") };
    if let Err(r) = wire::check_join(&j, g.as_ref()).and_then(|_| wire::fresh(j.issued_at, now / 1000)) {
        return rejected(r);
    }
    let Some(sig) = signature(&h) else { return rejected(Reject::Signature) };
    if let Err(r) = wire::verify(&j.public_key, &sig, "join", &game, &id, &bytes) {
        return rejected(r);
    }
    let mut d = s.dir();
    if let Some(why) = d.apps().closed(g.id()) {
        return refused(Refusal::Closed(why));
    }
    let Some(room) = d.get(g.id(), &id, now) else {
        return error(StatusCode::NOT_FOUND, "NOT_FOUND", "the room is no longer online");
    };
    if !g.compatible(&room.ann.version, &j.version) {
        let body = json!({"error": {"code": "INCOMPATIBLE", "message": "the host runs another version", "hostVersion": room.ann.version}});
        return (StatusCode::CONFLICT, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response();
    }
    if room.ann.players >= room.ann.capacity {
        return error(StatusCode::CONFLICT, "ROOM_FULL", "the room is full");
    }
    let host = json!({"candidates": room.ann.candidates, "nat": room.ann.nat});
    let key = wire::listing_id(&j.public_key).expect("checked key");
    let (relay, host_relay) = match s.relay_passes(now) {
        Some((j, h)) => (j, Some(h)),
        None => (Value::Null, None),
    };
    let pending = PendingJoin { join_id: String::new(), key, name: j.name, version: j.version, candidates: j.candidates, nat: j.nat, at: now, relay: host_relay };
    match d.push_join(g.id(), &id, pending, now) {
        Ok(join_id) => {
            let mut body = json!({"joinId": join_id, "host": host, "punchForSecs": PUNCH_SECS});
            if !relay.is_null() {
                body["relay"] = relay;
            }
            ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
        }
        Err(r) => refused(r),
    }
}

#[derive(Deserialize)]
struct WaitQuery {
    #[serde(default)]
    wait: u64,
}

/// The host's poll. Signed with headers (it has no body): `Beholder-Key`, `Beholder-Time` (Unix
/// seconds) and `Beholder-Signature` over `joins`, the game, the room id and the time's digits.
async fn joins(State(s): State<AppState>, Path((game, id)): Path<(String, String)>, Query(q): Query<WaitQuery>, h: HeaderMap) -> Response {
    let Some(g) = s.game(&game) else { return unknown_game() };
    let key = h.get("beholder-key").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let time = h.get("beholder-time").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let Ok(t) = time.parse::<u64>() else { return invalid("Beholder-Time") };
    if let Err(r) = wire::fresh(t, s.now() / 1000) {
        return rejected(r);
    }
    let Some(sig) = signature(&h) else { return rejected(Reject::Signature) };
    if let Err(r) = wire::verify(&key, &sig, "joins", &game, &id, time.as_bytes()) {
        return rejected(r);
    }
    let deadline = Instant::now() + Duration::from_secs(q.wait.min(MAX_WAIT_SECS));
    let mut first = true;
    loop {
        let taken = {
            let mut d = s.dir();
            let now = s.now();
            if first {
                d.take_joins(g.id(), &id, &key, now)
            } else {
                // Only the first look counts against the poll budget.
                d.take_joins_uncounted(g.id(), &id, &key, now)
            }
        };
        first = false;
        let (items, bell) = match taken {
            Ok(x) => x,
            Err(r) => return refused(r),
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if !items.is_empty() || left.is_zero() {
            let items: Vec<Value> = items
                .into_iter()
                .map(|j| {
                    let mut v = json!({"joinId": j.join_id, "key": j.key, "name": j.name, "version": j.version, "candidates": j.candidates, "nat": j.nat});
                    if let Some(r) = j.relay {
                        v["relay"] = r;
                    }
                    v
                })
                .collect();
            return ([(header::CACHE_CONTROL, "no-store")], Json(json!({"items": items, "punchForSecs": PUNCH_SECS}))).into_response();
        }
        let _ = tokio::time::timeout(left, bell.notified()).await;
    }
}

/// Serve until Ctrl-C / SIGTERM.
pub async fn serve(bind: &str, state: AppState) -> Result<(), Box<dyn std::error::Error>> {
    let sweeper = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        let mut last = String::new();
        loop {
            tick.tick().await;
            let line = {
                let mut d = sweeper.dir();
                d.sweep(sweeper.now());
                // The configured games, and the apps that have any.
                let mut counts: Vec<(&str, usize)> = sweeper.games().iter().map(|g| (g.id(), 0)).collect();
                for (id, n) in d.counts() {
                    match counts.iter_mut().find(|c| c.0 == id) {
                        Some(c) => c.1 = n,
                        None => counts.push((id, n)),
                    }
                }
                counts.iter().map(|(id, n)| format!("{id} {n}")).collect::<Vec<_>>().join(", ")
            };
            // Counts only: never a key, address or name.
            if line != last {
                println!("beholder: listed {line}");
                last = line;
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    println!(
        "beholder {} on http://{bind} (client address: {}; games: {})",
        crate::VERSION,
        if state.trust_cf { "CF-Connecting-IP" } else { "TCP peer" },
        state.games().iter().map(|g| g.id()).collect::<Vec<_>>().join(", ")
    );
    axum::serve(listener, router(state).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let ctrl_c = tokio::signal::ctrl_c();
            #[cfg(unix)]
            {
                let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
                tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
            }
            #[cfg(not(unix))]
            let _ = ctrl_c.await;
        })
        .await?;
    Ok(())
}
