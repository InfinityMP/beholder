//! beholder-client: the game side of Beholder behind a small C ABI (include/beholder.h).
//!
//! One worker thread does the HTTPS calls; everything else is the [`engine::Engine`] state
//! machine behind one mutex, so every `bh_*` call is safe from any thread. The game keeps its UDP
//! socket: it hands inbound packets to `bh_on_packet` (which takes STUN replies and `BHP1` probes)
//! and sends whatever `bh_next_send` gives it. `bh_shutdown` stops and joins the worker, so the
//! library can live in a module that is unloaded and reloaded while the game runs.

#![allow(clippy::missing_safety_doc)] // the C contract is in include/beholder.h

pub mod engine;
pub mod https;
pub mod stun;

use std::ffi::{c_char, c_int, CStr};
use std::net::{Ipv4Addr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use beholder_proto::{Meta, Nat};
use ed25519_dalek::SigningKey;
use engine::{Done, Engine, Event, IncomingJoin, Job, JoinAnswer, RelayPass};

pub const DEFAULT_URL: &str = "https://beholder.anarqz.dev";

struct Global {
    engine: Engine,
    base_url: String,
    epoch: Instant,
}

static STATE: Mutex<Option<Global>> = Mutex::new(None);
static WAKE: Condvar = Condvar::new();
static STOP: AtomicBool = AtomicBool::new(false);
static WORKER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

fn lock() -> std::sync::MutexGuard<'static, Option<Global>> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_ms(g: &Global) -> u64 {
    g.epoch.elapsed().as_millis() as u64
}

fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The per-install key: `<data_dir>/beholder.key` (base64 seed), made on first use. Without a
/// writable folder, a key for this run only (the room id then changes on every start).
fn load_key(dir: &str) -> SigningKey {
    let path = PathBuf::from(dir).join("beholder.key");
    if let Ok(s) = std::fs::read_to_string(&path) {
        if let Some(seed) = B64.decode(s.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
            return SigningKey::from_bytes(&seed);
        }
    }
    let mut seed = [0u8; 32];
    let _ = getrandom::getrandom(&mut seed);
    let _ = std::fs::write(&path, B64.encode(seed));
    SigningKey::from_bytes(&seed)
}

// ── worker ──────────────────────────────────────────────────────────────────

fn error_text(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, res) => {
            let body = res.into_string().unwrap_or_default();
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            let code_s = v["error"]["code"].as_str().unwrap_or("HTTP");
            match v["error"]["hostVersion"].as_str() {
                Some(hv) => format!("{code_s} (host runs {hv})"),
                None => format!("{code_s} ({code})"),
            }
        }
        ureq::Error::Transport(t) => format!("network: {t}"),
    }
}

fn run_job(agent: &ureq::Agent, base: &str, job: Job) -> Done {
    match job {
        Job::Resolve => {
            let stun = engine::STUN_HOSTS
                .iter()
                .filter_map(|h| h.to_socket_addrs().ok()?.find_map(|a| match a {
                    std::net::SocketAddr::V4(v4) => Some(v4),
                    _ => None,
                }))
                .collect();
            // The interface that routes to the internet (connect() on UDP sends nothing).
            let lan = UdpSocket::bind("0.0.0.0:0")
                .and_then(|s| s.connect("1.1.1.1:80").map(|_| s))
                .and_then(|s| s.local_addr())
                .ok()
                .and_then(|a| match a.ip() {
                    std::net::IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
                    _ => None,
                });
            Done::Resolved { stun, lan }
        }
        Job::Announce { game, body, sig } => Done::Announced(
            agent
                .post(&format!("{base}/v2/{game}/announce"))
                .set("Content-Type", "application/json")
                .set("Beholder-Signature", &sig)
                .send_bytes(&body)
                .map_err(error_text)
                .and_then(|r| r.into_string().map_err(|e| e.to_string()))
                .and_then(|s| {
                    let v: serde_json::Value = serde_json::from_str(&s).map_err(|e| e.to_string())?;
                    v["id"].as_str().map(str::to_string).ok_or_else(|| "bad answer".to_string())
                }),
        ),
        Job::Withdraw { game, body, sig } => {
            let _ = agent
                .post(&format!("{base}/v2/{game}/withdraw"))
                .set("Content-Type", "application/json")
                .set("Beholder-Signature", &sig)
                .send_bytes(&body);
            Done::Withdrawn
        }
        Job::PollJoins { game, room, key, time, sig } => Done::Joins(
            agent
                .get(&format!("{base}/v2/{game}/rooms/{room}/joins"))
                .set("Beholder-Key", &key)
                .set("Beholder-Time", &time)
                .set("Beholder-Signature", &sig)
                .call()
                .map_err(error_text)
                .and_then(|r| r.into_string().map_err(|e| e.to_string()))
                .map(|s| {
                    let v: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
                    v["items"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|i| IncomingJoin {
                                    join_id: i["joinId"].as_str().unwrap_or("").into(),
                                    key: i["key"].as_str().unwrap_or("").into(),
                                    name: i["name"].as_str().unwrap_or("").into(),
                                    candidates: i["candidates"]
                                        .as_array()
                                        .map(|c| c.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                                        .unwrap_or_default(),
                                    relay: RelayPass::from_json(&i["relay"]),
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                }),
        ),
        Job::Rooms { game } => Done::Rooms(
            agent
                .get(&format!("{base}/v2/{game}/listings"))
                .call()
                .map_err(error_text)
                .and_then(|r| r.into_string().map_err(|e| e.to_string())),
        ),
        Job::Join { game, room, body, sig } => Done::Joined(
            agent
                .post(&format!("{base}/v2/{game}/rooms/{room}/join"))
                .set("Content-Type", "application/json")
                .set("Beholder-Signature", &sig)
                .send_bytes(&body)
                .map_err(error_text)
                .and_then(|r| r.into_string().map_err(|e| e.to_string()))
                .and_then(|s| {
                    let v: serde_json::Value = serde_json::from_str(&s).map_err(|e| e.to_string())?;
                    let id = v["joinId"].as_str().ok_or("bad answer")?.to_string();
                    let host = v["host"]["candidates"]
                        .as_array()
                        .map(|c| c.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                        .unwrap_or_default();
                    Ok(JoinAnswer { join_id: id, host, relay: RelayPass::from_json(&v["relay"]) })
                }),
        ),
    }
}

fn worker() {
    let agent = https::agent(
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(8))
            .user_agent(concat!("beholder-client/", env!("CARGO_PKG_VERSION"))),
    );
    loop {
        let (jobs, base) = {
            let mut g = lock();
            if STOP.load(Ordering::Acquire) {
                return;
            }
            let Some(st) = g.as_mut() else { return };
            let now = now_ms(st);
            (st.engine.tick(now, unix_secs()), st.base_url.clone())
        };
        for job in jobs {
            if STOP.load(Ordering::Acquire) {
                return;
            }
            let d = run_job(&agent, &base, job);
            let mut g = lock();
            if let Some(st) = g.as_mut() {
                let now = now_ms(st);
                st.engine.done(d, now);
            }
        }
        let g = lock();
        if STOP.load(Ordering::Acquire) {
            return;
        }
        let _ = WAKE.wait_timeout(g, Duration::from_millis(50));
    }
}

// ── C ABI ───────────────────────────────────────────────────────────────────

/// `struct sockaddr_in` (same 16-byte layout on Windows and Linux).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockaddrIn {
    pub family: u16,
    /// Network byte order.
    pub port: u16,
    pub addr: [u8; 4],
    pub zero: [u8; 8],
}

const AF_INET: u16 = 2;

impl SockaddrIn {
    fn from_v4(a: SocketAddrV4) -> Self {
        Self { family: AF_INET, port: a.port().to_be(), addr: a.ip().octets(), zero: [0; 8] }
    }
    fn to_v4(self) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(self.addr), u16::from_be(self.port))
    }
}

pub const BH_EV_HOSTING: c_int = 1;
pub const BH_EV_HOST_ERROR: c_int = 2;
pub const BH_EV_PEER_INCOMING: c_int = 3;
pub const BH_EV_JOIN_READY: c_int = 4;
pub const BH_EV_JOIN_FAILED: c_int = 5;
pub const BH_EV_ROOMS_UPDATED: c_int = 6;
pub const BH_EV_ROOMS_FAILED: c_int = 7;

#[repr(C)]
pub struct BhEvent {
    pub kind: c_int,
    pub addr: SockaddrIn,
    pub text: [c_char; 160],
    pub key: [c_char; 48],
    pub name: [c_char; 48],
}

fn put(dst: &mut [c_char], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    for (d, s) in dst.iter_mut().zip(&b[..n]) {
        *d = *s as c_char;
    }
    if let Some(z) = dst.get_mut(n) {
        *z = 0;
    }
}

unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    CStr::from_ptr(p).to_str().ok()
}

fn copy_out(s: &str, out: *mut c_char, cap: c_int) -> c_int {
    if !out.is_null() && cap > 0 {
        let n = s.len().min(cap as usize - 1);
        unsafe {
            std::ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, out, n);
            *out.add(n) = 0;
        }
    }
    s.len() as c_int
}

fn with<R>(f: impl FnOnce(&mut Global) -> R) -> Option<R> {
    let mut g = lock();
    let r = g.as_mut().map(f);
    drop(g);
    WAKE.notify_all();
    r
}

/// Start the library. `data_dir`: a folder kept across updates (the key lives there).
/// `base_url`: NULL for https://beholder.anarqz.dev. 0 = ok (also when already started).
#[no_mangle]
pub unsafe extern "C" fn bh_init(data_dir: *const c_char, base_url: *const c_char) -> c_int {
    let mut w = WORKER.lock().unwrap_or_else(|e| e.into_inner());
    if w.is_some() {
        return 0;
    }
    let dir = cstr(data_dir).unwrap_or(".");
    let base = cstr(base_url).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_URL).trim_end_matches('/').to_string();
    let mut engine = Engine::new(load_key(dir));
    // Testing: BEHOLDER_FORCE_RELAY=1 makes this side's joins skip punching and use the relay.
    engine.force_relay = std::env::var("BEHOLDER_FORCE_RELAY").is_ok_and(|v| v == "1");
    *lock() = Some(Global { engine, base_url: base, epoch: Instant::now() });
    STOP.store(false, Ordering::Release);
    match std::thread::Builder::new().name("beholder".into()).spawn(worker) {
        Ok(h) => {
            *w = Some(h);
            0
        }
        Err(_) => {
            *lock() = None;
            -1
        }
    }
}

/// Stop: withdraws nothing (a room leaves the list 30 s after its last check-in), stops and joins the worker
/// (up to one in-flight request, ≤ 8 s) and frees everything. Safe to call twice.
#[no_mangle]
pub extern "C" fn bh_shutdown() {
    let mut w = WORKER.lock().unwrap_or_else(|e| e.into_inner());
    STOP.store(true, Ordering::Release);
    WAKE.notify_all();
    if let Some(h) = w.take() {
        let _ = h.join();
    }
    *lock() = None;
}

/// Announce a room for `game` on the game socket's `port`. `meta_json`: a flat JSON object or
/// NULL. 0 = ok, -1 = not initialised / bad argument.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn bh_host_start(game: *const c_char, name: *const c_char, version: *const c_char, capacity: c_int, meta_json: *const c_char, port: c_int) -> c_int {
    let (Some(game), Some(name), Some(version)) = (cstr(game), cstr(name), cstr(version)) else { return -1 };
    let meta: Meta = cstr(meta_json).and_then(|m| serde_json::from_str(m).ok()).unwrap_or_default();
    with(|g| {
        let now = now_ms(g);
        g.engine.host_start(game, name, version, capacity.max(1) as u32, meta, port as u16, now);
    })
    .map_or(-1, |_| 0)
}

/// Players now in the room (host included); `meta_json` NULL keeps the current meta.
#[no_mangle]
pub unsafe extern "C" fn bh_host_update(players: c_int, meta_json: *const c_char) {
    let meta: Option<Meta> = cstr(meta_json).and_then(|m| serde_json::from_str(m).ok());
    with(|g| {
        let now = now_ms(g);
        g.engine.host_update(players.max(0) as u32, meta, now);
    });
}

/// Stop announcing and withdraw the room.
#[no_mangle]
pub extern "C" fn bh_host_stop() {
    with(|g| g.engine.host_stop());
}

/// Join room `room_id`; `local_port` is the game socket's port. Watch for JOIN_READY / JOIN_FAILED.
#[no_mangle]
pub unsafe extern "C" fn bh_join(game: *const c_char, room_id: *const c_char, version: *const c_char, name: *const c_char, local_port: c_int) -> c_int {
    let (Some(game), Some(room), Some(version)) = (cstr(game), cstr(room_id), cstr(version)) else { return -1 };
    let name = cstr(name).unwrap_or("");
    with(|g| {
        let now = now_ms(g);
        g.engine.join_start(game, room, version, name, local_port as u16, now);
    })
    .map_or(-1, |_| 0)
}

#[no_mangle]
pub extern "C" fn bh_cancel_join() {
    with(|g| g.engine.join_cancel());
}

/// Fetch `game`'s room list in the background; ROOMS_UPDATED when it's in.
#[no_mangle]
pub unsafe extern "C" fn bh_rooms_refresh(game: *const c_char) {
    if let Some(game) = cstr(game) {
        with(|g| g.engine.rooms_refresh(game));
    }
}

/// The last room list (Beholder's `/v2/<game>/listings` JSON). Returns its full length; copies
/// at most `cap - 1` bytes plus a NUL.
#[no_mangle]
pub extern "C" fn bh_rooms_get(out: *mut c_char, cap: c_int) -> c_int {
    let s = lock().as_ref().map(|g| g.engine.rooms_json.clone()).unwrap_or_default();
    copy_out(&s, out, cap)
}

/// `{"host":{state,roomId,nat,players}|null,"join":"stun"|"asking"|"punching"|null,"key":"..."}`.
#[no_mangle]
pub extern "C" fn bh_status(out: *mut c_char, cap: c_int) -> c_int {
    let s = lock().as_ref().map(|g| g.engine.status_json()).unwrap_or_else(|| "null".into());
    copy_out(&s, out, cap)
}

/// Every packet the game socket receives, before the game parses it. 1 = it was ours: drop it.
#[no_mangle]
pub unsafe extern "C" fn bh_on_packet(buf: *const u8, len: c_int, from: *const SockaddrIn) -> c_int {
    if buf.is_null() || len <= 0 {
        return 0;
    }
    let b = std::slice::from_raw_parts(buf, len as usize);
    if !engine::is_ours(b) {
        return 0;
    }
    if !from.is_null() {
        let from = (*from).to_v4();
        with(|g| {
            let now = now_ms(g);
            g.engine.on_packet(b, from, now);
        });
    }
    1
}

/// Next packet to send from the game socket: its length (0 = none), the bytes in `buf`, the
/// destination in `to`. Call in a loop every frame.
#[no_mangle]
pub unsafe extern "C" fn bh_next_send(buf: *mut u8, cap: c_int, to: *mut SockaddrIn) -> c_int {
    if buf.is_null() || to.is_null() || cap <= 0 {
        return 0;
    }
    let mut g = lock();
    let Some(st) = g.as_mut() else { return 0 };
    loop {
        let Some((pkt, dst)) = st.engine.next_send() else { return 0 };
        if pkt.len() > cap as usize {
            continue; // never happens with our packets; drop rather than truncate
        }
        std::ptr::copy_nonoverlapping(pkt.as_ptr(), buf, pkt.len());
        *to = SockaddrIn::from_v4(dst);
        return pkt.len() as c_int;
    }
}

/// Next event (1) or none (0).
#[no_mangle]
pub unsafe extern "C" fn bh_poll_event(out: *mut BhEvent) -> c_int {
    if out.is_null() {
        return 0;
    }
    let Some(ev) = lock().as_mut().and_then(|g| g.engine.next_event()) else { return 0 };
    let o = &mut *out;
    o.addr = SockaddrIn::default();
    put(&mut o.text, "");
    put(&mut o.key, "");
    put(&mut o.name, "");
    let nat = |n: Nat| match n {
        Nat::Open => "open",
        Nat::Restricted => "restricted",
        Nat::Symmetric => "symmetric",
        Nat::Unknown => "unknown",
    };
    match ev {
        Event::Hosting { room_id, nat: n } => {
            o.kind = BH_EV_HOSTING;
            put(&mut o.text, &room_id);
            put(&mut o.name, nat(n));
        }
        Event::HostError(e) => {
            o.kind = BH_EV_HOST_ERROR;
            put(&mut o.text, &e);
        }
        Event::PeerIncoming { addr, key, name, relay } => {
            o.kind = BH_EV_PEER_INCOMING;
            o.addr = SockaddrIn::from_v4(addr);
            put(&mut o.text, if relay { "relay" } else { "direct" });
            put(&mut o.key, &key);
            put(&mut o.name, &name);
        }
        Event::JoinReady { addr, relay } => {
            o.kind = BH_EV_JOIN_READY;
            o.addr = SockaddrIn::from_v4(addr);
            put(&mut o.text, if relay { "relay" } else { "direct" });
        }
        Event::JoinFailed(e) => {
            o.kind = BH_EV_JOIN_FAILED;
            put(&mut o.text, &e);
        }
        Event::RoomsUpdated => o.kind = BH_EV_ROOMS_UPDATED,
        Event::RoomsFailed(e) => {
            o.kind = BH_EV_ROOMS_FAILED;
            put(&mut o.text, &e);
        }
    }
    1
}

/// This install's key id (what hosts see as a joiner's `key`).
#[no_mangle]
pub extern "C" fn bh_key_id(out: *mut c_char, cap: c_int) -> c_int {
    let s = lock().as_ref().map(|g| g.engine.key_id()).unwrap_or_default();
    copy_out(&s, out, cap)
}

#[no_mangle]
pub extern "C" fn bh_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}
