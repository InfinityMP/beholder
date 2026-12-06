//! beholder-relay: the fallback path for room games (docs/API.md §7).
//!
//! When two players can't punch through their NATs, Beholder's join answer carries a signed pass
//! for each side. Each side, from its game socket:
//!
//! 1. sends `ALLOC pass` to the control port → `ALLOCATED sid port` (its own relay port);
//! 2. sends `BIND pass` to that port until `STATE sid 1` (both sides bound) comes back.
//!
//! From then on whatever arrives on the host's port from the host goes out of the joiner's port to
//! the joiner, and the other way round. Each game simply talks to `relay-ip:port` as if it were the
//! other player: no game changes, no wrapping. A session ends when it goes quiet, when the second
//! side never binds, or after `max_life`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use beholder_proto::relay::{self as wire, Pass};
use ed25519_dalek::VerifyingKey;
use tokio::net::UdpSocket;

#[derive(Clone, Debug)]
pub struct Config {
    /// The control socket (`0.0.0.0:7710`). Session ports bind on the same IP.
    pub control: SocketAddr,
    /// Session ports, inclusive. Two per session.
    pub ports: (u16, u16),
    /// The key Beholder signs passes with.
    pub beholder: VerifyingKey,
    /// Live sessions at once (also bounded by the port range).
    pub max_sessions: usize,
    /// Live sessions one address may have opened.
    pub per_ip_sessions: usize,
    /// New sessions one address may open per minute.
    pub per_ip_per_minute: u32,
    /// A session with both sides bound closes after this long without a forwarded packet.
    pub idle: Duration,
    /// A session closes if both sides aren't bound within this.
    pub bind_window: Duration,
    /// Longest a session lives, whatever its traffic.
    pub max_life: Duration,
    /// Forwarded bytes per second per session (each direction shares it); the rest is dropped.
    pub bytes_per_sec: u64,
}

impl Config {
    pub fn new(control: SocketAddr, ports: (u16, u16), beholder: VerifyingKey) -> Self {
        Self {
            control,
            ports,
            beholder,
            max_sessions: 100,
            per_ip_sessions: 8,
            per_ip_per_minute: 30,
            idle: Duration::from_secs(60),
            bind_window: Duration::from_secs(30),
            max_life: Duration::from_secs(6 * 3600),
            bytes_per_sec: 512 * 1024,
        }
    }
}

struct Live {
    /// Host's port, joiner's port.
    ports: (u16, u16),
    opener: IpAddr,
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<[u8; 16], Live>,
    used: HashSet<u16>,
    /// Per address: (window start, sessions opened in it).
    opened: HashMap<IpAddr, (Instant, u32)>,
}

pub fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

pub fn log(msg: &str) {
    eprintln!("beholder-relay: {msg}");
}

/// Serve on an already bound control socket until the task is dropped.
pub async fn run(cfg: Config, control: UdpSocket) -> std::io::Result<()> {
    let cfg = Arc::new(cfg);
    let control = Arc::new(control);
    let inner = Arc::new(Mutex::new(Inner::default()));
    let mut buf = [0u8; 512];
    loop {
        let (n, from) = match control.recv_from(&mut buf).await {
            Ok(x) => x,
            // Windows reports an earlier send's ICMP port-unreachable here; keep serving.
            Err(_) => continue,
        };
        let Some((wire::ALLOC, token)) = wire::parse_request(&buf[..n]) else { continue };
        let Some(pass) = wire::check(token, &cfg.beholder, unix_secs()) else {
            if let Some(sid) = wire::sid(token) {
                let _ = control.send_to(&wire::reply(wire::REFUSED, &sid, &[wire::REFUSED_PASS]), from).await;
            }
            continue;
        };
        let answer = match allocate(&cfg, &inner, pass, from.ip()).await {
            Ok(port) => wire::reply(wire::ALLOCATED, &pass.sid, &port.to_be_bytes()),
            Err(code) => wire::reply(wire::REFUSED, &pass.sid, &[code]),
        };
        let _ = control.send_to(&answer, from).await;
    }
}

/// The relay port for `pass`'s side: the session's, opening it first if this is its first pass.
async fn allocate(cfg: &Arc<Config>, inner: &Arc<Mutex<Inner>>, pass: Pass, ip: IpAddr) -> Result<u16, u8> {
    let side = |ports: (u16, u16)| if pass.role == wire::HOST { ports.0 } else { ports.1 };
    let (h, j) = {
        let mut g = inner.lock().unwrap();
        if let Some(s) = g.sessions.get(&pass.sid) {
            return Ok(side(s.ports));
        }
        if g.sessions.len() >= cfg.max_sessions {
            return Err(wire::REFUSED_FULL);
        }
        if g.sessions.values().filter(|s| s.opener == ip).count() >= cfg.per_ip_sessions {
            return Err(wire::REFUSED_LIMIT);
        }
        let now = Instant::now();
        let w = g.opened.entry(ip).or_insert((now, 0));
        if now.duration_since(w.0) >= Duration::from_secs(60) {
            *w = (now, 0);
        }
        if w.1 >= cfg.per_ip_per_minute {
            return Err(wire::REFUSED_LIMIT);
        }
        w.1 += 1;
        if g.opened.len() > 10_000 {
            g.opened.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(60));
        }
        // Reserve two free ports under the lock; bind them after.
        let free: Vec<u16> = (cfg.ports.0..=cfg.ports.1).filter(|p| !g.used.contains(p)).take(2).collect();
        let [h, j] = free[..] else { return Err(wire::REFUSED_FULL) };
        g.used.insert(h);
        g.used.insert(j);
        g.sessions.insert(pass.sid, Live { ports: (h, j), opener: ip });
        (h, j)
    };
    let ip = cfg.control.ip();
    let socks = match (UdpSocket::bind((ip, h)).await, UdpSocket::bind((ip, j)).await) {
        (Ok(a), Ok(b)) => (a, b),
        _ => {
            close(inner, pass.sid, (h, j));
            log(&format!("couldn't bind ports {h}/{j}"));
            return Err(wire::REFUSED_FULL);
        }
    };
    tokio::spawn(session(cfg.clone(), inner.clone(), pass.sid, socks));
    Ok(side((h, j)))
}

fn close(inner: &Mutex<Inner>, sid: [u8; 16], ports: (u16, u16)) {
    let mut g = inner.lock().unwrap();
    g.sessions.remove(&sid);
    g.used.remove(&ports.0);
    g.used.remove(&ports.1);
}

async fn session(cfg: Arc<Config>, inner: Arc<Mutex<Inner>>, sid: [u8; 16], (host, joiner): (UdpSocket, UdpSocket)) {
    let ports = (host.local_addr().map(|a| a.port()).unwrap_or(0), joiner.local_addr().map(|a| a.port()).unwrap_or(0));
    let socks = [&host, &joiner];
    let roles = [wire::HOST, wire::JOINER];
    let mut peer: [Option<SocketAddr>; 2] = [None, None];
    let born = Instant::now();
    let mut last = born;
    let mut bucket = (cfg.bytes_per_sec as f64, Instant::now());
    let mut forwarded = [0u64; 2];
    let mut dropped = 0u64;
    let (mut bh, mut bj) = ([0u8; 2048], [0u8; 2048]);
    let why = loop {
        let both = peer[0].is_some() && peer[1].is_some();
        let deadline = if both { last + cfg.idle } else { born + cfg.bind_window }.min(born + cfg.max_life);
        let (side, n, from) = tokio::select! {
            r = host.recv_from(&mut bh) => match r { Ok((n, f)) => (0, n, f), Err(_) => continue },
            r = joiner.recv_from(&mut bj) => match r { Ok((n, f)) => (1, n, f), Err(_) => continue },
            _ = tokio::time::sleep_until(deadline.into()) => {
                break if born.elapsed() >= cfg.max_life { "max life" } else if both { "idle" } else { "never bound" };
            }
        };
        let data = if side == 0 { &bh[..n] } else { &bj[..n] };
        let other = 1 - side;
        if let Some((wire::BIND, token)) = wire::parse_request(data) {
            let ok = wire::check(token, &cfg.beholder, unix_secs()).is_some_and(|p| p.sid == sid && p.role == roles[side]);
            if !ok {
                let _ = socks[side].send_to(&wire::reply(wire::REFUSED, &sid, &[wire::REFUSED_PASS]), from).await;
                continue;
            }
            let was_ready = both;
            peer[side] = Some(from);
            let ready = peer[other].is_some();
            let _ = socks[side].send_to(&wire::reply(wire::STATE, &sid, &[ready as u8]), from).await;
            if ready && !was_ready {
                last = Instant::now();
                let _ = socks[other].send_to(&wire::reply(wire::STATE, &sid, &[1]), peer[other].unwrap()).await;
            }
            continue;
        }
        // Game traffic: only from the bound address, only once the other side is there.
        let (Some(me), Some(to)) = (peer[side], peer[other]) else { continue };
        if from != me {
            continue;
        }
        let now = Instant::now();
        let cap = cfg.bytes_per_sec as f64;
        bucket.0 = (bucket.0 + now.duration_since(bucket.1).as_secs_f64() * cap).min(cap);
        bucket.1 = now;
        if bucket.0 < n as f64 {
            dropped += 1;
            continue;
        }
        bucket.0 -= n as f64;
        last = now;
        forwarded[side] += n as u64;
        let _ = socks[other].send_to(data, to).await;
    };
    close(&inner, sid, ports);
    log(&format!(
        "session {}…: closed ({why}) after {}s, {} B host→joiner, {} B joiner→host, {dropped} dropped over the rate",
        sid[..4].iter().map(|b| format!("{b:02x}")).collect::<String>(),
        born.elapsed().as_secs(),
        forwarded[0],
        forwarded[1]
    ));
}

/// `50000-50199` → (50000, 50199).
pub fn parse_ports(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-')?;
    let (a, b) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    (a <= b && b - a >= 1).then_some((a, b))
}

/// A fresh pass-signing seed (base64) and its public key (base64), for `keygen`.
pub fn keygen() -> (String, String) {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).expect("random");
    let k = ed25519_dalek::SigningKey::from_bytes(&seed);
    (B64.encode(seed), B64.encode(k.verifying_key().as_bytes()))
}
