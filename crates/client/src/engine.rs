//! The client's state machine, without I/O: the worker thread feeds it time, HTTP results and the
//! game's inbound packets; it answers with HTTP jobs, packets for the game to send and events.
//!
//! Hosting: STUN from the game socket → announce every 30 s (sooner when players, meta or the
//! mapped address change) → poll for joins every 1.5 s → probe each joiner's candidates.
//! Joining: STUN → ask Beholder for an introduction → probe the host's candidates; the first
//! address that answers is the one the game must use.
//! Relay: when Beholder has one, every join carries a pass per side. The host opens its side as soon
//! as it hears of the join; the joiner opens its side only if nothing answered its probes within
//! 3 s, and then talks to the relay's port as if it were the host (docs/API.md §7).

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use beholder_proto::relay as rl;
use beholder_proto::{self as proto, Announce, Meta, Nat};
use ed25519_dalek::SigningKey;

use crate::stun;

/// First bytes of a punch probe.
pub const PROBE_MAGIC: &[u8; 4] = b"BHP1";
const PROBE_PING: u8 = 1;
const PROBE_PONG: u8 = 2;

const STUN_RESEND_MS: u64 = 500;
const STUN_GIVE_UP_MS: u64 = 3_000;
const STUN_REFRESH_MS: u64 = 20_000;
const ANNOUNCE_EVERY_MS: u64 = 30_000;
const ANNOUNCE_RETRY_MS: u64 = 5_000;
const ANNOUNCE_SOON_MS: u64 = 1_000;
const POLL_EVERY_MS: u64 = 1_500;
const PROBE_EVERY_MS: u64 = 200;
const PUNCH_MS: u64 = 30_000;
/// Punching this long without an answer sends the joiner to the relay.
pub const RELAY_AFTER_MS: u64 = 3_000;
const RELAY_RESEND_MS: u64 = 500;
const RELAY_HOST_RESEND_MS: u64 = 1_000;
const RELAY_GIVE_UP_MS: u64 = 15_000;

pub const STUN_HOSTS: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The room is listed (again, after a failure).
    Hosting { room_id: String, nat: Nat },
    HostError(String),
    /// A joiner's probe got through: it will say hello from `addr`.
    PeerIncoming { addr: SocketAddrV4, key: String, name: String, relay: bool },
    /// Talk to the host at `addr` (the exact address that answered).
    JoinReady { addr: SocketAddrV4, relay: bool },
    JoinFailed(String),
    RoomsUpdated,
    RoomsFailed(String),
}

/// Work for the worker thread, done outside the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    Resolve,
    Announce { game: String, body: Vec<u8>, sig: String },
    Withdraw { game: String, body: Vec<u8>, sig: String },
    PollJoins { game: String, room: String, key: String, time: String, sig: String },
    Rooms { game: String },
    Join { game: String, room: String, body: Vec<u8>, sig: String },
}

/// A relay pass from Beholder: the relay's control address and this side's token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPass {
    pub ctl: SocketAddrV4,
    pub token: String,
}

impl RelayPass {
    /// From Beholder's `{"addr","token"}`.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        Some(Self { ctl: v["addr"].as_str()?.parse().ok()?, token: v["token"].as_str()?.to_string() })
    }
}

#[derive(Debug, Clone)]
pub struct IncomingJoin {
    pub join_id: String,
    pub key: String,
    pub name: String,
    pub candidates: Vec<String>,
    pub relay: Option<RelayPass>,
}

/// Beholder's answer to a join.
#[derive(Debug, Clone)]
pub struct JoinAnswer {
    pub join_id: String,
    pub host: Vec<String>,
    pub relay: Option<RelayPass>,
}

/// One side of a relay session: allocate, bind, wait for the other side.
struct Leg {
    pass: RelayPass,
    sid: [u8; 16],
    port: Option<u16>,
    resend: u64,
    next_send: u64,
    until: u64,
}

enum LegNews {
    Ready(SocketAddrV4),
    Refused(u8),
}

impl Leg {
    fn new(pass: RelayPass, resend: u64, now: u64, until: u64) -> Option<Self> {
        Some(Self { sid: rl::sid(&pass.token)?, pass, port: None, resend, next_send: now, until })
    }

    fn port_addr(&self) -> Option<SocketAddrV4> {
        self.port.map(|p| SocketAddrV4::new(*self.pass.ctl.ip(), p))
    }

    fn step(&mut self, now: u64, out: &mut VecDeque<(Vec<u8>, SocketAddrV4)>) {
        if now < self.next_send {
            return;
        }
        self.next_send = now + self.resend;
        match self.port_addr() {
            None => out.push_back((rl::request(rl::ALLOC, &self.pass.token), self.pass.ctl)),
            Some(a) => out.push_back((rl::request(rl::BIND, &self.pass.token), a)),
        }
    }

    /// A relay packet for this leg (`None` if it isn't one).
    fn on_reply(&mut self, kind: u8, sid: &[u8; 16], tail: &[u8], from: SocketAddrV4, now: u64, out: &mut VecDeque<(Vec<u8>, SocketAddrV4)>) -> Option<Option<LegNews>> {
        if *sid != self.sid || *from.ip() != *self.pass.ctl.ip() {
            return None;
        }
        Some(match (kind, tail) {
            (rl::ALLOCATED, [a, b]) if from == self.pass.ctl => {
                if self.port.is_none() {
                    self.port = Some(u16::from_be_bytes([*a, *b]));
                    self.next_send = 0;
                    self.step(now, out);
                }
                None
            }
            (rl::STATE, [1]) if Some(from) == self.port_addr() => Some(LegNews::Ready(from)),
            (rl::REFUSED, [code]) => Some(LegNews::Refused(*code)),
            _ => None,
        })
    }
}

fn refusal(code: u8) -> String {
    match code {
        rl::REFUSED_FULL => "the relay is full".into(),
        rl::REFUSED_LIMIT => "too many relay sessions from this address".into(),
        _ => "the relay refused the pass".into(),
    }
}

/// What a job came back with.
#[derive(Debug, Clone)]
pub enum Done {
    Resolved { stun: Vec<SocketAddrV4>, lan: Option<Ipv4Addr> },
    Announced(Result<String, String>),
    Withdrawn,
    Joins(Result<Vec<IncomingJoin>, String>),
    Rooms(Result<String, String>),
    Joined(Result<JoinAnswer, String>),
}

#[derive(Default)]
struct Stun {
    servers: Vec<SocketAddrV4>,
    mapped: Vec<Option<SocketAddrV4>>,
    pending: Vec<([u8; 12], usize)>,
    started: Option<u64>,
    last_send: u64,
    refresh_at: u64,
}

struct Target {
    token: String,
    key: String,
    name: String,
    candidates: Vec<SocketAddrV4>,
    until: u64,
    next_probe: u64,
    found: bool,
}

#[derive(PartialEq, Eq)]
enum HostPhase {
    Stun,
    Live,
}

struct Host {
    game: String,
    name: String,
    version: String,
    capacity: u32,
    players: u32,
    meta: Meta,
    port: u16,
    phase: HostPhase,
    /// Relay sides opened for joiners: (leg, key, name).
    legs: Vec<(Leg, String, String)>,
    room_id: Option<String>,
    listed: bool,
    next_announce: u64,
    announce_busy: bool,
    next_poll: u64,
    poll_busy: bool,
    last_issued: u64,
    targets: Vec<Target>,
}

enum JoinPhase {
    Stun,
    Asking,
    Punch { token: String, candidates: Vec<SocketAddrV4>, until: u64, next_probe: u64, relay: Option<RelayPass>, relay_at: u64 },
    Relay(Leg),
}

struct Joining {
    game: String,
    room: String,
    version: String,
    name: String,
    port: u16,
    phase: JoinPhase,
}

pub struct Engine {
    key: SigningKey,
    pk: String,
    out: VecDeque<(Vec<u8>, SocketAddrV4)>,
    events: VecDeque<Event>,
    stun: Stun,
    lan: Option<Ipv4Addr>,
    resolved: bool,
    resolving: bool,
    host: Option<Host>,
    join: Option<Joining>,
    rooms_wanted: Option<String>,
    rooms_busy: bool,
    pub rooms_json: String,
    withdraw: Option<(String, u64)>,
    /// Unix seconds, for `issuedAt` (the worker passes the wall clock next to the monotonic one).
    unix: u64,
    /// Joins go straight to the relay, without punching (testing the relay on one machine).
    pub force_relay: bool,
}

fn rand12() -> [u8; 12] {
    let mut b = [0u8; 12];
    let _ = getrandom::getrandom(&mut b);
    b
}

pub fn probe(kind: u8, token: &str) -> Vec<u8> {
    let t = &token.as_bytes()[..token.len().min(48)];
    let mut p = PROBE_MAGIC.to_vec();
    p.push(kind);
    p.push(t.len() as u8);
    p.extend_from_slice(t);
    p
}

fn parse_probe(b: &[u8]) -> Option<(u8, &str)> {
    if b.len() < 6 || &b[..4] != PROBE_MAGIC {
        return None;
    }
    let n = b[5] as usize;
    Some((b[4], std::str::from_utf8(b.get(6..6 + n)?).ok()?))
}

/// Ours: STUN, a probe or a relay control packet (the game should drop it).
pub fn is_ours(b: &[u8]) -> bool {
    stun::is_stun(b) || (b.len() >= 4 && (&b[..4] == PROBE_MAGIC || &b[..4] == rl::MAGIC))
}

fn v4s(c: &[String]) -> Vec<SocketAddrV4> {
    c.iter()
        .filter_map(|s| match s.parse::<SocketAddr>() {
            Ok(SocketAddr::V4(a)) => Some(a),
            _ => None,
        })
        .collect()
}

impl Engine {
    pub fn new(key: SigningKey) -> Self {
        Self {
            pk: proto::public_key_b64(&key),
            key,
            out: VecDeque::new(),
            events: VecDeque::new(),
            stun: Stun::default(),
            lan: None,
            resolved: false,
            resolving: false,
            host: None,
            join: None,
            rooms_wanted: None,
            rooms_busy: false,
            rooms_json: String::new(),
            withdraw: None,
            unix: 0,
            force_relay: false,
        }
    }

    pub fn key_id(&self) -> String {
        proto::listing_id(&self.pk).unwrap_or_default()
    }

    pub fn next_send(&mut self) -> Option<(Vec<u8>, SocketAddrV4)> {
        self.out.pop_front()
    }

    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    // ── commands ────────────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub fn host_start(&mut self, game: &str, name: &str, version: &str, capacity: u32, meta: Meta, port: u16, now: u64) {
        self.join = None;
        self.host = Some(Host {
            game: game.into(),
            name: name.into(),
            version: version.into(),
            capacity,
            players: 1,
            meta,
            port,
            phase: HostPhase::Stun,
            legs: Vec::new(),
            room_id: None,
            listed: false,
            next_announce: 0,
            announce_busy: false,
            next_poll: 0,
            poll_busy: false,
            last_issued: 0,
            targets: Vec::new(),
        });
        self.start_stun(now);
    }

    pub fn host_update(&mut self, players: u32, meta: Option<Meta>, now: u64) {
        if let Some(h) = &mut self.host {
            if h.players != players || meta.as_ref().is_some_and(|m| *m != h.meta) {
                h.players = players.min(h.capacity);
                if let Some(m) = meta {
                    h.meta = m;
                }
                h.next_announce = h.next_announce.min(now + ANNOUNCE_SOON_MS);
            }
        }
    }

    pub fn host_stop(&mut self) {
        if let Some(h) = self.host.take() {
            if h.listed {
                self.withdraw = Some((h.game, h.last_issued));
            }
        }
    }

    pub fn join_start(&mut self, game: &str, room: &str, version: &str, name: &str, port: u16, now: u64) {
        self.host_stop();
        self.join = Some(Joining { game: game.into(), room: room.into(), version: version.into(), name: name.into(), port, phase: JoinPhase::Stun });
        self.start_stun(now);
    }

    pub fn join_cancel(&mut self) {
        self.join = None;
    }

    pub fn rooms_refresh(&mut self, game: &str) {
        self.rooms_wanted = Some(game.into());
    }

    fn start_stun(&mut self, now: u64) {
        let n = self.stun.servers.len();
        self.stun.mapped = vec![None; n];
        self.stun.pending.clear();
        self.stun.started = Some(now);
        self.stun.last_send = 0;
        self.stun.refresh_at = now + STUN_REFRESH_MS;
    }

    fn stun_send(&mut self, idx: usize) {
        let tx = rand12();
        self.stun.pending.retain(|(_, i)| *i != idx);
        self.stun.pending.push((tx, idx));
        self.out.push_back((stun::binding_request(&tx), self.stun.servers[idx]));
    }

    fn stun_done(&self, now: u64) -> bool {
        match self.stun.started {
            None => true,
            Some(t) => self.stun.mapped.iter().all(Option::is_some) || now.saturating_sub(t) >= STUN_GIVE_UP_MS,
        }
    }

    fn nat(&self) -> Nat {
        let m: Vec<SocketAddrV4> = self.stun.mapped.iter().flatten().copied().collect();
        let open = |a: &SocketAddrV4| Some(*a.ip()) == self.lan;
        match m.as_slice() {
            [] => Nat::Unknown,
            [a] if open(a) => Nat::Open,
            [_] => Nat::Unknown,
            [a, rest @ ..] if rest.iter().all(|b| b == a) => {
                if open(a) {
                    Nat::Open
                } else {
                    Nat::Restricted
                }
            }
            _ => Nat::Symmetric,
        }
    }

    fn candidates(&self, port: u16) -> Vec<String> {
        let mut c: Vec<String> = Vec::new();
        if let Some(a) = self.stun.mapped.iter().flatten().next() {
            c.push(a.to_string());
        }
        if let Some(ip) = self.lan {
            let l = SocketAddrV4::new(ip, port).to_string();
            if !c.contains(&l) {
                c.push(l);
            }
        }
        c
    }

    // ── inbound ─────────────────────────────────────────────────────────────

    /// A packet the game received. `true` if it was ours (the game drops it).
    pub fn on_packet(&mut self, b: &[u8], from: SocketAddrV4, now: u64) -> bool {
        if stun::is_stun(b) {
            if let Some((tx, mapped)) = stun::parse_binding_response(b) {
                if let Some(p) = self.stun.pending.iter().position(|(t, _)| *t == tx) {
                    let (_, idx) = self.stun.pending.remove(p);
                    let before = self.stun.mapped.get(idx).copied().flatten();
                    if let Some(slot) = self.stun.mapped.get_mut(idx) {
                        *slot = Some(mapped);
                    }
                    // The NAT gave us a new public address: tell Beholder soon.
                    if before.is_some_and(|b| b != mapped) {
                        if let Some(h) = &mut self.host {
                            h.next_announce = h.next_announce.min(now + ANNOUNCE_SOON_MS);
                        }
                    }
                }
            }
            return true;
        }
        if let Some((kind, sid, tail)) = rl::parse_reply(b) {
            self.on_relay(kind, &sid, tail, from, now);
            return true;
        }
        if b.len() >= 4 && &b[..4] == rl::MAGIC {
            return true;
        }
        let Some((kind, token)) = parse_probe(b) else { return false };
        let token = token.to_string();
        if kind == PROBE_PING {
            self.out.push_back((probe(PROBE_PONG, &token), from));
        }
        // Joiner: the host answered (or pinged us first): that address is the way in.
        if let Some(j) = &self.join {
            if matches!(&j.phase, JoinPhase::Punch { token: t, .. } if *t == token) {
                self.join = None;
                self.events.push_back(Event::JoinReady { addr: from, relay: false });
                return true;
            }
        }
        // Host: a joiner got through.
        if let Some(h) = &mut self.host {
            if let Some(t) = h.targets.iter_mut().find(|t| t.token == token && !t.found) {
                t.found = true;
                // Keep answering its pings for a few seconds; stop probing it.
                t.until = t.until.min(now + 5_000);
                self.events.push_back(Event::PeerIncoming { addr: from, key: t.key.clone(), name: t.name.clone(), relay: false });
            }
        }
        true
    }

    fn on_relay(&mut self, kind: u8, sid: &[u8; 16], tail: &[u8], from: SocketAddrV4, now: u64) {
        if let Some(j) = &mut self.join {
            if let JoinPhase::Relay(leg) = &mut j.phase {
                match leg.on_reply(kind, sid, tail, from, now, &mut self.out) {
                    Some(Some(LegNews::Ready(addr))) => {
                        self.join = None;
                        self.events.push_back(Event::JoinReady { addr, relay: true });
                    }
                    Some(Some(LegNews::Refused(code))) => {
                        self.join = None;
                        self.events.push_back(Event::JoinFailed(refusal(code)));
                    }
                    _ => {}
                }
                return;
            }
        }
        if let Some(h) = &mut self.host {
            let Some(i) = h.legs.iter().position(|(l, ..)| l.sid == *sid) else { return };
            match h.legs[i].0.on_reply(kind, sid, tail, from, now, &mut self.out) {
                Some(Some(LegNews::Ready(addr))) => {
                    let (_, key, name) = h.legs.remove(i);
                    self.events.push_back(Event::PeerIncoming { addr, key, name, relay: true });
                }
                Some(Some(LegNews::Refused(_))) => {
                    h.legs.remove(i);
                }
                _ => {}
            }
        }
    }

    // ── time ────────────────────────────────────────────────────────────────

    /// Advance to `now` (monotonic ms) / `unix` (wall seconds); returns the HTTP jobs to run.
    pub fn tick(&mut self, now: u64, unix: u64) -> Vec<Job> {
        self.unix = unix;
        let mut jobs = Vec::new();
        if let Some((game, issued)) = self.withdraw.take() {
            let body = serde_json::to_vec(&proto::Withdraw { public_key: self.pk.clone(), issued_at: unix.max(issued) }).unwrap();
            let sig = proto::sign(&self.key, "withdraw", &game, "", &body);
            jobs.push(Job::Withdraw { game, body, sig });
        }
        if (self.host.is_some() || self.join.is_some()) && !self.resolved && !self.resolving {
            self.resolving = true;
            jobs.push(Job::Resolve);
        }
        if let (Some(game), false) = (self.rooms_wanted.clone(), self.rooms_busy) {
            self.rooms_wanted = None;
            self.rooms_busy = true;
            jobs.push(Job::Rooms { game });
        }
        if !self.resolved {
            return jobs;
        }
        // STUN: (re)send to the servers that haven't answered, within the give-up window.
        if let Some(t) = self.stun.started {
            if !self.stun_done(now) && (self.stun.last_send == 0 || now.saturating_sub(self.stun.last_send) >= STUN_RESEND_MS) {
                for i in 0..self.stun.servers.len() {
                    if self.stun.mapped[i].is_none() {
                        self.stun_send(i);
                    }
                }
                self.stun.last_send = now.max(t + 1);
            }
        }
        self.tick_host(now, unix, &mut jobs);
        self.tick_join(now, unix, &mut jobs);
        jobs
    }

    fn tick_host(&mut self, now: u64, unix: u64, jobs: &mut Vec<Job>) {
        let stun_done = self.stun_done(now);
        let Some(h) = &self.host else { return };
        if h.phase == HostPhase::Stun {
            if !stun_done {
                return;
            }
            if self.stun.mapped.iter().all(Option::is_none) {
                self.events.push_back(Event::HostError("no STUN answer: listed for this network only".into()));
            }
            self.host.as_mut().unwrap().phase = HostPhase::Live;
        }
        // Keep the NAT mapping we announced alive while nobody's playing.
        if now >= self.stun.refresh_at && !self.stun.servers.is_empty() {
            self.stun.refresh_at = now + STUN_REFRESH_MS;
            self.stun_send(0);
        }
        let candidates = self.candidates(self.host.as_ref().unwrap().port);
        let nat = self.nat();
        let h = self.host.as_mut().unwrap();
        if !h.announce_busy && now >= h.next_announce {
            if candidates.is_empty() {
                h.next_announce = now + ANNOUNCE_RETRY_MS;
                self.events.push_back(Event::HostError("no network address to announce".into()));
            } else {
                let issued = unix.max(h.last_issued);
                let a = Announce {
                    public_key: self.pk.clone(),
                    issued_at: issued,
                    name: h.name.clone(),
                    region: String::new(),
                    version: h.version.clone(),
                    players: h.players,
                    capacity: h.capacity,
                    meta: h.meta.clone(),
                    endpoint: None,
                    identity: None,
                    candidates,
                    nat: Some(nat),
                };
                let body = serde_json::to_vec(&a).unwrap();
                let sig = proto::sign(&self.key, "announce", &h.game, "", &body);
                h.announce_busy = true;
                h.last_issued = issued;
                jobs.push(Job::Announce { game: h.game.clone(), body, sig });
            }
        }
        if let (Some(room), false) = (h.room_id.clone(), h.poll_busy) {
            if now >= h.next_poll {
                let time = unix.to_string();
                let sig = proto::sign(&self.key, "joins", &h.game, &room, time.as_bytes());
                h.poll_busy = true;
                jobs.push(Job::PollJoins { game: h.game.clone(), room, key: self.pk.clone(), time, sig });
            }
        }
        // Keep our relay sides open until the joiner binds its own (or gives up).
        h.legs.retain(|(l, ..)| now < l.until);
        for (l, ..) in &mut h.legs {
            l.step(now, &mut self.out);
        }
        // Probe every joiner we were told about, from the game socket.
        h.targets.retain(|t| now < t.until);
        for t in &mut h.targets {
            if !t.found && now >= t.next_probe {
                t.next_probe = now + PROBE_EVERY_MS;
                for c in &t.candidates {
                    self.out.push_back((probe(PROBE_PING, &t.token), *c));
                }
            }
        }
    }

    fn tick_join(&mut self, now: u64, unix: u64, jobs: &mut Vec<Job>) {
        let stun_done = self.stun_done(now);
        let Some(j) = &self.join else { return };
        match &j.phase {
            JoinPhase::Stun if stun_done => {
                let candidates = self.candidates(j.port);
                if candidates.is_empty() {
                    self.join = None;
                    self.events.push_back(Event::JoinFailed("no network address".into()));
                    return;
                }
                let body = serde_json::to_vec(&proto::Join {
                    public_key: self.pk.clone(),
                    issued_at: unix,
                    name: j.name.clone(),
                    version: j.version.clone(),
                    candidates,
                    nat: self.nat(),
                })
                .unwrap();
                let sig = proto::sign(&self.key, "join", &j.game, &j.room, &body);
                jobs.push(Job::Join { game: j.game.clone(), room: j.room.clone(), body, sig });
                self.join.as_mut().unwrap().phase = JoinPhase::Asking;
            }
            JoinPhase::Punch { relay: Some(pass), relay_at, .. } if now >= *relay_at => {
                let pass = pass.clone();
                match Leg::new(pass, RELAY_RESEND_MS, now, now + RELAY_GIVE_UP_MS) {
                    Some(mut leg) => {
                        leg.step(now, &mut self.out);
                        self.join.as_mut().unwrap().phase = JoinPhase::Relay(leg);
                    }
                    None => {
                        self.join = None;
                        self.events.push_back(Event::JoinFailed("bad relay pass".into()));
                    }
                }
            }
            JoinPhase::Punch { until, .. } if now >= *until => {
                self.join = None;
                self.events.push_back(Event::JoinFailed("couldn't reach the host (NAT), and Beholder has no relay".into()));
            }
            JoinPhase::Relay(leg) if now >= leg.until => {
                self.join = None;
                self.events.push_back(Event::JoinFailed("the relay didn't connect us to the host".into()));
            }
            JoinPhase::Relay(_) => {
                if let Some(Joining { phase: JoinPhase::Relay(leg), .. }) = &mut self.join {
                    leg.step(now, &mut self.out);
                }
            }
            JoinPhase::Punch { next_probe, .. } if now >= *next_probe => {
                let j = self.join.as_mut().unwrap();
                if let JoinPhase::Punch { token, candidates, next_probe, .. } = &mut j.phase {
                    *next_probe = now + PROBE_EVERY_MS;
                    for c in candidates.iter() {
                        self.out.push_back((probe(PROBE_PING, token), *c));
                    }
                }
            }
            _ => {}
        }
    }

    // ── results ─────────────────────────────────────────────────────────────

    pub fn done(&mut self, d: Done, now: u64) {
        match d {
            Done::Resolved { stun, lan } => {
                self.resolving = false;
                self.resolved = true;
                self.lan = lan;
                self.stun.servers = stun;
                if self.stun.started.is_some() {
                    self.start_stun(now);
                }
            }
            Done::Withdrawn => {}
            Done::Announced(r) => {
                let nat = self.nat();
                let Some(h) = &mut self.host else { return };
                h.announce_busy = false;
                match r {
                    Ok(id) => {
                        h.next_announce = now + ANNOUNCE_EVERY_MS;
                        if !h.listed || h.room_id.as_deref() != Some(&id) {
                            self.events.push_back(Event::Hosting { room_id: id.clone(), nat });
                        }
                        h.listed = true;
                        h.room_id = Some(id);
                    }
                    Err(e) => {
                        h.next_announce = now + ANNOUNCE_RETRY_MS;
                        if h.listed {
                            h.listed = false;
                        }
                        self.events.push_back(Event::HostError(e));
                    }
                }
            }
            Done::Joins(r) => {
                let Some(h) = &mut self.host else { return };
                h.poll_busy = false;
                h.next_poll = now + POLL_EVERY_MS;
                if let Ok(items) = r {
                    for j in items {
                        if h.targets.iter().any(|t| t.token == j.join_id) {
                            continue;
                        }
                        if let Some(leg) = j.relay.and_then(|p| Leg::new(p, RELAY_HOST_RESEND_MS, now, now + PUNCH_MS)) {
                            h.legs.push((leg, j.key.clone(), j.name.clone()));
                        }
                        h.targets.push(Target {
                            token: j.join_id,
                            key: j.key,
                            name: j.name,
                            candidates: v4s(&j.candidates),
                            until: now + PUNCH_MS,
                            next_probe: now,
                            found: false,
                        });
                    }
                }
            }
            Done::Rooms(r) => {
                self.rooms_busy = false;
                match r {
                    Ok(json) => {
                        self.rooms_json = json;
                        self.events.push_back(Event::RoomsUpdated);
                    }
                    Err(e) => self.events.push_back(Event::RoomsFailed(e)),
                }
            }
            Done::Joined(r) => {
                let Some(j) = &mut self.join else { return };
                match r {
                    Ok(a) => {
                        let candidates = if self.force_relay && a.relay.is_some() { Vec::new() } else { v4s(&a.host) };
                        if candidates.is_empty() && a.relay.is_none() {
                            self.join = None;
                            self.events.push_back(Event::JoinFailed("the host has no reachable address".into()));
                        } else {
                            // Nothing to punch: straight to the relay.
                            let relay_at = if candidates.is_empty() { now } else { now + RELAY_AFTER_MS };
                            j.phase = JoinPhase::Punch { token: a.join_id, candidates, until: now + PUNCH_MS, next_probe: now, relay: a.relay, relay_at };
                        }
                    }
                    Err(e) => {
                        self.join = None;
                        self.events.push_back(Event::JoinFailed(e));
                    }
                }
            }
        }
    }

    /// For the UI: `{"host":{...}|null,"join":"stun"|"asking"|"punching"|null,"key":"..."}`.
    pub fn status_json(&self) -> String {
        let host = self.host.as_ref().map(|h| {
            serde_json::json!({
                "state": if h.listed { "listed" } else if h.phase == HostPhase::Stun { "stun" } else { "announcing" },
                "roomId": h.room_id,
                "nat": self.nat(),
                "players": h.players,
            })
        });
        let join = self.join.as_ref().map(|j| match j.phase {
            JoinPhase::Stun => "stun",
            JoinPhase::Asking => "asking",
            JoinPhase::Punch { .. } => "punching",
            JoinPhase::Relay(_) => "relaying",
        });
        serde_json::json!({"host": host, "join": join, "key": self.key_id()}).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(seed: u8) -> Engine {
        let mut e = Engine::new(SigningKey::from_bytes(&[seed; 32]));
        e.done(
            Done::Resolved { stun: vec!["198.51.100.1:3478".parse().unwrap(), "198.51.100.2:19302".parse().unwrap()], lan: Some("192.168.1.20".parse().unwrap()) },
            0,
        );
        e
    }

    /// Answer every queued STUN request as if the NAT mapped us to `public`.
    fn answer_stun(e: &mut Engine, public: SocketAddrV4, now: u64) {
        let mut answers = Vec::new();
        while let Some((pkt, to)) = e.next_send() {
            if stun::is_stun(&pkt) {
                let tx: [u8; 12] = pkt[8..20].try_into().unwrap();
                let mut r = vec![0x01, 0x01, 0, 12];
                r.extend_from_slice(&stun::COOKIE.to_be_bytes());
                r.extend_from_slice(&tx);
                r.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1]);
                r.extend_from_slice(&(public.port() ^ 0x2112).to_be_bytes());
                for (o, k) in public.ip().octets().iter().zip(stun::COOKIE.to_be_bytes()) {
                    r.push(o ^ k);
                }
                answers.push((r, to));
            }
        }
        for (r, from) in answers {
            assert!(e.on_packet(&r, from, now));
        }
    }

    #[test]
    fn host_announces_after_stun_and_probes_a_joiner() {
        let mut h = engine(1);
        h.host_start("metroidcoop", "Samus", "0.2.0", 4, Meta::new(), 27100, 0);
        // Resolve happens before start in this test; tick sends STUN.
        assert!(h.tick(10, 1_800_000_000).is_empty());
        answer_stun(&mut h, "203.0.113.5:27100".parse().unwrap(), 20);
        let jobs = h.tick(30, 1_800_000_000);
        let Job::Announce { body, .. } = &jobs[0] else { panic!("{jobs:?}") };
        let a: Announce = serde_json::from_slice(body).unwrap();
        assert_eq!(a.candidates, vec!["203.0.113.5:27100", "192.168.1.20:27100"]);
        assert_eq!(a.nat, Some(Nat::Restricted));
        h.done(Done::Announced(Ok("ROOM".into())), 40);
        assert!(matches!(h.next_event(), Some(Event::Hosting { .. })));
        let jobs = h.tick(50, 1_800_000_000);
        assert!(matches!(&jobs[0], Job::PollJoins { room, .. } if room == "ROOM"));
        h.done(
            Done::Joins(Ok(vec![IncomingJoin { join_id: "j1".into(), key: "K".into(), name: "Adam".into(), candidates: vec!["198.51.100.7:40001".into()], relay: None }])),
            60,
        );
        h.tick(70, 1_800_000_000);
        let (p, to) = h.next_send().unwrap();
        assert_eq!((parse_probe(&p), to), (Some((PROBE_PING, "j1")), "198.51.100.7:40001".parse().unwrap()));
        // The joiner's pong arrives: PeerIncoming with its key.
        assert!(h.on_packet(&probe(PROBE_PONG, "j1"), "198.51.100.7:40001".parse().unwrap(), 80));
        assert_eq!(h.next_event(), Some(Event::PeerIncoming { addr: "198.51.100.7:40001".parse().unwrap(), key: "K".into(), name: "Adam".into(), relay: false }));
        // Players change: re-announce within a second.
        h.host_update(2, None, 100);
        assert!(h.tick(500, 1_800_000_000).iter().all(|j| !matches!(j, Job::Announce { .. })));
        let jobs = h.tick(1_200, 1_800_000_000);
        let Some(Job::Announce { body, .. }) = jobs.iter().find(|j| matches!(j, Job::Announce { .. })) else { panic!("{jobs:?}") };
        assert_eq!(serde_json::from_slice::<Announce>(body).unwrap().players, 2);
    }

    #[test]
    fn joiner_uses_the_address_that_answered() {
        let mut j = engine(2);
        j.join_start("metroidcoop", "ROOM", "0.2.0", "Adam", 40001, 0);
        j.tick(10, 1_800_000_000);
        answer_stun(&mut j, "198.51.100.7:40001".parse().unwrap(), 20);
        let jobs = j.tick(30, 1_800_000_000);
        assert!(matches!(&jobs[0], Job::Join { room, .. } if room == "ROOM"));
        j.done(Done::Joined(Ok(JoinAnswer { join_id: "j1".into(), host: vec!["203.0.113.5:27100".into(), "192.168.1.20:27100".into()], relay: None })), 40);
        j.tick(50, 1_800_000_000);
        let sent: Vec<SocketAddrV4> = std::iter::from_fn(|| j.next_send()).map(|(_, to)| to).collect();
        assert_eq!(sent.len(), 2);
        // The host's ping comes from its LAN address: answer it, and that's the address to use.
        assert!(j.on_packet(&probe(PROBE_PING, "j1"), "192.168.1.20:27100".parse().unwrap(), 60));
        assert_eq!(j.next_event(), Some(Event::JoinReady { addr: "192.168.1.20:27100".parse().unwrap(), relay: false }));
        assert_eq!(parse_probe(&j.next_send().unwrap().0), Some((PROBE_PONG, "j1")));
        // Unrelated game packets pass through.
        assert!(!j.on_packet(b"DMC?....", "192.168.1.20:27100".parse().unwrap(), 70));
    }

    #[test]
    fn forced_relay_skips_punching() {
        let mut j = engine(4);
        j.force_relay = true;
        j.join_start("goldeneyemp", "ROOM", "1", "N", 40001, 0);
        j.tick(10, 1_800_000_000);
        answer_stun(&mut j, "198.51.100.7:40001".parse().unwrap(), 20);
        j.tick(30, 1_800_000_000);
        let token = rl::issue(&SigningKey::from_bytes(&[9; 32]), [1; 16], rl::JOINER, 1_800_000_100);
        let relay = Some(RelayPass { ctl: "203.0.113.9:7710".parse().unwrap(), token: token.clone() });
        j.done(Done::Joined(Ok(JoinAnswer { join_id: "j1".into(), host: vec!["203.0.113.5:27100".into()], relay })), 40);
        j.tick(50, 1_800_000_000);
        let sent: Vec<_> = std::iter::from_fn(|| j.next_send()).collect();
        assert_eq!(sent, vec![(rl::request(rl::ALLOC, &token), "203.0.113.9:7710".parse().unwrap())], "no probes, straight to the relay");
    }

    #[test]
    fn symmetric_nat_is_detected() {
        let mut h = engine(3);
        h.host_start("metroidcoop", "S", "1", 4, Meta::new(), 27100, 0);
        h.tick(10, 1);
        let mut n = 0u16;
        let mut answers = Vec::new();
        while let Some((pkt, to)) = h.next_send() {
            n += 1;
            let tx: [u8; 12] = pkt[8..20].try_into().unwrap();
            let mut r = vec![0x01, 0x01, 0, 12];
            r.extend_from_slice(&stun::COOKIE.to_be_bytes());
            r.extend_from_slice(&tx);
            r.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1]);
            r.extend_from_slice(&((50000 + n) ^ 0x2112).to_be_bytes());
            for (o, k) in [203u8, 0, 113, 5].iter().zip(stun::COOKIE.to_be_bytes()) {
                r.push(o ^ k);
            }
            answers.push((r, to));
        }
        for (r, f) in answers {
            h.on_packet(&r, f, 20);
        }
        assert_eq!(h.nat(), Nat::Symmetric);
    }
}
