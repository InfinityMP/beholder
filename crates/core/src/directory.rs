//! Listings, room join mailboxes and every limit, in memory. One mutex guards it all: each call
//! is a few hash lookups (signatures are checked before the lock is taken).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use base64::Engine;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::apps::{Apps, Closed};
use crate::game::Kind;
use crate::limits::{household, Counters, Limit, MINUTE};
use crate::policy::Policy;
use crate::wire::{Announce, Nat};

/// A server listing whose last announce is older than this is gone.
pub const TTL_MS: u64 = 90_000;
/// A room checks in with each announce and each signed join poll (the client polls every 1.5 s).
/// After this long without a check-in it is hidden from the list and refuses joins; a check-in
/// brings it back.
pub const ROOM_STALE_MS: u64 = 30_000;
/// After this long without a check-in a room is gone.
pub const ROOM_TTL_MS: u64 = 60_000;
/// Listings kept for one game, and for all of them.
pub const MAX_PER_GAME: usize = 500;
pub const MAX_TOTAL: usize = 2_000;
/// The same for an app nobody approved yet, and for all of those: anyone can make one.
pub const MAX_PER_TEST: usize = 32;
pub const MAX_TESTS: usize = MAX_TOTAL / 4;
/// Live listings of one game announced from one client address (a household may host a couple).
pub const MAX_KEYS_PER_IP: usize = 4;
/// Joins waiting for a host's poll, and how long one waits before it's dropped.
pub const MAILBOX: usize = 16;
pub const JOIN_TTL_MS: u64 = 30_000;

pub const ANNOUNCE_PER_KEY: Limit = Limit { max: 12, window_ms: MINUTE };
pub const ANNOUNCE_PER_IP: Limit = Limit { max: 60, window_ms: MINUTE };
pub const ANNOUNCE_GLOBAL: Limit = Limit { max: 3_000, window_ms: MINUTE };
pub const LIST_PER_IP: Limit = Limit { max: 60, window_ms: MINUTE };
pub const LIST_GLOBAL: Limit = Limit { max: 6_000, window_ms: MINUTE };
pub const JOIN_PER_IP: Limit = Limit { max: 20, window_ms: MINUTE };
pub const JOIN_PER_ROOM: Limit = Limit { max: 30, window_ms: MINUTE };
pub const POLL_PER_KEY: Limit = Limit { max: 120, window_ms: MINUTE };

/// What a request is, for the address and global budgets taken before parsing.
#[derive(Debug, Clone, Copy)]
pub enum Op {
    Announce,
    List,
    Join,
}

/// A joiner waiting to be introduced to a host.
#[derive(Debug, Clone)]
pub struct PendingJoin {
    pub join_id: String,
    /// The joiner's listing id (its key, URL-safe): stable per install, so a host can ban by it.
    pub key: String,
    pub name: String,
    pub version: String,
    pub candidates: Vec<String>,
    pub nat: Nat,
    pub at: u64,
    /// The host's relay pass for this join (when Beholder has a relay).
    pub relay: Option<serde_json::Value>,
}

impl Entry {
    fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.last_seen)
    }

    /// Kept at all: not past its time to live.
    fn kept(&self, now: u64) -> bool {
        self.age(now) <= if self.room { ROOM_TTL_MS } else { TTL_MS }
    }

    /// Shown in the list and open to joins: rooms only while they keep checking in.
    pub fn live(&self, now: u64) -> bool {
        !self.room || self.age(now) <= ROOM_STALE_MS
    }
}

pub struct Entry {
    pub id: String,
    /// The id of the key that signs it: the same as `id`, but for servers with the secret of their game's app.
    key: String,
    pub ann: Announce,
    /// The name the lists show: the announced one, or [`crate::policy::COMMUNITY_NAME`] under the policy.
    pub name: String,
    /// A server (not a room) that is the operator's own under the policy, or one with the secret of its game's app.
    pub official: bool,
    pub first_seen: u64,
    pub last_seen: u64,
    /// A room (player-hosted, checks in by polling) rather than a server.
    room: bool,
    ip: String,
    /// What the limits count it against.
    household: String,
    joins: VecDeque<PendingJoin>,
    notify: Arc<Notify>,
}

/// Why the directory turned a request away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// 429, retry after this many ms.
    RateLimited(u64),
    /// 409: older than the listing's latest announce (a replay).
    Replayed,
    /// 403: this address already lists `MAX_KEYS_PER_IP` of this game.
    TooManyKeys,
    /// 503: the directory is full, retry later.
    Full,
    /// 404: no such listing (expired or withdrawn).
    NotFound,
    /// 403: the listing belongs to another key.
    NotYours,
    /// 403: the policy bans this listing.
    Banned,
    /// 403: the game's app doesn't have it.
    Closed(Closed),
}

#[derive(Default)]
pub struct Directory {
    /// (game, listing id) → entry.
    entries: HashMap<(String, String), Entry>,
    counters: Counters,
    next_join: u64,
    policy: Policy,
    apps: Apps,
    /// Banned listings already logged (one line each until the policy changes).
    banned_logged: HashSet<String>,
}

/// The id of what `key` announces: the key's own, or where many servers have it, one for each address. That has the same form.
fn listed_as(apps: &Apps, game: &str, key: &str, endpoint: Option<&str>) -> String {
    match endpoint {
        Some(at) if apps.shared(game, key) => {
            let of = Sha256::digest(format!("{key}\n{}", at.to_ascii_lowercase()));
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(of)
        }
        _ => key.to_string(),
    }
}

impl Directory {
    /// Before parsing: the global and per-address budgets.
    pub fn admit(&mut self, op: Op, ip: &str, now: u64) -> Result<(), Refusal> {
        let (global, per_ip, tag) = match op {
            Op::Announce => (ANNOUNCE_GLOBAL, ANNOUNCE_PER_IP, "a"),
            Op::List => (LIST_GLOBAL, LIST_PER_IP, "l"),
            Op::Join => (ANNOUNCE_GLOBAL, JOIN_PER_IP, "j"),
        };
        self.counters.take(tag, global, now).map_err(Refusal::RateLimited)?;
        self.counters.take(&format!("{tag}ip:{}", household(ip)), per_ip, now).map_err(Refusal::RateLimited)
    }

    /// Apply a new policy: banned listings go now, the rest get their names under it.
    pub fn set_policy(&mut self, policy: Policy) {
        self.entries.retain(|_, e| {
            let banned = [&e.id, &e.key].iter().any(|id| policy.banned(id, &e.ip, e.ann.endpoint.as_deref()));
            if banned {
                e.notify.notify_one();
            }
            !banned
        });
        self.policy = policy;
        self.banned_logged.clear();
        self.name_again();
    }

    /// Apply a new list of apps ([`Apps::beside`] the configured games): listings that an app doesn't have go now, and so do
    /// the servers of one that lists rooms now, or the other way round.
    pub fn set_apps(&mut self, apps: Apps) {
        self.entries.retain(|(game, _), e| {
            let other = apps.game(game).is_some_and(|g| (g.kind() == Kind::Room) != e.room);
            // Announced while nobody knew yet that many servers have this key: it comes back within a minute, under its own id.
            let misplaced = e.id != listed_as(&apps, game, &e.key, e.ann.endpoint.as_deref());
            let closed = other || misplaced || apps.refuses(game, &e.key, e.room).is_some();
            if closed {
                e.notify.notify_one();
            }
            !closed
        });
        self.apps = apps;
        self.name_again();
    }

    pub fn apps(&self) -> &Apps {
        &self.apps
    }

    /// The name a listing is shown under, and whether it is official.
    fn shown(&self, game: &str, key: &str, a: &Announce, room: bool, ip: &str) -> (String, bool) {
        if !room && self.apps.official(game, key) {
            return (a.name.clone(), true);
        }
        (self.policy.shown_name(&a.name, room, key, ip).to_string(), !room && self.policy.official(key, ip))
    }


    fn name_again(&mut self) {
        let mut entries = std::mem::take(&mut self.entries);
        for ((game, _), e) in &mut entries {
            (e.name, e.official) = self.shown(game, &e.key, &e.ann, e.room, &e.ip);
        }
        self.entries = entries;
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// A verified announce signed with `key` (its [`crate::wire::listing_id`]); `room` for a room game's listing. Its listing's id.
    pub fn announce(&mut self, game: &str, key: &str, a: &Announce, room: bool, ip: &str, now: u64) -> Result<String, Refusal> {
        let id = listed_as(&self.apps, game, key, a.endpoint.as_deref());
        self.counters.take(&format!("key:{id}"), ANNOUNCE_PER_KEY, now).map_err(Refusal::RateLimited)?;
        self.expire(now);
        let k = (game.to_string(), id.clone());
        if [id.as_str(), key].iter().any(|id| self.policy.banned(id, ip, a.endpoint.as_deref())) {
            if let Some(e) = self.entries.remove(&k) {
                e.notify.notify_one();
            }
            if self.banned_logged.insert(id.clone()) {
                // The operator's own ban: its listing id is what the policy file holds.
                println!("beholder: {game}: refused banned listing {id}");
            }
            return Err(Refusal::Banned);
        }
        if let Some(why) = self.apps.refuses(game, key, room) {
            if let Some(e) = self.entries.remove(&k) {
                e.notify.notify_one();
            }
            return Err(Refusal::Closed(why));
        }
        let (name, official) = self.shown(game, key, a, room, ip);
        let household = household(ip);
        // The app's own servers may all be behind one address, and leave room for others there.
        let from_ip = self.entries.iter().filter(|((g, _), e)| g == game && e.household == household && !self.apps.official(game, &e.key)).count();
        let crowded = from_ip >= MAX_KEYS_PER_IP && (room || !self.apps.official(game, key));
        match self.entries.get_mut(&k) {
            Some(e) if a.issued_at < e.ann.issued_at => Err(Refusal::Replayed),
            Some(e) if e.household != household && crowded => Err(Refusal::TooManyKeys),
            Some(e) => {
                e.ann = a.clone();
                e.name = name;
                e.official = official;
                e.last_seen = now;
                e.room = room;
                e.ip = ip.to_string();
                e.household = household;
                Ok(id)
            }
            None => {
                if crowded {
                    return Err(Refusal::TooManyKeys);
                }
                // Whoever fills a list turns no official server away: those have as many places again, for themselves.
                let mine = |e: &Entry| e.official || !official;
                let in_game = self.entries.iter().filter(|((g, _), e)| g == game && mine(e)).count();
                let in_all = self.entries.values().filter(|e| mine(e)).count();
                let test = self.apps.in_test(game);
                let tests = || self.entries.keys().filter(|(g, _)| self.apps.in_test(g)).count();
                if in_game >= MAX_PER_GAME || in_all >= MAX_TOTAL || test && (in_game >= MAX_PER_TEST || tests() >= MAX_TESTS) {
                    return Err(Refusal::Full);
                }
                if !room {
                    // A new server, for the operator deciding what to ban (its address is public anyway).
                    println!(
                        "beholder: {game}: new server {id} {:?} at {} (version {})",
                        a.name,
                        a.endpoint.as_deref().unwrap_or("-"),
                        a.version
                    );
                }
                let e = Entry {
                    id: id.clone(),
                    key: key.to_string(),
                    ann: a.clone(),
                    name,
                    official,
                    first_seen: now,
                    last_seen: now,
                    room,
                    ip: ip.to_string(),
                    household,
                    joins: VecDeque::new(),
                    notify: Arc::new(Notify::new()),
                };
                self.entries.insert(k, e);
                Ok(id)
            }
        }
    }

    /// A verified withdraw: drop the listing if it's this key's and not newer than the request. Where many servers have the key,
    /// `endpoint` says which; without it, it is none of them, for the one that is there may be another.
    pub fn withdraw(&mut self, game: &str, key: &str, endpoint: Option<&str>, issued_at: u64) -> Result<(), Refusal> {
        let k = (game.to_string(), listed_as(&self.apps, game, key, endpoint));
        match self.entries.get(&k) {
            None => Err(Refusal::NotFound),
            Some(e) if issued_at < e.ann.issued_at => Err(Refusal::Replayed),
            Some(e) => {
                // Wake a waiting poll so it sees the room is gone.
                e.notify.notify_one();
                self.entries.remove(&k);
                Ok(())
            }
        }
    }

    /// Live listings of `game` (stale rooms left out), most players first, then by shown name.
    pub fn list(&mut self, game: &str, now: u64) -> Vec<&Entry> {
        self.expire(now);
        let mut v: Vec<&Entry> = self.entries.iter().filter(|((g, _), e)| g == game && e.live(now)).map(|(_, e)| e).collect();
        v.sort_by(|a, b| b.ann.players.cmp(&a.ann.players).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        v
    }

    pub fn count(&self, game: &str) -> usize {
        self.entries.keys().filter(|(g, _)| g == game).count()
    }

    /// Every game with listings, and how many, by id.
    pub fn counts(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for (game, _) in self.entries.keys() {
            *counts.entry(game.as_str()).or_default() += 1;
        }
        counts
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// A live listing (a stale room is `None`, as if gone).
    pub fn get(&mut self, game: &str, id: &str, now: u64) -> Option<&Entry> {
        self.expire(now);
        self.entries.get(&(game.to_string(), id.to_string())).filter(|e| e.live(now))
    }

    /// Queue a (verified, compatible) join for the room's host. Returns the join id.
    pub fn push_join(&mut self, game: &str, id: &str, mut j: PendingJoin, now: u64) -> Result<String, Refusal> {
        self.counters.take(&format!("room:{game}:{id}"), JOIN_PER_ROOM, now).map_err(Refusal::RateLimited)?;
        self.next_join += 1;
        let join_id = format!("j{:x}{:04x}", now, self.next_join & 0xffff);
        let e = self.entries.get_mut(&(game.to_string(), id.to_string())).ok_or(Refusal::NotFound)?;
        e.joins.retain(|x| now.saturating_sub(x.at) <= JOIN_TTL_MS);
        if e.joins.len() >= MAILBOX {
            e.joins.pop_front();
        }
        j.join_id = join_id.clone();
        j.at = now;
        e.joins.push_back(j);
        e.notify.notify_one();
        Ok(join_id)
    }

    /// The host's poll: the joins waiting (taken out), or none plus the room's bell to wait on.
    pub fn take_joins(&mut self, game: &str, id: &str, public_key: &str, now: u64) -> Result<(Vec<PendingJoin>, Arc<Notify>), Refusal> {
        self.counters.take(&format!("poll:{public_key}"), POLL_PER_KEY, now).map_err(Refusal::RateLimited)?;
        self.take_joins_uncounted(game, id, public_key, now)
    }

    /// [`Self::take_joins`] without counting against the poll budget (a long poll looking again
    /// after its bell rang).
    pub fn take_joins_uncounted(&mut self, game: &str, id: &str, public_key: &str, now: u64) -> Result<(Vec<PendingJoin>, Arc<Notify>), Refusal> {
        self.expire(now);
        let e = self.entries.get_mut(&(game.to_string(), id.to_string())).ok_or(Refusal::NotFound)?;
        if e.ann.public_key != public_key {
            return Err(Refusal::NotYours);
        }
        // The host's signed poll is its check-in.
        e.last_seen = e.last_seen.max(now);
        e.joins.retain(|x| now.saturating_sub(x.at) <= JOIN_TTL_MS);
        Ok((e.joins.drain(..).collect(), e.notify.clone()))
    }

    fn expire(&mut self, now: u64) {
        self.entries.retain(|_, e| e.kept(now));
    }

    /// Drop expired listings and idle counters (the server runs this every few seconds).
    pub fn sweep(&mut self, now: u64) {
        self.expire(now);
        self.counters.sweep(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{public_key_b64, Meta};
    use ed25519_dalek::SigningKey;

    fn ann(seed: u8, issued: u64, players: u32) -> (String, Announce) {
        let pk = public_key_b64(&SigningKey::from_bytes(&[seed; 32]));
        let a = Announce {
            public_key: pk.clone(),
            issued_at: issued,
            name: format!("Room {seed}"),
            region: String::new(),
            version: "1".into(),
            players,
            capacity: 4,
            meta: Meta::new(),
            endpoint: None,
            identity: None,
            candidates: vec!["203.0.113.5:1".into()],
            nat: Some(Nat::Open),
        };
        (crate::wire::listing_id(&pk).unwrap(), a)
    }

    fn join() -> PendingJoin {
        PendingJoin { join_id: String::new(), key: "k".into(), name: "p".into(), version: "1".into(), candidates: vec!["198.51.100.1:5".into()], nat: Nat::Restricted, at: 0, relay: None }
    }

    #[test]
    fn listings_refresh_expire_sort_and_stay_per_game() {
        let mut d = Directory::default();
        let (i1, a1) = ann(1, 100, 1);
        let (i2, a2) = ann(2, 100, 3);
        d.announce("g", &i1, &a1, false, "1.1.1.1", 0).unwrap();
        d.announce("g", &i2, &a2, false, "2.2.2.2", 0).unwrap();
        d.announce("h", &i1, &a1, false, "1.1.1.1", 0).unwrap();
        assert_eq!(d.list("g", 1).iter().map(|e| e.ann.players).collect::<Vec<_>>(), vec![3, 1]);
        assert_eq!(d.count("h"), 1);
        let (_, a1b) = ann(1, 130, 1);
        d.announce("g", &i1, &a1b, false, "1.1.1.1", 60_000).unwrap();
        assert_eq!(d.list("g", TTL_MS + 1).len(), 1);
        assert_eq!(d.announce("g", &i1, &a1, false, "1.1.1.1", 60_001), Err(Refusal::Replayed));
        assert_eq!(d.withdraw("g", &i1, None, 129), Err(Refusal::Replayed));
        d.withdraw("g", &i1, None, 131).unwrap();
        assert!(d.list("g", 60_002).is_empty());
    }

    #[test]
    fn the_policy_bans_listings_and_names_community_servers() {
        let mut d = Directory::default();
        let (official, a1) = ann(1, 100, 5);
        let (community, a2) = ann(2, 100, 1);
        let (room, a3) = ann(3, 100, 2);
        d.announce("g", &official, &a1, false, "203.0.113.5", 0).unwrap();
        d.announce("g", &community, &a2, false, "198.51.100.20", 0).unwrap();
        d.announce("r", &room, &a3, true, "198.51.100.30", 0).unwrap();
        assert_eq!(d.list("g", 1).iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["Room 1", "Room 2"], "no policy");
        assert!(d.list("g", 1).iter().all(|e| !e.official), "no policy, no official server");

        let policy = |bans: &str| {
            Policy::from_toml(&format!("hide_community_names = true\nofficial_addresses = [\"203.0.113.5\"]\n{bans}")).unwrap()
        };
        d.set_policy(policy(""));
        assert_eq!(d.list("g", 1).iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["Room 1", crate::policy::COMMUNITY_NAME]);
        assert_eq!(d.list("g", 1)[1].ann.name, "Room 2", "the announced name is kept, not shown");
        assert_eq!(d.list("r", 1)[0].name, "Room 3", "rooms keep their names");
        let official_flags = |d: &mut Directory, game: &str| d.list(game, 1).iter().map(|e| e.official).collect::<Vec<_>>();
        assert_eq!(official_flags(&mut d, "g"), [true, false], "only the server from an official address is official");
        assert_eq!(official_flags(&mut d, "r"), [false], "a room is never official");

        // A ban takes a listed server off at once, and refuses it from then on (by address or by key).
        d.set_policy(policy("[[ban]]\naddress = \"198.51.100.20\""));
        assert_eq!(d.list("g", 2).len(), 1);
        let (_, again) = ann(2, 101, 1);
        assert_eq!(d.announce("g", &community, &again, false, "198.51.100.20", 3), Err(Refusal::Banned));
        d.set_policy(policy(&format!("[[ban]]\nkey = \"{community}\"")));
        assert_eq!(d.announce("g", &community, &again, false, "192.0.2.9", 4), Err(Refusal::Banned), "moved");
        d.set_policy(policy(""));
        d.announce("g", &community, &again, false, "192.0.2.9", 5).unwrap();
        assert_eq!(d.list("g", 6).len(), 2, "lifted");
    }

    #[test]
    fn an_apps_listings_are_the_ones_it_has() {
        let mut d = Directory::default();
        let (ours, a1) = ann(1, 100, 5);
        let (other, a2) = ann(2, 100, 1);
        let apps = |state: &str, servers: &str| {
            let app = format!(r#"{{"id":"g","state":"{state}","servers":"{servers}","serverKeys":[{{"publicKey":"{ours}"}}]}}"#);
            Apps::from_json(&format!(r#"{{"apps":[{app}]}}"#)).unwrap()
        };
        d.set_policy(Policy::from_toml("hide_community_names = true").unwrap());
        d.announce("g", &ours, &a1, false, "1.1.1.1", 0).unwrap();
        d.announce("g", &other, &a2, false, "2.2.2.2", 0).unwrap();
        let seen = |d: &mut Directory| d.list("g", 1).iter().map(|e| (e.name.clone(), e.official)).collect::<Vec<_>>();
        let community = (crate::policy::COMMUNITY_NAME.to_string(), false);
        assert_eq!(seen(&mut d), [community.clone(), community.clone()]);

        // Its own server is official and keeps its name; anyone's is listed when it says so, and else goes at once.
        d.set_apps(apps("public", "anyone"));
        assert_eq!(seen(&mut d), [("Room 1".into(), true), community]);
        d.set_apps(apps("public", "listed"));
        assert_eq!(seen(&mut d), [("Room 1".into(), true)]);
        assert_eq!(d.announce("g", &other, &a2, false, "2.2.2.2", 2), Err(Refusal::Closed(Closed::NotRegistered)));
        assert!(d.announce("h", &other, &a2, false, "2.2.2.2", 2).is_ok(), "a game without an app");

        d.set_apps(apps("paused", "listed"));
        assert!(seen(&mut d).is_empty());
        assert_eq!(d.announce("g", &ours, &a1, false, "1.1.1.1", 3), Err(Refusal::Closed(Closed::Paused)));
        d.set_apps(apps("public", "listed"));
        d.announce("g", &ours, &a1, false, "1.1.1.1", 4).unwrap();
        assert_eq!(seen(&mut d), [("Room 1".into(), true)]);
        assert_eq!(d.counts(), BTreeMap::from([("g", 1), ("h", 1)]));

        // It lists rooms from now on: its server isn't one.
        d.set_apps(Apps::from_json(r#"{"apps":[{"id":"g","state":"public","rooms":true,"servers":"listed"}]}"#).unwrap());
        assert!(seen(&mut d).is_empty());
    }

    #[test]
    fn a_full_list_turns_no_official_server_away() {
        let mut d = Directory::default();
        d.set_policy(Policy::from_toml("official_addresses = [\"203.0.113.5\"]").unwrap());
        let (_, a) = ann(1, 100, 5);
        let mut from = 0;
        let mut list = |d: &mut Directory, game: &str, ip: Option<&str>| {
            from += 1;
            let ip = ip.map_or(format!("2001:db8:{:x}:{:x}::1", from >> 16, from & 0xffff), str::to_string);
            d.announce(game, &format!("key{from}"), &a, false, &ip, 0)
        };
        for n in 0..MAX_TOTAL {
            list(&mut d, &format!("g{}", n / MAX_PER_GAME), None).unwrap();
        }
        for game in ["g0", "other"] {
            assert_eq!(list(&mut d, game, None), Err(Refusal::Full));
            list(&mut d, game, Some("203.0.113.5")).unwrap();
        }
        assert_eq!(d.list("g0", 1).iter().filter(|e| e.official).count(), 1);
    }

    /// All of a developer's servers have the app's secret: each has a listing of its own, and all are official.
    #[test]
    fn servers_with_the_same_secret_stand_beside_each_other() {
        let mut d = Directory::default();
        let (key, one) = ann(1, 100, 5);
        let at = |host: &str, issued_at: u64| Announce { endpoint: Some(format!("https://{host}.example.net")), name: host.into(), issued_at, ..one.clone() };
        let apps = |keys: &str| Apps::from_json(&format!(r#"{{"apps":[{{"id":"g","state":"public","servers":"listed","serverKeys":[{keys}]}}]}}"#)).unwrap();
        let ours = format!(r#"{{"publicKey":"{key}","shared":true}}"#);
        d.set_policy(Policy::from_toml("hide_community_names = true").unwrap());
        d.set_apps(apps(&ours));
        let eu = d.announce("g", &key, &at("eu", 100), false, "1.1.1.1", 0).unwrap();
        let us = d.announce("g", &key, &at("us", 100), false, "2.2.2.2", 0).unwrap();
        assert!(eu != us && eu != key && eu.len() == key.len(), "{eu} {us}");
        assert_eq!(d.announce("g", &key, &at("EU", 130), false, "1.1.1.1", 1).unwrap(), eu, "the same server again");
        assert_eq!(d.announce("g", &key, &at("us", 90), false, "2.2.2.2", 1), Err(Refusal::Replayed));
        let seen = |d: &mut Directory| {
            let mut v: Vec<_> = d.list("g", 2).iter().map(|e| (e.name.to_lowercase(), e.official)).collect();
            v.sort();
            v
        };
        assert_eq!(seen(&mut d), [("eu".to_string(), true), ("us".to_string(), true)]);
        // Each may announce as often as one with a key of its own.
        for n in 0..ANNOUNCE_PER_KEY.max - 2 {
            d.announce("g", &key, &at("us", 101 + u64::from(n)), false, "2.2.2.2", 2).unwrap();
        }
        d.announce("g", &key, &at("eu", 200), false, "1.1.1.1", 2).unwrap();

        // One that closes says which it is. Without that word it is nobody, also when there is only one: that may be the other.
        assert_eq!(d.withdraw("g", &key, None, 300), Err(Refusal::NotFound));
        d.withdraw("g", &key, Some("https://eu.example.net"), 300).unwrap();
        assert_eq!(seen(&mut d), [("us".to_string(), true)]);
        assert_eq!(d.withdraw("g", &key, None, 300), Err(Refusal::NotFound));
        d.withdraw("g", &key, Some("https://US.example.net"), 300).unwrap();
        assert!(seen(&mut d).is_empty());

        // As many of them as there are may be behind one address, and somebody else's there too.
        for n in 0..MAX_KEYS_PER_IP + 2 {
            d.announce("g", &key, &at(&format!("at{n}"), 350), false, "3.3.3.3", 3).unwrap();
        }
        assert_eq!(seen(&mut d).len(), MAX_KEYS_PER_IP + 2);
        for n in 0..MAX_KEYS_PER_IP + 2 {
            d.withdraw("g", &key, Some(&format!("https://at{n}.example.net")), 351).unwrap();
        }

        // Beholder has started, and doesn't know the apps yet: the first server's place isn't kept from the second.
        d.set_apps(Apps::default());
        assert_eq!(d.announce("g", &key, &at("eu", 360), false, "1.1.1.1", 4).unwrap(), key);
        d.set_apps(apps(&ours));
        assert!(d.is_empty());
        assert_eq!(d.announce("g", &key, &at("eu", 361), false, "1.1.1.1", 4).unwrap(), eu);
        d.withdraw("g", &key, Some("https://eu.example.net"), 362).unwrap();

        // A ban is of one of them, or of the secret.
        for (banned, left) in [(&us, 1), (&key, 0)] {
            d.set_policy(Policy::default());
            for (host, ip) in [("eu", "1.1.1.1"), ("us", "2.2.2.2")] {
                d.announce("g", &key, &at(host, 400), false, ip, MINUTE).unwrap();
            }
            d.set_policy(Policy::from_toml(&format!("[[ban]]\nkey = \"{banned}\"")).unwrap());
            assert_eq!(d.list("g", MINUTE + 1).len(), left);
            assert_eq!(d.announce("g", &key, &at("us", 401), false, "2.2.2.2", MINUTE + 1), Err(Refusal::Banned));
        }
        // It was ended, and there is another: servers that have the old one are nobody's.
        d.set_policy(Policy::default());
        d.announce("g", &key, &at("eu", 402), false, "1.1.1.1", MINUTE + 2).unwrap();
        d.set_apps(apps(r#"{"publicKey":"another","shared":true}"#));
        assert!(d.is_empty());
        assert_eq!(d.announce("g", &key, &at("eu", 403), false, "1.1.1.1", MINUTE + 3), Err(Refusal::Closed(Closed::NotRegistered)));
    }

    #[test]
    fn apps_in_test_get_little_room() {
        let mut d = Directory::default();
        let app = |i: usize| format!(r#"{{"id":"t{i}","state":"test","rooms":true}}"#);
        let apps: Vec<String> = (0..=MAX_TESTS / MAX_PER_TEST + 1).map(app).collect();
        let known = r#"{"id":"known","state":"public","rooms":true,"name":"Known"}"#;
        d.set_apps(Apps::from_json(&format!(r#"{{"apps":[{},{known}]}}"#, apps.join(","))).unwrap());
        let (_, a) = ann(1, 1, 0);
        let mut n = 0;
        let mut list = |d: &mut Directory, game: &str| {
            n += 1;
            let a = Announce { public_key: format!("key {n}"), ..a.clone() };
            d.announce(game, &format!("id {n}"), &a, true, &format!("10.0.{}.{}", n / 250, n % 250), 0)
        };
        for _ in 0..MAX_PER_TEST {
            list(&mut d, "t0").unwrap();
        }
        assert_eq!(list(&mut d, "t0"), Err(Refusal::Full), "one of them");
        let more = (MAX_PER_TEST..MAX_TESTS).all(|i| list(&mut d, &format!("t{}", i / MAX_PER_TEST)).is_ok());
        assert!(more && d.len() == MAX_TESTS);
        assert_eq!(list(&mut d, &format!("t{}", apps.len() - 1)), Err(Refusal::Full), "all of them");
        list(&mut d, "known").unwrap();
    }

    /// One home has a whole /64 of IPv6 addresses.
    #[test]
    fn a_household_counts_once() {
        let mut d = Directory::default();
        for s in 1..=MAX_KEYS_PER_IP as u8 {
            let (i, a) = ann(s, 1, 0);
            d.announce("g", &i, &a, false, &format!("2001:db8:1:2::{s}"), 0).unwrap();
        }
        let (i, a) = ann(99, 1, 0);
        assert_eq!(d.announce("g", &i, &a, false, "2001:db8:1:2:ffff::1", 0), Err(Refusal::TooManyKeys));
        d.announce("g", &i, &a, false, "2001:db8:1:3::1", 0).unwrap();
        for s in 0..LIST_PER_IP.max {
            d.admit(Op::List, &format!("2001:db8:1:2::{s:x}"), 0).unwrap();
        }
        assert!(matches!(d.admit(Op::List, "2001:db8:1:2::ffff", 0), Err(Refusal::RateLimited(_))));
    }

    #[test]
    fn per_ip_cap_is_per_game() {
        let mut d = Directory::default();
        for s in 1..=MAX_KEYS_PER_IP as u8 {
            let (i, a) = ann(s, 1, 0);
            d.announce("g", &i, &a, false, "1.1.1.1", 0).unwrap();
        }
        let (i, a) = ann(99, 1, 0);
        assert_eq!(d.announce("g", &i, &a, false, "1.1.1.1", 0), Err(Refusal::TooManyKeys));
        assert!(d.announce("h", &i, &a, false, "1.1.1.1", 0).is_ok());
    }

    #[test]
    fn joins_reach_only_the_owner_and_expire() {
        let mut d = Directory::default();
        let (i, a) = ann(1, 1, 1);
        d.announce("g", &i, &a, true, "1.1.1.1", 0).unwrap();
        assert_eq!(d.push_join("g", "nope", join(), 0), Err(Refusal::NotFound));
        let jid = d.push_join("g", &i, join(), 1_000).unwrap();
        let other = public_key_b64(&SigningKey::from_bytes(&[2; 32]));
        assert!(matches!(d.take_joins("g", &i, &other, 1_000), Err(Refusal::NotYours)));
        let (got, _) = d.take_joins("g", &i, &a.public_key, 2_000).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].join_id, jid);
        assert!(d.take_joins("g", &i, &a.public_key, 2_000).unwrap().0.is_empty());
        d.push_join("g", &i, join(), 3_000).unwrap();
        assert!(d.take_joins("g", &i, &a.public_key, 3_000 + JOIN_TTL_MS + 1).unwrap().0.is_empty());
    }

    #[test]
    fn rooms_go_stale_without_check_ins_and_come_back() {
        let mut d = Directory::default();
        let (i, a) = ann(1, 1, 1);
        d.announce("g", &i, &a, true, "1.1.1.1", 0).unwrap();
        // Polls keep it live between announces.
        d.take_joins("g", &i, &a.public_key, 25_000).unwrap();
        assert_eq!(d.list("g", 50_000).len(), 1);
        // Quiet past ROOM_STALE_MS: hidden, refuses joins, still there for its host.
        assert!(d.list("g", 25_000 + ROOM_STALE_MS + 1).is_empty());
        assert!(d.get("g", &i, 25_000 + ROOM_STALE_MS + 1).is_none());
        d.take_joins("g", &i, &a.public_key, 25_000 + ROOM_STALE_MS + 2).unwrap();
        let back = 25_000 + ROOM_STALE_MS + 2;
        assert_eq!(d.list("g", back).len(), 1);
        // Quiet past ROOM_TTL_MS: gone.
        assert!(d.list("g", back + ROOM_TTL_MS + 1).is_empty());
        assert!(matches!(d.take_joins("g", &i, &a.public_key, back + ROOM_TTL_MS + 1), Err(Refusal::NotFound)));
        // A server keeps its 90 s.
        let (j, b) = ann(2, 1, 1);
        d.announce("g", &j, &b, false, "2.2.2.2", 0).unwrap();
        assert_eq!(d.list("g", TTL_MS).len(), 1);
        assert!(d.list("g", TTL_MS + 1).is_empty());
    }
}
