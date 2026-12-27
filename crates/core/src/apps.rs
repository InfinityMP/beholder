//! The games of a network with apps: its Identity Provider's public list (`GET /identity/v1/apps`), which developers and the
//! network's operator change on its site. Without a list, Beholder has the games of games.toml alone.
//!
//! - An app that isn't in games.toml is a game here with the usual rules: a room game when it has rooms, else a server game.
//! - A game in games.toml keeps the rules it has there. What its app says counts too, once the app was approved, and whether
//!   the app has the game's id or an alias.
//! - A paused or banned app has no listings, and gets none.
//! - Who may run its servers is the app's: its developer alone, anyone, or nobody. Those that sign with the app's secret (or with a
//!   key that the network knew before) are the game's own, so they are official and keep their names. Any number of servers
//!   have the same secret, so each of those is known by its address too ([`Apps::shared`]).
//! - An app still in test works, with room for few listings, and `GET /v2/games` doesn't show it.
use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;

use crate::defined::id_ok;
use crate::game::{Game, Kind};

/// Highest `capacity` of a room, and of a server (a seat server counts the players of all its lobbies).
const ROOM_CAPACITY: u32 = 64;
const SERVER_CAPACITY: u32 = 100_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SentApp {
    id: String,
    #[serde(default)]
    kind: String,
    state: String,
    #[serde(default)]
    rooms: bool,
    #[serde(default)]
    servers: String,
    #[serde(default)]
    server_keys: Vec<SentKey>,
    /// Told once the app was approved.
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    records: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SentKey {
    /// URL-safe base64 without padding: also the listing id of the one server that has it.
    public_key: String,
    /// The app's secret: more than one server may have it.
    #[serde(default)]
    shared: bool,
}

#[derive(Deserialize)]
struct Sent {
    apps: Vec<serde_json::Value>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Paused,
    Banned,
}

struct App {
    state: State,
    anyones_servers: bool,
    /// The ids of the keys that its own servers sign with, and whether more than one server may have it.
    keys: HashMap<String, bool>,
    /// None: it lists nothing, or games.toml has the game.
    game: Option<Arc<dyn Game>>,
    /// An operator said yes to it, so its name may be shown.
    approved: bool,
    /// Where its scores are kept, if a server does that for it.
    records: String,
}

impl App {
    fn closed(&self) -> Option<Closed> {
        match self.state {
            State::Open => None,
            State::Paused => Some(Closed::Paused),
            State::Banned => Some(Closed::Banned),
        }
    }
}

/// Why an app's listing is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    Paused,
    Banned,
    /// The app takes only its developer's servers, and this one doesn't have its secret.
    NotRegistered,
}

impl Closed {
    /// Its code, the same as the Identity Provider's when it refuses a pass, and a message.
    pub fn says(self) -> (&'static str, &'static str) {
        match self {
            Closed::Paused => ("APP_PAUSED", "this game is paused on the network"),
            Closed::Banned => ("APP_BANNED", "this game may not use the network any more"),
            Closed::NotRegistered => ("SERVER_NOT_REGISTERED", "only servers with the secret of this game's app are listed"),
        }
    }
}

#[derive(Default)]
pub struct Apps {
    by_id: HashMap<String, App>,
    /// Entries that make no sense here.
    unread: usize,
}

impl Apps {
    /// The list as the Identity Provider sends it. Launchers list nothing, so they are left out; so is an entry that makes no
    /// sense, and the rest still counts.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let sent: Sent = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut apps = Self::default();
        for v in sent.apps {
            match serde_json::from_value::<SentApp>(v) {
                Ok(a) if a.kind == "launcher" => {}
                Ok(a) if id_ok(&a.id) => apps.add(a),
                _ => apps.unread += 1,
            }
        }
        Ok(apps)
    }

    fn add(&mut self, a: SentApp) {
        let state = match a.state.as_str() {
            "test" | "public" => State::Open,
            "banned" => State::Banned,
            _ => State::Paused,
        };
        let kind = match a.servers.as_str() {
            _ if a.rooms => Some(Kind::Room),
            "listed" | "anyone" => Some(Kind::Server),
            _ => None,
        };
        let approved = a.name.is_some();
        let title = a.name.unwrap_or_else(|| a.id.clone());
        let game = kind.map(|kind| Arc::new(AppGame { id: a.id.clone(), title, kind }) as Arc<dyn Game>);
        let keys = a.server_keys.into_iter().map(|k| (k.public_key, k.shared)).collect();
        self.by_id.insert(a.id, App { state, anyones_servers: a.servers == "anyone", keys, game, approved, records: a.records });
    }

    /// Beside the games of games.toml: their apps go under the game's own id and leave it its rules. One that wasn't approved
    /// is left out: nobody closes such a game by making an app with its name.
    pub fn beside(mut self, configured: &[Arc<dyn Game>]) -> Self {
        for g in configured {
            let ids = std::iter::once(g.id()).chain(g.aliases().iter().copied());
            let apps: Vec<App> = ids.filter_map(|id| self.by_id.remove(id)).collect();
            if let Some(app) = apps.into_iter().find(|a| a.approved) {
                self.by_id.insert(g.id().to_string(), App { game: None, ..app });
            }
        }
        self
    }

    /// Why `next` is more likely a fault than what somebody decided: it has nothing any more, or it takes the listings from
    /// most of the approved games at once.
    pub fn doubt(&self, next: &Self) -> Option<String> {
        if next.by_id.is_empty() && !self.by_id.is_empty() {
            return Some("it is empty".into());
        }
        let lists = |a: &App, b: &App| b.state == State::Open && (b.anyones_servers || a.keys.is_empty() || a.keys.keys().any(|k| b.keys.contains_key(k)));
        let open: Vec<_> = self.by_id.iter().filter(|(_, a)| a.approved && a.state == State::Open).collect();
        let lost = open.iter().filter(|(id, a)| !next.by_id.get(*id).is_some_and(|b| lists(a, b))).count();
        (lost > 3 && lost * 2 > open.len()).then(|| format!("{lost} of {} games would lose their listings", open.len()))
    }
    /// The game of this app, with the usual rules. None for a game of games.toml.
    pub fn game(&self, id: &str) -> Option<Arc<dyn Game>> {
        self.by_id.get(id)?.game.clone()
    }

    /// The approved apps that list something, by id.
    pub fn shown(&self) -> Vec<Arc<dyn Game>> {
        let shown = self.by_id.values().filter(|a| a.approved && a.state == State::Open);
        let mut v: Vec<_> = shown.filter_map(|a| a.game.clone()).collect();
        v.sort_by(|a, b| a.id().cmp(b.id()));
        v
    }

    /// Not approved yet: it gets little room.
    pub fn in_test(&self, game: &str) -> bool {
        self.by_id.get(game).is_some_and(|a| !a.approved)
    }

    /// Why this game has no listings at all.
    pub fn closed(&self, game: &str) -> Option<Closed> {
        self.by_id.get(game)?.closed()
    }

    /// Why what `key` signs may not be listed for this game. A game without an app is games.toml's own business.
    pub fn refuses(&self, game: &str, key: &str, room: bool) -> Option<Closed> {
        let app = self.by_id.get(game)?;
        let its_own = room || app.anyones_servers || app.keys.contains_key(key);
        app.closed().or((!its_own).then_some(Closed::NotRegistered))
    }

    /// One of the game's own servers signs with it.
    pub fn official(&self, game: &str, key: &str) -> bool {
        self.by_id.get(game).is_some_and(|a| a.keys.contains_key(key))
    }

    /// The app's secret: it may be on many servers, and says of none which it is.
    pub fn shared(&self, game: &str, key: &str) -> bool {
        self.by_id.get(game).and_then(|a| a.keys.get(key)).is_some_and(|shared| *shared)
    }

    /// The address of the server that keeps this game's scores, empty when it has none. `None`: no app is known yet.
    pub fn records(&self, game: &str) -> Option<&str> {
        let good = |r: &&str| r.len() <= 200 && (r.starts_with("https://") || r.starts_with("http://"));
        (!self.by_id.is_empty()).then(|| self.by_id.get(game).map(|a| a.records.as_str()).filter(good).unwrap_or_default())
    }

    /// One line for the log.
    pub fn summary(&self) -> String {
        let of = |s: State| self.by_id.values().filter(|a| a.state == s).count();
        let unread = if self.unread > 0 { format!(", {} left out: they make no sense here", self.unread) } else { String::new() };
        format!("{} app(s) open, {} paused, {} banned{unread}", of(State::Open), of(State::Paused), of(State::Banned))
    }
}
struct AppGame {
    id: String,
    title: String,
    kind: Kind,
}

impl Game for AppGame {
    fn id(&self) -> &str {
        &self.id
    }
    fn title(&self) -> &str {
        &self.title
    }
    fn kind(&self) -> Kind {
        self.kind
    }
    fn max_capacity(&self) -> u32 {
        if self.kind == Kind::Room { ROOM_CAPACITY } else { SERVER_CAPACITY }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = r#"{"apps": [
        {"id": "roomgame", "kind": "game", "state": "public", "rooms": true, "servers": "none", "serverKeys": [], "name": "Room Game", "new": 1},
        {"id": "ours", "kind": "game", "state": "test", "rooms": false, "servers": "listed", "serverKeys": [{"publicKey": "K1"}]},
        {"id": "open", "kind": "game", "state": "public", "rooms": false, "servers": "anyone", "serverKeys": [{"publicKey": "K2"}], "name": "Open"},
        {"id": "both", "kind": "game", "state": "public", "rooms": true, "servers": "listed", "serverKeys": [], "name": "Both"},
        {"id": "resting", "kind": "game", "state": "paused", "rooms": true, "servers": "none", "serverKeys": [], "name": "Resting"},
        {"id": "gone", "kind": "game", "state": "banned", "rooms": false, "servers": "anyone", "serverKeys": [{"publicKey": "K3"}], "name": "Gone"},
        {"id": "later", "kind": "game", "state": "something-new", "rooms": true},
        {"id": "starter", "kind": "launcher", "state": "public", "rooms": false, "servers": "none", "serverKeys": [], "name": "Starter"},
        {"id": "Not-An-Id", "kind": "game", "state": "public", "rooms": true, "servers": "none", "serverKeys": [], "name": "No"},
        {"id": "odd", "state": 7}
    ]}"#;

    #[test]
    fn an_app_is_a_game_with_the_usual_rules() {
        let a = Apps::from_json(LIST).unwrap();
        let room = a.game("roomgame").unwrap();
        assert_eq!((room.id(), room.title(), room.kind(), room.max_capacity()), ("roomgame", "Room Game", Kind::Room, 64));
        assert!(room.compatible("1", "1") && !room.compatible("1", "2"));
        let server = a.game("ours").unwrap();
        assert_eq!((server.title(), server.kind(), server.max_capacity()), ("ours", Kind::Server, 100_000), "no name before it is approved");
        assert_eq!(a.game("both").unwrap().kind(), Kind::Room);
        assert!(a.game("starter").is_none() && a.game("Not-An-Id").is_none() && a.game("nobody").is_none());
        let shown: Vec<String> = a.shown().iter().map(|g| g.id().to_string()).collect();
        assert_eq!(shown, ["both", "open", "roomgame"], "neither those in test nor those that are closed");
        assert_eq!(a.summary(), "4 app(s) open, 2 paused, 1 banned, 2 left out: they make no sense here");
        assert!(a.in_test("ours") && !a.in_test("open") && !a.in_test("nobody"));
    }

    #[test]
    fn who_may_list_is_the_apps_to_say() {
        let a = Apps::from_json(LIST).unwrap();
        assert_eq!(a.refuses("roomgame", "K9", true), None);
        assert_eq!(a.refuses("ours", "K1", false), None);
        assert_eq!(a.refuses("ours", "K9", false), Some(Closed::NotRegistered));
        assert_eq!(a.refuses("open", "K9", false), None);
        assert_eq!(a.refuses("resting", "K9", true), Some(Closed::Paused));
        assert_eq!(a.refuses("later", "K9", true), Some(Closed::Paused), "a state this Beholder doesn't know");
        assert_eq!(a.refuses("gone", "K3", false), Some(Closed::Banned));
        assert_eq!(a.refuses("nobody", "K9", false), None, "no app: games.toml decides");
        assert!(a.official("open", "K2") && !a.official("open", "K9") && !a.official("ours", "K2"));
        assert_eq!((a.closed("gone"), a.closed("ours"), a.closed("nobody")), (Some(Closed::Banned), None, None));
        assert!(Apps::from_json("{}").is_err() && Apps::from_json("nonsense").is_err());
    }

    /// A game that is in games.toml too: `mine`, with the alias `oldmine`.
    #[test]
    fn a_configured_game_keeps_its_rules() {
        let file: crate::defined::GamesFile =
            toml::from_str("[[game]]\nid = \"mine\"\ntitle = \"Mine\"\nkind = \"server\"\naliases = [\"oldmine\"]").unwrap();
        let games: Vec<Arc<dyn Game>> = vec![Arc::new(crate::defined::Defined::new(&file.game[0]).unwrap())];
        let app = |id: &str, state: &str, name: &str| format!(r#"{{"id":"{id}","state":"{state}","rooms":true,"servers":"listed"{name}}}"#);
        let list = |apps: &[String]| Apps::from_json(&format!(r#"{{"apps":[{}]}}"#, apps.join(","))).unwrap().beside(&games);
        let named = r#","name":"Its App""#;

        let a = list(&[app("mine", "public", named)]);
        assert!(a.game("mine").is_none() && a.shown().is_empty(), "its rules are those of games.toml");
        assert_eq!(a.refuses("mine", "K9", false), Some(Closed::NotRegistered));
        assert_eq!(list(&[app("oldmine", "paused", named)]).closed("mine"), Some(Closed::Paused), "under its other id");
        let a = list(&[app("mine", "banned", ""), app("oldmine", "public", named)]);
        assert_eq!(a.closed("mine"), None);
        assert!(a.closed("oldmine").is_none() && a.game("oldmine").is_none());
        let a = list(&[app("mine", "paused", "")]);
        assert_eq!((a.closed("mine"), a.refuses("mine", "K9", false)), (None, None), "nobody approved it");
        assert!(!a.in_test("mine"));
    }

    #[test]
    fn a_list_that_loses_most_games_is_doubted() {
        let list = |n: usize, state: &str, key: &str| {
            let app = |i| {
                let state = if i < n { state } else { "public" };
                format!(r#"{{"id":"g{i}","state":"{state}","servers":"listed","serverKeys":[{{"publicKey":"{key}"}}],"name":"G"}}"#)
            };
            Apps::from_json(&format!(r#"{{"apps":[{}]}}"#, (0..7).map(app).collect::<Vec<_>>().join(","))).unwrap()
        };
        let last = list(0, "", "K1");
        assert_eq!(last.doubt(&last), None);
        assert_eq!(last.doubt(&list(3, "paused", "K1")), None);
        assert_eq!(last.doubt(&list(4, "paused", "K1")).unwrap(), "4 of 7 games would lose their listings");
        assert!(last.doubt(&list(0, "", "K2")).is_some(), "every game with new servers");
        assert!(list(4, "paused", "K1").doubt(&last).is_none(), "more is no trouble");
        assert!(last.doubt(&Apps::default()).is_some() && Apps::default().doubt(&Apps::default()).is_none());
    }
}
