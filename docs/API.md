# Beholder API (v2)

Base URL: `https://beholder.anarqz.dev`. JSON everywhere. Errors are
`{"error":{"code","message","field"?}}`. Lists are cacheable for 10 s and allow any origin.

## 1. Games

`GET /v2/games` → `{"items":[{"id","title","kind","listed","aliases"?}]}`. The games come from the network's apps (below) and
from the operator's `games.toml` (`BEHOLDER_GAMES`), which says for each game: `kind`, the highest capacity, whether the version must match
to join, the `meta` keys that a listing may carry, and more ids. [`games.example.toml`](../crates/server/games.example.toml) explains it.

A game's `aliases` are more ids for the same game, as after a rename: `/v2/<alias>/...` reaches the same list, and every signature
covers the id in the URL the client used.

**Apps.** On a network whose Identity Provider keeps a list of apps (`BEHOLDER_APPS`), every app with rooms or servers is a
game here too, without an entry in `games.toml`: `/v2/<app id>/...`. With rooms it is a room game (≤ 64 places), else a server
game (≤ 100000); the version must match to join, and `meta` is free within the generic rules. A game that is in `games.toml`
keeps its rules from there, and once its app is approved, what the app says counts too:

- a server that signs with the app's **secret** is official (`"official": true`) and keeps its name, wherever it runs: nobody enters
  addresses. `secret_<app id>_<43 characters>` is the seed of an Ed25519 key, in base64url, and never leaves the server. So is one with a
  key that the network knew before it had apps;
- other servers are listed when the app takes anybody's, and else not: `403 SERVER_NOT_REGISTERED`;
- an app with rooms and servers lists its rooms alone: a server's announce gets `403 APP_LISTS_ROOMS`;
- while it is paused or banned it has no listings, its list has `"closed": "APP_PAUSED"` or `"APP_BANNED"`, and an announce or
  a join gets 403 with that code. `GET /v2/games` leaves it out;
- while it is in test it works, with at most 32 listings, and `GET /v2/games` leaves it out. Its listings are no secret:
  whoever knows the app's id can read them.

A change of the list counts within a minute or two. One that takes the listings from most games at once, or is empty, is taken
for a fault, and counts once that has gone on for five minutes.

## 2. Signatures

Every key is an Ed25519 key its owner makes (a host keeps one per install; a joiner may use a fresh
one). Writes carry `Beholder-Signature: base64(sig)` over these bytes:

```
beholder-v2\n<action>\n<game>\n<subject>\n<exact request body>
```

| action | subject | body |
|---|---|---|
| `announce` | empty | the announce JSON |
| `withdraw` | empty | the withdraw JSON |
| `join` | room id | the join JSON |
| `joins` (host poll) | room id | the decimal `Beholder-Time` |

`issuedAt` / `Beholder-Time` are Unix seconds and must be within 120 s of Beholder's clock. An
announce older than the listing's latest is refused (`409 REPLAYED`).

Generic rules: `publicKey` base64 (32 bytes); `name` 1-48 chars, no control chars or edge spaces;
`region` ≤ 16 of `[A-Za-z0-9-]`; `version` 1-32 of `[A-Za-z0-9.+-]`; `players ≤ capacity`;
`meta` ≤ 8 entries, keys `[A-Za-z0-9]{1,24}`, values string (≤ 48), int or bool; body ≤ 4 KiB.

## 3. Announce, withdraw, list

`POST /v2/<game>/announce`, every 30 s while open. A server listing expires 90 s after its last
announce. A room also checks in with every signed join poll (§4): after 30 s without a check-in it
leaves the list and joins to it get `404 NOT_FOUND`, a check-in brings it back, and after 60 s it
is gone.

```json
{"publicKey":"…","issuedAt":1800000000,"name":"Ann","region":"sa-east","version":"0.2.0",
 "players":1,"capacity":4,"meta":{"gameVersion":"2.1.0"},
 "candidates":["203.0.113.5:27100","192.168.1.20:27100"],"nat":"restricted"}
```

- `server` games send `"endpoint":"https://host[:port]"` (public DNS name or public IPv4, no path)
  and no `candidates`/`nat`. A server that signs its players in with an Identity Provider
  (gamertags, PINs, friends) may send `"identity":"https://host[:port]"`, same rules as `endpoint`;
  without it the server keeps its own accounts. One server hosting several games announces once
  per game, each with that game's `endpoint`. Room games send no `identity`.
- `room` games send `candidates` (1-4 `ip:port` / `[v6]:port` of the game socket: the STUN-mapped
  public address and the LAN address) and `nat`: `open` (no punching needed: public, UPnP or a
  forwarded port), `restricted` (same mapped port to every peer: punchable), `symmetric` (needs the
  relay) or `unknown`.

→ `200 {"id","ttlSecs":90,"announceEverySecs":30}`. The id is the key in URL-safe base64. All of an app's servers have the same
secret, so with that one it is of the key and the `endpoint` together: each has a listing of its own, and the limits count each by itself.

`POST /v2/<game>/withdraw` `{"publicKey","issuedAt","endpoint"?}` → `204` (the host closed the room). A server with an app's secret says
which one it is by its `endpoint`; without that none of them goes, and the listing runs out.

`GET /v2/<game>/listings` → `{"game","kind","items":[…]}`, most players first (and `"closed"`, see Apps in §1; and
`"records": "https://…"`, the server that keeps the game's scores, on the page of its public app; empty when it has none, and absent as
long as Beholder knows of no app. A game that has one and lists nothing answers too, with no items). Each item has
`id, name, region, version, players, capacity, meta, firstSeen, lastSeen`, plus `publicKey`,
`endpoint` and (when announced) `identity` for servers, plus `"official": true` for one of the operator's own
servers (policy `official_keys`) or of the game's own (its app's secret); absent otherwise), or `nat` for rooms. **Rooms never show their candidates.**

## 4. Joining a room

1. **Joiner** → `POST /v2/<game>/rooms/<id>/join`:
   `{"publicKey","issuedAt","name":"Bob","version":"0.2.0","candidates":["198.51.100.7:40001"],"nat":"restricted"}`
   → `200 {"joinId","host":{"candidates":[…],"nat"},"punchForSecs":30}`.
   `409 INCOMPATIBLE` (with `hostVersion`), `409 ROOM_FULL`, `404 NOT_FOUND`.
2. **Host**, always while its room is open: `GET /v2/<game>/rooms/<id>/joins?wait=25` with headers
   `Beholder-Key`, `Beholder-Time`, `Beholder-Signature`. The request is held until a join arrives
   (or `wait` runs out, max 25 s) → `200 {"items":[{"joinId","key","name","version","candidates","nat"}],"punchForSecs":30}`.
   `key` is the joiner's key id (stable per install when the client keeps its key): ban by it
   rather than by IP, which a whole household or CGNAT shares.
   Joins are delivered once and dropped after 30 s; only the room's key may poll (`403 NOT_YOURS`).
3. **Both** send small UDP probes from their game socket to every candidate of the other side, every
   200 ms, for up to `punchForSecs`. The first probe answered wins; the game then uses that address.
   If nothing gets through in ~3 s, the joiner switches to the relay (§7).

When Beholder runs a relay, the join answer and each poll item also carry
`"relay":{"addr":"203.0.113.9:7710","token":"…"}`: that side's pass for this join.

A join reveals the host's candidates to that joiner, and the joiner's to the host: peer-to-peer
needs it. Nothing else ever sees them.

## 5. Limits

Per minute: 12 announces per key, 60 announces and 60 lists per address, 20 joins per address,
30 joins per room, 120 polls per key. At most 4 listings of one game per address (the game's own servers don't count), 500 per game,
2000 in all (official servers have as many places again, so that a full list turns none of them away); an app in test has 32, and all of those together 500. An IPv6 address counts by its /64. Past a limit: `429 RATE_LIMITED` with `Retry-After`, `403 TOO_MANY_LISTINGS` or
`503 DIRECTORY_FULL`.

## 5a. Operator policy

An operator may ban listings (`BEHOLDER_POLICY`): a banned listing's announces get
`403 BANNED`, and it is never listed. The operator's own servers are named by key: `official_keys`
lists the listing ids (URL-safe base64 of the public key) whose signed announces make a server
official, wherever it runs. Only the holder of that private key can sign its announces, so the flag
and the name can't be faked, and no address is hard-coded (`official_addresses`, the older form by
address, still works). An official server carries `"official": true` in v2 lists, so a client can
try the operator's own servers first; v1 is unchanged. With `hide_community_names`, every other
server is listed with the name `Community server` (v2 and v1); rooms keep their names. Clients
should show `name` as given.

## 6. The first API (v1)

From when a Beholder had one game. One server game of `games.toml` may have it, so that its released servers and mods keep working:
its `v1` is the first line of the text that they sign. It reads and writes that game's listings, so v1 and v2 show the same servers.

`POST /beholder/v1/announce` → `204`. Every field is needed, and no other is taken:

```json
{"kind":"server","publicKey":"…","endpoint":"https://play.example.net","name":"Example","region":"sa-east","version":"1.3.0",
 "capacity":50,"seated":3,"queued":0,"issuedAt":1800000000,"signature":"…"}
```

`signature` is the Ed25519 signature, in base64, of the game's `v1` and then the fields in this order but the signature, one per line.

`GET /beholder/v1/servers` → `{"items":[{"publicKey","name","endpoint","region","version","capacity","seated","queued","firstSeen","lastSeen"}]}`.

## 7. Relay

For players whose NATs won't punch (CGNAT, symmetric NAT, strict ISP routers). `beholder-relay` runs
next to the game servers; it carries the game's own UDP unchanged, so a game needs no relay code
beyond the client library.

- **Passes.** Every room join gets two passes, one per side, for the same session id. A pass is
  URL-safe base64 of `sid(16) role('h'|'j') exp(u64 BE, Unix s) sig(64)`, where `sig` is Beholder's
  Ed25519 signature of `beholder-relay-v1\n` + sid + role + exp. Good for 120 s to start a session.
- **Packets** (UDP, from the game socket, all starting with `BHR1`):
  - `BHR1 01 len token` to the control address → `BHR1 05 sid port(u16 BE)`: this side's relay port.
  - `BHR1 02 len token` to that port, every 500 ms → `BHR1 06 sid ready(0|1)`; the relay also sends
    `ready=1` to the side that bound first when the second binds.
  - `BHR1 07 sid code` on refusal: 1 bad or expired pass, 2 relay full, 3 too many sessions from
    this address.
- **Then** anything the host sends to its port goes out of the joiner's port to the joiner, and the
  other way round. Each side uses `relay-ip:its-port` as the other player's address (the client
  library reports it in `BH_EV_JOIN_READY` / `BH_EV_PEER_INCOMING`). Only the bound addresses can
  send; anything else is dropped.
- **When.** The host opens its side as soon as it hears of a join; the joiner only if punching found
  nothing within 3 s. A direct path always wins when there is one.
- **Limits.** 100 sessions (two ports each), 8 live and 30 new per minute per address, 512 KiB/s per
  session. A session closes 60 s after its last packet, 30 s after opening if a side never binds,
  and after 6 h regardless.
