# Beholder API (v2)

Base URL: `https://beholder.anarqz.dev`. JSON everywhere. Errors are
`{"error":{"code","message","field"?}}`. Lists are cacheable for 10 s and allow any origin.

## 1. Games

`GET /v2/games` → `{"items":[{"id","title","kind","listed"}]}`. The games and their rules come
from `crates/server/games.toml` (or `BEHOLDER_GAMES`):

| id | kind | capacity | `version` | `meta` |
|---|---|---|---|---|
| `mkwmp` | server | ≤ 100000 | release | `queued` (int) |
| `forzamp` | server | ≤ 10000 | release | free (generic rules) |
| `metroidcoop` | room | ≤ 4 | mod version, must match to join | `gameVersion` (string), `ingame` (bool) |
| `goldeneyemp` | room | ≤ 4 | netcode build id, must match to join | `mode`, `level` (strings) |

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

`POST /v2/<game>/announce`, every 30 s while open (a listing expires 90 s after its last announce):

```json
{"publicKey":"…","issuedAt":1800000000,"name":"Samus","region":"sa-east","version":"0.2.0",
 "players":1,"capacity":4,"meta":{"gameVersion":"2.1.0"},
 "candidates":["203.0.113.5:27100","192.168.1.20:27100"],"nat":"restricted"}
```

- `server` games send `"endpoint":"https://host[:port]"` (public DNS name or public IPv4, no path)
  and no `candidates`/`nat`.
- `room` games send `candidates` (1-4 `ip:port` / `[v6]:port` of the game socket: the STUN-mapped
  public address and the LAN address) and `nat`: `open` (no punching needed: public, UPnP or a
  forwarded port), `restricted` (same mapped port to every peer: punchable), `symmetric` (needs the
  relay) or `unknown`.

→ `200 {"id","ttlSecs":90,"announceEverySecs":30}`. The id is the key in URL-safe base64.

`POST /v2/<game>/withdraw` `{"publicKey","issuedAt"}` → `204` (the host closed the room).

`GET /v2/<game>/listings` → `{"game","kind","items":[…]}`, most players first. Each item has
`id, name, region, version, players, capacity, meta, firstSeen, lastSeen`, plus `publicKey` and
`endpoint` for servers, or `nat` for rooms. **Rooms never show their candidates.**

## 4. Joining a room

1. **Joiner** → `POST /v2/<game>/rooms/<id>/join`:
   `{"publicKey","issuedAt","name":"Adam","version":"0.2.0","candidates":["198.51.100.7:40001"],"nat":"restricted"}`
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
   If nothing gets through in ~3 s and either side is `symmetric`, use the relay (coming next).

A join reveals the host's candidates to that joiner, and the joiner's to the host: peer-to-peer
needs it. Nothing else ever sees them.

## 5. Limits

Per minute: 12 announces per key, 60 announces and 60 lists per address, 20 joins per address,
30 joins per room, 120 polls per key. At most 4 listings of one game per address, 500 per game,
2000 in all. Past a limit: `429 RATE_LIMITED` with `Retry-After`, `403 TOO_MANY_LISTINGS` or
`503 DIRECTORY_FULL`.

## 6. MKWMP v1

`POST /beholder/v1/announce` and `GET /beholder/v1/servers` are unchanged from MKWMP's
`docs/contracts/BEHOLDER_API.md` (domain `mkwmp-beholder-announce-v1`). They read and write the
`mkwmp` listings, so v1 and v2 show the same servers.
