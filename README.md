<p align="center">
  <img src="https://raw.githubusercontent.com/InfinityMP/.github/main/profile/banner.png" alt="Infinity" width="100%">
</p>

# Beholder

**The game directory behind [beholder.anarqz.dev](https://beholder.anarqz.dev): where Infinity's games find each other.**

[![Discord](https://img.shields.io/badge/Discord-Join%20Infinity-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/tseGvPmBED)

Beholder is one small Rust service that lists online games for every Infinity project:

| Game | Kind | How players connect |
|---|---|---|
| [MKWRecompMP](https://github.com/InfinityMP/MKWRecompMP) | `server` | dedicated seat servers announce their public endpoint |
| [SpaceAnimalsMP](https://github.com/InfinityMP/SpaceAnimalsMP) | `server` | dedicated seat servers announce their public endpoint |
| [ForzaMP](https://github.com/InfinityMP/InfinityHorizon) | `server` | self-hosted nodes announce their public endpoint |
| [BountyHunterMP](https://github.com/InfinityMP/BountyHunterMP) | `room` | a player presses **Host**; others pick the room and punch through |
| SpyAgentMP | `server` | dedicated seat servers announce their public endpoint |
| DeluxeKartMP | `server` | dedicated seat servers announce their public endpoint |
| MTFRecompMP | `server` | dedicated seat servers announce their public endpoint |
| [Overbright](https://github.com/InfinityMP/overbright) | `room` | a player opens a lobby; others pick it and join with its room code, through the game's own meeting server |
| Friends of Duty | `room` | a player hosts; others pick the room, punch through (or use the relay) and say hello on an encrypted line |

- **`server` listings** carry an endpoint; players connect to it directly.
- **`room` listings** are games hosted by a player, usually behind a home router. They are listed
  **without any address**. A joiner asks Beholder for an introduction: Beholder hands each side the
  other's candidates (public address from STUN, LAN address), both punch through their NATs, and
  the game talks peer to peer. If punching finds nothing within 3 s, both sides fall back to
  **beholder-relay**, which forwards the game's own UDP between them (docs/API.md §7).
- Everything is signed with Ed25519 keys the senders make themselves; nothing is stored on disk;
  nothing but listing counts is logged.

The HTTP API is in **[docs/API.md](docs/API.md)**. MKWMP's original v1 API
(`/beholder/v1/announce`, `/beholder/v1/servers`) is still served, so released MKWMP servers and
mods keep working.

## Layout

```
crates/proto         the wire format (bodies, rules, signatures), shared by server and client
crates/core          the game-agnostic part: listings, signatures, limits, room joins, HTTP API
crates/mkwmp         MKWMP, a builtin game (it also serves MKWMP's v1 API)
crates/server        the `beholder` binary and games.toml
crates/client        the game side: a static library with a C ABI (crates/client/include/beholder.h)
crates/relay         `beholder-relay`: the UDP fallback for players whose NATs won't punch
```

## The client library (for games)

`beholder-client` does everything a game needs to host or join a room: HTTPS to Beholder,
Ed25519 signing (one key per install, so a room keeps its id), STUN against
`stun.cloudflare.com` and `stun.l.google.com`, NAT type detection, hole punching and the relay fallback. **The game
keeps its UDP socket**: it gives each received datagram to `bh_on_packet` first (STUN replies, `BHP1` probes and
`BHR1` relay packets are ours), sends whatever `bh_next_send` returns, and reacts to `bh_poll_event`
(`HOSTING`, `PEER_INCOMING` with the joiner's key, `JOIN_READY` with the exact address to use…).
All calls are thread-safe; `bh_shutdown` joins the worker thread, so it works in hot-reloaded mods.

```bash
tools/build-client.sh   # dist/client/: beholder.h, and per platform both
                        #   a shared library: beholder.dll (+ libbeholder.dll.a) / libbeholder.so
                        #   a static library: libbeholder_client.a
```

**Shared** (`beholder.dll` / `libbeholder.so`, ~2.5 MB, exports only `bh_*`): ship it next to the
mod and link against it (or load it at runtime); Beholder fixes then reach every mod by
replacing one file. Its only dependencies are system DLLs (UCRT, ws2/bcrypt/ntdll) / glibc ≥ 2.30.
**Static** (`libbeholder_client.a`): one self-contained module, e.g. for mods that hot-reload
their own DLL. Link on Windows (llvm-mingw) with `-lunwind -lws2_32 -lbcrypt -lntdll -luserenv
-ladvapi32`, on Linux with `-lpthread -ldl -lm`. `crates/client/examples/smoke.rs` runs a host and a joiner
through the real C ABI against any Beholder.

**HTTPS without ring**: as built above, the library brings its own HTTPS (rustls), and with it `ring`, which is under the
Apache-2.0 alone. For a game that can't take that in, as one under the GPL-2.0-only, Windows' own does the same
(`cargo build --release -p beholder-client --no-default-features --features system-tls`): TLS 1.2 or later, with the
certificates that Windows trusts. Tried on Windows 11 so far. On Linux the feature is `graviola-tls`: rustls with
[graviola](https://github.com/ctz/graviola) in `ring`'s place, and the certificates that the system trusts (or those that
`SSL_CERT_FILE` and `SSL_CERT_DIR` name). graviola is young, and needs a processor with AVX2, ADX, BMI and AES: Intel's Core have them
since 2015 and AMD's Ryzen since 2017, many older and cheaper ones don't. There, each request fails and says why. One file of it,
SHA-3 for x86-64, is under the Apache-2.0 alone; this library doesn't use it, and the linker leaves it out of the `.so`. The `.a` still
has it: link with `-Wl,--gc-sections`, and look at your finished program before it is stripped (`nm game | grep -i keccak` must find
nothing). The calls stay the same, and a build that brings `ring` back through another crate's `ureq` doesn't compile.

**Adding a game needs no code**: the developer registers it as an app (see `BEHOLDER_APPS` below), or it gets one `[[game]]` entry in
[`crates/server/games.toml`](crates/server/games.toml) (id, title, kind, max capacity, version rule,
allowed `meta` keys), then a redeploy (or point `BEHOLDER_GAMES` at your own file). Only a game
that needs extra behaviour is a crate implementing `beholder_core::game::Game`, named there with
`builtin` (MKWMP, for its v1 API).

## Run it

```bash
cargo run -p beholder                       # http://0.0.0.0:7100
BEHOLDER_BIND=127.0.0.1:7100 cargo run -p beholder
```

`BEHOLDER_TRUST_CF_CONNECTING_IP=true` makes the per-address limits use `CF-Connecting-IP`: set it
only behind a Cloudflare tunnel, where every TCP peer is the tunnel.

`BEHOLDER_POLICY=/etc/beholder/policy.toml` is the operator's policy: banned listings (by the address
they announce from, their endpoint's host, or their key), and the addresses the operator's own servers
announce from. With `hide_community_names = true`, every other server is listed as "Community server".
Beholder re-reads the file within 10 s of a change; a bad edit keeps the last good policy. The format
is in `crates/core/src/policy.rs`.

`BEHOLDER_APPS=https://id.example.net` is for a network where developers register their games: the address of its Identity
Provider, whose list of apps Beholder reads every minute (docs/API.md §1). It needs `BEHOLDER_APPS_FILE` too, as in
`/var/lib/beholder/apps.json`: the last good list, for a start while the Identity Provider is away.

`cargo test` runs the unit tests and the end-to-end API tests (`crates/server/tests/api.rs`).

## License

- **The game side**, `crates/client` and `crates/proto` (what games link or ship as
  `beholder.dll` / `libbeholder.so`): **MIT**, see [LICENSE-MIT](LICENSE-MIT). A game of any
  licence can bundle it; ship `THIRD_PARTY_NOTICES.txt` from the release next to it.
- **Everything else** (the server, the relay, MKWMP's crate): AGPL-3.0-or-later, see [LICENSE](LICENSE).
  Whoever runs a changed Beholder for others offers them its source. Earlier versions were under the
  GPL-3.0-or-later, and stay so.
