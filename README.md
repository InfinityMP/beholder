<p align="center">
  <img src="https://raw.githubusercontent.com/InfinityMP/.github/main/profile/banner.png" alt="Infinity" width="100%">
</p>

# Beholder

**The game directory behind [beholder.anarqz.dev](https://beholder.anarqz.dev): where Infinity's games find each other.**

[![Discord](https://img.shields.io/badge/Discord-Join%20Infinity-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/tseGvPmBED)

Beholder is one small Rust service that lists online games for every Infinity project:

| Game | Kind | How players connect |
|---|---|---|
| [MKWMP](https://github.com/InfinityMP/mkwmp) | `server` | dedicated seat servers announce their public endpoint |
| [ForzaMP](https://github.com/InfinityMP/InfinityHorizon) | `server` | self-hosted nodes announce their public endpoint |
| [MetroidCoop](https://github.com/InfinityMP/metroid-coop) | `room` | a player presses **Host**; others pick the room and punch through |
| GoldeneyeMP | `room` | same as MetroidCoop |

- **`server` listings** carry an endpoint; players connect to it directly.
- **`room` listings** are games hosted by a player, usually behind a home router. They are listed
  **without any address**. A joiner asks Beholder for an introduction: Beholder hands each side the
  other's candidates (public address from STUN, LAN address), both punch through their NATs, and
  the game talks peer to peer. Players whose NAT can't be punched go through the relay.
- Everything is signed with Ed25519 keys the senders make themselves; nothing is stored on disk;
  nothing but listing counts is logged.

The HTTP API is in **[docs/API.md](docs/API.md)**. MKWMP's original v1 API
(`/beholder/v1/announce`, `/beholder/v1/servers`) is still served, so released MKWMP servers and
mods keep working.

## Layout

```
crates/core          the game-agnostic part: listings, signatures, limits, room joins, HTTP API
crates/mkwmp         MKWMP (+ its v1 API)
crates/forzamp       ForzaMP
crates/metroidcoop   MetroidCoop
crates/goldeneyemp   GoldeneyeMP
crates/server        the `beholder` binary
```

Adding a game is one crate implementing `beholder_core::game::Game` (id, title, kind, and
optionally capacity, version and `meta` rules, version compatibility and extra routes), plus one
line in `crates/server/src/lib.rs`.

## Run it

```bash
cargo run -p beholder                       # http://0.0.0.0:7100
BEHOLDER_BIND=127.0.0.1:7100 cargo run -p beholder
```

`BEHOLDER_TRUST_CF_CONNECTING_IP=true` makes the per-address limits use `CF-Connecting-IP`: set it
only behind a Cloudflare tunnel, where every TCP peer is the tunnel.

`cargo test` runs the unit tests and the end-to-end API tests (`crates/server/tests/api.rs`).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
