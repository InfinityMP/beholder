//! The relay end to end: a host and a joiner engine on real UDP sockets whose direct path is dead
//! (the host's only candidate is unreachable) meet through a running relay, then trade game packets.

use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use beholder_client::engine::{Done, Engine, Event, IncomingJoin, Job, JoinAnswer, RelayPass};
use beholder_proto::relay as rl;
use beholder_proto::Meta;
use beholder_relay::{run, Config};
use ed25519_dalek::SigningKey;

const UNIX: u64 = 1_800_000_000;

async fn relay(ports: (u16, u16), key: &SigningKey) -> SocketAddrV4 {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let SocketAddr::V4(ctl) = sock.local_addr().unwrap() else { panic!() };
    let mut cfg = Config::new(SocketAddr::V4(ctl), ports, key.verifying_key());
    cfg.bind_window = Duration::from_secs(5);
    tokio::spawn(run(cfg, sock));
    ctl
}

fn sock() -> (UdpSocket, SocketAddrV4) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_nonblocking(true).unwrap();
    let SocketAddr::V4(a) = s.local_addr().unwrap() else { panic!() };
    (s, a)
}

fn engine(seed: u8) -> Engine {
    let mut e = Engine::new(SigningKey::from_bytes(&[seed; 32]));
    // No STUN servers: the LAN address is the only candidate.
    e.done(Done::Resolved { stun: vec![], lan: Some("127.0.0.1".parse().unwrap()) }, 0);
    e
}

/// Send what the engine queued; feed it what arrived. Returns the game packets (not ours).
fn pump(e: &mut Engine, s: &UdpSocket, now: u64) -> Vec<(Vec<u8>, SocketAddrV4)> {
    let jobs = e.tick(now, UNIX);
    for j in jobs {
        if let Job::Announce { .. } = j {
            e.done(Done::Announced(Ok("ROOM".into())), now);
        }
    }
    while let Some((p, to)) = e.next_send() {
        let _ = s.send_to(&p, to);
    }
    let mut game = Vec::new();
    let mut buf = [0u8; 2048];
    while let Ok((n, SocketAddr::V4(from))) = s.recv_from(&mut buf) {
        if !e.on_packet(&buf[..n], from, now) {
            game.push((buf[..n].to_vec(), from));
        }
    }
    game
}

fn pass(ctl: SocketAddrV4, key: &SigningKey, sid: [u8; 16], role: u8) -> RelayPass {
    RelayPass { ctl, token: rl::issue(key, sid, role, beholder_relay::unix_secs() + 60) }
}

#[tokio::test(flavor = "multi_thread")]
async fn symmetric_players_meet_through_the_relay() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ctl = relay((47_110, 47_119), &key).await;
    let sid = [3; 16];
    let (hs, ha) = sock();
    let (js, ja) = sock();
    let mut host = engine(1);
    let mut joiner = engine(2);

    host.host_start("goldeneyemp", "Bond", "b1", 4, Meta::new(), ha.port(), 0);
    pump(&mut host, &hs, 10);
    host.done(
        Done::Joins(Ok(vec![IncomingJoin {
            join_id: "j1".into(),
            key: "K".into(),
            name: "Natalya".into(),
            // Dead both ways: neither side can reach the other directly.
            candidates: vec!["127.0.0.1:9".into()],
            relay: Some(pass(ctl, &key, sid, rl::HOST)),
        }])),
        20,
    );
    joiner.join_start("goldeneyemp", "ROOM", "b1", "Natalya", ja.port(), 0);
    pump(&mut joiner, &js, 10);
    // The host's only candidate is a dead port: punching can't work.
    joiner.done(Done::Joined(Ok(JoinAnswer { join_id: "j1".into(), host: vec!["127.0.0.1:9".into()], relay: Some(pass(ctl, &key, sid, rl::JOINER)) })), 20);

    let (mut ready, mut incoming) = (None, None);
    let mut now = 20;
    for _ in 0..400 {
        now += 50;
        pump(&mut host, &hs, now);
        pump(&mut joiner, &js, now);
        while let Some(ev) = joiner.next_event() {
            match ev {
                Event::JoinReady { addr } => ready = Some(addr),
                Event::JoinFailed(e) => panic!("join failed: {e}"),
                _ => {}
            }
        }
        while let Some(ev) = host.next_event() {
            if let Event::PeerIncoming { addr, key, name } = ev {
                assert_eq!((key.as_str(), name.as_str()), ("K", "Natalya"));
                incoming = Some(addr);
            }
        }
        if ready.is_some() && incoming.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (to_host, to_joiner) = (ready.expect("joiner ready"), incoming.expect("host told"));
    assert!(now >= 3_000, "the joiner tried punching first ({now} ms)");
    assert_eq!(*to_host.ip(), *ctl.ip());
    assert_ne!(to_host, to_joiner, "a port per side");

    // Game traffic both ways, each side talking to its relay port as if it were the other player.
    js.send_to(b"\x01ENET-CONNECT", to_host).unwrap();
    let mut got = Vec::new();
    for _ in 0..200 {
        got.extend(pump(&mut host, &hs, now));
        if !got.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(got, vec![(b"\x01ENET-CONNECT".to_vec(), to_joiner)]);
    hs.send_to(b"\x02ENET-ACK", to_joiner).unwrap();
    let mut got = Vec::new();
    for _ in 0..200 {
        got.extend(pump(&mut joiner, &js, now));
        if !got.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(got, vec![(b"\x02ENET-ACK".to_vec(), to_host)]);

    // A stranger can't inject into the session.
    let (xs, _) = sock();
    xs.send_to(b"\x03spoof", to_joiner).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(pump(&mut host, &hs, now).is_empty());
}

#[tokio::test]
async fn bad_passes_and_strangers_get_nothing() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ctl = relay((47_120, 47_129), &key).await;
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ask = |p: Vec<u8>, to: SocketAddrV4| {
        let s = &s;
        async move {
            s.send_to(&p, to).await.unwrap();
            let mut b = [0u8; 256];
            match tokio::time::timeout(Duration::from_millis(500), s.recv_from(&mut b)).await {
                Ok(Ok((n, _))) => Some(b[..n].to_vec()),
                _ => None,
            }
        }
    };
    // Signed by someone else: refused.
    let forged = rl::issue(&SigningKey::from_bytes(&[1; 32]), [5; 16], rl::JOINER, beholder_relay::unix_secs() + 60);
    let r = ask(rl::request(rl::ALLOC, &forged), ctl).await.unwrap();
    assert_eq!(rl::parse_reply(&r), Some((rl::REFUSED, [5; 16], &[rl::REFUSED_PASS][..])));
    // Expired: refused.
    let old = rl::issue(&key, [6; 16], rl::JOINER, beholder_relay::unix_secs() - 1);
    assert_eq!(rl::parse_reply(&ask(rl::request(rl::ALLOC, &old), ctl).await.unwrap()).unwrap().0, rl::REFUSED);
    // A good pass gets a port; the host pass of the same join gets the other port of the session.
    let j = rl::issue(&key, [7; 16], rl::JOINER, beholder_relay::unix_secs() + 60);
    let h = rl::issue(&key, [7; 16], rl::HOST, beholder_relay::unix_secs() + 60);
    let r = ask(rl::request(rl::ALLOC, &j), ctl).await.unwrap();
    let (kind, _, port) = rl::parse_reply(&r).unwrap();
    assert_eq!(kind, rl::ALLOCATED);
    let jport = u16::from_be_bytes([port[0], port[1]]);
    let r = ask(rl::request(rl::ALLOC, &h), ctl).await.unwrap();
    let hport = u16::from_be_bytes([rl::parse_reply(&r).unwrap().2[0], rl::parse_reply(&r).unwrap().2[1]]);
    assert_ne!(jport, hport);
    // Binding the joiner's port with the host's pass: refused.
    let r = ask(rl::request(rl::BIND, &h), SocketAddrV4::new(*ctl.ip(), jport)).await.unwrap();
    assert_eq!(rl::parse_reply(&r).unwrap().0, rl::REFUSED);
    // Binding with the right pass: bound, waiting for the host.
    let r = ask(rl::request(rl::BIND, &j), SocketAddrV4::new(*ctl.ip(), jport)).await.unwrap();
    assert_eq!(rl::parse_reply(&r), Some((rl::STATE, [7; 16], &[0u8][..])));
    // Plain data before the other side binds goes nowhere.
    assert!(ask(b"hello".to_vec(), SocketAddrV4::new(*ctl.ip(), jport)).await.is_none());
}
