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

    host.host_start("goldeneyemp", "Agent", "b1", 4, Meta::new(), ha.port(), 0);
    pump(&mut host, &hs, 10);
    host.done(
        Done::Joins(Ok(vec![IncomingJoin {
            join_id: "j1".into(),
            key: "K".into(),
            name: "Analyst".into(),
            // Dead both ways: neither side can reach the other directly.
            candidates: vec!["127.0.0.1:9".into()],
            relay: Some(pass(ctl, &key, sid, rl::HOST)),
        }])),
        20,
    );
    joiner.join_start("goldeneyemp", "ROOM", "b1", "Analyst", ja.port(), 0);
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
                Event::JoinReady { addr, relay } => {
                    assert!(relay);
                    ready = Some(addr)
                }
                Event::JoinFailed(e) => panic!("join failed: {e}"),
                _ => {}
            }
        }
        while let Some(ev) = host.next_event() {
            if let Event::PeerIncoming { addr, key, name, relay: true } = ev {
                assert_eq!((key.as_str(), name.as_str()), ("K", "Analyst"));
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

/// The deployed relay, end to end from outside: `BEHOLDER_RELAY_REMOTE=ip:7710
/// BEHOLDER_RELAY_KEY_FILE=<pass seed> cargo test -p beholder-relay --test relay -- --ignored`.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn deployed_relay_carries_a_session() {
    use base64::Engine as _;
    let ctl: SocketAddrV4 = std::env::var("BEHOLDER_RELAY_REMOTE").expect("BEHOLDER_RELAY_REMOTE").parse().unwrap();
    let seed = std::fs::read_to_string(std::env::var("BEHOLDER_RELAY_KEY_FILE").expect("BEHOLDER_RELAY_KEY_FILE")).unwrap();
    let seed: [u8; 32] = base64::engine::general_purpose::STANDARD.decode(seed.trim()).unwrap().try_into().unwrap();
    let key = SigningKey::from_bytes(&seed);
    let mut sid = [0u8; 16];
    getrandom::getrandom(&mut sid).unwrap();
    let side = || {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        s.set_nonblocking(true).unwrap();
        s
    };
    let (hs, js) = (side(), side());
    let mut legs = [(rl::issue(&key, sid, rl::HOST, beholder_relay::unix_secs() + 60), None::<u16>, false), (rl::issue(&key, sid, rl::JOINER, beholder_relay::unix_secs() + 60), None, false)];
    let socks = [&hs, &js];
    for _ in 0..100 {
        for (i, (token, port, ready)) in legs.iter_mut().enumerate() {
            if !*ready {
                let (kind, to) = match port {
                    None => (rl::ALLOC, ctl),
                    Some(p) => (rl::BIND, SocketAddrV4::new(*ctl.ip(), *p)),
                };
                socks[i].send_to(&rl::request(kind, token), to).unwrap();
            }
            let mut b = [0u8; 256];
            while let Ok((n, _)) = socks[i].recv_from(&mut b) {
                match rl::parse_reply(&b[..n]) {
                    Some((rl::ALLOCATED, s, p)) if s == sid => *port = Some(u16::from_be_bytes([p[0], p[1]])),
                    Some((rl::STATE, s, [1])) if s == sid => *ready = true,
                    Some((rl::REFUSED, _, c)) => panic!("refused {c:?}"),
                    _ => {}
                }
            }
        }
        if legs.iter().all(|l| l.2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(legs.iter().all(|l| l.2), "both sides bound: {:?}", legs.iter().map(|l| (l.1, l.2)).collect::<Vec<_>>());
    let (hp, jp) = (legs[0].1.unwrap(), legs[1].1.unwrap());
    // Joiner → its port → host, from the host's port; and back.
    let mut got = None;
    for _ in 0..30 {
        js.send_to(b"ping-through-relay", SocketAddrV4::new(*ctl.ip(), jp)).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut b = [0u8; 64];
        // Skip the relay's own packets (a late STATE), as the client library does.
        while let Ok((n, from)) = hs.recv_from(&mut b) {
            if rl::parse_reply(&b[..n]).is_none() {
                got = Some((b[..n].to_vec(), from));
            }
        }
        if got.is_some() {
            break;
        }
    }
    let (data, from) = got.expect("host got the joiner's packet");
    assert_eq!((data.as_slice(), from), (&b"ping-through-relay"[..], SocketAddr::V4(SocketAddrV4::new(*ctl.ip(), hp))));
    hs.send_to(b"pong", from).unwrap();
    let mut back = None;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut b = [0u8; 64];
        while let Ok((n, _)) = js.recv_from(&mut b) {
            if rl::parse_reply(&b[..n]).is_none() {
                back = Some(b[..n].to_vec());
            }
        }
        if back.is_some() {
            break;
        }
    }
    assert_eq!(back.as_deref(), Some(&b"pong"[..]));
    eprintln!("relay {ctl}: host port {hp}, joiner port {jp}, both ways OK");
}
