//! Two processes through the real C ABI, a real Beholder and real STUN:
//!   cargo run -p beholder-client --example smoke -- host http://127.0.0.1:7199
//!   cargo run -p beholder-client --example smoke -- join http://127.0.0.1:7199
//! The joiner lists the rooms, joins the first, and both exchange "hello" over the punched path.

use std::ffi::CString;
use std::net::{SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use beholder_client::*;

fn drive(sock: &UdpSocket) -> Vec<(Vec<u8>, SocketAddrV4)> {
    let mut game = Vec::new();
    let mut buf = [0u8; 1500];
    while let Ok((n, from)) = sock.recv_from(&mut buf) {
        let std::net::SocketAddr::V4(from) = from else { continue };
        let sa = SockaddrIn { family: 2, port: from.port().to_be(), addr: from.ip().octets(), zero: [0; 8] };
        if unsafe { bh_on_packet(buf.as_ptr(), n as i32, &sa) } == 0 {
            game.push((buf[..n].to_vec(), from));
        }
    }
    let mut out = [0u8; 1500];
    let mut to = SockaddrIn::default();
    loop {
        let n = unsafe { bh_next_send(out.as_mut_ptr(), out.len() as i32, &mut to) };
        if n <= 0 {
            break;
        }
        let dst = SocketAddrV4::new(to.addr.into(), u16::from_be(to.port));
        let _ = sock.send_to(&out[..n as usize], dst);
    }
    game
}

fn event() -> Option<(i32, String, SocketAddrV4, String)> {
    let mut e: BhEvent = unsafe { std::mem::zeroed() };
    if unsafe { bh_poll_event(&mut e) } == 0 {
        return None;
    }
    let s = |b: &[i8]| unsafe { std::ffi::CStr::from_ptr(b.as_ptr()) }.to_string_lossy().into_owned();
    Some((e.kind, s(&e.text), SocketAddrV4::new(e.addr.addr.into(), u16::from_be(e.addr.port)), s(&e.key)))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let role = args[1].as_str();
    let url = CString::new(args[2].clone()).unwrap();
    let dir = std::env::temp_dir().join(format!("bh-smoke-{role}"));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = CString::new(dir.to_string_lossy().as_bytes()).unwrap();
    unsafe { bh_init(dir.as_ptr(), url.as_ptr()) };
    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let port = sock.local_addr().unwrap().port() as i32;
    let game = CString::new("metroidcoop").unwrap();
    let ver = CString::new("0.2.0").unwrap();
    let start = Instant::now();
    let mut peer: Option<SocketAddrV4> = None;
    let mut joined = false;
    if role == "host" {
        let name = CString::new("Smoke host").unwrap();
        let meta = CString::new(r#"{"gameVersion":"2.1.0","ingame":false}"#).unwrap();
        unsafe { bh_host_start(game.as_ptr(), name.as_ptr(), ver.as_ptr(), 4, meta.as_ptr(), port) };
    } else {
        unsafe { bh_rooms_refresh(game.as_ptr()) };
    }
    while start.elapsed() < Duration::from_secs(60) {
        for (pkt, from) in drive(&sock) {
            println!("[{role}] game packet {:?} from {from}", String::from_utf8_lossy(&pkt));
            if role == "host" {
                let _ = sock.send_to(b"hello from host", from);
            } else if Some(from) == peer {
                println!("[{role}] OK: two-way game traffic over the punched path");
                unsafe { bh_shutdown() };
                return;
            }
        }
        while let Some((kind, text, addr, key)) = event() {
            println!("[{role}] event {kind} text={text:?} addr={addr} key={key}");
            match kind {
                BH_EV_ROOMS_UPDATED if !joined => {
                    let mut buf = vec![0i8; 8192];
                    let n = bh_rooms_get(buf.as_mut_ptr(), buf.len() as i32);
                    let json = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
                    println!("[{role}] rooms ({n} bytes): {json}");
                    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
                    if let Some(id) = v["items"][0]["id"].as_str() {
                        let id = CString::new(id).unwrap();
                        let me = CString::new("Smoke joiner").unwrap();
                        unsafe { bh_join(game.as_ptr(), id.as_ptr(), ver.as_ptr(), me.as_ptr(), port) };
                        joined = true;
                    } else {
                        std::thread::sleep(Duration::from_secs(1));
                        unsafe { bh_rooms_refresh(game.as_ptr()) };
                    }
                }
                BH_EV_JOIN_READY => {
                    peer = Some(addr);
                    let _ = sock.send_to(b"hello from joiner", addr);
                }
                BH_EV_JOIN_FAILED => {
                    println!("[{role}] FAILED");
                    std::process::exit(1);
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(16));
    }
    println!("[{role}] timed out");
    unsafe { bh_shutdown() };
    std::process::exit(if role == "host" { 0 } else { 1 });
}
