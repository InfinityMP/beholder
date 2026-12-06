//! The two STUN messages we need (RFC 8489): a Binding request and its success response.

use std::net::{Ipv4Addr, SocketAddrV4};

pub const COOKIE: u32 = 0x2112_A442;

/// A STUN message: two leading zero bits and the magic cookie at bytes 4-7.
pub fn is_stun(b: &[u8]) -> bool {
    b.len() >= 20 && b[0] & 0xC0 == 0 && b[4..8] == COOKIE.to_be_bytes()
}

pub fn binding_request(tx: &[u8; 12]) -> Vec<u8> {
    let mut m = Vec::with_capacity(20);
    m.extend_from_slice(&0x0001u16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&COOKIE.to_be_bytes());
    m.extend_from_slice(tx);
    m
}

/// A Binding success response: its transaction id and the mapped IPv4 address
/// (XOR-MAPPED-ADDRESS, or MAPPED-ADDRESS from old servers).
pub fn parse_binding_response(b: &[u8]) -> Option<([u8; 12], SocketAddrV4)> {
    if !is_stun(b) || u16::from_be_bytes([b[0], b[1]]) != 0x0101 {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let body = b.get(20..20 + len)?;
    let tx: [u8; 12] = b[8..20].try_into().ok()?;
    let mut plain = None;
    let mut i = 0;
    while i + 4 <= body.len() {
        let t = u16::from_be_bytes([body[i], body[i + 1]]);
        let l = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let v = body.get(i + 4..i + 4 + l)?;
        if (t == 0x0020 || t == 0x0001) && l >= 8 && v[1] == 0x01 {
            let mut port = u16::from_be_bytes([v[2], v[3]]);
            let mut ip = [v[4], v[5], v[6], v[7]];
            if t == 0x0020 {
                port ^= (COOKIE >> 16) as u16;
                for (o, k) in ip.iter_mut().zip(COOKIE.to_be_bytes()) {
                    *o ^= k;
                }
                return Some((tx, SocketAddrV4::new(Ipv4Addr::from(ip), port)));
            }
            plain = Some(SocketAddrV4::new(Ipv4Addr::from(ip), port));
        }
        i += 4 + l.div_ceil(4) * 4;
    }
    plain.map(|a| (tx, a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_xor_mapped_address() {
        let tx = [7u8; 12];
        let req = binding_request(&tx);
        assert!(is_stun(&req));
        // A response mapping 203.0.113.5:27100.
        let mut r = vec![0x01, 0x01, 0, 12];
        r.extend_from_slice(&COOKIE.to_be_bytes());
        r.extend_from_slice(&tx);
        r.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1]);
        r.extend_from_slice(&(27100u16 ^ 0x2112).to_be_bytes());
        for (o, k) in [203u8, 0, 113, 5].iter().zip(COOKIE.to_be_bytes()) {
            r.push(o ^ k);
        }
        assert_eq!(parse_binding_response(&r), Some((tx, "203.0.113.5:27100".parse().unwrap())));
        assert!(!is_stun(b"BHP1xxxxxxxxxxxxxxxxxxxxxxxx"));
    }
}
