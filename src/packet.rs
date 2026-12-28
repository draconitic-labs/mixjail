//! Reading, readdressing and building IPv4 packets.

use std::net::Ipv4Addr;

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// The fields used here, borrowed from one packet.
pub struct Packet<'a> {
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    /// Flags and acknowledgement number, both 0 unless this is TCP.
    pub tcp_flags: u8,
    pub ack: u32,
    pub payload: &'a [u8],
}

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;

pub fn parse(p: &[u8]) -> Option<Packet<'_>> {
    let head = header(p)?;
    let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
    let body = p.get(head..total)?;
    if u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0 {
        return None; // a later fragment, with no ports in it
    }
    let ip = |at: usize| Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]);
    let port = |at: usize| body.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let (proto, src, dst) = (p[9], ip(12), ip(16));
    let (sport, dport, tcp_flags, ack, payload) = match proto {
        TCP => {
            let data = usize::from(body.get(12)? >> 4) * 4;
            let ack = u32::from_be_bytes(body.get(8..12)?.try_into().ok()?);
            (port(0)?, port(2)?, *body.get(13)?, ack, body.get(data..)?)
        }
        UDP => (port(0)?, port(2)?, 0, 0, body.get(8..)?),
        _ => (0, 0, 0, 0, body),
    };
    Some(Packet { proto, src, dst, sport, dport, tcp_flags, ack, payload })
}

/// Length of the IPv4 header, if `p` starts with a whole one.
fn header(p: &[u8]) -> Option<usize> {
    let head = usize::from(p.first()? & 0xf) * 4;
    (p[0] >> 4 == 4 && head >= 20 && p.len() >= head).then_some(head)
}

/// Offsets of the two addresses in an IPv4 header.
pub const SRC: usize = 12;
pub const DST: usize = 16;

/// Replaces an address and corrects the checksums that cover it.
///
/// The jail keeps one address while exits, which each assign their own, change.
pub fn readdress(p: &mut [u8], which: usize, new: Ipv4Addr) {
    let Some(head) = header(p) else { return };
    let old = [p[which], p[which + 1], p[which + 2], p[which + 3]];
    let new = new.octets();
    p[which..which + 4].copy_from_slice(&new);
    adjust(p, 10, old, new);
    if u16::from_be_bytes([p[6], p[7]]) & 0x1fff != 0 {
        return;
    }
    match p[9] {
        TCP => adjust(p, head + 16, old, new),
        // A UDP checksum of zero means there is none.
        UDP if p.get(head + 6..head + 8).is_some_and(|c| c != [0, 0]) => adjust(p, head + 6, old, new),
        // An ICMP error quotes the packet it is about. The kernel looks there
        // for the socket, so the quoted source has to be the jail's as well.
        ICMP if which == DST && matches!(p.get(head), Some(3 | 11)) => {
            let quoted = head + 8 + SRC;
            if p.get(quoted..quoted + 4) == Some(&old) {
                p[quoted..quoted + 4].copy_from_slice(&new);
                adjust(p, head + 2, old, new);
            }
        }
        _ => {}
    }
}

/// Corrects the checksum at `at` for one changed address (RFC 1624).
fn adjust(p: &mut [u8], at: usize, old: [u8; 4], new: [u8; 4]) {
    let Some(c) = p.get(at..at + 2) else { return };
    let mut sum = u32::from(!u16::from_be_bytes([c[0], c[1]]));
    for i in [0, 2] {
        sum += u32::from(!u16::from_be_bytes([old[i], old[i + 1]]));
        sum += u32::from(u16::from_be_bytes([new[i], new[i + 1]]));
    }
    p[at..at + 2].copy_from_slice(&fold(sum).to_be_bytes());
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum(parts: &[&[u8]]) -> u16 {
    // Every part but the last has an even length.
    let words = parts.iter().flat_map(|p| p.chunks(2));
    fold(words.map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]))).sum())
}

fn ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend((20 + body.len() as u16).to_be_bytes());
    p.extend([0, 0, 0x40, 0, 64, proto, 0, 0]);
    p.extend(src.octets());
    p.extend(dst.octets());
    let sum = checksum(&[&p]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend(body);
    p
}

const PING_ID: [u8; 2] = *b"mj";
/// Any address that answers pings and is always up will do.
const PINGED: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// An echo request, to learn whether an exit still works.
pub fn ping(src: Ipv4Addr) -> Vec<u8> {
    let mut body = vec![8, 0, 0, 0, PING_ID[0], PING_ID[1], 0, 1];
    let sum = checksum(&[&body]);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    ipv4(ICMP, src, PINGED, &body)
}

pub fn is_pong(raw: &[u8]) -> bool {
    parse(raw).is_some_and(|p| p.proto == ICMP && p.src == PINGED && p.payload.first() == Some(&0) && p.payload.get(4..6) == Some(&PING_ID))
}

/// Tells one end of a TCP connection that the connection is gone.
pub fn reset(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), seq: u32) -> Vec<u8> {
    let mut body = [src.1.to_be_bytes(), dst.1.to_be_bytes()].concat();
    body.extend(seq.to_be_bytes());
    body.extend([0, 0, 0, 0, 0x50, RST, 0, 0, 0, 0, 0, 0]);
    let sum = checksum(&[&src.0.octets(), &dst.0.octets(), &[0, TCP, 0, 20], &body]);
    body[16..18].copy_from_slice(&sum.to_be_bytes());
    ipv4(TCP, src.0, dst.0, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const EXIT: Ipv4Addr = Ipv4Addr::new(10, 0, 93, 201);
    const WEB: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    fn valid(p: &[u8]) -> bool {
        let (head, body) = p.split_at(20);
        let pseudo = [&head[12..20], &[0, head[9]], &(body.len() as u16).to_be_bytes()].concat();
        let body_ok = if head[9] == ICMP { checksum(&[body]) == 0 } else { checksum(&[&pseudo, body]) == 0 };
        checksum(&[head]) == 0 && body_ok
    }

    #[test]
    fn built_packets_have_valid_checksums() {
        assert!(valid(&ping(EXIT)));
        assert!(valid(&reset((WEB, 443), (ME, 4000), 0xdead_beef)));
    }

    #[test]
    fn readdressing_keeps_checksums_valid_and_can_be_undone() {
        for original in [reset((ME, 4000), (WEB, 443), 7), ping(ME)] {
            let mut p = original.clone();
            readdress(&mut p, SRC, EXIT);
            assert_eq!(parse(&p).unwrap().src, EXIT);
            assert!(valid(&p));
            readdress(&mut p, SRC, ME);
            assert_eq!(p, original);
        }
    }

    #[test]
    fn an_icmp_error_quotes_the_jails_address_after_readdressing() {
        let sent = reset((EXIT, 4000), (WEB, 443), 7);
        let mut body = vec![3, 1, 0, 0, 0, 0, 0, 0];
        body.extend(&sent[..28]);
        let sum = checksum(&[&body]);
        body[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut p = ipv4(ICMP, WEB, EXIT, &body);
        assert!(valid(&p));
        readdress(&mut p, DST, ME);
        assert!(valid(&p));
        assert_eq!(p[20 + 8 + 12..][..4], ME.octets());
    }

    #[test]
    fn recognises_the_answer_to_its_ping() {
        assert!(!is_pong(&ping(EXIT)));
        let mut answer = ipv4(ICMP, PINGED, EXIT, &[0, 0, 0, 0, b'm', b'j', 0, 1]);
        assert!(is_pong(&answer));
        answer[24] = b'x';
        assert!(!is_pong(&answer));
    }
}
