//! What the program did on the network, read from its packets.
//!
//! Every packet that leaves the jail passes through [`Flows::outbound`], so
//! the list is what was sent, not what the program says it sent.

use crate::packet::{self, parse, ACK, FIN, ICMP, RST, SYN, TCP, UDP};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub struct Flow {
    pub proto: &'static str,
    pub addr: Ipv4Addr,
    pub port: u16,
    /// From the TLS greeting if there was one, otherwise from a DNS answer.
    pub name: Option<String>,
    pub sent: u64,
    pub received: u64,
    /// Opening a TCP connection takes one trip there and back.
    pub connect: Option<Duration>,
    opened: Instant,
    greeting: Option<Vec<u8>>,
    /// The next byte the program expects, while a TCP connection is open.
    expects: Option<u32>,
}

#[derive(Default)]
pub struct Flows {
    pub list: Vec<Flow>,
    /// Packets never sent to the mixnet, by reason and destination.
    pub refused: HashMap<(&'static str, String), u64>,
    /// Packets from the exit that answered nothing the program had asked.
    pub unsolicited: u64,
    open: HashMap<(u8, u16, Ipv4Addr, u16), usize>,
    names: HashMap<Ipv4Addr, String>,
}

impl Flows {
    /// Notes a packet from the program. False means: do not send it.
    pub fn outbound(&mut self, raw: &[u8]) -> bool {
        let Some(p) = parse(raw) else {
            *self.refused.entry(("not IPv4", String::new())).or_default() += 1;
            return false;
        };
        if !public(p.dst) {
            *self.refused.entry(("local address", p.dst.to_string())).or_default() += 1;
            return false;
        }
        let key = (p.proto, p.sport, p.dst, p.dport);
        let syn = p.proto == TCP && p.tcp_flags & (SYN | ACK) == SYN;
        let reused_port = syn && self.open.get(&key).is_some_and(|&i| self.list[i].connect.is_some());
        if reused_port {
            self.open.remove(&key);
        }
        let i = *self.open.entry(key).or_insert_with(|| {
            self.list.push(Flow {
                proto: match p.proto { TCP => "TCP", UDP => "UDP", ICMP => "ICMP", _ => "other" },
                addr: p.dst,
                port: p.dport,
                name: self.names.get(&p.dst).cloned(),
                sent: 0,
                received: 0,
                connect: None,
                opened: Instant::now(),
                greeting: (p.proto == TCP).then(Vec::new),
                expects: None,
            });
            self.list.len() - 1
        });
        let flow = &mut self.list[i];
        flow.sent += raw.len() as u64;
        if p.proto == TCP {
            let open = p.tcp_flags & ACK != 0 && p.tcp_flags & (FIN | RST) == 0;
            flow.expects = open.then_some(p.ack);
        }
        // A TLS greeting may take two or three packets. Stop at the first name,
        // or once it is clear that there is none.
        if let Some(seen) = flow.greeting.as_mut().filter(|_| !p.payload.is_empty()) {
            seen.extend_from_slice(p.payload);
            let name = server_name(seen);
            if name.is_some() || seen[0] != 0x16 || seen.len() > 8192 {
                flow.greeting = None;
            }
            if name.is_some() {
                flow.name = name;
            }
        }
        true
    }

    /// Notes a packet from the exit. False means: do not deliver it.
    ///
    /// Only answers get in, so the exit cannot open connections into the jail.
    pub fn inbound(&mut self, raw: &[u8]) -> bool {
        let Some(p) = parse(raw) else { return false };
        if let Some(&i) = self.open.get(&(p.proto, p.dport, p.src, p.sport)) {
            let flow = &mut self.list[i];
            flow.received += raw.len() as u64;
            if p.proto == TCP && p.tcp_flags & (SYN | ACK) == SYN | ACK {
                flow.connect.get_or_insert_with(|| flow.opened.elapsed());
            }
            if p.proto == UDP && p.sport == 53 {
                for (ip, name) in dns_answers(p.payload) {
                    self.names.insert(ip, name);
                }
            }
            return true;
        }
        // "Unreachable" and "time exceeded" are answers too, from routers.
        if p.proto == ICMP && matches!(p.payload.first(), Some(3 | 11)) {
            return true;
        }
        self.unsolicited += 1;
        false
    }

    /// Resets for every open TCP connection, addressed to the program at `ip`.
    ///
    /// The other ends know the old exit's address, so these connections cannot
    /// continue through a new one. Without a reset the program would wait for
    /// minutes. A connection that is still being opened goes on by itself.
    pub fn resets(&mut self, ip: Ipv4Addr) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (&(_, sport, dst, dport), &i) in &self.open {
            if let Some(seq) = self.list[i].expects.take() {
                out.push(packet::reset((dst, dport), (ip, sport), seq));
            }
        }
        out
    }
}

/// Whether an address can be reached from a mixnet exit at all.
fn public(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && b & 0xc0 == 64))
}

/// The host name in a TLS ClientHello, if `b` holds enough of one.
fn server_name(b: &[u8]) -> Option<String> {
    let be = |at: usize| b.get(at..at + 2).map(|x| usize::from(u16::from_be_bytes([x[0], x[1]])));
    if *b.first()? != 0x16 || *b.get(5)? != 1 {
        return None;
    }
    let mut at = 43; // record header, message header, version and random
    at += 1 + usize::from(*b.get(at)?); // session id
    at += 2 + be(at)?; // cipher suites
    at += 1 + usize::from(*b.get(at)?); // compression
    at += 2;
    loop {
        let (kind, len) = (be(at)?, be(at + 2)?);
        if kind == 0 {
            let name = b.get(at + 9..at + 9 + be(at + 7)?)?;
            return String::from_utf8(name.to_vec()).ok();
        }
        at += 4 + len;
    }
}

/// The IPv4 addresses in a DNS answer, under the name that was asked for.
fn dns_answers(b: &[u8]) -> Vec<(Ipv4Addr, String)> {
    fn read(b: &[u8]) -> Option<Vec<(Ipv4Addr, String)>> {
        let be = |at: usize| b.get(at..at + 2).map(|x| usize::from(u16::from_be_bytes([x[0], x[1]])));
        let (mut at, mut labels) = (12, Vec::new());
        while *b.get(at)? != 0 {
            let end = at + 1 + usize::from(b[at]);
            labels.push(String::from_utf8_lossy(b.get(at + 1..end)?).into_owned());
            at = end;
        }
        let asked = labels.join(".");
        at += 5;
        let mut found = Vec::new();
        for _ in 0..be(6)? {
            while *b.get(at)? != 0 && b[at] < 0xc0 {
                at += 1 + usize::from(b[at]);
            }
            at += if b[at] == 0 { 1 } else { 2 };
            let (kind, len) = (be(at)?, be(at + 8)?);
            let data = b.get(at + 10..at + 10 + len)?;
            if let (1, [w, x, y, z]) = (kind, data) {
                found.push((Ipv4Addr::new(*w, *x, *y, *z), asked.clone()));
            }
            at += 10 + len;
        }
        Some(found)
    }
    read(b).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const WEB: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const DNS: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    fn packet(proto: u8, src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), flags: u8, data: &[u8]) -> Vec<u8> {
        let mut body = [src.1.to_be_bytes(), dst.1.to_be_bytes()].concat();
        if proto == TCP {
            body.extend([0; 8]);
            body.extend([0x50, flags, 0, 0, 0, 0, 0, 0]);
        } else {
            body.extend([0; 4]);
        }
        body.extend(data);
        let mut p = vec![0x45, 0];
        p.extend((20 + body.len() as u16).to_be_bytes());
        p.extend([0, 0, 0, 0, 64, proto, 0, 0]);
        p.extend(src.0.octets());
        p.extend(dst.0.octets());
        p.extend(body);
        p
    }

    fn hello(name: &str) -> Vec<u8> {
        let n = name.len() as u16;
        let mut ext = vec![0, 0];
        ext.extend((n + 5).to_be_bytes());
        ext.extend((n + 3).to_be_bytes());
        ext.push(0);
        ext.extend(n.to_be_bytes());
        ext.extend(name.bytes());
        let mut b = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
        b.extend([7; 32]);
        b.push(0);
        b.extend([0, 2, 0x13, 1]);
        b.extend([1, 0]);
        b.extend(((ext.len() + 6) as u16).to_be_bytes());
        b.extend([0, 43, 0, 2, 3, 4]); // another extension comes first
        b.extend(ext);
        b
    }

    #[test]
    fn names_a_tls_connection_split_over_two_packets() {
        let mut f = Flows::default();
        let (me, web) = ((ME, 4000), (WEB, 443));
        assert!(f.outbound(&packet(TCP, me, web, 0x02, &[])));
        assert!(f.inbound(&packet(TCP, web, me, 0x12, &[])));
        let hello = hello("bsc.example");
        assert!(f.outbound(&packet(TCP, me, web, 0x18, &hello[..60])));
        assert_eq!(f.list[0].name, None);
        assert!(f.outbound(&packet(TCP, me, web, 0x18, &hello[60..])));
        assert_eq!(f.list.len(), 1);
        assert_eq!(f.list[0].name.as_deref(), Some("bsc.example"));
        assert!(f.list[0].connect.is_some());
    }

    #[test]
    fn names_a_flow_from_the_dns_answer_before_it() {
        let mut f = Flows::default();
        let mut answer = vec![0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        answer.extend(b"\x03rpc\x04test\x00\x00\x01\x00\x01");
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        answer.extend(WEB.octets());
        assert!(f.outbound(&packet(UDP, (ME, 5000), (DNS, 53), 0, b"?")));
        assert!(f.inbound(&packet(UDP, (DNS, 53), (ME, 5000), 0, &answer)));
        assert!(f.outbound(&packet(TCP, (ME, 4000), (WEB, 8545), 0x02, &[])));
        assert_eq!(f.list[1].name.as_deref(), Some("rpc.test"));
    }

    #[test]
    fn refuses_local_addresses_and_ipv6() {
        let mut f = Flows::default();
        for ip in ["192.168.1.1", "10.1.1.1", "169.254.169.254", "100.64.0.1", "224.0.0.251", "127.0.0.1"] {
            let dst = (ip.parse().unwrap(), 80);
            assert!(!f.outbound(&packet(TCP, (ME, 1), dst, 0x02, &[])), "{ip}");
        }
        assert!(!f.outbound(&[0x60; 60]));
        assert!(f.list.is_empty());
        assert_eq!(f.refused.values().sum::<u64>(), 7);
    }

    #[test]
    fn resets_open_connections_and_no_others() {
        let mut f = Flows::default();
        let (me, web) = ((ME, 4000), (WEB, 443));
        f.outbound(&packet(TCP, me, web, SYN, &[]));
        assert!(f.resets(ME).is_empty());
        f.outbound(&packet(TCP, me, web, ACK, &[]));
        let resets = f.resets(ME);
        let r = parse(&resets[0]).unwrap();
        assert_eq!((resets.len(), r.src, r.sport, r.dst, r.dport, r.tcp_flags), (1, WEB, 443, ME, 4000, RST));
        f.outbound(&packet(TCP, me, web, ACK | FIN, &[]));
        assert!(f.resets(ME).is_empty());
    }

    #[test]
    fn lets_in_answers_only() {
        let mut f = Flows::default();
        assert!(!f.inbound(&packet(TCP, (WEB, 443), (ME, 8545), 0x02, &[])));
        assert_eq!(f.unsolicited, 1);
    }

    #[test]
    fn survives_damaged_packets() {
        let mut whole = packet(TCP, (ME, 1), (WEB, 443), 0x18, &hello("bsc.example"));
        for cut in 0..whole.len() {
            Flows::default().outbound(&whole[..cut]);
        }
        for at in 0..whole.len() {
            let old = std::mem::replace(&mut whole[at], 0xff);
            Flows::default().outbound(&whole);
            Flows::default().inbound(&whole);
            whole[at] = old;
        }
    }
}
