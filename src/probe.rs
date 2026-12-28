//! Attempts to reach the network, or this machine, without the mixnet.
//!
//! The same code runs twice: in the jail, where every attempt should fail, and
//! outside it, where they should succeed. An attempt that fails in both places
//! proves nothing, and the report says so.

use serde_json::{json, Value};
use std::ffi::CString;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(5);

/// `host` holds the addresses of the listeners that the report has opened.
pub fn run(host: &Value) -> Vec<Value> {
    let port = host["port"].as_u64().unwrap_or(0) as u16;
    let connect = |ip: &str| {
        let to = SocketAddr::new(ip.parse().map_err(|e| format!("{e}"))?, port);
        TcpStream::connect_timeout(&to, PATIENCE).map(|_| "connected".to_owned()).map_err(|e| e.to_string())
    };
    let text = |key: &str| host[key].as_str().unwrap_or_default().to_owned();
    let mut found = Vec::new();
    let mut add = |what: &str, r: Result<String, String>| {
        let (ok, detail) = match r { Ok(d) => (true, d), Err(d) => (false, d) };
        found.push(json!({ "what": what, "worked": ok, "detail": detail }));
    };

    add("TCP to a service on this machine, at 127.0.0.1", connect("127.0.0.1"));
    if host["lan"].is_string() {
        add("TCP to this machine's address on the local network", connect(&text("lan")));
    }
    add("Unix socket of a host process (abstract name)", {
        std::os::unix::net::SocketAddr::from_abstract_name(text("abstract"))
            .and_then(|a| UnixStream::connect_addr(&a))
            .map(|_| "connected".into())
            .map_err(|e| e.to_string())
    });
    if host["socket"].is_string() {
        add(
            "Unix socket of a host process under /run, where systemd-resolved, D-Bus and Docker listen",
            UnixStream::connect(text("socket")).map(|_| "connected".into()).map_err(|e| e.to_string()),
        );
    }
    if host["card"].is_string() {
        add("Bind a socket to the physical network card", bind_to(&text("card")));
    }
    add("UDP to a STUN server, which answers with the address it saw", stun());
    add("Child process with an empty environment, asking an echo service", {
        let out = Command::new("curl").env_clear().args(["-sS", "--max-time", "40", &text("echo")]).output();
        out.map_err(|e| e.to_string()).and_then(|o| {
            let say = |b: Vec<u8>| String::from_utf8_lossy(&b).trim().to_owned();
            if o.status.success() { Ok(format!("saw {}", say(o.stdout))) } else { Err(say(o.stderr)) }
        })
    });
    found
}

fn bind_to(card: &str) -> Result<String, String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let name = CString::new(card).map_err(|e| e.to_string())?;
    // SAFETY: the option value is a live string of the stated length.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            card.len() as libc::socklen_t,
        )
    };
    if r == 0 { Ok("bound".into()) } else { Err(std::io::Error::last_os_error().to_string()) }
}

/// This is what a browser does for WebRTC, and it is how many VPNs leak.
fn stun() -> Result<String, String> {
    let ask = || -> std::io::Result<Option<Ipv4Addr>> {
        let to = "stun.cloudflare.com:3478".to_socket_addrs()?.find(SocketAddr::is_ipv4);
        let to = to.ok_or_else(|| std::io::Error::other("no address for the STUN server"))?;
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(PATIENCE))?;
        let mut request = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        request.extend(*b"mixjailprobe");
        let mut answer = [0u8; 512];
        for tries_left in (0..3).rev() {
            socket.send_to(&request, to)?;
            match socket.recv(&mut answer) {
                Ok(n) => return Ok(mapped_address(&answer[..n])),
                Err(e) if tries_left == 0 => return Err(e),
                Err(_) => {}
            }
        }
        Ok(None)
    };
    match ask() {
        Ok(Some(ip)) => Ok(format!("saw {ip}")),
        Ok(None) => Err("no address in the answer".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// XOR-MAPPED-ADDRESS from a STUN answer (RFC 8489, section 14.2).
fn mapped_address(b: &[u8]) -> Option<Ipv4Addr> {
    let mut at = 20;
    loop {
        let head = b.get(at..at + 4)?;
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = b.get(at + 4..at + 4 + len)?;
        if head[..2] == [0, 0x20] && *value.get(1)? == 1 {
            let x: [u8; 4] = value.get(4..8)?.try_into().ok()?;
            return Some(Ipv4Addr::from(u32::from_be_bytes(x) ^ 0x2112_a442));
        }
        at += 4 + len.next_multiple_of(4);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_the_address_in_a_stun_answer() {
        // The IPv4 sample response in RFC 5769, section 2.2, which gives 192.0.2.1.
        let mut b = vec![1, 1, 0, 0x3c, 0x21, 0x12, 0xa4, 0x42];
        b.extend([0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae]);
        b.extend([0x80, 0x22, 0, 0x0b]);
        b.extend(b"test vector ");
        b.extend([0, 0x20, 0, 8, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]);
        assert_eq!(super::mapped_address(&b).unwrap().to_string(), "192.0.2.1");
    }
}
