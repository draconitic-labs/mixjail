//! Carries packets between the jail's tunnel device and the mixnet.

use crate::flows::Flows;
use crate::packet;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
#[cfg(feature = "mixnet")]
use tokio::time::timeout;

/// The jail's own address. It stays the same whichever exit is in use.
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
/// Every IPv6 network carries packets of this size, so every exit does too.
pub const MTU: u16 = 1280;

/// The way out. There is no variant that uses the ordinary network.
pub enum Link {
    #[cfg(feature = "mixnet")]
    Mixnet(Box<nym_sdk::ipr_wrapper::IpMixStream>),
    #[cfg_attr(feature = "mixnet", allow(dead_code))]
    Sealed,
}

impl Link {
    /// Joins the mixnet through an exit that answers.
    ///
    /// The directory lists exits that accept a client and then carry nothing,
    /// so an exit is used only once a ping has come back through it.
    #[cfg(feature = "mixnet")]
    pub async fn connect(exit: Option<&str>) -> Result<Link, String> {
        let mut why = String::new();
        for _ in 0..6 {
            match timeout(Duration::from_secs(45), Self::join(exit)).await {
                Ok(Ok(mut link)) => {
                    if link.answers().await {
                        return Ok(link);
                    }
                    why = "the exit does not answer".into();
                    tokio::spawn(link.close());
                }
                Ok(Err(e)) => why = e,
                Err(_) => why = "the exit took too long".into(),
            }
            eprintln!("mixjail: trying again: {why}");
        }
        Err(format!("cannot join the mixnet: {why}"))
    }

    #[cfg(feature = "mixnet")]
    async fn join(exit: Option<&str>) -> Result<Link, String> {
        use nym_sdk::ipr_wrapper::IpMixStream;
        let stream = match exit {
            Some(address) => {
                let address = address.parse().map_err(|e| format!("bad exit address: {e}"))?;
                IpMixStream::new_with_ipr(address).await
            }
            None => IpMixStream::new().await,
        };
        stream.map(|s| Link::Mixnet(Box::new(s))).map_err(|e| e.to_string())
    }

    #[cfg(feature = "mixnet")]
    async fn answers(&mut self) -> bool {
        for _ in 0..4 {
            if self.send(&packet::ping(self.address())).await.is_err() {
                return false;
            }
            let pong = async {
                loop {
                    match self.receive().await {
                        Ok(packets) if packets.iter().any(|p| packet::is_pong(p)) => return true,
                        Ok(_) => {}
                        Err(_) => return false,
                    }
                }
            };
            if let Ok(answer) = timeout(Duration::from_secs(3), pong).await {
                return answer;
            }
        }
        false
    }

    #[cfg(not(feature = "mixnet"))]
    pub async fn connect(_exit: Option<&str>) -> Result<Link, String> {
        eprintln!("mixjail: built without the mixnet, so this jail is sealed");
        Ok(Link::Sealed)
    }

    /// The address this exit has assigned.
    fn address(&self) -> Ipv4Addr {
        match self {
            #[cfg(feature = "mixnet")]
            Link::Mixnet(s) => s.allocated_ips().ipv4,
            Link::Sealed => ADDRESS,
        }
    }

    async fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        match self {
            #[cfg(feature = "mixnet")]
            Link::Mixnet(s) => {
                use nym_ip_packet_requests::codec::MultiIpPacketCodec;
                let bundle = MultiIpPacketCodec::bundle_one_packet(packet.to_vec().into());
                s.send_ip_packet(&bundle).await.map_err(|e| e.to_string())
            }
            Link::Sealed => {
                let _ = packet;
                Ok(())
            }
        }
    }

    /// Safe to cancel: the SDK waits at a single point and buffers nothing.
    async fn receive(&mut self) -> Result<Vec<Vec<u8>>, String> {
        match self {
            #[cfg(feature = "mixnet")]
            Link::Mixnet(s) => match s.handle_incoming().await {
                Ok(packets) => Ok(packets.iter().map(|p| p.to_vec()).collect()),
                Err(e) if s.is_connected() => {
                    eprintln!("mixjail: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    Ok(Vec::new())
                }
                Err(e) => Err(e.to_string()),
            },
            Link::Sealed => std::future::pending().await,
        }
    }

    pub async fn close(self) {
        match self {
            #[cfg(feature = "mixnet")]
            Link::Mixnet(s) => s.disconnect().await,
            Link::Sealed => {}
        }
    }
}

/// What `carry` leaves behind.
pub struct Carried {
    pub link: Option<Link>,
    /// How often an exit went silent and another one took over.
    pub replaced: u32,
}

/// Runs until `stop` fires.
///
/// Exits go silent without closing the connection. When nothing at all has come
/// back for a while, not even the answer to a ping, another exit takes over.
/// Until it is ready, packets are dropped. Nothing is ever sent another way.
pub async fn carry(
    link: Link,
    exit: Option<String>,
    tun: OwnedFd,
    flows: Arc<Mutex<Flows>>,
    mut stop: oneshot::Receiver<()>,
) -> io::Result<Carried> {
    // SAFETY: an OwnedFd is one descriptor, open until it is dropped.
    let tun = unsafe { AsyncFd::register(tun)? };
    let mut buf = vec![0u8; 65536];
    let mut link = Some(link);
    let mut next: Option<JoinHandle<Result<Link, String>>> = None;
    let mut replaced = 0;
    // When the oldest packet that nothing has answered yet was sent.
    let mut waiting: Option<Instant> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        let mut failed = None;
        tokio::select! {
            _ = &mut stop => {
                if let Some(next) = next {
                    next.abort();
                }
                return Ok(Carried { link, replaced });
            }
            n = read(&tun, &mut buf) => {
                let packet = &mut buf[..n?];
                let send = flows.lock().unwrap().outbound(packet);
                if let Some(link) = link.as_mut().filter(|_| send) {
                    packet::readdress(packet, packet::SRC, link.address());
                    waiting.get_or_insert_with(Instant::now);
                    failed = link.send(packet).await.err();
                }
            }
            packets = receive(&mut link) => match packets {
                Ok(packets) => for mut p in packets {
                    waiting = None;
                    if packet::is_pong(&p) {
                        continue;
                    }
                    packet::readdress(&mut p, packet::DST, ADDRESS);
                    if flows.lock().unwrap().inbound(&p) {
                        write(&tun, &p)?;
                    }
                },
                Err(e) => failed = Some(e),
            },
            result = joined(&mut next) => {
                next = None;
                match result {
                    Ok(new) => {
                        eprintln!("mixjail: another exit has taken over");
                        link = Some(new);
                        replaced += 1;
                        for reset in flows.lock().unwrap().resets(ADDRESS) {
                            write(&tun, &reset)?;
                        }
                    }
                    Err(e) => {
                        eprintln!("mixjail: {e}. The program has no network until this works.");
                        next = Some(connect_later(exit.clone()));
                    }
                }
            }
            _ = tick.tick(), if cfg!(feature = "mixnet") => if let Some(link) = &mut link {
                match waiting.map(|w| w.elapsed()) {
                    Some(quiet) if quiet > Duration::from_secs(14) => failed = Some("it went silent".into()),
                    Some(quiet) if quiet > Duration::from_secs(4) => failed = link.send(&packet::ping(link.address())).await.err(),
                    _ => {}
                }
            }
        }
        if let Some(why) = failed {
            eprintln!("mixjail: leaving this exit: {why}");
            if let Some(old) = link.take() {
                tokio::spawn(old.close());
            }
            waiting = None;
            next = Some(connect_later(exit.clone()));
        }
    }
}

fn connect_later(exit: Option<String>) -> JoinHandle<Result<Link, String>> {
    tokio::spawn(async move { Link::connect(exit.as_deref()).await })
}

async fn receive(link: &mut Option<Link>) -> Result<Vec<Vec<u8>>, String> {
    match link {
        Some(link) => link.receive().await,
        None => std::future::pending().await,
    }
}

async fn joined(next: &mut Option<JoinHandle<Result<Link, String>>>) -> Result<Link, String> {
    match next {
        Some(next) => next.await.unwrap_or_else(|e| Err(e.to_string())),
        None => std::future::pending().await,
    }
}

async fn read(tun: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    tun.async_io(tokio::io::Interest::READABLE, |fd| {
        // SAFETY: the pointer and length describe `buf`.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    })
    .await
}

fn write(tun: &AsyncFd<OwnedFd>, packet: &[u8]) -> io::Result<()> {
    // SAFETY: the pointer and length describe `packet`.
    let n = unsafe { libc::write(tun.get_ref().as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
    match io::Error::last_os_error() {
        // The kernel turns down a malformed packet or a full queue. TCP resends.
        e if n < 0 && !matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EAGAIN | libc::ENOBUFS)) => Err(e),
        _ => Ok(()),
    }
}
