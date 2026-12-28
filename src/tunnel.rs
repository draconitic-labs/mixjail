//! Carries packets between the jail's tunnel device and the mixnet.

use crate::flows::Flows;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;

/// The way out. There is no variant that uses the ordinary network.
pub enum Link {
    #[cfg(feature = "mixnet")]
    Mixnet(Box<nym_sdk::ipr_wrapper::IpMixStream>),
    #[cfg_attr(feature = "mixnet", allow(dead_code))]
    Sealed,
}

impl Link {
    #[cfg(feature = "mixnet")]
    pub async fn connect(exit: Option<&str>) -> Result<Link, String> {
        use nym_sdk::ipr_wrapper::IpMixStream;
        let stream = match exit {
            Some(address) => {
                let address = address.parse().map_err(|e| format!("bad exit address: {e}"))?;
                IpMixStream::new_with_ipr(address).await
            }
            None => IpMixStream::new().await,
        };
        stream.map(|s| Link::Mixnet(Box::new(s))).map_err(|e| format!("cannot join the mixnet: {e}"))
    }

    #[cfg(not(feature = "mixnet"))]
    pub async fn connect(_exit: Option<&str>) -> Result<Link, String> {
        eprintln!("mixjail: built without the mixnet, so this jail is sealed");
        Ok(Link::Sealed)
    }

    pub fn address(&self) -> Ipv4Addr {
        match self {
            #[cfg(feature = "mixnet")]
            Link::Mixnet(s) => s.allocated_ips().ipv4,
            Link::Sealed => Ipv4Addr::new(10, 0, 0, 2),
        }
    }

    pub fn mtu(&self) -> u16 {
        match self {
            // Exits too old to say take 1420, the SDK's own fallback.
            #[cfg(feature = "mixnet")]
            Link::Mixnet(s) => s.negotiated_mtu().unwrap_or(1420).min(1500),
            Link::Sealed => 1420,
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
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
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

/// Runs until `stop` fires, then gives the link back.
///
/// If the mixnet goes away, packets are dropped from then on. The program
/// loses its network; nothing is sent another way.
pub async fn carry(mut link: Link, tun: OwnedFd, flows: Arc<Mutex<Flows>>, mut stop: oneshot::Receiver<()>) -> io::Result<Link> {
    // SAFETY: an OwnedFd is one descriptor, open until it is dropped.
    let tun = unsafe { AsyncFd::register(tun)? };
    let mut buf = vec![0u8; 65536];
    let mut alive = true;
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(link),
            n = read(&tun, &mut buf) => {
                let packet = &buf[..n?];
                let send = flows.lock().unwrap().outbound(packet);
                if send && alive {
                    if let Err(e) = link.send(packet).await {
                        eprintln!("mixjail: a packet was not sent: {e}");
                    }
                }
            }
            packets = link.receive(), if alive => match packets {
                Ok(packets) => for p in packets {
                    if flows.lock().unwrap().inbound(&p) {
                        write(&tun, &p)?;
                    }
                },
                Err(e) => {
                    alive = false;
                    eprintln!("mixjail: the mixnet connection ended ({e}). The program has no network now.");
                }
            }
        }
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
