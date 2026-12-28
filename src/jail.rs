//! The jail: a network namespace whose only interface is a tunnel device that
//! this program reads. Nothing here needs root.
//!
//! The parent starts `mixjail __jail ...` as a fresh, single-threaded process.
//! That process builds the namespaces, hands the tunnel device back over a
//! socket, gives up its privileges and becomes the user's program.

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Error, Result};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const TUN: &str = "mix0";
/// Asked over plain UDP, but through the mixnet: it sees the exit, not you.
const RESOLVER: &str = "1.1.1.1";

pub struct Jail {
    pub child: Child,
    pub tun: OwnedFd,
}

/// Starts `argv` in a new jail that owns the address `ip`.
pub fn spawn(argv: &[String], ip: Ipv4Addr, mtu: u16, stdin: Stdio, stdout: Stdio) -> Result<Jail> {
    let (ours, theirs) = socketpair()?;
    let fd = theirs.as_raw_fd();
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("__jail")
        .args([fd.to_string(), ip.to_string(), mtu.to_string()])
        .args(argv)
        .stdin(stdin)
        .stdout(stdout);
    // SAFETY: fcntl is async-signal-safe and touches only this child's copy.
    unsafe {
        cmd.pre_exec(move || check(libc::fcntl(fd, libc::F_SETFD, 0)).map(drop));
    }
    let mut child = cmd.spawn()?;
    drop(theirs);
    match recv_fd(&ours) {
        Ok(tun) => Ok(Jail { child, tun }),
        Err(e) => {
            let _ = child.wait();
            Err(e)
        }
    }
}

/// Body of the `__jail` process. Returns only on failure.
pub fn enter(args: &[String]) -> Error {
    let Some((sock, rest)) = args.split_first().and_then(|(s, r)| Some((s.parse().ok()?, r))) else {
        return Error::other("bad __jail arguments");
    };
    // SAFETY: the parent passed this descriptor to us and nothing else owns it.
    let sock = unsafe { OwnedFd::from_raw_fd(sock) };
    match build(&sock, rest) {
        Ok(never) => match never {},
        Err(e) => {
            // The parent prints the reason; it is waiting on this socket.
            let _ = send_msg(&sock, e.to_string().as_bytes(), None);
            e
        }
    }
}

fn build(sock: &OwnedFd, args: &[String]) -> Result<std::convert::Infallible> {
    let [ip, mtu, argv @ ..] = args else { return Err(Error::other("bad __jail arguments")) };
    let ip: Ipv4Addr = ip.parse().map_err(Error::other)?;
    let mtu: i32 = mtu.parse().map_err(Error::other)?;
    let (program, _) = argv.split_first().ok_or_else(|| Error::other("no program to run"))?;

    // SAFETY: plain syscalls with no pointers.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    step("create the namespaces", check(unsafe {
        libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS)
    }))?;
    // The program keeps its own user id, so its files look the same to it.
    fs::write("/proc/self/setgroups", "deny")?;
    step("map the user", fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")))?;
    step("map the group", fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")))?;

    let tun = step(
        "open a tunnel device (on Ubuntu 24.04 and later, see \"Ubuntu\" in the README)",
        open_tun(),
    )?;
    step("configure the tunnel device", configure(ip, mtu))?;
    step("close off the host's local services", mounts())?;

    send_msg(sock, b"ok", Some(tun.as_raw_fd()))?;
    drop(tun);
    give_up_privileges()?;

    let c = |s: &String| CString::new(s.as_str()).map_err(Error::other);
    let args = argv.iter().map(c).collect::<Result<Vec<_>>>()?;
    let mut ptrs: Vec<_> = args.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    // SAFETY: `ptrs` is a null-terminated array of C strings that outlive the call.
    unsafe { libc::execvp(ptrs[0], ptrs.as_ptr()) };
    let e = Error::last_os_error();
    eprintln!("mixjail: cannot run {program}: {e}");
    std::process::exit(if e.kind() == io::ErrorKind::NotFound { 127 } else { 126 })
}

fn open_tun() -> Result<OwnedFd> {
    // SAFETY: a valid path; the returned descriptor is owned here.
    let fd = check(unsafe {
        libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC)
    })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = ifreq(TUN);
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
    // SAFETY: TUNSETIFF reads and writes one ifreq.
    check(unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) })?;
    Ok(fd)
}

fn configure(ip: Ipv4Addr, mtu: i32) -> Result<()> {
    // SAFETY: each ioctl below reads one struct of the type it documents.
    let s = check(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    let set = |op, req: &libc::ifreq| check(unsafe { libc::ioctl(s.as_raw_fd(), op, req) }).map(drop);

    // No IPv6: the jail has no IPv6 route, so programs fall back to IPv4 at once.
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{TUN}/disable_ipv6"), "1");

    let mut req = ifreq(TUN);
    req.ifr_ifru.ifru_addr = sockaddr(ip);
    set(libc::SIOCSIFADDR, &req)?;
    req.ifr_ifru.ifru_netmask = sockaddr(Ipv4Addr::BROADCAST);
    set(libc::SIOCSIFNETMASK, &req)?;
    req.ifr_ifru.ifru_mtu = mtu;
    set(libc::SIOCSIFMTU, &req)?;
    req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as i16;
    set(libc::SIOCSIFFLAGS, &req)?;
    let mut lo = ifreq("lo");
    lo.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as i16;
    set(libc::SIOCSIFFLAGS, &lo)?;

    let dev = CString::new(TUN).expect("no nul");
    // SAFETY: an all-zero rtentry is valid; rt_dev points at `dev`, alive here.
    let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
    rt.rt_dst = sockaddr(Ipv4Addr::UNSPECIFIED);
    rt.rt_genmask = sockaddr(Ipv4Addr::UNSPECIFIED);
    rt.rt_flags = libc::RTF_UP;
    rt.rt_dev = dev.as_ptr().cast_mut();
    check(unsafe { libc::ioctl(s.as_raw_fd(), libc::SIOCADDRT, &rt) }).map(drop)
}

/// A network namespace does not cover path-based Unix sockets, and those are a
/// way out: systemd-resolved, nscd, D-Bus and Docker will all use the host's
/// network when asked. They live in /run, so the jail gets an empty one.
fn mounts() -> Result<()> {
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE)?;
    let target = resolv_conf_target()?;
    mount(Some("tmpfs"), "/run", Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV)?;

    let text = format!("nameserver {RESOLVER}\noptions timeout:10 attempts:3\n");
    if target.starts_with("/run") {
        if let Some(dir) = target.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(&target, text)
    } else {
        fs::write("/run/resolv.conf", text)?;
        mount(Some("/run/resolv.conf"), &target.to_string_lossy(), None, libc::MS_BIND)
    }
}

/// Where /etc/resolv.conf really is. It is often a link into /run.
fn resolv_conf_target() -> Result<PathBuf> {
    let path = Path::new("/etc/resolv.conf");
    match fs::canonicalize(path) {
        Ok(p) => Ok(p),
        Err(_) => fs::read_link(path).map(|link| Path::new("/etc").join(link)),
    }
}

fn give_up_privileges() -> Result<()> {
    // SAFETY: prctl and close_range with integer arguments only.
    unsafe {
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        // For anyone but root, execve drops the namespace's capabilities. Root
        // would keep them, and could then change the jail's routes.
        for cap in 0..=63 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 {
                break;
            }
        }
        // A socket opened before the jail still works inside it.
        check(libc::close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC as i32))?;
    }
    Ok(())
}

fn mount(src: Option<&str>, dst: &str, kind: Option<&str>, flags: libc::c_ulong) -> Result<()> {
    let c = |s: Option<&str>| s.map(CString::new).transpose().map_err(Error::other);
    let (src, dst, kind) = (c(src)?, c(Some(dst))?, c(kind)?);
    let p = |s: &Option<CString>| s.as_deref().map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: every pointer is null or a live C string.
    check(unsafe { libc::mount(p(&src), p(&dst), p(&kind), flags, std::ptr::null()) }).map(drop)
}

fn ifreq(name: &str) -> libc::ifreq {
    // SAFETY: an all-zero ifreq is valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    req
}

fn sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr { s_addr: u32::from(ip).to_be() },
        sin_zero: [0; 8],
    };
    // SAFETY: both are 16-byte plain structs; this is how the C API uses them.
    unsafe { std::mem::transmute(sin) }
}

fn socketpair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: the kernel fills both descriptors, which are then owned here.
    unsafe {
        check(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()))?;
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

/// Room for one descriptor in a control message, with the alignment it needs.
#[repr(align(8))]
struct Control([u8; 64]);

fn send_msg(sock: &OwnedFd, text: &[u8], fd: Option<RawFd>) -> Result<()> {
    let mut iov = libc::iovec { iov_base: text.as_ptr().cast_mut().cast(), iov_len: text.len() };
    let mut control = Control([0; 64]);
    // SAFETY: the header points at live buffers, and one descriptor fits in 64 bytes.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(fd) = fd {
            msg.msg_control = control.0.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
            libc::CMSG_DATA(c).cast::<RawFd>().write_unaligned(fd);
        }
        check(libc::sendmsg(sock.as_raw_fd(), &msg, 0) as i32).map(drop)
    }
}

fn recv_fd(sock: &OwnedFd) -> Result<OwnedFd> {
    let mut text = [0u8; 512];
    let mut iov = libc::iovec { iov_base: text.as_mut_ptr().cast(), iov_len: text.len() };
    let mut control = Control([0; 64]);
    // SAFETY: as in send_msg; a received descriptor is owned by nobody else.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        let n = check(libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) as i32)?;
        let c = libc::CMSG_FIRSTHDR(&msg);
        if !c.is_null() && (*c).cmsg_type == libc::SCM_RIGHTS {
            return Ok(OwnedFd::from_raw_fd(libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned()));
        }
        let why = String::from_utf8_lossy(&text[..n as usize]);
        Err(Error::other(if why.is_empty() { "the jail did not start".into() } else { why.into_owned() }))
    }
}

fn step<T>(what: &str, r: Result<T>) -> Result<T> {
    r.map_err(|e| Error::other(format!("cannot {what}: {e}")))
}

fn check(r: i32) -> Result<i32> {
    if r < 0 { Err(Error::last_os_error()) } else { Ok(r) }
}
