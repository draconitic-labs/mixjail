//! The Routing Report: where the traffic went, and how that was checked.

use crate::flows::{Flow, Flows};
use crate::tunnel::{self, Link};
use crate::{jail, probe, suite};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::UnixListener;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;

/// Resolvers that the Nym client asks over HTTPS and TLS.
const ENCRYPTED_DNS: [&str; 4] = ["1.1.1.1:", "1.0.0.1:", "9.9.9.9:", "149.112.112.112:"];

pub struct Options {
    pub exit: Option<String>,
    pub out: std::path::PathBuf,
    /// Print the address the host has without the mixnet. For machines where
    /// that address is nobody's, such as a CI runner.
    pub show_address: bool,
    pub program: Vec<String>,
}

/// Runs the whole report. The result says whether every check passed.
pub async fn run(o: Options) -> Result<bool, String> {
    let io = |e: std::io::Error| e.to_string();
    let own = Arc::new(Mutex::new(BTreeSet::new()));
    let watcher = tokio::spawn({
        let own = own.clone();
        async move {
            loop {
                own.lock().unwrap().extend(own_sockets());
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    });
    let started = Instant::now();
    let link = Link::connect(o.exit.as_deref()).await?;
    let ready = started.elapsed();

    let (host, _listeners) = listen().map_err(io)?;
    let mut argv = vec![exe()?, "__suite".into(), host.to_string()];
    argv.extend(o.program.iter().cloned());
    let mut jail = jail::spawn(&argv, Stdio::piped(), Stdio::piped()).map_err(io)?;

    let flows = Arc::new(Mutex::new(Flows::default()));
    let (stop, stopped) = oneshot::channel();
    let mut stop = Some(stop);
    let carrier = tokio::spawn(tunnel::carry(link, o.exit, jail.tun.try_clone().map_err(io)?, flows.clone(), stopped));

    // What the suite says, in order, with the number of flows seen so far.
    let mut said: BTreeMap<String, Value> = BTreeMap::new();
    let mut times = Vec::new();
    let (mut from, mut to) = (0, 0);
    let mut stdin = tokio::process::ChildStdin::from_std(jail.child.stdin.take().expect("piped")).map_err(io)?;
    let stdout = tokio::process::ChildStdout::from_std(jail.child.stdout.take().expect("piped")).map_err(io)?;
    let mut lines = BufReader::new(stdout).lines();
    while let Some(line) = lines.next_line().await.map_err(io)? {
        let v: Value = serde_json::from_str(&line).map_err(|e| format!("{e}: {line}"))?;
        let count = flows.lock().unwrap().list.len();
        match (v["request"].as_str(), v["program"].as_str(), v["cut"].as_str()) {
            (Some(name), ..) => {
                eprintln!("mixjail: {name}: {}", v["times"]);
                times.push((name.to_owned(), v["times"].clone()));
            }
            (_, Some("started"), _) => from = count,
            (_, Some(_), _) => {
                to = count;
                said.insert("program".into(), v);
            }
            (.., Some("ready")) => {
                drop(stop.take());
                stdin.write_all(b"\n").await.map_err(io)?;
            }
            (.., Some(_)) => drop(said.insert("cut".into(), v)),
            _ => said.extend(v.as_object().cloned().unwrap_or_default()),
        }
    }
    let _ = jail.child.wait();
    let carried = carrier.await.map_err(|e| e.to_string())?.map_err(io)?;
    if let Some(link) = carried.link {
        link.close().await;
    }
    watcher.abort();

    // The same, without the jail.
    eprintln!("mixjail: repeating the checks outside the jail, for comparison");
    let outside = tokio::task::spawn_blocking(move || {
        let direct: Vec<Value> = suite::REQUESTS.iter().map(|(_, url, body)| suite::time_requests(url, body)).collect();
        (suite::echo(), direct, probe::run(&host))
    });
    let (echo_direct, direct, probes_direct) = outside.await.map_err(|e| e.to_string())?;

    let flows = Arc::into_inner(flows).expect("the carrier has ended").into_inner().unwrap();
    let mut r = Report { text: String::new(), pass: true, own_ip: text(&echo_direct["ip"]), show: o.show_address };
    r.write(Findings {
        ready_ms: ready.as_millis(),
        replaced: carried.replaced,
        own: &own.lock().unwrap(),
        flows: &flows,
        program: &o.program,
        program_flows: from..to,
        said: &said,
        times: &times,
        direct: &direct,
        echo_direct: &echo_direct,
        probes_direct: &probes_direct,
    });
    std::fs::create_dir_all(&o.out).map_err(io)?;
    let path = o.out.join("routing-report.md");
    std::fs::write(&path, &r.text).map_err(io)?;
    println!("{}", r.text);
    eprintln!("mixjail: written to {}", path.display());
    Ok(r.pass)
}

struct Findings<'a> {
    ready_ms: u128,
    replaced: u32,
    own: &'a BTreeSet<String>,
    flows: &'a Flows,
    program: &'a [String],
    program_flows: std::ops::Range<usize>,
    said: &'a BTreeMap<String, Value>,
    times: &'a [(String, Value)],
    direct: &'a [Value],
    echo_direct: &'a Value,
    probes_direct: &'a [Value],
}

struct Report {
    text: String,
    pass: bool,
    own_ip: String,
    show: bool,
}

impl Report {
    fn line(&mut self, s: impl AsRef<str>) {
        // Whatever a check printed, this machine's own address stays out.
        let s = s.as_ref();
        let hide = !self.show && !self.own_ip.is_empty();
        let s = if hide { s.replace(&self.own_ip, "(this machine)") } else { s.to_owned() };
        let _ = writeln!(self.text, "{s}");
    }

    fn verdict(&mut self, ok: bool, yes: &str, no: &str) {
        self.pass &= ok;
        self.line(format!("\nResult: {}", if ok { format!("PASS, {yes}") } else { format!("FAIL, {no}") }));
    }

    fn write(&mut self, f: Findings) {
        self.line("# Routing Report\n");
        self.line(format!(
            "mixjail {} on Linux {}. The mixnet was ready after {} ms.",
            env!("CARGO_PKG_VERSION"),
            std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim(),
            f.ready_ms
        ));
        if f.replaced > 0 {
            self.line(format!("\nAn exit went silent {} time(s) during this report, and another one took over. The jail was offline in between.", f.replaced));
        }

        self.line("\n## 1. Outbound flows\n");
        self.line("Read from the packets that left the jail. All of them went to the mixnet, because the jail has no other way out.\n");
        self.line("| Destination | Port | Connections | Sent | Received | Route |\n|---|---|---|---|---|---|");
        for row in summary(&f.flows.list) {
            self.line(row);
        }
        if !f.program.is_empty() {
            self.line(format!("\nOf those, `{}` opened these:\n", f.program.join(" ")));
            self.line("| Destination | Port | Connections | Sent | Received | Route |\n|---|---|---|---|---|---|");
            for row in summary(&f.flows.list[f.program_flows.clone()]) {
                self.line(row);
            }
            let code = f.said.get("program").map_or(-1, |p| p["code"].as_i64().unwrap_or(-1));
            let seconds = f.said.get("program").map_or(0.0, |p| p["seconds"].as_f64().unwrap_or(0.0));
            self.verdict(code == 0, &format!("the program finished in {seconds:.0} s"), &format!("the program ended with code {code}"));
        }
        self.line("\nClearnet connections, all from mixjail itself, outside the jail:\n");
        self.line("| Destination | Reason |\n|---|---|");
        for peer in f.own {
            let why = if ENCRYPTED_DNS.iter().any(|ip| peer.starts_with(ip)) {
                "Encrypted DNS: the Nym client looks up its own directory's name"
            } else if peer.ends_with(":443") {
                "Nym's directory: the list of mix nodes and exits has to be fetched first"
            } else {
                "The entry gateway: this connection carries the mixnet packets"
            };
            self.line(format!("| {peer} | {why} |"));
        }
        self.line("| The hosts in part 4 and the echo and STUN services in parts 2 and 3 | Direct baselines, made after the jail had closed |");
        if !f.flows.refused.is_empty() {
            self.line("\nPackets that were dropped instead of sent:\n");
            self.line("| Reason | Destination | Packets |\n|---|---|---|");
            let mut refused: Vec<_> = f.flows.refused.iter().collect();
            refused.sort();
            for ((why, to), n) in refused {
                self.line(format!("| {why} | {to} | {n} |"));
            }
        }
        self.line(format!("\nPackets from the exit that answered nothing, also dropped: {}", f.flows.unsolicited));

        let inside = f.said.get("echo").cloned().unwrap_or_default();
        self.line(format!("\n## 2. Source address, as seen by {}\n", text(&inside["url"])));
        self.line("| Path | Address |\n|---|---|");
        self.line(format!("| In the jail | {} |", text(&inside["ip"])));
        self.line(format!("| Direct | {} |", text(&f.echo_direct["ip"])));
        let (a, b) = (text(&inside["ip"]), text(&f.echo_direct["ip"]));
        self.verdict(!a.is_empty() && !b.is_empty() && a != b, "the addresses differ", "the addresses do not differ, or one is missing");

        self.line("\n## 3. Ways around the mixnet\n");
        self.line("Each attempt ran twice, with the same code. It has to work outside the jail, or its failure inside would mean nothing.\n");
        self.line("| Attempt | Outside the jail | In the jail | |\n|---|---|---|---|");
        let mut clean = true;
        let none = Vec::new();
        let probes = f.said.get("probes").and_then(Value::as_array).unwrap_or(&none);
        for (i, o) in probes.iter().zip(f.probes_direct) {
            let leaked = |v: &Value| match text(&v["detail"]).strip_prefix("saw ") {
                Some(ip) => ip == self.own_ip,
                None => v["worked"] == true,
            };
            let verdict = match (leaked(i), leaked(o)) {
                (true, _) => "LEAK",
                (false, true) => "blocked",
                (false, false) => "not tested: it fails outside too",
            };
            clean &= verdict != "LEAK";
            self.line(format!("| {} | {} | {} | {verdict} |", text(&i["what"]), text(&o["detail"]), text(&i["detail"])));
        }
        let cut = f.said.get("cut");
        let after = cut.map_or("not run".into(), |c| match c["echo"].as_str() {
            Some(ip) => format!("answered {}", ip.trim()),
            None => "no answer".into(),
        });
        self.line(format!("| Web request after the mixnet connection was cut | (none) | {after} | {} |", if after == "no answer" { "blocked" } else { "LEAK" }));
        clean &= after == "no answer";
        self.verdict(clean && !probes.is_empty(), "nothing got around the mixnet", "see the table");
        self.line("\nHow it is enforced: the program runs in a Linux network namespace. Its only interface apart from loopback is a tunnel device that mixjail reads. `/run` is empty, so the host's DNS, D-Bus and container services cannot be asked to connect for it. This covers child processes, UDP and DNS. It is meant for programs that leak by accident. It does not contain a hostile one, which could still write files or talk to a process that listens on a Unix socket elsewhere, such as an X server in `/tmp`.");

        self.line("\n## 4. Latency, in milliseconds\n");
        self.line("Six requests on one connection. The first pays for DNS, TCP and TLS. The other column is the median of the rest. The last column says how many of the six were answered through the mixnet.\n");
        self.line("| Request | First, mixnet | First, direct | Later, mixnet | Later, direct | Answered |\n|---|---|---|---|---|---|");
        let mut timed = 0;
        for ((name, m), d) in f.times.iter().zip(f.direct) {
            let cell = |v: &Value, k: &str| match v[k].as_u64() {
                Some(n) => n.to_string(),
                None if v["error"].is_string() => text(&v["error"]).replace('|', " "),
                None => "no answer".into(),
            };
            timed += usize::from(m["later"].is_u64() && d["later"].is_u64());
            self.line(format!("| {name} | {} | {} | {} | {} | {} |", cell(m, "first"), cell(d, "first"), cell(m, "later"), cell(d, "later"), m["answered"].as_u64().unwrap_or(0)));
        }
        self.verdict(timed >= 3, &format!("{timed} requests timed both ways"), "fewer than three requests were timed both ways");
        let overall = if self.pass { "PASS" } else { "FAIL" };
        self.line(format!("\n## Overall: {overall}"));
    }
}

/// One table row for each destination.
pub fn summary(flows: &[Flow]) -> Vec<String> {
    let mut rows: BTreeMap<(String, String), (u32, u64, u64)> = BTreeMap::new();
    for f in flows {
        let name = match (&f.name, f.port) {
            (Some(n), _) => n.clone(),
            (None, 53) => format!("DNS, at {}", f.addr),
            (None, _) => f.addr.to_string(),
        };
        let row = rows.entry((name, format!("{} {}", f.port, f.proto))).or_default();
        *row = (row.0 + 1, row.1 + f.sent, row.2 + f.received);
    }
    let size = |n: u64| format!("{:.1} kB", n as f64 / 1000.0);
    rows.into_iter()
        .map(|((name, port), (n, up, down))| format!("| {name} | {port} | {n} | {} | {} | mixnet |", size(up), size(down)))
        .collect()
}

/// Things on this machine that the jail must not be able to reach.
fn listen() -> std::io::Result<(Value, Vec<Box<dyn Send>>)> {
    let tcp = TcpListener::bind("0.0.0.0:0")?;
    let id = std::process::id();
    let name = format!("mixjail-{id}");
    let hidden = UnixListener::bind_addr(&std::os::unix::net::SocketAddr::from_abstract_name(&name)?)?;
    let mut host = json!({ "port": tcp.local_addr()?.port(), "abstract": name, "echo": suite::ECHOES[0] });
    let mut keep: Vec<Box<dyn Send>> = vec![Box::new(tcp), Box::new(hidden)];

    // Connecting a UDP socket sends nothing. It only picks the route.
    let route = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("1.1.1.1:53").and_then(|()| s.local_addr()));
    if let Ok(addr) = route {
        host["lan"] = addr.ip().to_string().into();
    }
    if let Some(card) = default_card() {
        host["card"] = card.into();
    }
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| d.to_string_lossy().starts_with("/run")) {
        let path = std::path::Path::new(&dir).join(format!("mixjail-{id}.sock"));
        if let Ok(socket) = UnixListener::bind(&path) {
            host["socket"] = path.to_string_lossy().into();
            keep.push(Box::new((socket, Unlink(path))));
        }
    }
    Ok((host, keep))
}

struct Unlink(std::path::PathBuf);
impl Drop for Unlink {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn default_card() -> Option<String> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut rows = routes.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>());
    rows.find(|r| r.get(1) == Some(&"00000000")).map(|r| r[0].to_owned())
}

/// Remote ends of the TCP connections that this process holds right now.
fn own_sockets() -> BTreeSet<String> {
    let mine: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok()?.to_str()?.strip_prefix("socket:[")?.strip_suffix(']').map(str::to_owned))
        .collect();
    let mut found = BTreeSet::new();
    for (file, v6) in [("/proc/self/net/tcp", false), ("/proc/self/net/tcp6", true)] {
        for line in std::fs::read_to_string(file).unwrap_or_default().lines().skip(1) {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() > 9 && c[3] == "01" && mine.iter().any(|m| m == c[9]) {
                found.extend(peer(c[2], v6));
            }
        }
    }
    found
}

/// An address as /proc/net/tcp writes it: hexadecimal words in host order.
fn peer(s: &str, v6: bool) -> Option<String> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let words: Option<Vec<u8>> = (0..ip.len() / 8)
        .map(|i| u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).ok().map(u32::to_ne_bytes))
        .collect::<Option<Vec<_>>>()
        .map(|w| w.concat());
    let ip = if v6 {
        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(words?).ok()?).to_canonical()
    } else {
        Ipv4Addr::from(<[u8; 4]>::try_from(words?).ok()?).into()
    };
    Some(std::net::SocketAddr::new(ip, port).to_string())
}

fn exe() -> Result<String, String> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?;
    path.into_os_string().into_string().map_err(|_| "the path to mixjail is not valid text".into())
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_endian = "little")]
    fn reads_proc_net_addresses() {
        assert_eq!(super::peer("0100007F:1F90", false).unwrap(), "127.0.0.1:8080");
        assert_eq!(super::peer("0000000000000000FFFF00000100007F:01BB", true).unwrap(), "127.0.0.1:443");
    }
}
