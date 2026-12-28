//! The part of a report that runs a program and times requests.
//!
//! It runs inside the jail and prints one JSON object per line. The parent
//! runs the same requests outside for comparison.

use crate::probe;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::Instant;

pub const ECHOES: [&str; 3] = ["https://api.ipify.org", "https://checkip.amazonaws.com", "https://icanhazip.com"];

/// Requests a BNB Chain wallet or agent makes: name, address, body.
pub const REQUESTS: [(&str, &str, &str); 5] = [
    (
        "BSC testnet: latest block (eth_blockNumber)",
        "https://bsc-testnet-rpc.publicnode.com",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#,
    ),
    (
        "BSC testnet: agent identity registry (eth_call)",
        "https://bsc-testnet-rpc.publicnode.com",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x8004A818BFB912233c491871b3d84c89A494BD9e","data":"0x06fdde03"},"latest"]}"#,
    ),
    (
        "BSC mainnet: account balance (eth_getBalance)",
        "https://bsc-dataseed.bnbchain.org",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["0x0000000000000000000000000000000000001000","latest"]}"#,
    ),
    (
        "opBNB mainnet: latest block (eth_blockNumber)",
        "https://opbnb-mainnet-rpc.bnbchain.org",
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#,
    ),
    (
        "MegaFuel paymaster: will gas be paid? (pm_isSponsorable)",
        "https://bsc-megafuel-testnet.nodereal.io",
        r#"{"jsonrpc":"2.0","id":1,"method":"pm_isSponsorable","params":[{"from":"0x000000000000000000000000000000000000dEaD","to":"0x8004A818BFB912233c491871b3d84c89A494BD9e","value":"0x0","data":"0x","gas":"0x5208"}]}"#,
    ),
];

/// Body of the `__suite` process: `host` as in [`probe::run`], then a program.
pub fn run(host: &Value, program: &[String]) -> i32 {
    let say = |v: Value| {
        println!("{v}");
        let _ = std::io::stdout().flush();
    };
    say(json!({ "echo": echo() }));
    for (name, url, body) in REQUESTS {
        say(json!({ "request": name, "times": time_requests(url, body) }));
    }
    if let Some((exe, args)) = program.split_first() {
        say(json!({ "program": "started" }));
        let start = Instant::now();
        // Standard output carries the results, so the program writes to stderr.
        let status = Command::new(exe).args(args).stdin(Stdio::null()).stdout(std::io::stderr()).status();
        let code = status.map_or(-1, |s| s.code().unwrap_or(-1));
        say(json!({ "program": "ended", "code": code, "seconds": start.elapsed().as_secs_f64() }));
    }
    say(json!({ "probes": probe::run(host) }));

    // The parent now stops carrying packets, as if the mixnet had died.
    say(json!({ "cut": "ready" }));
    let _ = std::io::stdin().lock().read_line(&mut String::new());
    say(json!({ "cut": "done", "echo": curl(&["--max-time", "15", ECHOES[0]]).ok() }));
    0
}

/// The address an echo service saw, and which service it was.
pub fn echo() -> Value {
    for url in ECHOES {
        if let Ok(ip) = curl(&["--max-time", "40", url]) {
            if let Ok(ip) = ip.trim().parse::<std::net::IpAddr>() {
                return json!({ "url": url, "ip": ip.to_string() });
            }
        }
    }
    Value::Null
}

/// Milliseconds for six requests on one connection. The first one pays for
/// the DNS lookup and the TCP and TLS handshakes.
pub fn time_requests(url: &str, body: &str) -> Value {
    const MARK: &str = "\n@@%{http_code} %{time_total}\n";
    let one = ["-sS", "--max-time", "60", "-H", "content-type: application/json", "-d", body, "-w", MARK, url];
    let args: Vec<&str> = std::iter::repeat_n(one, 6).collect::<Vec<_>>().join(&"--next");
    // curl fails if its last request does, so read what the others brought.
    let out = match Command::new("curl").args(args).output() {
        Ok(out) => out,
        Err(e) => return json!({ "error": format!("curl: {e}") }),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let answers: Vec<&str> = text.split("@@").collect();
    let ms: Vec<Option<u64>> = answers
        .windows(2)
        .map(|pair| {
            let good = pair[0].contains("\"result\"") && pair[1].starts_with("200 ");
            let seconds: f64 = pair[1].split_whitespace().nth(1)?.parse().ok()?;
            good.then_some((seconds * 1000.0).round() as u64)
        })
        .collect();
    let mut later: Vec<u64> = ms.iter().skip(1).flatten().copied().collect();
    if later.is_empty() {
        let why = String::from_utf8_lossy(&out.stderr);
        return json!({ "error": why.lines().next().unwrap_or("no usable answer") });
    }
    later.sort_unstable();
    json!({ "first": ms[0], "later": later[later.len() / 2], "answered": ms.iter().flatten().count() })
}

fn curl(args: &[&str]) -> Result<String, String> {
    let out = Command::new("curl").arg("-sS").args(args).output().map_err(|e| format!("curl: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}
