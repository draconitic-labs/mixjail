//! Run any Linux program with the Nym mixnet as its only network.

#[cfg(feature = "mixnet")]
mod exit;
mod flows;
mod jail;
mod packet;
mod probe;
mod report;
mod suite;
mod tunnel;

use std::process::{ExitCode, Stdio};
use std::sync::{Arc, Mutex};

const HELP: &str = "\
Run any Linux program with the Nym mixnet as its only network.

  mixjail run [--exit ADDRESS] [--quiet] -- PROGRAM [ARGUMENTS]
      Run a program. Afterwards, list the connections it made.

  mixjail report [--exit ADDRESS] [--out DIR] [--show-address] [-- PROGRAM ...]
      Check the routing, try to get around it, and time BNB Chain requests
      with and without the mixnet. Writes DIR/routing-report.md, and ends
      with code 1 if a check fails. With a program, runs that too.

  --exit ADDRESS   Use this Nym exit instead of picking one.
  --quiet          Do not list the connections.
  --show-address   Print this machine's own address in the report.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        // These two run in a new process, before any thread exists.
        Some("__jail") => {
            jail::enter(&args[1..]);
            ExitCode::from(125)
        }
        Some("__suite") => {
            let host = args.get(1).and_then(|h| serde_json::from_str(h).ok()).unwrap_or_default();
            code(suite::run(&host, args.get(2..).unwrap_or_default()))
        }
        Some("run" | "report") => {
            let runtime = tokio::runtime::Runtime::new().expect("the async runtime starts");
            match runtime.block_on(command(&args[0], &args[1..])) {
                Ok(n) => code(n),
                Err(e) => {
                    eprintln!("mixjail: {e}");
                    ExitCode::from(125)
                }
            }
        }
        Some("--version") => {
            println!("mixjail {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h" | "help") => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{HELP}");
            ExitCode::from(2)
        }
    }
}

async fn command(which: &str, args: &[String]) -> Result<i32, String> {
    let (mut exit, mut out, mut quiet, mut show_address) = (None, "report".to_owned(), false, false);
    let mut args = args.iter();
    let mut program = Vec::new();
    while let Some(a) = args.next() {
        let mut value = || args.next().cloned().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--exit" => exit = Some(value()?),
            "--out" => out = value()?,
            "--quiet" => quiet = true,
            "--show-address" => show_address = true,
            "--" => program = args.by_ref().cloned().collect(),
            _ => return Err(format!("unknown option {a}. Put -- before the program.")),
        }
    }
    if which == "report" {
        let o = report::Options { exit, out: out.into(), show_address, program };
        return report::run(o).await.map(|pass| i32::from(!pass));
    }
    if program.is_empty() {
        return Err("no program to run. Try: mixjail run -- curl https://api.ipify.org".into());
    }
    run(exit, &program, quiet).await
}

async fn run(exit: Option<String>, program: &[String], quiet: bool) -> Result<i32, String> {
    let io = |e: std::io::Error| e.to_string();
    let link = tunnel::Link::connect(exit.as_deref()).await?;
    let jail::Jail { mut child, tun } = jail::spawn(program, Stdio::inherit(), Stdio::inherit()).map_err(io)?;

    // Ctrl-C reaches the program directly. Stay alive until it has ended.
    let _ignored = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).map_err(io)?;

    let flows = Arc::new(Mutex::new(flows::Flows::default()));
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let carrier = tokio::spawn(tunnel::carry(link, exit, tun, flows.clone(), stopped));
    let status = tokio::task::spawn_blocking(move || child.wait()).await.map_err(|e| e.to_string())?.map_err(io)?;
    let _ = stop.send(());
    if let Some(link) = carrier.await.map_err(|e| e.to_string())?.map_err(io)?.link {
        link.close().await;
    }

    let flows = flows.lock().unwrap();
    if !quiet && !flows.list.is_empty() {
        eprintln!("\n| Destination | Port | Connections | Sent | Received | Route |\n|---|---|---|---|---|---|");
        report::summary(&flows.list).iter().for_each(|row| eprintln!("{row}"));
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

fn code(n: i32) -> ExitCode {
    ExitCode::from(u8::try_from(n).unwrap_or(1))
}
