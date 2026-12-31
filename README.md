# mixjail

Run any Linux program with the [Nym mixnet](https://nym.com/mixnet) as its only network.

```sh
mixjail run -- curl https://api.ipify.org          # prints the address of a mixnet exit
mixjail run -- python examples/register_agent.py   # BNB Chain's Agent SDK, unmodified
mixjail report                                     # checks all of this and writes a Routing Report
```

A wallet, a bot or an agent on BNB Chain tells its RPC provider, its gas paymaster and its price feeds which IP address belongs to which account. Libraries such as `mix-fetch` fix that for JavaScript, one request at a time. That leaves two gaps:

- Programs in Python, Go, Rust or a shell script, including BNB Chain's own [Agent SDK](https://github.com/bnb-chain/bnbagent-sdk) and Foundry's `cast`, have no way in.
- Inside one process a check can notice a request that went around the mixnet, but not stop it, and it does not see child processes, UDP or DNS.

mixjail puts the program in a network namespace instead. The only interface there, apart from loopback, is a tunnel device whose packets go into the mixnet. The kernel enforces it, so there is nothing to patch, no proxy setting to forget, and no clearnet route to fall back to. If the mixnet connection ends, the program is offline. It does not need root.

## What it checks

`mixjail report` writes the four parts of Nym's [Routing Report](https://nym.com/docs/developers/routing-report):

1. **Outbound flows**, read from the packets that left the jail and not from what the program says. Names come from the TLS greeting or the DNS answer. mixjail's own clearnet connections, to Nym's directory and the entry gateway, are listed with their reasons.
2. **Source address**, as one echo service sees it from inside the jail and from outside.
3. **Ways around the mixnet**: loopback, the local network, Unix sockets, binding to the physical card, STUN over UDP, a child process with an empty environment, and a request after the mixnet connection is cut. Each attempt also runs outside the jail, where it has to work. Otherwise its failure inside would prove nothing.
4. **Latency** for five BNB Chain requests, with and without the mixnet: BSC testnet and mainnet, opBNB, and the MegaFuel paymaster.

`mixjail report -- PROGRAM` also runs your program and lists its connections. The command ends with code 1 if any check fails, so it can guard a CI job. [This repository's own workflow](.github/workflows/check.yml) does that on a fresh GitHub machine, and each run has its report on its summary page. [Here is one](docs/routing-report.md).

## BNB Chain example

[`examples/register_agent.py`](examples/register_agent.py) makes a new wallet and registers an ERC-8004 agent identity on BSC testnet with BNB Chain's Agent SDK. The MegaFuel paymaster pays the gas, so it needs no test BNB. The script has no Nym code in it. In the jail, the RPC provider and the paymaster see a mixnet exit next to the new wallet instead of you.

```sh
pip install bnbagent
mixjail run -- python examples/register_agent.py
```

## Checking other programs

- [`examples/monero-wallets`](examples/monero-wallets) runs three Monero programs with and without a proxy and shows whether anything goes around it.
- [`examples/local-ai`](examples/local-ai) lists the servers that five programs for running language models contact when they start.

## Install

Download `mixjail-linux-x86_64` from the [latest release](https://github.com/draconitic-labs/mixjail/releases/latest) (it needs glibc 2.39 or later), or build it:

```sh
cargo install --git https://github.com/draconitic-labs/mixjail
```

You need Linux 5.11 or later and `curl` for the report. Building the Nym SDK also needs `protoc`.

### Ubuntu

Ubuntu 24.04 and later stop unprivileged programs from configuring a namespace. Allow it until the next restart with:

```sh
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## Limits

- It is for programs that leak by accident, not hostile ones. The program can still write files, and can talk to a process that listens on a Unix socket outside `/run`, such as an X server in `/tmp`.
- `/run` is empty in the jail, because the host's DNS, D-Bus and container services would otherwise connect on the program's behalf. Desktop programs that need Wayland or D-Bus will not start.
- The exit sees the destination address, and DNS queries, which go to 1.1.1.1 unencrypted from there. Use HTTPS or `wss`, as you would anywhere.
- The mixnet hides where a request comes from. It does not hide what you sign: transactions from one account are still linked on the chain.
- IPv4 only. IPv6 has no route, so programs fall back at once.
- Nym's exits allow common ports only, and a new exit is picked for each run unless you pass `--exit`.

## How it works

`mixjail` joins the mixnet with [`nym-sdk`](https://crates.io/crates/nym-sdk) and gets an address from an exit's IP packet router. It then starts itself again as a small, single-threaded process, which creates the user, network and mount namespaces, sets up the tunnel device, passes it back over a socket, drops every capability and becomes your program. The first process carries packets between the tunnel device and the mixnet. It drops packets to local addresses, and packets from the exit that answer nothing.

The mixnet loses and reorders messages. The packet stream in `nym-sdk` 4.0.0 waits for a lost message until 8 MiB has piled up, which looks like a dead exit ([nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400), fixed for the next release). mixjail passes packets on as they arrive and leaves the rest to TCP. It counts an exit as working once a ping has come back through it. If one goes silent later, another takes over: the jail keeps its address, and open connections are reset so that programs retry at once.

| File | |
|---|---|
| [`src/jail.rs`](src/jail.rs) | namespaces, tunnel device, dropping privileges |
| [`src/tunnel.rs`](src/tunnel.rs) | tunnel device to mixnet and back, and changing exits |
| [`src/exit.rs`](src/exit.rs) | client for an exit's IP packet router |
| [`src/packet.rs`](src/packet.rs) | reading and readdressing packets |
| [`src/flows.rs`](src/flows.rs) | what was sent where |
| [`src/probe.rs`](src/probe.rs) | attempts to get out |
| [`src/suite.rs`](src/suite.rs), [`src/report.rs`](src/report.rs) | the report |

`cargo test --no-default-features` and [`tests/sealed.sh`](tests/sealed.sh) test the jail without the mixnet. That build drops every packet.

## License

[Apache-2.0](LICENSE)
