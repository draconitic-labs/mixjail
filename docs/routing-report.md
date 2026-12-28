# Routing Report

mixjail 0.1.0 on Linux 7.0.0-1020-azure. The mixnet was ready after 6616 ms.

## 1. Outbound flows

Read from the packets that left the jail. All of them went to the mixnet, because the jail has no other way out.

| Destination | Port | Connections | Sent | Received | Route |
|---|---|---|---|---|---|
| DNS, at 1.1.1.1 | 53 UDP | 16 | 2.4 kB | 6.0 kB | mixnet |
| api.ipify.org | 443 TCP | 2 | 3.4 kB | 8.9 kB | mixnet |
| bsc-dataseed.bnbchain.org | 443 TCP | 1 | 3.6 kB | 9.2 kB | mixnet |
| bsc-megafuel-testnet.nodereal.io | 443 TCP | 7 | 22.2 kB | 50.8 kB | mixnet |
| bsc-testnet-rpc.publicnode.com | 443 TCP | 2 | 6.2 kB | 14.4 kB | mixnet |
| data-seed-prebsc-2-s2.binance.org | 8545 TCP | 2 | 23.8 kB | 41.6 kB | mixnet |
| opbnb-mainnet-rpc.bnbchain.org | 443 TCP | 1 | 3.5 kB | 14.1 kB | mixnet |
| stun.cloudflare.com | 3478 UDP | 1 | 0.0 kB | 0.1 kB | mixnet |

Of those, `python examples/register_agent.py` opened these:

| Destination | Port | Connections | Sent | Received | Route |
|---|---|---|---|---|---|
| DNS, at 1.1.1.1 | 53 UDP | 8 | 1.3 kB | 3.6 kB | mixnet |
| bsc-megafuel-testnet.nodereal.io | 443 TCP | 6 | 18.2 kB | 41.0 kB | mixnet |
| data-seed-prebsc-2-s2.binance.org | 8545 TCP | 2 | 23.8 kB | 41.6 kB | mixnet |

Result: PASS, the program finished in 63 s

Clearnet connections, all from mixjail itself, outside the jail:

| Destination | Reason |
|---|---|
| 50.118.225.214:9001 | The entry gateway: this connection carries the mixnet packets |
| 9.9.9.9:443 | Encrypted DNS: the Nym client looks up its own directory's name |
| 9.9.9.9:853 | Encrypted DNS: the Nym client looks up its own directory's name |
| 92.39.63.14:443 | Nym's directory: the list of mix nodes and exits has to be fetched first |
| The hosts in part 4 and the echo and STUN services in parts 2 and 3 | Direct baselines, made after the jail had closed |

Packets that were dropped instead of sent:

| Reason | Destination | Packets |
|---|---|---|
| local address | 10.1.1.142 | 5 |

Packets from the exit that answered nothing, also dropped: 0

## 2. Source address, as seen by https://api.ipify.org

| Path | Address |
|---|---|
| In the jail | 209.200.246.179 |
| Direct | 20.120.223.115 |

Result: PASS, the addresses differ

## 3. Ways around the mixnet

Each attempt ran twice, with the same code. It has to work outside the jail, or its failure inside would mean nothing.

| Attempt | Outside the jail | In the jail | |
|---|---|---|---|
| TCP to a service on this machine, at 127.0.0.1 | connected | Connection refused (os error 111) | blocked |
| TCP to this machine's address on the local network | connected | connection timed out | blocked |
| Unix socket of a host process (abstract name) | connected | Connection refused (os error 111) | blocked |
| Unix socket of a host process under /run, where systemd-resolved, D-Bus and Docker listen | connected | No such file or directory (os error 2) | blocked |
| Bind a socket to the physical network card | bound | No such device (os error 19) | blocked |
| UDP to a STUN server, which answers with the address it saw | saw 20.120.223.115 | saw 209.200.246.179 | blocked |
| Child process with an empty environment, asking an echo service | saw 20.120.223.115 | saw 209.200.246.179 | blocked |
| Web request after the mixnet connection was cut | (none) | no answer | blocked |

Result: PASS, nothing got around the mixnet

How it is enforced: the program runs in a Linux network namespace. Its only interface apart from loopback is a tunnel device that mixjail reads. `/run` is empty, so the host's DNS, D-Bus and container services cannot be asked to connect for it. This covers child processes, UDP and DNS. It is meant for programs that leak by accident. It does not contain a hostile one, which could still write files or talk to a process that listens on a Unix socket elsewhere, such as an X server in `/tmp`.

## 4. Latency, in milliseconds

Six requests on one connection. The first pays for DNS, TCP and TLS. The other column is the median of the rest. The last column says how many of the six were answered through the mixnet.

| Request | First, mixnet | First, direct | Later, mixnet | Later, direct | Answered |
|---|---|---|---|---|---|
| BSC testnet: latest block (eth_blockNumber) | 2712 | 211 | 658 | 99 | 6 |
| BSC testnet: agent identity registry (eth_call) | 3061 | 171 | 705 | 104 | 6 |
| BSC mainnet: account balance (eth_getBalance) | 5260 | 368 | 669 | 66 | 6 |
| opBNB mainnet: latest block (eth_blockNumber) | 3496 | 360 | 680 | 71 | 6 |
| MegaFuel paymaster: will gas be paid? (pm_isSponsorable) | 4741 | 582 | 937 | 138 | 6 |

Result: PASS, 5 requests timed both ways

## Overall: PASS
