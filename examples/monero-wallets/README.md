# Do Monero programs keep to their proxy?

This runs monerod, the command line wallet and [Feather](https://featherwallet.org) in the jail, lists every server each one contacts, and checks whether anything goes around the proxy they were given.

December 31, 2026, with new, empty wallets and 90 seconds for each run:

| Program | Setting | Contacted | Around the proxy |
| --- | --- | --- | --- |
| monerod 0.18.5.5 | none | 16 other nodes | |
| monerod 0.18.5.5 | `--proxy` | 16 other nodes | nothing |
| monero-wallet-cli 0.18.5.5 | none, with a remote node | the node | |
| monero-wallet-cli 0.18.5.5 | `--proxy`, with a remote node | the node | nothing |
| Feather 2.9.1 | proxy off | one public node and `ws.featherwallet.org` | |
| Feather 2.9.1 | Tor already on the computer, for everything | only asked for onion nodes and its own two servers | nothing |
| Feather 2.9.1 | as it comes, with its own Tor | Tor, and one public node directly | |

The last line is Feather's stated default. It fetches a new wallet's first blocks without Tor, because that's a lot of data. **Always over Tor** in its network settings changes that.

Each run's output is in [`results`](results). The proxy is a stand-in that writes down what it's asked for. It can't reach onion addresses, so the sixth run shows where Feather tried to go and no further. Restoring, sending, a lost connection and update checks haven't been tested.

## Run it

You need `mixjail` 0.1.0, Python 3 and Xvfb, and two unpacked programs in one folder: the [official command line build](https://www.getmonero.org/downloads/) as `monero-x86_64-linux-gnu-v0.18.5.5`, and Feather's AppImage, extracted with `--appimage-extract`, as `squashfs-root`. Keep the folder on the same disk as your home folder, where the jail can see it.

```
APPS=~/monero-apps MIXJAIL=$(command -v mixjail) NODE=node.example.org:18081 ./run.sh
```

`NODE` is the remote node for the command line wallet. The summary prints at the end, and `RUNS="feather-default"` runs one case alone.
