#!/bin/bash
# Which servers do three Monero programs contact, and does anything go around a proxy?
# Needs mixjail 0.1.0 (github.com/draconitic-labs/mixjail), Python 3, Xvfb and, in $APPS:
#   monero-x86_64-linux-gnu-v0.18.5.5   the official command line build
#   squashfs-root                       Feather 2.9.1 AppImage, extracted
# Usage: APPS=folder MIXJAIL=path NODE=host:port [RUNS="monerod-proxy ..."] [SECONDS_EACH=90] ./run.sh
cd "$(dirname "$(readlink -f "$0")")" || exit 1
mkdir -p results; work=$(mktemp -d "$PWD/work.XXXX"); t=${SECONDS_EACH:-90}
jail() { env -i PATH=/usr/bin:/bin HOME="$1" APPS="$APPS" NODE="$NODE" DISPLAY=:98 PROXY="$2" "$MIXJAIL" run -- "${@:3}"; }
Xvfb :98 -screen 0 1280x800x24 -nolisten tcp >/dev/null 2>&1 & x=$!
for r in ${RUNS:-monerod-direct monerod-proxy wallet-cli-direct wallet-cli-proxy feather-direct feather-proxy feather-default}; do
  h=$work/$r; mkdir -p "$h"
  case $r in wallet-cli*|feather*) # a new, empty wallet, made without a network
    env -i PATH=/usr/bin:/bin HOME="$h" "$APPS/monero-x86_64-linux-gnu-v0.18.5.5/monero-wallet-cli" --offline --generate-new-wallet "$h/w" --password "$([ "${r%%-*}" = wallet ] && echo x)" --mnemonic-language English --command exit >/dev/null 2>&1 ;; esac
  case $r in # the settings Feather's own screens write
    feather-direct) c='"proxy":0,' ;; feather-proxy) c='"proxy":1,"useLocalTor":true,"torPrivacyLevel":2,"initSyncThreshold":0,' ;; *) c= ;; esac
  case $r in feather*) mkdir -p "$h/.config/feather"; printf '{"firstRun":false,"disableLogging":false,%s"autoOpenWalletPath":"%s"}\n' "$c" "$h/w.keys" > "$h/.config/feather/settings.json" ;; esac
  log=; case $r in *-proxy) log=$PWD/results/$r.log ;; esac
  jail "$h" "$log" "$PWD/start.sh" "$r" "$t" > "results/$r.txt" 2>&1
done
kill $x; echo "data folders are in $work"
python3 -I leaks.py | tee results/summary.txt
