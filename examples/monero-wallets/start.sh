#!/bin/bash
# start.sh PROGRAM SECONDS: one Monero program inside the jail, with a new and empty data folder.
# With PROXY set, the logging proxy runs beside it on 127.0.0.1:9050.
here=$(dirname "$(readlink -f "$0")"); m=$APPS/monero-x86_64-linux-gnu-v0.18.5.5
[ -n "$PROXY" ] && { : > "$PROXY"; /usr/bin/python3 -I "$here/socks.py" "$PROXY" & proxy=$!; sleep 1; }
case ${1%-*} in
monerod)
  $m/monerod --data-dir "$HOME/node" --non-interactive --prune-blockchain ${PROXY:+--proxy=127.0.0.1:9050} > "$HOME/monerod.log" 2>&1 & p=$!
  sleep "$2"; $m/monerod status 2>/dev/null | grep -i height; kill $p; wait $p 2>/dev/null ;;
wallet-cli)
  timeout "$2" $m/monero-wallet-cli --wallet-file "$HOME/w" --password x --daemon-address "$NODE" ${PROXY:+--proxy=127.0.0.1:9050} --daemon-ssl-allow-any-cert --command refresh 2>&1 | tail -4 ;;
feather*)
  QT_QPA_PLATFORM=xcb timeout "$2" "$APPS/squashfs-root/usr/bin/feather" > "$HOME/feather.log" 2>&1 ;;
esac
[ -n "$PROXY" ] && kill $proxy
true
