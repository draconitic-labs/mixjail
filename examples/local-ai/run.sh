#!/bin/bash
# Which servers does a "local" AI program contact when it starts and nobody touches it?
# Needs mixjail 0.1.0 (github.com/draconitic-labs/mixjail), Xvfb, and the programs unpacked in $APPS.
# Usage: APPS=folder MIXJAIL=path [RUNS="ollama jan ..."] [SECONDS_EACH=120] ./run.sh
cd "$(dirname "$(readlink -f "$0")")" || exit 1
mkdir -p results; work=$(mktemp -d "$PWD/work.XXXX"); t=${SECONDS_EACH:-120}
Xvfb :96 -screen 0 1280x800x24 -nolisten tcp >/dev/null 2>&1 & x=$!
for r in ${RUNS:-ollama koboldcpp jan anythingllm lmstudio}; do
  h=$work/$r; mkdir -p "$h"
  (sleep $((t-8)); DISPLAY=:96 timeout 10 import -window root "results/$r.png" 2>/dev/null) &
  env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME="$h" APPS="$APPS" DISPLAY=:96 "$MIXJAIL" run -- "$PWD/start.sh" "$r" "$t" > "results/$r.txt" 2>&1
  wait %2 2>/dev/null
done
kill $x; echo "home folders are in $work"
