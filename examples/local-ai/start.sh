#!/bin/bash
# start.sh PROGRAM SECONDS: one "local AI" program inside the jail, with a new and empty home folder.
# Nobody touches the windows. The two servers also answer one question from a model that is already on the disk.
export DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent XDG_RUNTIME_DIR=$HOME/run; mkdir -p -m700 "$HOME/run"
E="--no-sandbox --disable-gpu --in-process-gpu"
case $1 in
ollama)
  export OLLAMA_HOST=127.0.0.1:11434; $APPS/ollama/bin/ollama serve > "$HOME/out.log" 2>&1 & p=$!; sleep 5
  echo "FROM $APPS/m.gguf" > "$HOME/Modelfile"; $APPS/ollama/bin/ollama create t -f "$HOME/Modelfile" >/dev/null 2>&1
  timeout 60 $APPS/ollama/bin/ollama run t "Say hello." 2>/dev/null | head -c 200; echo; sleep $(($2-15)); kill $p ;;
koboldcpp)
  $APPS/koboldcpp --model $APPS/m.gguf --port 5001 --skiplauncher --threads 4 --usecpu > "$HOME/out.log" 2>&1 & p=$!
  for i in $(seq 40); do sleep 2; curl -s -m 60 http://127.0.0.1:5001/api/v1/generate -d '{"prompt":"Say hello.","max_length":20}' | head -c 200 | grep text && break; done
  sleep $(($2-20)); kill $p ;;
jan)         timeout -k 5 "$2" $APPS/Jan/AppRun > "$HOME/out.log" 2>&1 ;;
anythingllm) timeout -k 5 "$2" $APPS/AnythingLLM/anythingllm-desktop $E > "$HOME/out.log" 2>&1 ;;
lmstudio)    timeout -k 5 "$2" $APPS/LMStudio/$(ls $APPS/LMStudio | grep -m1 -iE '^lm-?studio$') $E > "$HOME/out.log" 2>&1 ;;
esac
true
