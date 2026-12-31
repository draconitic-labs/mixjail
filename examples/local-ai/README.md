# What do "local" AI programs contact?

This starts five programs that run language models on your own computer, each in the jail with a new, empty home folder. Nobody touches them. After 90 seconds it lists every server they contacted.

December 31, 2026, the Linux builds:

| Program | What it did | Servers it contacted |
| --- | --- | --- |
| KoboldCpp 1.127.1 | ran a small model that was already on the disk | none |
| Ollama 0.40.26 | the same | `ollama.com` |
| Jan 0.8.8 | waited at step 1 of its setup | GitHub and Hugging Face |
| LM Studio 0.4.32 | waited at its welcome page | `lmstudio.ai`, and Google's download servers |
| AnythingLLM 1.21.0 | waited at its welcome page | its own download server, `models.dev`, GitHub, Google's download servers, and [PostHog](https://posthog.com), which counts usage |

Only the server names and the amounts are visible, because the connections are encrypted. Most of it looks like downloads and update checks, which a program can need. Each one still tells a network that this computer uses that program.

AnythingLLM [says in its README](https://github.com/Mintplex-Labs/anything-llm#telemetry--privacy) that it counts events and never sends what you write, and that you can turn this off under Privacy. In this run it had contacted PostHog before anybody could reach that setting.

One start of each program was checked. Chatting for longer, opening documents and other systems weren't. The full lists are in [`results`](results).

## Run it

You need `mixjail` 0.1.0, Xvfb, and these in one folder on the same disk as your home folder:

- the AppImages of Jan, LM Studio and AnythingLLM, unpacked with `--appimage-extract` as `Jan`, `LMStudio` and `AnythingLLM`
- Ollama's Linux archive unpacked as `ollama`, and KoboldCpp's program as `koboldcpp`
- a small GGUF model as `m.gguf`, here SmolLM2 135M

```
APPS=~/ai-apps MIXJAIL=$(command -v mixjail) SECONDS_EACH=90 ./run.sh
```

`RUNS="ollama"` runs one alone.
