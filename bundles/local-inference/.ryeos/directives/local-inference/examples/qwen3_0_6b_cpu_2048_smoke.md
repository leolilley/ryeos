<!-- ryeos:signed:2026-12-18T16:24:56Z:9ee6bb91e467e9c4a31f71dfd5ebfa3d64a6c66788943ad86ffb138953b42dd0:ed25519.l4hmY7E5IhBO7iHOTXxM/z/WJSrtEG1yaZTxXx7ozhs/1itWO/QBkz/4wxRa3FPW+5vpQW26gTknwEkZSD+jCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
description: "Acceptance probe for the exact Qwen3 0.6B CPU / nproc 2048 profile."
version: "1.0.0"
model:
  provider: qwen3-0.6b-cpu-2048
  name: qwen3-0.6b
  context_window: 2048
  reasoning:
    mode: disabled
effects: recorded
limits:
  turns: 1
  tokens: 512
  spend_usd: "0.01"
continuation: false
---

Reply with exactly `OK` and nothing else.
