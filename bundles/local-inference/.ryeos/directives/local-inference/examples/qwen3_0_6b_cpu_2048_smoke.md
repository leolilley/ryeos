<!-- ryeos:signed:2026-12-24T08:58:33Z:894355fa8d8991ce36e730257c6e7dc8bc9e98678debfa28891524e44a91c28b:ed25519.vQyxkEs5cgktpaJvDFZ5J5qT6UIc3amHsYwW7my2dxyZ3Vp/Q6HhpWqL/OySBlh9+VcNopwlTXLP23wDVaBWCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
description: "Acceptance probe for the exact Qwen3 0.6B CPU / nproc 2048 profile. This is a contract fixture (Qwen3-0.6B on CPU): proves the local-inference route contract; not a usable model."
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
