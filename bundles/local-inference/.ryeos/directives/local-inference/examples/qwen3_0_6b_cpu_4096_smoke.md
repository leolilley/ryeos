<!-- ryeos:signed:2026-12-24T08:58:33Z:7e5770da3f4440a8f8dfe97eaa3c03787674cf43300c7b2f44fd3b2373e3455a:ed25519.d/Z2d4XWFvBK4+thpiLfCmww4SF2TFtrhWzYS6EPxDp7gwy0xu+57/ny1y8xbBML0oNZo5BBTih5WNsefAlIAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
description: "Acceptance probe for the exact Qwen3 0.6B CPU / nproc 4096 profile. This is a contract fixture (Qwen3-0.6B on CPU): proves the local-inference route contract; not a usable model."
version: "1.0.0"
model:
  provider: qwen3-0.6b-cpu-4096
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
