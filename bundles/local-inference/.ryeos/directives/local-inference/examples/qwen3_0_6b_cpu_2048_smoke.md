<!-- ryeos:signed:2026-12-06T11:11:07Z:c5b0cef8656a2a70ede0ba62ff7adef665ffe761590763f7309a2ca37d5b43c9:wLebQt4v89Z0bkFQfQzMI8+YjON84d86RKZej/RlXRSISBavgsinxwz72D6lWUNANDIY8dYR9oa/mxJHHyWkAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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
  spend: {usd: "0.01"}
continuation: false
---

Reply with exactly `OK` and nothing else.
