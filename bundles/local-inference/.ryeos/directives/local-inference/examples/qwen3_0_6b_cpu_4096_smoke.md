<!-- ryeos:signed:2026-12-06T11:11:07Z:1998414b77c683e46245f2a12c77f41f8ad7f9e9c3f9a47d341632898cec1b79:33EPGoSY0BjfYppZmMN50Bo2/HZdWGEgscjQduAe8dgPgY0GfCUzZxobxkiIU6nsxgxCZftyx9x2KStO5xFtCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
description: "Acceptance probe for the exact Qwen3 0.6B CPU / nproc 4096 profile."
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
  spend: {usd: "0.01"}
continuation: false
---

Reply with exactly `OK` and nothing else.
