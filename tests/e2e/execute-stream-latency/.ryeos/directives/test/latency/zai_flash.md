<!-- ryeos:signed:2026-12-18T18:30:10Z:2e0acf7bf6d3442c8cb68a9b24e01c3e52d87f21b9a24e150cffe15c92b949bf:ed25519.LydO9CydoJXhOdgIe52hLtv2zY/Oft6mpD8IZeCz7aU7X+2LfC/sQTQ3QHbkTI1IUSAZjZigw7pfXjwsR7G1Aw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
description: "Minimal E2E directive for execute-stream latency measurements through Z.AI."
version: "1.0.0"
model:
  provider: zai
  name: glm-4.7-flash
  context_window: 200000
limits:
  turns: 1
  tokens: 1024
continuation: false
inputs:
  - name: message
    type: string
    required: true
  - name: history
    type: string
    required: false
  - name: db_context
    type: string
    required: false
  - name: workspace_state
    type: string
    required: false
---

${inputs.message}
