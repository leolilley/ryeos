<!-- ryeos:signed:2026-12-18T16:25:00Z:7964f20dd51239204a828d6057bb546ea76a0d082296acd2adfd6234ccadbbb8:ed25519.TcgWn5d5GOFZtC1rd2pkaKZhAAVUAXnMqyOVR0XwT65HqksJNR/DzieEBCcxsW6MmpLIfivJpxntT0YNlm2wAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/services
tags: [service, rebuild, projection]
version: "1.0.0"
description: Rebuild service reference.
---

# Service: rebuild

Invariant: rebuild reconstructs daemon projection state from CAS and signed registrations, and is an offline maintenance operation.

Use it after state corruption or migration when the append-only sources remain authoritative.
