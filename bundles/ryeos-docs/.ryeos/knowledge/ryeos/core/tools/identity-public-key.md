<!-- ryeos:signed:2026-12-18T16:25:01Z:ea1e07ced4ba96bdd3ecf72c00975df608ed631da3bad2ffd5d180383b9768f9:ed25519.qVrQcbiAu1anTuXDrCpBygAiyjNJ0TacWaJq9wqylXCm+zmkeseNMD5hGEgFN3hrEZwTXBrtMCnlk9EmLGd7AA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/tools
tags: [tool, identity, public-key]
version: "1.0.0"
description: Identity public key tool reference.
---

# Tool: ryeos/core/identity/public_key

Invariant: this tool returns the node public identity document without exposing private key material.

It is safe for bootstrap and trust-establishment flows that need to discover the daemon's public identity.
