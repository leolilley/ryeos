<!-- ryeos:signed:2026-12-18T16:25:00Z:96bd5abd8eba1795f243a664fb3d40042d29a7b9e395f78d46ceef591f3a5281:ed25519.t8BOny2L7ot6Ux94jDNtWcOvuV4lAmIKLt+D3NVXAoDaQb8z2MXZBljqpBbcnSv5TNeHJ7m6EYf6myoqTfpbCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/services
tags: [service, fetch, resolution, offline]
version: "1.2.0"
description: Fetch service reference.
---

# Service: fetch

Invariant: `service:fetch` resolves an item through the engine and returns metadata/content without executing it.

Availability: **offline**. The CLI runs `fetch` in-process using the engine's resolution chain. No daemon is required.

```bash
ryeos --project <dir> fetch --item-ref <canonical-ref>
ryeos --project <dir> fetch --item-ref <canonical-ref> --with-content
ryeos --project <dir> fetch --item-ref <canonical-ref> --verify
```

The `--with-content` flag includes the full file body in the response.
The `--verify` flag also checks trust status and returns it alongside metadata.
