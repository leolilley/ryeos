<!-- ryeos:signed:2026-12-18T16:24:59Z:ba3cfd79784fa503b6b4a7be49f31d0099c31975397f9ad30eb64efa1ef473df:ed25519.jWsTQ/ixEyJW6zLxExfT7G0Cupn3fHNcVuiUZj879HI5VaCQRTyF719tyqZ+Se5qsnIX+LuJmSrW33jBhWD4Bw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/parsers
tags: [parser, markdown, frontmatter, knowledge]
version: "1.0.0"
description: Markdown frontmatter parser reference.
---

# Parser: markdown/frontmatter

Invariant: `parser:ryeos/core/markdown/frontmatter` extracts YAML metadata and markdown body from knowledge files.

It uses `handler:ryeos/core/yaml-header-document`, accepts markdown frontmatter/fenced YAML forms, and preserves the body for runtime context composition.
