<!-- ryeos:signed:2026-12-18T17:25:04Z:667ae774b5eba31a6faec4f6ac46bf6224a881913fa78ea3c5a2f3e4ccb8b1e1:ed25519.Fv3NXF5zeL4aDkdnsCozL0uUu2d/isBewjZCzVh3f7kc4fYsIt8LR+omv/7OKGYN2oN6+lXNVNKG0eTBgq9lDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/handlers
tags: [handler, parser, regex]
version: "1.0.0"
description: Regex key-value parser handler reference.
---

# Handler: regex-kv

Invariant: `regex-kv` extracts named metadata fields from source text using configured regular expressions.

It backs lightweight source parsers such as JavaScript constants. Parser descriptors provide the patterns, key normalization, and output schema; the handler only performs extraction and returns a mapping.
