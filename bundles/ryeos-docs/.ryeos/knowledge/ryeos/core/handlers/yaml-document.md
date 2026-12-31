<!-- ryeos:signed:2026-12-18T16:24:58Z:8845f92703be459e35933232ccc34a9ecb302388b162d0173eac6b87170e5899:ed25519.eBrO611UNSta5bNFs2YBP+DVm69nUGBIECGuin5sJsZqBjs6hM4/ZevR5+RlrMYoDi4XZdYgAWHnURyBB4qTAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/handlers
tags: [handler, parser, yaml]
version: "1.0.0"
description: YAML document parser handler reference.
---

# Handler: yaml-document

Invariant: `yaml-document` parses an entire file body as a YAML mapping.

It is the generic parser for YAML descriptor items: kind schemas, handlers, parsers, protocols, services, configs, node records, runtimes, and YAML tools. Consumer-specific validation happens after parsing.
