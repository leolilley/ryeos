<!-- ryeos:signed:2026-12-22T08:07:30Z:dbc1f7dc833a170f55c49b7da00c8c9345fe1f947b6d5212f035735d9c0be42b:ed25519.JjKpw7BHpHvijvrTlVlIPHy7V4m9gZ4Dh1VvB3T60as1Jc21AbHeuRUylBjOp29PpAQxBaaaaOyTQE/ySZWpBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: "ryeos/development"
name: "README"
title: "RyeOS Repository Development Knowledge"
description: "Scope and index for contributor-facing knowledge used to change, test, review, and release the RyeOS repository"
entry_type: reference
version: "1.0.4"
```

# RyeOS Repository Development Knowledge

This directory is for development work on the RyeOS project itself. Its audience
is repository contributors and coding agents modifying this source tree. It is
not the installed RyeOS knowledge base and must not become a holding area for
product architecture, operator activation, or user workflows.

## Placement rule

| Knowledge | Location |
|---|---|
| How to build, test, sign, review, migrate, debug, or release this repository | `.ryeos/knowledge/ryeos/development/` |
| Implemented RyeOS concepts, runtime contracts, user workflows, and cross-bundle operator runbooks | `bundles/ryeos-docs/.ryeos/knowledge/` |
| Knowledge inseparable from a self-contained optional bundle and intentionally available only with that bundle | That feature bundle's `.ryeos/knowledge/`, when the bundle provides knowledge |
| Explicitly deferred design work | `.ryeos/knowledge/ryeos/future/` |
| Research arguments and papers | `.ryeos/knowledge/ryeos/papers/` |

A development entry may state implementation invariants and name owning source
files when that information is needed to change the repository safely. It should
not be the only home of an implemented runtime or operator contract that RyeOS
users need after installation. If both audiences need the subject, keep the
installed contract in bundle knowledge and make the development entry a focused
contributor guide rather than duplicating the product documentation.

## Current contributor set

- `architecture` and `dependency-constitution`: repository layout, ownership,
  and dependency direction.
- `host-capability-boundary`: required ownership and review gates for complete
  host operations, interactive process migration, fixtures and diagnostics.
- `dev-workflow`, `build-and-test`, `remote-development-and-qualification`,
  `ui-development`, `mcp-setup`, and `source-local-bundle-development`:
  contributor workflows.
- `dev-host-tools`: externally invoked host tools for guarded cargo, daemon
  feature checks, init smokes and dev-node drift.
- `signing`, `release-process`, and `bundle-format-migrations`: publication and
  migration procedures for repository changes.
- `persistence-schema-evolution` and `filesystem-durability`: implementation
  constraints that new storage and recovery code must preserve.
- `chat-latency-investigation`: a development investigation runbook.
- `steering-graph-interrupt-and-cancel-path`: an implementation decision record.
- `admitted-execution-recovery`: a contributor-facing map of the recovery code
  and the invariants changes to that code must preserve.
- `signed-offline-operations` and `remote-qualification-testimony`: design
  rationale, threat model and invariants for stopped-node changes and for
  qualifications that cross between nodes.
- `ui-design-system`: the governing Gruvbox visual language, nested-view-set
  direction, component anatomy, contextual-input rules, renderer/content
  ownership and visual review criteria. Read it before implementing or restyling
  web or terminal UI. It preserves the launcher, optional slots and authored
  ambient character; the rejected neutral-palette/sidebar redesign is superseded.

The installed worker-hosted execution contract lives at
`knowledge:ryeos/core/execution/worker-hosted-execution` in the `ryeos-docs` bundle.
Provider-specific activation and operator knowledge belongs to the optional
feature bundle that implements that provider integration.
