<!-- ryeos:signed:2026-12-18T16:24:14Z:313ce94444d43ff7e79e2817f2e7bd2486cff032538666d05565d8fa23390929:ed25519.yId+WhdmNOibtW29ytzlyAetV87kO3lNlQflJQzUjkZM/pbHMHVhmwyGXUe6RN0h+LCG0Oh8jnieqFzCElshAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: ryeos/future
name: project-ai-surface-registry
title: Project `.ryeos` Deployable Surface Registry
description: Deferred signed registry for project-authored deployable AI surfaces
entry_type: design
version: "1.1.0"
```

# Project `.ryeos` Deployable Surface Registry

## Status

Deferred refinement. The June 2026 implementation landed the concrete sync and
schedule reconciliation path; this note captures the remaining architecture
cleanup.

Already landed:

- typed project sync surfaces in `ryeos-state`;
- explicit `file` and `directory` surface shapes, including the exact root
  `.ryeos/manifest.source.yaml` and `.ryeos/manifest.yaml` files;
- `.ryeos/config/schedules`, `.ryeos/graphs`, `.ryeos/config/execution`, and
  `.ryeos/config/ryeos-runtime` as deployable project `.ryeos` surfaces;
- the generic `.ryeos/config/development` namespace for source-local project
  development intent, with project identity expressed below that surface;
- `remote sync-project-ai` copying managed project `.ryeos` content;
- project schedule declarations reconciled into node-owned schedule specs under
  `<system_space>/.ryeos/node/schedules`;
- ownership/conflict checks for manual schedules and schedules managed by other
  projects.

## Deferred work

The deployable surface list and each surface's shape are still encoded as Rust
data. That is acceptable for the current implementation, but RyeOS should
eventually expose a signed, discoverable registry for deployable `.ryeos`
surfaces.

Goals:

1. Keep broad `.ryeos/node` sync forbidden by default.
2. Let bundles/platform config declare new deployable surface roots with
   ownership and reconciliation metadata.
3. Preserve fail-closed behavior when a surface is unknown.
4. Keep project-authored intent separate from node-owned runtime projections.
5. Surface better diagnostics when project `.ryeos` content is ignored because no
   deployable surface is registered.

Do not implement this until at least one more deployable surface needs a custom
reconciler; the current static registry is sufficient for schedules and current
project config surfaces.
