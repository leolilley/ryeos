## Cuts

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/ui_browser_sessions.rs::CURRENT_SCHEMA

The `ui_browser_sessions` node policy section reads schema 7: it adds `frame_ancestors`, the origins that may frame the UI's pages; see "The UI's pages refuse to be framed".

Detector: D4
Operator steps:
- Re-run `ryeos init` for the profile, or edit the installed `ui_browser_sessions` section to schema 7 with `frame_ancestors: []` (or the origins that may frame the UI) and re-sign it.

