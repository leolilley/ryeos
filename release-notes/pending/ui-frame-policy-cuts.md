## Cuts

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/ui_browser_sessions.rs::CURRENT_SCHEMA

The `ui_browser_sessions` node policy section reads schema 7: it adds `frame_ancestors`, the origins that may frame the UI's pages; see "The UI's pages refuse to be framed".

Detector: D4
Operator steps:
- Follow "Upgrading an installed node from rc.1", step 4 (`ryeos init --non-interactive ... --replace-node-policy-generation`, which keeps identity, keys and state); it installs this release's profile. The profile's schema 7 section carries `frame_ancestors`.

