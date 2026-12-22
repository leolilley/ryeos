## Cuts

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/external_content.rs::EXTERNAL_CONTENT_POLICY_SCHEMA

The `external_content` node policy section reads schema 4: it adds the required `content_tier` table; see "External content entry limit" and the content_tier note for the four bounds, which the 16 shipped profiles carry.

Detector: D4
Operator steps:
- Re-run `ryeos init` for the profile, or edit the installed `external_content` section to schema 4 with a `content_tier` table (`max_entries`, `max_file_bytes`, `max_total_bytes`, `max_manifest_bytes`) and re-sign it; a section at schema 3 is refused.

