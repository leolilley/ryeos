## Cuts

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/external_content.rs::EXTERNAL_CONTENT_POLICY_SCHEMA

The `external_content` node policy section reads schema 4: it adds the required `content_tier` table; see "External content entry limit" and the content_tier note for the four bounds, which the 16 shipped profiles carry.

Detector: D4
Operator steps:
- Follow "Upgrading an installed node from rc.1", step 4 (`ryeos init --non-interactive ... --replace-node-policy-generation`, which keeps identity, keys and state); it installs this release's profile. A section at schema 3 is refused; the profile's schema 4 carries the `content_tier` table (`max_entries`, `max_file_bytes`, `max_total_bytes`, `max_manifest_bytes`).

