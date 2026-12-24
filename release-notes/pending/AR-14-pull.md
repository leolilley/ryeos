## Any holder of the pull capability may pull a bundle, and fetching from an internal address is its own capability

`bundle/pull` no longer asks whether the caller is the node's operator. Any caller holding `ryeos.execute.service.bundle/pull` at scope any may pull: the publisher must already be trusted on this node, and a pull adds no trust and installs nothing, so the stage takes effect only through a signed operation at the next start. A request that sets `allow_internal: true`, which lets the node fetch from a loopback, private or metadata address, also needs `ryeos.execute.service.bundle/pull.internal`. The gate refuses a request that lacks it with `service_cap_denied`, naming that capability, before anything is fetched. A forwarded or delegated pull is refused with `pull_forwarded_refused`, before anything is fetched. A stage belongs to the identity whose key requested it, and only that identity's holders, or a scope-any holder, can clear it.

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None for the operator: the full role holds every capability at scope any, `pull.internal` included. Check that no grant you issued holds `bundle/pull` at scope any for a key you did not mean to let fetch a publication URL, and grant `pull.internal` only to keys that may fetch from this node's own network.

## Bundle staging is bounded per owning identity

The `bundle_staging` node policy section is now schema 2. Its per-key bounds, `max_key_bytes` and `max_key_stages`, are now `max_owner_bytes` and `max_owner_stages`. They bound all the stages sealed to one identity, whichever of its keys made them, so one identity with many keys can no longer fill staging past one share. The shipped values are unchanged. A stage held from before an identity was sealed into stage records counts against the node's bounds only. The refusals are `bundle_stage_owner_bytes_cap` and `bundle_stage_owner_count_cap`, which replace `bundle_stage_key_bytes_cap` and `bundle_stage_key_count_cap`. This change narrows what one identity may stage.

Detector: a node whose installed policy generation holds `bundle_staging` at schema 1 refuses to start, naming the section, the stored and required schemas and the cure command
Operator steps:
- Only a stage made by a build from before stage records sealed their owning identity (before commit fce71bc55e) can be unowned, and it counts only against the node's bounds. To remove one, run `ryeos bundle stage-clear` with a key holding `ryeos.execute.service.bundle/stage-clear` at scope any.
- With the daemon stopped, run the command the refusal prints: `ryeos node reset policy-generation --node-profile <profile> --host-class <host-class> --confirm`, adding `--reset-section bundle_staging` if you applied your own `bundle_staging` values, and then re-apply them with `ryeos node policy-apply` under the new field names.
