## Host setup records its numbers as the node's host_resources policy

Host setup now records the four numbers, each with where it came from, as the node's `host_resources` policy before it provisions anything: a `node.policy-apply` request signed by the operator key (or the new `--key <FILE>`) that the node judges when it is queued and applies at its next start. A key the node does not let apply policy is refused there, and nothing is provisioned. If provisioning then fails, host setup is refused `host_resources_provision_failed`, naming the recorded request, which the node still takes at its next start; fix the cause and run host setup again. Every shipped profile carries the section with nothing recorded. A node initialized by an earlier release has no `host_resources` member, so its host setup is refused `host_resources_member_missing` until its policy generation is reset (see the operator steps).

Detector: none: an existing node's policy loads without the `host_resources` member; host setup refuses it with `host_resources_member_missing`
Operator steps:
- Stop the node and run `ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`, then run `ryeos node host setup`. Sections you applied with `ryeos node policy-apply` carry forward; on an older node the command names any section that differs from the profile and asks for `--keep-section` or `--reset-section` for each. The reset keeps the node's identity, vault credentials, projects and execution history. The reset also removes any bundle the profile does not name; install those again afterwards with `ryeos bundle install`. If a binding pins one, the reset refuses and names it; pass `--invalidate-binding <section>/<id>` to go ahead. A node initialized by an earlier release has no `host_resources` member, and a plain `ryeos init` over it is refused because the profile no longer matches its policy, so its host setup is refused `host_resources_member_missing` until the reset.

## Cuts

### node-policy section host_resources.rs

The node policy gains a `host_resources` section (schema 1) that holds the four host numbers `ryeos node host setup` recorded, each with where it came from; every shipped profile carries it with nothing recorded. A node whose policy generation has no such member still loads, so nothing refuses at start; only host setup refuses it, `host_resources_member_missing`.

Detector: none: an existing node's policy loads without the `host_resources` member; host setup refuses it with `host_resources_member_missing`
Operator steps:
- Stop the node and run `ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`, then run `ryeos node host setup`. Sections you applied with `ryeos node policy-apply` carry forward; on an older node the command names any section that differs from the profile and asks for `--keep-section` or `--reset-section` for each. The reset keeps the node's identity, vault credentials, projects and execution history. The reset also removes any bundle the profile does not name; install those again afterwards with `ryeos bundle install`. If a binding pins one, the reset refuses and names it; pass `--invalidate-binding <section>/<id>` to go ahead.

### node-policy section host_resources_tests.rs

The section's own tests; the same cut as `node-policy section host_resources.rs`.

Detector: none: an existing node's policy loads without the `host_resources` member; host setup refuses it with `host_resources_member_missing`
Operator steps:
- Stop the node and run `ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`, then run `ryeos node host setup`. Sections you applied with `ryeos node policy-apply` carry forward; on an older node the command names any section that differs from the profile and asks for `--keep-section` or `--reset-section` for each. The reset keeps the node's identity, vault credentials, projects and execution history. The reset also removes any bundle the profile does not name; install those again afterwards with `ryeos bundle install`. If a binding pins one, the reset refuses and names it; pass `--invalidate-binding <section>/<id>` to go ahead.
