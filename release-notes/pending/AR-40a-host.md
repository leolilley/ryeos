## Host setup records its numbers as the node's host_resources policy

Host setup now records the four numbers, each with where it came from, as the node's `host_resources` policy before it provisions anything: a `node.policy-apply` request signed by the operator key (or the new `--key <FILE>`) that the node judges when it is queued and applies at its next start. A key the node does not let apply policy is refused there, and nothing is provisioned. If provisioning then fails, host setup is refused `host_resources_provision_failed`, naming the recorded request, which the node still takes at its next start; fix the cause and run host setup again. Every shipped profile carries the section with nothing recorded. A node initialized by an earlier release has no `host_resources` member, so its host setup is refused `host_resources_member_missing` until it is initialized again.

Detector: D4
Operator steps:
- Initialize the node again with `ryeos init`, then run `ryeos node host setup`. A node initialized by an earlier release has no `host_resources` member, so its host setup is refused `host_resources_member_missing` until then.
