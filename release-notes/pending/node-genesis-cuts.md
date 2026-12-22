## Cuts

### version crates/engine/ryeos-node-runtime/src/node_genesis.rs::NODE_GENESIS_SCHEMA

`ryeos init` writes the node's genesis record (`ryeos/node-genesis/v1`) and its first grants; a key given to `ryeos init --operator-key` states its custody, and daemon start writes no grant. See "First grants come from the node's genesis".

Detector: none: a new record written at init; a node made with an earlier release has no genesis record and a re-init over it does not write one; the upgrade command does not read it
Operator steps:
- A node made with an earlier release has no genesis record, and this release writes none over an existing node (a re-init writes no grant). On such a node `ryeos node reset authorization` refuses with `reset_genesis_missing`, so step 5 of "Upgrading an installed node from rc.1" does not complete there, and the node keeps grants this release refuses. Set such a node up again, as the start of "Upgrading an installed node from rc.1" describes, rather than upgrading it.

