## Cuts

### version crates/engine/ryeos-node-runtime/src/node_genesis.rs::NODE_GENESIS_SCHEMA

`ryeos init` writes the node's genesis record (`ryeos/node-genesis/v1`) and its first grants; a supplied operator key states its custody, and daemon start writes no grant. See "First grants come from the node's genesis". Check: the genesis row's owner should confirm the detector.

Detector: none: a new record written at init; a node initialised before it keeps working until it is re-initialised, and the upgrade command does not read it
Operator steps:
- A node made with an earlier release has no genesis record: re-run `ryeos init` for the profile (see the genesis note) if you want the first-grant rule to apply.

