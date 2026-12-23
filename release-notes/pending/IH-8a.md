## A bundle's event chains belong to the identity that runs it

A bundle-event chain and its idempotency records are now keyed by the identity the run belongs to as well as the bundle id, event kind and chain id, so two identities running items of one bundle never share a chain, an idempotency key, a scan or a cursor. A request that names a chain which exists only under another identity answers as an absent chain. A run whose thread carries no owner stamp is refused: that is a run the node starts for itself with no requesting identity, or one started by a key the node has no owner for. A detached child is its own chain root and is stamped with the owner of the key that started it, the same owner as its parent's; a spawned child and a continuation in a chain take the owner of the chain's root.

After the upgrade the chains written before it are no longer visible to any caller, so a bundle's history starts again at sequence 1, and an append retried across the upgrade with an idempotency key from before it is applied a second time. The old data stays on disk, and keeps what it holds alive, until `ryeos node reset bundle-events` retires it with the node stopped; its `--dry-run` gives the count, and the next garbage collection then frees what only those chains reached. The daemon's own admission history is kept under its own owner and is unaffected.

Detector: none: a chain that was written before reads as an empty chain
Operator steps:
- With the node stopped, after the upgrade, run `ryeos node reset bundle-events --dry-run` for the count and `ryeos node reset bundle-events --confirm` to retire the older chains; heads of any other shape are left in place and counted as unrecognised. Until then they only occupy space.
