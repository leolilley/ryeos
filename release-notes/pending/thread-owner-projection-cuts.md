## Cuts

### version crates/state/ryeos-state/src/projection/schema.rs::PROJECTION_DERIVATION_VERSION

The thread projection gains an owner column, derived from the birth events (a thread's own birth stamp, else its chain root's, else none), and the thread list takes an exact owner filter served by an index. The derivation version moves 3 to 4, so every node rebuilds its thread projection once on the first start.

Detector: none: derived data; the rebuild is automatic
Operator steps:
- None: the first start after the upgrade rebuilds the thread projection from the stored events; expect that start to take longer on a node with many threads.

