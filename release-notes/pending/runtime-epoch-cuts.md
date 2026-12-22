## Cuts

### version crates/daemon/ryeos-app/src/runtime_epoch.rs::MAX_EPOCH

The runtime operator schema epoch is derived from the fragments and freeze markers under `crates/daemon/ryeos-app/runtime-epoch/`, and `MAX_EPOCH` (255) is the range the store's application id can hold; a derived epoch outside 1 to 255 is refused at build. The epoch's own cuts are the fragment and freeze entries above.

Detector: none: a bound on a build-time derivation; no stored record changes
Operator steps:
- None.

