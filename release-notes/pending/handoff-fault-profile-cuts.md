## Cuts

### version crates/daemon/ryeos-app/src/worker_handoff/test_support/fault_profile.rs::SCHEMA

The worker-handoff fault profile (a test-support file) carries its schema `ryeos.handoff_fault_profile.v1`. It moved to a test-support module in ryeos-app; shipped builds do not read it. Check: the handoff row's owner may prefer to drop this cut.

Detector: none: test support only, not read by a shipped build
Operator steps:
- None.

