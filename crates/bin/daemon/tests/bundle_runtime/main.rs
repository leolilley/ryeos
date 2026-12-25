//! ryeosd integration tests: bundles, installation and the runtime contracts.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

mod bundle_directive_canonical_refs;
mod bundle_parity;
mod bundle_registration_validator_e2e;
mod bundle_staging_apply_e2e;
mod bundle_staging_lane_e2e;
mod bundle_state_home_e2e;
mod completion_chain_e2e;
mod hello_world_python;
mod python_runtime_contract;
mod runtime_e2e;
mod second_holder_update_e2e;
mod stopped_update_judge_e2e;
mod update_chain_e2e;
mod update_completion_e2e;
