//! ryeosd integration tests: directive compaction, context rendering, reads and tool output spill, on the stub model rig.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

#[path = "../common/stub_rig.rs"]
mod stub_rig;

mod directive_compaction_e2e;
mod directive_context_rendering_e2e;
mod directive_reads_e2e;
mod loop_guards_e2e;
mod tool_spill_e2e;
