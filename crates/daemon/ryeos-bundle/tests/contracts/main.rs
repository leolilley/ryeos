//! ryeos-bundle integration tests: the shipped worker items' route and thread
//! contracts, their declared workload profiles, and the exact YAML bytes the
//! node signs.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They read the shipped items and build
//! values in memory and set no process-global state, so they share a process;
//! a test that does stays its own binary with its reason in `Cargo.toml`.

mod worker_route_acts;
mod worker_thread_acts;
mod worker_workload_profile;
mod yaml_golden_bytes;
