//! ryeos-tracing integration tests: the file sink.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. Each test installs its subscriber with
//! `set_default`, which is per thread, and the daemon-restart test runs child
//! processes in its own temporary directory, so they share a process; a test
//! that sets process-global state stays its own binary with its reason in
//! `Cargo.toml`.

mod file_sink_filters_trust_spans;
mod file_sink_survives_restart;
mod file_sink_writes_ndjson;
