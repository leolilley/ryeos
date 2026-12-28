//! ryeos-ui integration tests: the thread, thread act, seat, project,
//! operation and sync job families of the authority tables.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. The shared probe modules of
//! `authority_tables` are declared once here. Each test plants its own node in
//! its own temporary directory and sets no process-global state, so they share
//! a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

#[path = "../authority_tables/route.rs"]
mod route;
#[path = "../authority_tables/shapes.rs"]
mod shapes;

mod authority_family_operations;
mod authority_family_projects;
mod authority_family_thread_acts;
mod authority_family_threads;
mod authority_family_ui_seat;
mod authority_sync_jobs_list_owner;
