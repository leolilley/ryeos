//! ryeos-ui integration tests: the bundle, product, publication and worker
//! workflow families of the authority tables.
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

mod authority_family_bundle_pull;
mod authority_family_bundle_registry_index;
mod authority_family_bundles;
mod authority_family_own_bundles;
mod authority_family_products;
mod authority_family_publication;
mod authority_family_worker_workflows;
