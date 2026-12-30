//! ryeos-ui integration tests: the product witness and qualification
//! testimony families of the authority tables.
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

mod authority_family_product_witnesses;
mod authority_family_qualification_testimony;
mod authority_family_real_product_witness;
mod authority_family_testimony_signature;
