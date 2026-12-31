//! ryeosd integration tests: public routes, publication and service data.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. A new test file here must be declared
//! below; `classify-merge-gate.py --check-e2e-coverage` refuses one that is not.

mod handler_directive_e2e;
mod handler_route_hmac_e2e;
mod handler_route_http_e2e;
mod keyless_static_routes_e2e;
mod node_descriptor_e2e;
mod public_page_e2e;
mod public_route_gating_e2e;
mod public_route_install_e2e;
mod publication_e2e;
mod publication_pull_cli_e2e;
mod publication_pull_e2e;
mod published_role_e2e;
mod registry_index_e2e;
mod service_data_e2e;
mod service_data_standalone_e2e;
mod service_dispatch_gates;
mod service_not_installed_e2e;
mod service_window_status_e2e;
mod source_contract_install_e2e;
