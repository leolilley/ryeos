//! ryeos-api source guards and the service disclosure inventory: scans of the
//! workspace's source and shipped items. They set no process-global state, so
//! they share one binary; the merge-gate classifier and the pre-review checks
//! find a guard by this folder's name.

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;
mod secret_floor_sinks_guard;
mod service_disclosure_inventory;
mod service_path_fields_guard;
