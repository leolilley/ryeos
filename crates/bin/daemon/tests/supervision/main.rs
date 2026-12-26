//! End-to-end: an embedding application supervises the node with the documented
//! steps (`ryeos start`, `ryeos node status`, `ryeos stop`, `ryeos start`).
//! The node's first start is the fixture's.

#![cfg(unix)]
#![recursion_limit = "256"]

mod repeat;
mod supervision_cli;
mod supervision_cut_turn_e2e;
mod supervision_waiting_run_e2e;
