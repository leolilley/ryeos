//! End-to-end: an embedding application supervises the node with the documented
//! steps (`ryeos start`, `ryeos node status`, `ryeos stop`, `ryeos start`).
//! The node's first start is the fixture's.

#![cfg(unix)]
#![recursion_limit = "256"]

mod cli;
mod cut_turn;
mod repeat;
mod waiting_run;
