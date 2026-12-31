//! The authority tables: the answer table (what every shipped service answers
//! per planted grant shape) and the gate table (every call of the one check and
//! its answer per shape), with the planted-node fixtures they share. The
//! tables themselves stay at `tests/authority_answer_table.yaml` and
//! `tests/authority_gate_table.yaml`.

mod answer_table;
mod gate_table;
mod more_probes;
mod route;
mod shapes;
mod walker;
