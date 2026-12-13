//! One file per widget primitive. The widget vocabulary is closed
//! (rows, table, key_value, text, timeline, sections, field, document,
//! hero); a new file
//! appearing here means a new primitive — which should set off the same alarm
//! as a new widget in the engine. `sections` is the foldable
//! multi-section list; `table` is the typed column list for non-chat lenses;
//! key_value/text gain files when they get renderers of their own; today they
//! degrade through lines.

pub mod field;
pub mod hero;
pub mod indexed_grid;
pub mod rows;
pub mod sections;
pub mod table;
pub mod timeline;
