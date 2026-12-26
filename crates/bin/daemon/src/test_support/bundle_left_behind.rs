//! What an installed bundle leaves on a node, read back for comparison.
//!
//! Two nodes that installed the same source by different routes should hold
//! the same registration and the same admission record. What differs
//! legitimately is replaced: the time on the registration's signature line,
//! each node's own root path, and the key that installed the bundle, which is
//! each node's own first holder.

use std::path::Path;

/// The registration without its signature line, and the admission record
/// without its signature line, as a node left them for `bundle`, with the
/// node's own root path and the installer replaced.
pub fn left_behind(app_root: &Path, bundle: &str) -> (String, serde_json::Value) {
    let ai = app_root.join(ryeos_engine::AI_DIR);
    let root = app_root.to_str().expect("UTF-8 path");
    let registration = std::fs::read_to_string(ai.join(format!("node/bundles/{bundle}.yaml")))
        .expect("the bundle's registration");
    let registration = registration
        .split_once('\n')
        .map_or("", |(_, rest)| rest)
        .replace(root, "<app-root>");
    let record = std::fs::read_to_string(ai.join(format!("node/bundle-admissions/{bundle}.json")))
        .expect("the bundle's admission record")
        .replace(root, "<app-root>");
    let mut record: serde_json::Value =
        serde_json::from_str(&lillux::signature::strip_signature_lines(&record))
            .expect("the admission record is JSON");
    record["installer"] = "<first holder>".into();
    (registration, record)
}
