//! The admission token files a node retains: their format version and where
//! they live.

use std::path::{Path, PathBuf};

/// Format version of an admission token record. A record of any other
/// version is refused, never read.
pub const ADMISSION_TOKEN_FORMAT_VERSION: u32 = 5;

/// Directory of the node's admission token records under `app_root`.
pub fn admission_tokens_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens")
}
