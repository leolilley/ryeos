//! Source guard: the key-file module and the loader read no environment. The
//! unlock is an explicit value handed to them, and so is the platform unlock
//! reader: a caller may let the environment name a source, but these files
//! never read it.

use std::path::Path;

#[test]
fn the_key_file_module_and_the_loader_read_no_environment() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let needles = [["std::", "env"].concat(), ["env", "::var"].concat()];
    for relative in [
        "crypto/key_file.rs",
        "crypto.rs",
        "crypto/platform_unlock.rs",
    ] {
        let text = std::fs::read_to_string(src.join(relative)).unwrap();
        for (index, line) in text.lines().enumerate() {
            for needle in &needles {
                assert!(
                    !line.contains(needle.as_str()),
                    "{relative}:{} reads the environment",
                    index + 1
                );
            }
        }
    }
}
