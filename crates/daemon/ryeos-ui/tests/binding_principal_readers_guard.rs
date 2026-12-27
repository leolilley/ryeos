// A compiled binding's principal is read only through
// `CompiledUiBinding::named_principal`, which refuses a binding compiled for a
// caller with no key. A reader that touches the `principal` field itself could
// default an absent one, so no product file does. The control plants such a
// reader and the scan must find it.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// How many places in `text` read a binding's `principal` field directly.
fn direct_readers(text: &str) -> usize {
    let squeezed: String = {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c.is_whitespace() {
                // Whitespace around a dot never separates a path.
                while chars.peek().is_some_and(|n| n.is_whitespace()) {
                    chars.next();
                }
                if chars.peek() == Some(&'.') || out.ends_with('.') {
                    continue;
                }
                out.push(' ');
            } else {
                out.push(c);
            }
        }
        out
    };
    squeezed
        .match_indices("binding.principal")
        .filter(|(at, found)| {
            !squeezed[at + found.len()..]
                .chars()
                .next()
                .is_some_and(|next| next == '_' || next.is_alphanumeric())
        })
        .count()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_control_finds_a_reader_that_bypasses_named_principal() {
    assert_eq!(
        direct_readers("let p = ctx.compiled_binding.binding.principal.clone();"),
        1
    );
    assert_eq!(
        direct_readers(
            "let p = attachment\n    .compiled_binding\n    .binding\n    .principal\n    .clone();"
        ),
        1
    );
    assert_eq!(
        direct_readers("let p = ctx.compiled_binding.binding.named_principal()?;"),
        0
    );
}

#[test]
fn no_product_file_reads_a_bindings_principal_field_directly() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut found = Vec::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        let source = std::fs::read_to_string(&file).unwrap();
        let production = rust_source_text::production_text(&name, &source);
        if direct_readers(&production) > 0 {
            found.push(file.strip_prefix(&src).unwrap().display().to_string());
        }
    }
    assert!(
        found.is_empty(),
        "these files read a binding's principal without `named_principal`: {found:?}"
    );
}
