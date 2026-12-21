//! The runtime operator schema epoch, derived from change fragments.
//!
//! Standard library only: `build.rs` includes this file by path and calls
//! [`derive`] on `runtime-epoch/`, and the crate's tests call the same function
//! on planted trees. Nothing here reads the clock, the environment or git.
//!
//! Layout under the root:
//!
//! - `fragments/<slug>.md`: one file per change that needs an epoch. It opens
//!   with a `---` block holding `row:` and `summary:` lines; the text after the
//!   block is free.
//! - `frozen/<N>.txt`: a freeze marker. `N` is the epoch the marker releases;
//!   the file lists the slugs of the fragments that epoch contains, one per
//!   line. Marker numbers run without a gap.
//!
//! The epoch is the highest marker number, plus one while any fragment is in
//! no marker. Two fragments added since the last freeze therefore give the one
//! next epoch, and a new marker listing them advances nothing further.

use std::collections::BTreeSet;
use std::path::Path;

/// The stored stamp is the low 8 bits of the runtime store's SQLite application
/// id, so an epoch above this cannot be written.
pub const MAX_EPOCH: u32 = 255;

#[derive(Debug, PartialEq, Eq)]
pub struct Derived {
    pub epoch: u32,
    /// The highest freeze marker.
    pub frozen: u32,
    /// Slugs in no marker, sorted.
    pub unfrozen: Vec<String>,
    /// Every fragment slug, sorted.
    pub fragments: Vec<String>,
}

fn sorted_names(dir: &Path) -> Result<Vec<String>, String> {
    let entries =
        std::fs::read_dir(dir).map_err(|error| format!("read {}: {error}", dir.display()))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("read {}: {error}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|name| format!("{}: non-UTF-8 name {name:?}", dir.display()))?;
        if !entry.path().is_file() {
            return Err(format!("{}: `{name}` is not a file", dir.display()));
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

fn slug_fits(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
}

fn check_fragment(slug: &str, text: &str) -> Result<(), String> {
    let mut lines = text.lines();
    if lines.next() != Some("---") {
        return Err(format!("fragment `{slug}` does not open with a `---` line"));
    }
    let mut row = false;
    let mut summary = false;
    let mut closed = false;
    for line in lines.by_ref() {
        if line == "---" {
            closed = true;
            break;
        }
        match line.split_once(':') {
            Some(("row", value)) if !value.trim().is_empty() => {
                if std::mem::replace(&mut row, true) {
                    return Err(format!("fragment `{slug}` has two `row:` lines"));
                }
            }
            Some(("summary", value)) if !value.trim().is_empty() => {
                if std::mem::replace(&mut summary, true) {
                    return Err(format!("fragment `{slug}` has two `summary:` lines"));
                }
            }
            _ => {
                return Err(format!(
                    "fragment `{slug}`: `{line}` is not a non-empty `row:` or `summary:` line"
                ));
            }
        }
    }
    if !closed {
        return Err(format!("fragment `{slug}` has no closing `---` line"));
    }
    if !row || !summary {
        return Err(format!(
            "fragment `{slug}` needs both `row:` and `summary:`"
        ));
    }
    Ok(())
}

/// Derive the epoch from the tree under `root`, or say why it cannot.
pub fn derive(root: &Path) -> Result<Derived, String> {
    let mut fragments = Vec::new();
    for name in sorted_names(&root.join("fragments"))? {
        let Some(slug) = name.strip_suffix(".md") else {
            return Err(format!("fragments/{name} is not a `<slug>.md` file"));
        };
        if !slug_fits(slug) {
            return Err(format!(
                "fragments/{name}: the slug must be 1..=64 lowercase letters, digits and `-`, not starting or ending with `-`"
            ));
        }
        let path = root.join("fragments").join(&name);
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        check_fragment(slug, &text)?;
        fragments.push(slug.to_string());
    }

    let mut markers: Vec<(u32, String)> = Vec::new();
    for name in sorted_names(&root.join("frozen"))? {
        let number = name
            .strip_suffix(".txt")
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
            .filter(|digits| *digits == "0" || !digits.starts_with('0'))
            .and_then(|digits| digits.parse::<u32>().ok())
            .ok_or_else(|| format!("frozen/{name} is not a `<epoch>.txt` marker"))?;
        markers.push((number, name));
    }
    markers.sort();
    let Some(&(frozen, _)) = markers.last() else {
        return Err("no freeze marker under frozen/".to_string());
    };
    for pair in markers.windows(2) {
        if pair[1].0 != pair[0].0 + 1 {
            return Err(format!(
                "freeze markers {} and {} leave a gap",
                pair[0].0, pair[1].0
            ));
        }
    }

    let known: BTreeSet<&str> = fragments.iter().map(String::as_str).collect();
    let mut listed = BTreeSet::new();
    for (number, name) in &markers {
        let path = root.join("frozen").join(name);
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        for slug in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if !known.contains(slug) {
                return Err(format!(
                    "freeze marker {number} names `{slug}`, which is not a fragment"
                ));
            }
            if !listed.insert(slug.to_string()) {
                return Err(format!(
                    "fragment `{slug}` is in more than one freeze marker, or twice in marker {number}"
                ));
            }
        }
    }

    let unfrozen: Vec<String> = fragments
        .iter()
        .filter(|slug| !listed.contains(slug.as_str()))
        .cloned()
        .collect();
    let epoch = frozen + u32::from(!unfrozen.is_empty());
    if epoch == 0 || epoch > MAX_EPOCH {
        return Err(format!(
            "the derived epoch {epoch} is outside 1..={MAX_EPOCH}, the range the store's application id holds"
        ));
    }
    Ok(Derived {
        epoch,
        frozen,
        unfrozen,
        fragments,
    })
}

#[cfg(test)]
#[path = "runtime_epoch/tests.rs"]
mod tests;
