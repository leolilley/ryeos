//! The `PATH` a node's host service is given.
//!
//! Host setup records it in the host binding as a list of absolute
//! directories. The service's launch carries it as the one `PATH` variable,
//! the entries joined by `:`; an empty list means the launch has no `PATH`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Result, bail};

/// The most entries a service PATH may hold.
pub const MAX_SERVICE_PATH_ENTRIES: usize = 256;

/// Refuse a list that is not clean: an entry must be an absolute directory
/// name, not empty, free of `:` and NUL, and not repeated.
pub fn validate(entries: &[PathBuf]) -> Result<()> {
    if entries.len() > MAX_SERVICE_PATH_ENTRIES {
        bail!("service_path holds more than {MAX_SERVICE_PATH_ENTRIES} entries");
    }
    let mut seen = BTreeSet::new();
    for entry in entries {
        let Some(text) = entry.to_str() else {
            bail!("service_path entry {entry:?} is not UTF-8");
        };
        if text.is_empty() || !entry.is_absolute() {
            bail!("service_path entry {text:?} is not an absolute directory");
        }
        if text.contains([':', '\0']) {
            bail!("service_path entry {text:?} contains ':' or NUL");
        }
        if !seen.insert(entry) {
            bail!("service_path entry {text:?} is repeated");
        }
    }
    Ok(())
}

/// The launch environment for a service path: `PATH` alone, or nothing.
pub fn launch_environment(entries: &[PathBuf]) -> BTreeMap<String, String> {
    let mut environment = BTreeMap::new();
    if !entries.is_empty() {
        let joined = entries
            .iter()
            .map(|entry| entry.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":");
        environment.insert("PATH".to_owned(), joined);
    }
    environment
}

/// Decode the list handed to `host-provision`: the exact compact canonical
/// JSON array of strings, so the administrator boundary sees one spelling.
pub fn parse_json(json: &str) -> Result<Vec<PathBuf>> {
    let entries: Vec<String> = serde_json::from_str(json)
        .map_err(|error| anyhow::anyhow!("parse explicit host service path: {error}"))?;
    let entries: Vec<PathBuf> = entries.into_iter().map(PathBuf::from).collect();
    validate(&entries)?;
    if render_json(&entries)? != json {
        bail!("host service path must be compact canonical JSON");
    }
    Ok(entries)
}

/// The compact canonical JSON array `parse_json` accepts.
pub fn render_json(entries: &[PathBuf]) -> Result<String> {
    let strings: Vec<&str> = entries
        .iter()
        .map(|entry| {
            entry
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("service_path entry is not UTF-8"))
        })
        .collect::<Result<_>>()?;
    Ok(serde_json::to_string(&strings)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(entries: &[&str]) -> Vec<PathBuf> {
        entries.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn an_empty_list_gives_a_launch_with_no_path_and_entries_give_one_joined_variable() {
        assert!(launch_environment(&[]).is_empty());
        let environment = launch_environment(&paths(&["/opt/node/bin", "/usr/bin"]));
        assert_eq!(environment.len(), 1);
        assert_eq!(environment["PATH"], "/opt/node/bin:/usr/bin");
    }

    #[test]
    fn unclean_entries_are_refused() {
        for entries in [
            vec![""],
            vec!["relative/bin"],
            vec!["/a:/b"],
            vec!["/usr/bin", "/usr/bin"],
        ] {
            assert!(validate(&paths(&entries)).is_err(), "{entries:?}");
        }
        validate(&paths(&["/usr/bin", "/opt/bin"])).unwrap();
    }

    #[test]
    fn the_argument_is_one_canonical_spelling() {
        let entries = paths(&["/opt/a", "/usr/bin"]);
        let json = render_json(&entries).unwrap();
        assert_eq!(parse_json(&json).unwrap(), entries);
        assert!(parse_json("[ \"/opt/a\" ]").is_err());
        assert!(parse_json("[\"x\"]").is_err());
        assert_eq!(parse_json("[]").unwrap(), Vec::<PathBuf>::new());
    }
}
