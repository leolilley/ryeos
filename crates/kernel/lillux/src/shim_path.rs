//! The PATH a host service is given, with version-manager shims replaced by
//! the real tools behind them.
//!
//! A shell's PATH often names a shim directory (mise, asdf or proto) whose
//! files only forward to the manager. A service has no project directory, so
//! the version a shim stands for is the manager's global default, read from
//! its global file and data directory. Nothing here runs a manager or a shim:
//! it reads small text files and looks for the installed binary. A shim that
//! cannot be resolved to an exact installed version is left out and named,
//! never guessed.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The most shim files read from one shim directory.
pub const MAX_SHIMS_PER_DIRECTORY: usize = 4096;
/// The largest manager file (shim script or global version file) read.
pub const MAX_MANAGER_FILE_BYTES: u64 = 64 * 1024;

/// The installing shell's variables the capture needs. A test names its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShimEnvironment {
    pub home: PathBuf,
    pub asdf_data_dir: Option<PathBuf>,
    pub asdf_default_tool_versions_filename: Option<String>,
    pub mise_data_dir: Option<PathBuf>,
    pub mise_config_dir: Option<PathBuf>,
    pub proto_home: Option<PathBuf>,
}

impl ShimEnvironment {
    fn asdf_data(&self) -> PathBuf {
        self.asdf_data_dir
            .clone()
            .unwrap_or_else(|| self.home.join(".asdf"))
    }

    fn mise_data(&self) -> PathBuf {
        self.mise_data_dir
            .clone()
            .unwrap_or_else(|| self.home.join(".local/share/mise"))
    }

    fn mise_config(&self) -> PathBuf {
        self.mise_config_dir
            .clone()
            .unwrap_or_else(|| self.home.join(".config/mise"))
            .join("config.toml")
    }

    fn proto(&self) -> PathBuf {
        self.proto_home
            .clone()
            .unwrap_or_else(|| self.home.join(".proto"))
    }
}

/// What the capture did to the PATH, for a doctor to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathNote {
    /// An empty, relative or repeated entry that was dropped.
    Dropped { entry: String, reason: &'static str },
    /// A kept directory that does not exist now.
    MissingDirectory(PathBuf),
    /// A shim left out because no exact installed binary stands behind it.
    UnresolvedShim {
        manager: &'static str,
        shim: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedPath {
    /// The PATH to give the service: absolute directories joined by `:`.
    pub path: String,
    pub notes: Vec<PathNote>,
}

#[derive(Clone, Copy)]
enum Manager {
    Asdf,
    Mise,
    Proto,
}

impl Manager {
    fn name(self) -> &'static str {
        match self {
            Manager::Asdf => "asdf",
            Manager::Mise => "mise",
            Manager::Proto => "proto",
        }
    }
}

/// Capture `path` (a PATH value) for a service: clean its entries, replace
/// each shim directory with the real directories its shims resolve to, and
/// say what was dropped, missing or unresolved.
pub fn capture_path(path: &str, environment: &ShimEnvironment) -> CapturedPath {
    let shim_directories = [
        (Manager::Asdf, environment.asdf_data().join("shims")),
        (Manager::Mise, environment.mise_data().join("shims")),
        (Manager::Proto, environment.proto().join("shims")),
    ];
    let mut kept: Vec<PathBuf> = Vec::new();
    let mut notes = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in path.split(':') {
        if entry.is_empty() {
            notes.push(PathNote::Dropped {
                entry: entry.to_owned(),
                reason: "empty entry names the current directory",
            });
            continue;
        }
        let directory = PathBuf::from(entry);
        if !directory.is_absolute() {
            notes.push(PathNote::Dropped {
                entry: entry.to_owned(),
                reason: "relative entry",
            });
            continue;
        }
        let replacements = match shim_directories
            .iter()
            .find(|(_, shims)| *shims == directory)
        {
            Some((manager, shims)) => {
                resolve_shim_directory(*manager, shims, environment, &mut notes)
            }
            None => vec![directory],
        };
        for directory in replacements {
            if !seen.insert(directory.clone()) {
                notes.push(PathNote::Dropped {
                    entry: directory.to_string_lossy().into_owned(),
                    reason: "repeated entry",
                });
                continue;
            }
            if !directory.is_dir() {
                notes.push(PathNote::MissingDirectory(directory.clone()));
            }
            kept.push(directory);
        }
    }
    let path = kept
        .iter()
        .map(|directory| directory.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":");
    CapturedPath { path, notes }
}

fn resolve_shim_directory(
    manager: Manager,
    shims: &Path,
    environment: &ShimEnvironment,
    notes: &mut Vec<PathNote>,
) -> Vec<PathBuf> {
    let mut names: Vec<String> = match std::fs::read_dir(shims) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect(),
        // The directory is left out of the PATH either way; say why, so the
        // person setting the service up can act on it.
        Err(error) => {
            notes.push(PathNote::UnresolvedShim {
                manager: manager.name(),
                shim: shims.to_string_lossy().into_owned(),
                reason: format!("the shim directory cannot be read: {error}"),
            });
            return Vec::new();
        }
    };
    names.sort();
    let global = global_versions(manager, environment);
    let mut directories = BTreeSet::new();
    for (index, name) in names.iter().enumerate() {
        if index >= MAX_SHIMS_PER_DIRECTORY {
            notes.push(PathNote::UnresolvedShim {
                manager: manager.name(),
                shim: name.clone(),
                reason: format!("more than {MAX_SHIMS_PER_DIRECTORY} shims; the rest are not read"),
            });
            break;
        }
        match resolve_shim(manager, shims, name, &global, environment) {
            Ok(binary) => {
                if let Some(parent) = binary.parent() {
                    directories.insert(parent.to_path_buf());
                }
            }
            Err(reason) => notes.push(PathNote::UnresolvedShim {
                manager: manager.name(),
                shim: name.clone(),
                reason,
            }),
        }
    }
    directories.into_iter().collect()
}

/// The manager's global default as (tool, version) pairs, or the reason it
/// could not be read.
type Global = Result<Vec<(String, String)>, String>;

fn global_versions(manager: Manager, environment: &ShimEnvironment) -> Global {
    match manager {
        Manager::Asdf => {
            let file = environment.home.join(
                environment
                    .asdf_default_tool_versions_filename
                    .as_deref()
                    .unwrap_or(".tool-versions"),
            );
            let text = read_small(&file)?;
            Ok(text
                .lines()
                .filter_map(|line| {
                    let line = line.split('#').next().unwrap_or("");
                    let mut words = line.split_whitespace();
                    Some((words.next()?.to_owned(), words.next()?.to_owned()))
                })
                .collect())
        }
        Manager::Mise => {
            let text = read_small(&environment.mise_config())?;
            Ok(parse_tools_table(&text))
        }
        Manager::Proto => {
            let text = read_small(&environment.proto().join(".prototools"))?;
            Ok(parse_tools_table(&text))
        }
    }
}

fn read_small(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|error| {
        format!(
            "global version file {} cannot be read: {error}",
            path.display()
        )
    })?;
    let mut text = String::new();
    file.take(MAX_MANAGER_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| {
            format!(
                "global version file {} cannot be read: {error}",
                path.display()
            )
        })?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_MANAGER_FILE_BYTES {
        return Err(format!(
            "global version file {} is larger than {MAX_MANAGER_FILE_BYTES} bytes",
            path.display()
        ));
    }
    Ok(text)
}

/// The `[tools]` table of a TOML file, only in the forms `name = "1.2.3"`,
/// `name = ["1.2.3", ...]` and `name = { version = "1.2.3", ... }`; the first
/// version of a list is the default. Other forms are skipped.
fn parse_tools_table(text: &str) -> Vec<(String, String)> {
    let mut in_tools = false;
    let mut tools = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_tools = line == "[tools]";
            continue;
        }
        if !in_tools {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches(|c| c == '"' || c == '\'');
        let value = value.trim();
        let version = if let Some(rest) = value.strip_prefix('[') {
            first_quoted(rest)
        } else if let Some(rest) = value.strip_prefix('{') {
            rest.split_once("version")
                .and_then(|(_, after)| after.split_once('='))
                .and_then(|(_, after)| first_quoted(after))
        } else {
            first_quoted(value)
        };
        if let Some(version) = version {
            tools.push((key.to_owned(), version));
        }
    }
    tools
}

fn first_quoted(text: &str) -> Option<String> {
    let text = text.trim_start();
    let quote = text.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let rest = &text[1..];
    Some(rest[..rest.find(quote)?].to_owned())
}

/// A version that names one release: no alias, range, reference or path.
fn exact_version(version: &str) -> bool {
    !version.is_empty()
        && !matches!(version, "latest" | "lts" | "system" | "stable" | "nightly")
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// A tool or shim name that cannot leave its directory.
fn plain_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', ':', '\\', '\0'])
}

fn resolve_shim(
    manager: Manager,
    shims: &Path,
    shim: &str,
    global: &Global,
    environment: &ShimEnvironment,
) -> Result<PathBuf, String> {
    if !plain_name(shim) {
        return Err("the shim name is not a plain file name".to_owned());
    }
    let global = global.as_ref().map_err(Clone::clone)?;
    let (data, tools_directory) = match manager {
        Manager::Asdf => (environment.asdf_data(), "installs"),
        Manager::Mise => (environment.mise_data(), "installs"),
        Manager::Proto => (environment.proto(), "tools"),
    };
    // asdf's shim script names the plugins that provide it; the other managers
    // forward every shim to themselves, so each global tool is tried.
    let providers: Option<Vec<String>> = match manager {
        Manager::Asdf => {
            let text = read_small(&shims.join(shim))?;
            let mut plugins: Vec<String> = text
                .lines()
                .filter_map(|line| line.trim().strip_prefix("# asdf-plugin:"))
                .filter_map(|rest| rest.split_whitespace().next().map(str::to_owned))
                .collect();
            plugins.sort();
            plugins.dedup();
            Some(plugins)
        }
        _ => None,
    };
    let mut refused = Vec::new();
    for (tool, version) in global {
        if let Some(providers) = &providers
            && !providers.contains(tool)
        {
            continue;
        }
        if !plain_name(tool) {
            continue;
        }
        if !exact_version(version) {
            refused.push(format!("{tool} {version} is not an exact version"));
            continue;
        }
        let root = data.join(tools_directory).join(tool).join(version);
        let candidates = [root.join("bin").join(shim), root.join(shim)];
        if let Some(binary) = candidates.into_iter().find(|binary| binary.is_file()) {
            return Ok(binary);
        }
    }
    Err(if refused.is_empty() {
        "no installed binary of the global default provides it".to_owned()
    } else {
        refused.join("; ")
    })
}

#[cfg(test)]
mod tests;
