//! What this machine can give one node: the memory and tasks left after every
//! limit above the calling process.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// The memory and task maxima available to the calling process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachineCapacity {
    /// The lowest of physical memory and every `memory.max` on the caller's
    /// cgroup path.
    pub memory_bytes: u64,
    /// The lowest of the kernel's thread and pid maxima and every `pids.max`
    /// on the caller's cgroup path.
    pub tasks: u64,
}

/// A host fact the capacity depends on could not be read. Nothing is guessed.
#[derive(Debug)]
pub struct MachineCapacityUnreadable {
    pub path: PathBuf,
    pub reason: String,
}

impl MachineCapacityUnreadable {
    /// The stable refusal code.
    pub const fn code(&self) -> &'static str {
        "machine_capacity_unreadable"
    }

    fn new(path: &Path, reason: impl Into<String>) -> Self {
        Self {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for MachineCapacityUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {}: {}",
            self.code(),
            self.path.display(),
            self.reason
        )
    }
}

impl std::error::Error for MachineCapacityUnreadable {}

/// Read this machine's capacity.
pub fn machine_capacity() -> Result<MachineCapacity, MachineCapacityUnreadable> {
    read_capacity(Path::new("/"))
}

fn read(path: &Path) -> Result<String, MachineCapacityUnreadable> {
    std::fs::read_to_string(path)
        .map_err(|error| MachineCapacityUnreadable::new(path, error.to_string()))
}

fn number(path: &Path, text: &str) -> Result<u64, MachineCapacityUnreadable> {
    text.trim()
        .parse()
        .map_err(|_| MachineCapacityUnreadable::new(path, "not a number"))
}

/// One cgroup limit file. `max` is unlimited, and so is an absent file: the
/// hierarchy's root has none, nor has a level whose controller is not enabled.
fn cgroup_limit(path: &Path) -> Result<Option<u64>, MachineCapacityUnreadable> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim() == "max" => Ok(None),
        Ok(text) => number(path, &text).map(Some),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(MachineCapacityUnreadable::new(path, error.to_string())),
    }
}

fn physical_memory(path: &Path) -> Result<u64, MachineCapacityUnreadable> {
    read(path)?
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .and_then(|kibibytes| kibibytes.checked_mul(1024))
        .ok_or_else(|| MachineCapacityUnreadable::new(path, "no MemTotal in kB"))
}

/// [`machine_capacity`] with the filesystem root as a parameter.
fn read_capacity(root: &Path) -> Result<MachineCapacity, MachineCapacityUnreadable> {
    let mut memory_bytes = physical_memory(&root.join("proc/meminfo"))?;
    let mut tasks = u64::MAX;
    for name in ["proc/sys/kernel/threads-max", "proc/sys/kernel/pid_max"] {
        let path = root.join(name);
        tasks = tasks.min(number(&path, &read(&path)?)?);
    }

    let membership_path = root.join("proc/self/cgroup");
    let membership = read(&membership_path)?;
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| {
            MachineCapacityUnreadable::new(&membership_path, "no unified cgroup membership")
        })?
        .trim_start_matches('/');
    if !Path::new(relative)
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(MachineCapacityUnreadable::new(
            &membership_path,
            "cgroup membership is outside the visible hierarchy",
        ));
    }
    let hierarchy = root.join("sys/fs/cgroup");
    let own = hierarchy.join(relative);
    if !own.is_dir() {
        return Err(MachineCapacityUnreadable::new(
            &own,
            "the caller's cgroup is not visible",
        ));
    }
    for level in own.ancestors() {
        if let Some(limit) = cgroup_limit(&level.join("memory.max"))? {
            memory_bytes = memory_bytes.min(limit);
        }
        if let Some(limit) = cgroup_limit(&level.join("pids.max"))? {
            tasks = tasks.min(limit);
        }
        if level == hierarchy {
            break;
        }
    }
    Ok(MachineCapacity {
        memory_bytes,
        tasks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn write(root: &Path, name: &str, text: &str) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// A host with 16 GiB, 1000 threads, and the caller two cgroups deep.
    fn host() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "proc/meminfo",
            "MemTotal:       16777216 kB\nMemFree: 1 kB\n",
        );
        write(dir.path(), "proc/sys/kernel/threads-max", "1000\n");
        write(dir.path(), "proc/sys/kernel/pid_max", "4194304\n");
        write(dir.path(), "proc/self/cgroup", "0::/outer/inner\n");
        std::fs::create_dir_all(dir.path().join("sys/fs/cgroup/outer/inner")).unwrap();
        dir
    }

    #[test]
    fn without_limits_the_machine_decides() {
        let host = host();
        assert_eq!(
            read_capacity(host.path()).unwrap(),
            MachineCapacity {
                memory_bytes: 16 * GIB,
                tasks: 1000,
            }
        );
    }

    #[test]
    fn the_lowest_limit_on_the_path_wins_and_max_is_unlimited() {
        let host = host();
        let outer = "sys/fs/cgroup/outer";
        write(
            host.path(),
            &format!("{outer}/memory.max"),
            &format!("{}\n", 4 * GIB),
        );
        write(host.path(), &format!("{outer}/pids.max"), "max\n");
        write(host.path(), &format!("{outer}/inner/memory.max"), "max\n");
        write(host.path(), &format!("{outer}/inner/pids.max"), "300\n");
        write(host.path(), "sys/fs/cgroup/pids.max", "200\n");
        assert_eq!(
            read_capacity(host.path()).unwrap(),
            MachineCapacity {
                memory_bytes: 4 * GIB,
                tasks: 200,
            }
        );
    }

    #[test]
    fn an_unreadable_limit_is_refused_by_path() {
        let host = host();
        let limit = host.path().join("sys/fs/cgroup/outer/memory.max");
        std::fs::create_dir(&limit).unwrap();
        let refused = read_capacity(host.path()).unwrap_err();
        assert_eq!(refused.path, limit);
        assert_eq!(refused.code(), "machine_capacity_unreadable");
    }

    #[test]
    fn a_missing_or_foreign_fact_is_refused() {
        for (name, text) in [
            ("proc/meminfo", "MemFree: 1 kB\n"),
            ("proc/sys/kernel/pid_max", "lots\n"),
            ("proc/self/cgroup", "4:memory:/outer\n"),
            ("proc/self/cgroup", "0::/../outside\n"),
            ("proc/self/cgroup", "0::/absent\n"),
        ] {
            let host = host();
            write(host.path(), name, text);
            assert!(read_capacity(host.path()).is_err(), "{name}: {text}");
        }
    }

    #[test]
    fn this_machine_reads() {
        let capacity = machine_capacity().unwrap();
        assert!(capacity.memory_bytes > 0);
        assert!(capacity.tasks > 0);
    }
}
