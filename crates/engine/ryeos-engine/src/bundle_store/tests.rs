use super::*;

fn tree<'a>(files: &'a [(&'a str, &'a str)]) -> impl FnOnce(&Path) -> anyhow::Result<()> + 'a {
    move |root: &Path| {
        for (path, body) in files {
            let target = root.join(path);
            std::fs::create_dir_all(target.parent().unwrap())?;
            std::fs::write(target, body)?;
        }
        Ok(())
    }
}

const FILES: &[(&str, &str)] = &[
    (".ryeos/manifest.yaml", "name: site\nversion: 1.0.0\n"),
    (".ryeos/tools/site/hello.py", "print('hello')\n"),
];

fn folder_bytes(folder: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    let mut stack = vec![folder.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let relative = path.strip_prefix(folder).unwrap().display().to_string();
                found.push((relative, std::fs::read(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_tree_is_placed_under_its_own_name_bound_digest_and_checks() {
    let app = tempfile::tempdir().unwrap();
    let placed = put_tree(app.path(), "site", tree(FILES)).unwrap();
    assert!(!placed.reused);
    assert!(is_digest(&placed.digest));
    assert_eq!(placed.folder, store_root(app.path()).join(&placed.digest));
    assert_eq!(
        folder_digest("site", &placed.folder).unwrap(),
        placed.digest
    );
    assert_eq!(
        verify_folder(app.path(), "site", &placed.digest).unwrap(),
        placed.folder
    );
    // The same bytes under another bundle name are another tree.
    assert_ne!(
        folder_digest("other", &placed.folder).unwrap(),
        placed.digest
    );
    let refused = verify_folder(app.path(), "other", &placed.digest).unwrap_err();
    assert_eq!(refused.code(), Some(DIGEST_MISMATCH), "{refused}");
    assert_eq!(
        inventory(app.path()).unwrap(),
        Inventory {
            folders: vec![placed.digest.clone()],
            ..Inventory::default()
        }
    );
}

#[test]
fn the_same_tree_again_reuses_the_checked_folder_and_writes_nothing_to_it() {
    let app = tempfile::tempdir().unwrap();
    let first = put_tree(app.path(), "site", tree(FILES)).unwrap();
    let before = folder_bytes(&first.folder);
    let second = put_tree(app.path(), "site", tree(FILES)).unwrap();
    assert!(second.reused);
    assert_eq!(second.folder, first.folder);
    assert_eq!(folder_bytes(&first.folder), before);
    assert!(inventory(app.path()).unwrap().incoming.is_empty());
}

#[test]
fn a_changed_folder_is_refused_and_left_as_it_is_never_repaired() {
    let app = tempfile::tempdir().unwrap();
    let placed = put_tree(app.path(), "site", tree(FILES)).unwrap();
    std::fs::write(
        placed.folder.join(".ryeos/tools/site/hello.py"),
        "print('changed')\n",
    )
    .unwrap();
    let changed = folder_bytes(&placed.folder);
    let refused = verify_folder(app.path(), "site", &placed.digest).unwrap_err();
    assert_eq!(refused.code(), Some(DIGEST_MISMATCH), "{refused}");
    // Putting the true tree again does not repair the folder.
    let again = put_tree(app.path(), "site", tree(FILES)).unwrap_err();
    assert_eq!(again.code(), Some(DIGEST_MISMATCH), "{again}");
    assert_eq!(folder_bytes(&placed.folder), changed);
    assert!(inventory(app.path()).unwrap().incoming.is_empty());
}

#[test]
fn a_hand_renamed_folder_is_refused_under_either_name() {
    let app = tempfile::tempdir().unwrap();
    let placed = put_tree(app.path(), "site", tree(FILES)).unwrap();
    let other = "a".repeat(64);
    std::fs::rename(&placed.folder, store_root(app.path()).join(&other)).unwrap();
    let missing = verify_folder(app.path(), "site", &placed.digest).unwrap_err();
    assert_eq!(missing.code(), Some(FOLDER_MISSING), "{missing}");
    let renamed = verify_folder(app.path(), "site", &other).unwrap_err();
    assert_eq!(renamed.code(), Some(DIGEST_MISMATCH), "{renamed}");
}

#[test]
fn a_crash_between_the_write_and_the_rename_leaves_only_an_incoming_tree() {
    let app = tempfile::tempdir().unwrap();
    let crashed = put_tree_with(app.path(), "site", tree(FILES), &|| {
        anyhow::bail!("the process stops here")
    })
    .unwrap_err();
    assert_eq!(crashed.code(), None, "{crashed}");
    let held = inventory(app.path()).unwrap();
    assert!(held.folders.is_empty(), "{held:?}");
    assert_eq!(held.incoming.len(), 1, "{held:?}");
    assert!(held.incoming[0].starts_with(INCOMING_PREFIX));
    // The next put is unaffected by what the crash left.
    let placed = put_tree(app.path(), "site", tree(FILES)).unwrap();
    assert!(!placed.reused);
    assert_eq!(inventory(app.path()).unwrap().incoming.len(), 1);
}

#[test]
fn a_name_that_is_not_a_digest_and_an_unacceptable_tree_are_refused_typed() {
    let app = tempfile::tempdir().unwrap();
    let refused = verify_folder(app.path(), "site", "../bundles/site").unwrap_err();
    assert_eq!(refused.code(), Some(NOT_A_DIGEST), "{refused}");
    let upper = "A".repeat(64);
    assert_eq!(
        store_folder(app.path(), &upper).unwrap_err().code(),
        Some(NOT_A_DIGEST)
    );
    // An empty tree holds nothing the digest covers.
    let empty = put_tree(app.path(), "site", |_: &Path| Ok(())).unwrap_err();
    assert_eq!(empty.code(), Some(TREE_INVALID), "{empty}");
    let held = inventory(app.path()).unwrap();
    assert!(
        held.folders.is_empty() && held.incoming.is_empty(),
        "{held:?}"
    );
}

#[test]
fn a_write_that_fails_leaves_nothing_behind() {
    let app = tempfile::tempdir().unwrap();
    let failed = put_tree(app.path(), "site", |_: &Path| anyhow::bail!("no space")).unwrap_err();
    assert_eq!(failed.code(), None, "{failed}");
    assert!(format!("{failed}").contains("no space"), "{failed}");
    assert_eq!(inventory(app.path()).unwrap(), Inventory::default());
}

/// Only this module names the store's folder: every other writer and reader
/// goes through it, so the store's layout and digest have one definition.
#[test]
fn only_the_store_module_names_the_store_folder() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let needle = ["\"bundle", "-store\""].concat();
    let own = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/bundle_store.rs")
        .canonicalize()
        .unwrap();
    let mut stack = vec![root.join("crates")];
    let mut found = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    stack.push(path);
                }
            } else if name.ends_with(".rs")
                && path.canonicalize().unwrap() != own
                && std::fs::read_to_string(&path).unwrap().contains(&needle)
            {
                found.push(path.display().to_string());
            }
        }
    }
    assert_eq!(found, Vec::<String>::new());
}

/// Prints how long the store's check takes on each shipped bundle, so the
/// cost of re-hashing at every generation build is measured, not guessed.
/// Run it with `--profile perf -- --ignored --nocapture`.
#[test]
#[ignore = "a timing probe, run by hand at a perf build"]
fn timing_of_the_folder_check_on_each_shipped_bundle() {
    let bundles = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
    let mut names: Vec<String> = std::fs::read_dir(&bundles)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let tree = bundles.join(&name);
        let mut runs = Vec::new();
        let mut summary = None;
        for _ in 0..5 {
            let started = std::time::Instant::now();
            let found = crate::bundle_tree::tree_digest_from_dir(&name, &tree, &BUNDLE_TREE_LIMITS);
            runs.push(started.elapsed());
            summary = Some(found);
        }
        runs.sort();
        match summary.unwrap() {
            Ok(summary) => println!(
                "bundle {name}: {} files, {} bytes, median {:?} of 5",
                summary.file_count, summary.total_bytes, runs[2]
            ),
            Err(refusal) => println!("bundle {name}: not hashed ({refusal})"),
        }
    }
}
