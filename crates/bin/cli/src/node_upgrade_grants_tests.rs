use super::*;

#[test]
fn the_version_is_read_from_the_top_level_line_only() {
    let record =
        b"# ryeos:signed:x\nschema_version = 3\nlabel = \"a\"\n[issued]\nschema_version = 4\n";
    assert_eq!(peek_version(record, "schema_version"), Ok(Some(3)));
    assert_eq!(
        peek_version(b"label = \"a\"\n[t]\nversion = 4\n", "version"),
        Ok(None)
    );
    assert!(peek_version(b"version = \"4\"\n", "version").is_err());
}

#[test]
fn an_older_grant_or_token_is_a_finding_and_a_current_one_is_not() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("records");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("old.toml"), "# sig\nschema_version = 3\n").unwrap();
    std::fs::write(dir.join("new.toml"), "# sig\nschema_version = 4\n").unwrap();
    std::fs::write(dir.join("claimed.claimed"), "version = 1\n").unwrap();
    let found = detect_versions(
        &dir,
        "schema_version",
        4,
        "authorized-key grant",
        GRANT_CURE,
    )
    .unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].file.ends_with("old.toml"));
    assert_eq!(found[0].found, "schema_version 3");
    assert_eq!(found[0].expected, "schema_version 4");
}

#[test]
fn an_absent_directory_has_no_finding() {
    let root = tempfile::tempdir().unwrap();
    let found = detect_versions(
        &root.path().join("none"),
        "version",
        4,
        "admission token",
        TOKEN_CURE,
    );
    assert_eq!(found.map(|found| found.len()), Ok(0));
}
