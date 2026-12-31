//! The confined-workspace admission: pin the workspace, walk the requested
//! path one folder at a time with no link followed, open nothing a second time.

use super::*;
use std::os::unix::fs::symlink;

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(ws.join("a/b")).unwrap();
    std::fs::create_dir_all(dir.path().join("elsewhere/inside")).unwrap();
    (dir, ws)
}

fn refused(result: Result<AdmittedLiveProject, LiveProjectPathRefusal>) -> bool {
    matches!(
        result,
        Err(LiveProjectPathRefusal::OutsideConfinedWorkspace)
    )
}

#[test]
fn a_folder_under_the_workspace_is_admitted_on_that_folder() {
    let (_dir, ws) = workspace();
    for requested in [ws.clone(), ws.join("a"), ws.join("a/b")] {
        let admitted = admit_confined_live_workspace(&ws, &requested).unwrap();
        assert_eq!(admitted.canonical(), requested.as_path());
        let held = lillux::DirectoryIdentity::of(admitted.directory()).unwrap();
        let opened = lillux::PinnedDirectory::open(&requested).unwrap().unwrap();
        assert_eq!(held, lillux::DirectoryIdentity::of(&opened).unwrap());
    }
    // A relative path is taken below the workspace.
    let admitted = admit_confined_live_workspace(&ws, Path::new("a/b")).unwrap();
    assert_eq!(admitted.canonical(), ws.join("a/b").as_path());
}

#[test]
fn a_dotdot_that_escapes_and_a_path_outside_are_refused() {
    let (dir, ws) = workspace();
    assert!(refused(admit_confined_live_workspace(
        &ws,
        &ws.join("a/../../elsewhere")
    )));
    assert!(refused(admit_confined_live_workspace(
        &ws,
        Path::new("../elsewhere")
    )));
    assert!(refused(admit_confined_live_workspace(
        &ws,
        &dir.path().join("elsewhere")
    )));
}

#[test]
fn a_link_at_the_last_folder_is_refused_inside_or_outside() {
    let (dir, ws) = workspace();
    symlink(dir.path().join("elsewhere"), ws.join("out")).unwrap();
    symlink(ws.join("a"), ws.join("in")).unwrap();
    assert!(refused(admit_confined_live_workspace(&ws, &ws.join("out"))));
    assert!(refused(admit_confined_live_workspace(&ws, &ws.join("in"))));
}

#[test]
fn a_link_at_a_middle_folder_is_refused() {
    let (dir, ws) = workspace();
    symlink(dir.path().join("elsewhere"), ws.join("mid")).unwrap();
    assert!(refused(admit_confined_live_workspace(
        &ws,
        &ws.join("mid/inside")
    )));
}

#[test]
fn a_folder_swapped_for_a_link_after_admission_is_still_the_admitted_folder() {
    let (dir, ws) = workspace();
    let admitted = admit_confined_live_workspace(&ws, &ws.join("a/b")).unwrap();
    let before = lillux::DirectoryIdentity::of(admitted.directory()).unwrap();
    // Replace the admitted folder with a link to another one.
    std::fs::rename(ws.join("a/b"), dir.path().join("moved")).unwrap();
    symlink(dir.path().join("elsewhere/inside"), ws.join("a/b")).unwrap();
    // The launch's directory is the one admitted, not what the path names now,
    // and nothing is written through the link.
    assert_eq!(
        before,
        lillux::DirectoryIdentity::of(admitted.directory()).unwrap()
    );
    let target = std::fs::read_dir(dir.path().join("elsewhere/inside")).unwrap();
    assert_eq!(target.count(), 0, "nothing is written through the link");
}

#[test]
fn a_missing_part_and_a_file_part_are_named_not_called_outside() {
    let (_tmp, root) = workspace();
    std::fs::write(root.join("file.txt"), b"x").unwrap();
    match admit_confined_live_workspace(&root, Path::new("absent/deeper")) {
        Err(LiveProjectPathRefusal::BadPath(text)) => assert!(text.contains("absent")),
        other => panic!("expected a bad path naming the part, got {other:?}"),
    }
    match admit_confined_live_workspace(&root, Path::new("file.txt")) {
        Err(LiveProjectPathRefusal::BadPath(text)) => assert!(text.contains("not a folder")),
        other => panic!("expected a bad path, got {other:?}"),
    }
}

#[test]
fn a_node_side_walk_fault_is_a_server_error_not_a_forbidden() {
    let refusal = LiveProjectPathRefusal::ConfinedWalkFault("secret detail /var/x".into());
    assert!(!refusal.to_string().contains("secret"));
    assert!(refusal.to_string().starts_with("live_path_walk_failed"));
    assert!(matches!(
        refusal.into_handler_error(),
        crate::handler_error::HandlerError::Internal(_)
    ));
}
