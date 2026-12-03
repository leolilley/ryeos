// A call's seat reader (`HandlerContext::with_seat_reader`) is what lets a
// handler tell a browser seat's compiled binding call from any other caller:
// records/get and records/kinds skip their key check for it and rely on the
// seat read policy having admitted the call. That holds only while:
//
// 1. the reader is attached in exactly one production place, the seat
//    dispatch `ui_invocations_dispatch::handle`;
// 2. it is attached there after `seat_read_policy::decide`, so every read the
//    seat makes has been admitted and pinned by the node's policy first; and
// 3. the records reads are read targets, so that dispatch always routes them
//    through `decide`: their signed items declare `ui_read_only: true` and
//    `state_access: read_only_existing`, which make a verified target
//    `source_safe` at mint;
// 4. the production files that read `has_seat_reader` are exactly the ones a
//    Review ruling admitted, each with what it does with it: a new reader
//    fails here until its call chain is ruled on, with the read-target leg
//    above if it skips a check.
//
// This guard pins all four and plants each fault to show it turns red.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const SETTER: &str = "with_seat_reader(";
const DEFINITION: &str = "pub fn with_seat_reader(";
const DISPATCH: &str = "crates/daemon/ryeos-ui/src/handlers/ui_invocations_dispatch.rs";
const DISPATCH_FN: &str = "pub async fn handle(";
const DECIDE: &str = "seat_read_policy::decide(";
const READER: &str = "has_seat_reader(";
const READER_DEFINITION: &str = "pub fn has_seat_reader(";

/// Every production file that reads whether a seat made the call, and what it
/// does with it.
const READERS: &[(&str, &str)] = &[
    (
        "crates/daemon/ryeos-api/src/handlers/records.rs",
        "records/get and records/kinds skip the key check for a seat; the read-target leg pins both",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/threads_list.rs",
        "narrows the listing to the seat's reader; skips no check",
    ),
];

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

/// The text of the top-level item that starts with `header` in `text`: from
/// the header to the next line that starts a top-level item.
fn item_text<'a>(text: &'a str, header: &str) -> Option<&'a str> {
    let start = text.find(header)?;
    let rest = &text[start..];
    let end = rest
        .match_indices('\n')
        .map(|(offset, _)| offset + 1)
        .find(|&offset| {
            let line = &rest[offset..];
            [
                "fn ",
                "pub fn ",
                "pub(crate) fn ",
                "async fn ",
                "pub async fn ",
                "impl ",
                "struct ",
                "pub struct ",
                "enum ",
                "const ",
                "#[",
            ]
            .iter()
            .any(|start| line.starts_with(start))
        })
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Every production setter, as (file, byte offset), the definition excluded.
fn setters(files: &[(String, String)]) -> Vec<(String, usize)> {
    let mut found = Vec::new();
    for (path, text) in files {
        for (offset, _) in text.match_indices(SETTER) {
            let line_start = text[..offset].rfind('\n').map_or(0, |index| index + 1);
            if text[line_start..].trim_start().starts_with(DEFINITION) {
                continue;
            }
            found.push((path.clone(), offset));
        }
    }
    found
}

/// The three conditions over production texts and the two records items.
fn check(files: &[(String, String)], records_items: &[(&str, &str)]) -> Result<(), String> {
    let found = setters(files);
    if found.len() != 1 || found[0].0 != DISPATCH {
        return Err(format!(
            "with_seat_reader must have exactly one production caller, in {DISPATCH}; found {found:?}"
        ));
    }
    let dispatch = &files
        .iter()
        .find(|(path, _)| path == DISPATCH)
        .ok_or("the seat dispatch file is missing")?
        .1;
    let handle = item_text(dispatch, DISPATCH_FN).ok_or("the seat dispatch has no handle")?;
    let decide = handle
        .find(DECIDE)
        .ok_or("handle never calls seat_read_policy::decide")?;
    let setter = handle
        .find(SETTER)
        .ok_or("the seat reader is not attached inside handle")?;
    if setter < decide {
        return Err("the seat reader is attached before seat_read_policy::decide".into());
    }
    for (name, item) in records_items {
        if !item.lines().any(|line| line.trim() == "ui_read_only: true")
            || !item
                .lines()
                .any(|line| line.trim() == "state_access: read_only_existing")
        {
            return Err(format!(
                "{name} is not declared a read target (ui_read_only: true, state_access: read_only_existing), so a seat could reach it without the seat read policy"
            ));
        }
    }
    let mut readers: Vec<&str> = files
        .iter()
        .filter(|(_, text)| {
            text.match_indices(READER).any(|(offset, _)| {
                let line_start = text[..offset].rfind('\n').map_or(0, |index| index + 1);
                !text[line_start..]
                    .trim_start()
                    .starts_with(READER_DEFINITION)
            })
        })
        .map(|(path, _)| path.as_str())
        .collect();
    readers.sort_unstable();
    let mut admitted: Vec<&str> = READERS.iter().map(|(path, _)| *path).collect();
    admitted.sort_unstable();
    if readers != admitted {
        return Err(format!(
            "the production readers of has_seat_reader are {readers:?}, the ruled set is {admitted:?}"
        ));
    }
    Ok(())
}

fn production_files() -> Vec<(String, String)> {
    let root = ryeos_engine::test_support::workspace_root();
    let mut paths = Vec::new();
    sources(&root, &root.join("crates"), &mut paths);
    assert!(paths.len() > 500, "the sweep found {} files", paths.len());
    paths
        .into_iter()
        .map(|path| {
            let label = path.to_string_lossy().into_owned();
            let source = std::fs::read_to_string(root.join(&path)).unwrap();
            let text = rust_source_text::production_text(&label, &source);
            (label, text)
        })
        .collect()
}

fn records_items() -> Vec<(&'static str, String)> {
    let root = ryeos_engine::test_support::workspace_root();
    ["get", "kinds"]
        .into_iter()
        .map(|name| {
            let path = root.join(format!("bundles/core/.ryeos/services/records/{name}.yaml"));
            (name, std::fs::read_to_string(path).unwrap())
        })
        .collect()
}

fn borrowed<'a>(items: &'a [(&'static str, String)]) -> Vec<(&'a str, &'a str)> {
    items
        .iter()
        .map(|(name, text)| (*name, text.as_str()))
        .collect()
}

#[test]
fn the_seat_reader_is_attached_once_after_the_seat_read_policy_and_read_only_where_ruled() {
    let files = production_files();
    let items = records_items();
    check(&files, &borrowed(&items)).unwrap();
}

#[test]
fn a_second_setter_an_early_setter_a_records_write_target_or_a_new_reader_turns_it_red() {
    let files = production_files();
    let items = records_items();
    let items = borrowed(&items);

    let mut second = files.clone();
    second.push((
        "crates/daemon/ryeos-api/src/handlers/planted.rs".to_owned(),
        "pub fn planted(ctx: HandlerContext, reader: ThreadReader) -> HandlerContext {\n    ctx.with_seat_reader(reader)\n}\n".to_owned(),
    ));
    assert!(check(&second, &items).is_err(), "a second setter");

    let mut early = files.clone();
    let dispatch = early
        .iter_mut()
        .find(|(path, _)| path == DISPATCH)
        .expect("the seat dispatch file");
    let handle_start = dispatch.1.find(DISPATCH_FN).unwrap();
    let body = handle_start + dispatch.1[handle_start..].find('{').unwrap() + 1;
    let moved = dispatch.1.replacen(
        ".with_seat_reader(crate::seat_auth::seat_thread_reader(&attachment)?)",
        "",
        1,
    );
    assert_ne!(
        moved, dispatch.1,
        "the setter call is where the plant expects it"
    );
    dispatch.1 = format!(
        "{}\n    let _early = ctx.clone().with_seat_reader(reader);{}",
        &moved[..body],
        &moved[body..]
    );
    assert!(check(&early, &items).is_err(), "a setter before decide");

    let write_target = [
        (
            "get",
            "kind: service\nui_read_only: false\nstate_access: read_only_existing\n",
        ),
        ("kinds", items[1].1),
    ];
    assert!(
        check(&files, &write_target).is_err(),
        "a records write target"
    );

    let mut new_reader = files.clone();
    new_reader.push((
        "crates/daemon/ryeos-api/src/handlers/planted_reader.rs".to_owned(),
        "pub fn planted(ctx: &HandlerContext) -> bool {\n    ctx.has_seat_reader()\n}\n".to_owned(),
    ));
    assert!(
        check(&new_reader, &items).is_err(),
        "a new has_seat_reader reader"
    );
}
