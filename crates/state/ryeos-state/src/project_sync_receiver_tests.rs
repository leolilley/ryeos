use super::*;

fn table(entries: Vec<SyncIncludeEntry>) -> SyncInclude {
    SyncInclude::new(entries).expect("valid table")
}

#[test]
fn a_root_the_receiver_names_is_kept() {
    let sender = table(vec![
        SyncIncludeEntry::directory(".ryeos/views"),
        SyncIncludeEntry::file(".ryeos/app.yaml"),
    ]);
    let receiver = table(vec![
        SyncIncludeEntry::directory(".ryeos/views"),
        SyncIncludeEntry::file(".ryeos/app.yaml"),
    ]);
    let (kept, dropped) = narrow_to_receiver(&sender, &receiver).unwrap();
    assert_eq!(kept, sender);
    assert!(dropped.is_empty());
}

#[test]
fn a_root_the_receiver_lacks_is_dropped_and_named() {
    let sender = table(vec![
        SyncIncludeEntry::directory(".ryeos/views"),
        SyncIncludeEntry::directory(".ryeos/surfaces"),
    ]);
    let receiver = table(vec![SyncIncludeEntry::directory(".ryeos/views")]);
    let (kept, dropped) = narrow_to_receiver(&sender, &receiver).unwrap();
    assert_eq!(
        kept.entries()
            .iter()
            .map(|e| e.root.as_str())
            .collect::<Vec<_>>(),
        vec![".ryeos/views"]
    );
    assert_eq!(
        dropped,
        vec![DroppedRoot {
            root: ".ryeos/surfaces".into(),
            reason: DroppedRootReason::ReceiverLacksRoot,
        }]
    );
}

#[test]
fn a_root_the_receiver_has_as_another_shape_is_dropped_for_that_reason() {
    let sender = table(vec![SyncIncludeEntry::file(".ryeos/views")]);
    let receiver = table(vec![SyncIncludeEntry::directory(".ryeos/views")]);
    let (kept, dropped) = narrow_to_receiver(&sender, &receiver).unwrap();
    assert!(kept.entries().is_empty());
    assert_eq!(
        dropped[0].reason,
        DroppedRootReason::ReceiverRootShapeDiffers
    );
}

#[test]
fn a_directory_root_above_the_sender_root_admits_it() {
    let sender = table(vec![SyncIncludeEntry::directory(".ryeos/views/extra")]);
    let receiver = table(vec![SyncIncludeEntry::directory(".ryeos/views")]);
    let (kept, dropped) = narrow_to_receiver(&sender, &receiver).unwrap();
    assert_eq!(kept, sender);
    assert!(dropped.is_empty());
}

#[test]
fn a_file_root_never_admits_what_lies_below_it() {
    let sender = table(vec![SyncIncludeEntry::directory(".ryeos/app.yaml/more")]);
    let receiver = table(vec![SyncIncludeEntry::file(".ryeos/app.yaml")]);
    let (_, dropped) = narrow_to_receiver(&sender, &receiver).unwrap();
    assert_eq!(dropped[0].reason, DroppedRootReason::ReceiverLacksRoot);
}

#[test]
fn the_wire_form_round_trips_a_table() {
    let receiver = table(vec![
        SyncIncludeEntry::directory(".ryeos/views"),
        SyncIncludeEntry::file(".ryeos/app.yaml"),
    ]);
    let wire = SyncTableWire::from_table(&receiver);
    let back = wire.into_table(16).unwrap();
    let roots = |t: &SyncInclude| {
        t.entries()
            .iter()
            .map(|e| (e.root.clone(), e.shape))
            .collect::<Vec<_>>()
    };
    assert_eq!(roots(&back), roots(&receiver));
}

#[test]
fn a_malformed_answer_from_another_node_is_refused() {
    let wire = |schema, entries: Vec<(&str, SyncIncludeShape)>| SyncTableWire {
        schema,
        entries: entries
            .into_iter()
            .map(|(root, shape)| SyncTableEntry {
                root: root.into(),
                shape,
            })
            .collect(),
    };
    let dir = SyncIncludeShape::Directory;
    assert!(wire(2, vec![]).into_table(16).is_err(), "unknown schema");
    assert!(
        wire(1, vec![(".ryeos/a", dir), (".ryeos/b", dir)])
            .into_table(1)
            .is_err(),
        "more entries than the bound"
    );
    assert!(
        wire(1, vec![("../escape", dir)]).into_table(16).is_err(),
        "an unsafe root"
    );
    assert!(
        wire(1, vec![(".ryeos/config/keys", dir)])
            .into_table(16)
            .is_err(),
        "a protected root"
    );
    assert!(
        wire(1, vec![(".ryeos/a", dir), (".ryeos/a/b", dir)])
            .into_table(16)
            .is_err(),
        "overlapping roots"
    );
}

#[test]
fn unknown_fields_in_the_wire_form_are_refused() {
    let value = serde_json::json!({"schema": 1, "entries": [], "extra": true});
    assert!(serde_json::from_value::<SyncTableWire>(value).is_err());
}

#[test]
fn a_stored_head_lists_the_roots_the_table_has_lost() {
    let paths = [
        ".ryeos/views/home.yaml",
        ".ryeos/views/more/other.yaml",
        ".ryeos/surfaces/main.yaml",
        ".ryeos/tools/kept/run.yaml",
        ".ryeos/loose.yaml",
        ".ryeos/knowledge/lost/note.md",
    ];
    let current = table(vec![
        SyncIncludeEntry::directory(".ryeos/tools"),
        SyncIncludeEntry::directory(".ryeos/knowledge/kept"),
    ]);
    assert_eq!(
        roots_the_table_lost(paths, None, &current),
        vec![
            ".ryeos/knowledge/lost".to_owned(),
            ".ryeos/loose.yaml".to_owned(),
            ".ryeos/surfaces".to_owned(),
            ".ryeos/views".to_owned(),
        ]
    );
}

#[test]
fn a_head_the_table_still_covers_lists_nothing() {
    let current = table(vec![
        SyncIncludeEntry::directory(".ryeos/views"),
        SyncIncludeEntry::directory(".ryeos/tools"),
    ]);
    assert!(
        roots_the_table_lost(
            [".ryeos/views/home.yaml", ".ryeos/tools/x/run.yaml"],
            None,
            &current
        )
        .is_empty()
    );
}

#[test]
fn floors_never_count_as_a_lost_root() {
    let current = table(vec![SyncIncludeEntry::directory(".ryeos/tools")]);
    assert!(
        roots_the_table_lost(
            [".ryeos/state/db.sqlite", ".ryeos/node/identity/key.pem"],
            None,
            &current
        )
        .is_empty()
    );
}
