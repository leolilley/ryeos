use super::*;
use serde_json::json;

fn extra(value: Value) -> HashMap<String, Value> {
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn limits(max: u64) -> ServiceLimits {
    ServiceLimits::from_bounds([(MAX_MEDIA_TYPES_LIMIT, max)])
}

fn declared() -> ServiceMediaTypes {
    ServiceMediaTypes::from_declared(
        "application/octet-stream",
        [("md", "text/markdown"), ("gz", "application/gzip")],
    )
}

#[test]
fn the_extension_rule_holds_for_its_edge_names() {
    let types = declared();
    for (name, expected) in [
        ("README", "application/octet-stream"),
        (".gitignore", "application/octet-stream"),
        ("a.", "application/octet-stream"),
        ("A.MD", "text/markdown"),
        ("a.tar.gz", "application/gzip"),
        ("docs/guide.md", "text/markdown"),
        ("dir.md/README", "application/octet-stream"),
        ("docs/", "application/octet-stream"),
        ("a.unknown", "application/octet-stream"),
        (".a.md", "text/markdown"),
    ] {
        assert_eq!(types.for_name(Some(name)), expected, "{name}");
    }
    assert_eq!(types.for_name(None), "application/octet-stream");
}

#[test]
fn a_well_formed_declaration_is_read() {
    let item = extra(json!({
        "default_media_type": "application/octet-stream",
        "media_types": {"md": "text/markdown", "svg": "image/svg+xml"},
    }));
    let read = extract_service_media_types(&item, &limits(2))
        .unwrap()
        .unwrap();
    assert_eq!(read.for_name(Some("x.svg")), "image/svg+xml");
}

#[test]
fn an_item_declaring_neither_field_reads_none() {
    assert_eq!(
        extract_service_media_types(&HashMap::new(), &ServiceLimits::default()),
        Ok(None)
    );
}

#[test]
fn a_missing_field_is_refused_naming_it() {
    let no_default = extra(json!({"media_types": {"md": "text/markdown"}}));
    let error = extract_service_media_types(&no_default, &limits(4)).unwrap_err();
    assert_eq!(error.code(), "service_media_types_missing");
    assert!(error.to_string().contains("default_media_type"));
    let no_table = extra(json!({"default_media_type": "text/plain"}));
    let error = extract_service_media_types(&no_table, &limits(4)).unwrap_err();
    assert!(error.to_string().contains("media_types"));
    let item = extra(json!({"default_media_type": "a/b", "media_types": {}}));
    let error = extract_service_media_types(&item, &ServiceLimits::default()).unwrap_err();
    assert!(error.to_string().contains(MAX_MEDIA_TYPES_LIMIT));
}

#[test]
fn a_table_over_its_limit_is_refused_naming_the_limit() {
    let item = extra(json!({
        "default_media_type": "a/b",
        "media_types": {"md": "text/markdown", "txt": "text/plain"},
    }));
    let error = extract_service_media_types(&item, &limits(1)).unwrap_err();
    assert_eq!(error.code(), "service_media_types_over_limit");
    assert!(error.to_string().contains("max_media_types"));
}

#[test]
fn malformed_keys_and_values_are_refused() {
    for table in [
        json!({".md": "text/markdown"}),
        json!({"MD": "text/markdown"}),
        json!({"": "text/markdown"}),
        json!({"md": "markdown"}),
        json!({"md": "Text/Markdown"}),
        json!({"md": "text/markdown; charset=utf-8"}),
        json!({"md": 5}),
    ] {
        let item = extra(json!({"default_media_type": "a/b", "media_types": table}));
        let error = extract_service_media_types(&item, &limits(8)).unwrap_err();
        assert_eq!(error.code(), "service_media_types_invalid", "{table}");
    }
    for default in [json!("octet"), json!(3), json!("a/b/c")] {
        let item = extra(json!({"default_media_type": default, "media_types": {}}));
        assert!(extract_service_media_types(&item, &limits(8)).is_err());
    }
}

#[test]
fn the_declaration_must_match_what_the_handler_reads() {
    let item = extra(json!({"default_media_type": "a/b", "media_types": {}}));
    assert!(check_service_media_types(&item, &limits(1), true).is_ok());
    let unread = check_service_media_types(&item, &limits(1), false).unwrap_err();
    assert_eq!(unread.code(), "service_media_types_unread");
    let missing = check_service_media_types(&HashMap::new(), &limits(1), true).unwrap_err();
    assert_eq!(missing.code(), "service_media_types_missing");
    assert!(check_service_media_types(&HashMap::new(), &limits(1), false).is_ok());
}
