use super::*;

fn field(key: &str, field_type: FormFieldType) -> FormFieldSpec {
    FormFieldSpec {
        key: key.to_owned(),
        label: key.to_owned(),
        field_type,
        required: false,
        options: Vec::new(),
        of: None,
        of_kind: None,
        min: None,
        max: None,
    }
}

fn one(fields: &[FormFieldSpec], key: &str, value: FormValue) -> Option<FormError> {
    let values = BTreeMap::from([(key.to_owned(), value)]);
    validate(fields, &values).get(key).copied()
}

#[test]
fn a_required_field_with_no_value_is_the_only_error_and_blocks_the_send() {
    let mut name = field("name", FormFieldType::Text);
    name.required = true;
    let other = field("note", FormFieldType::Text);
    let errors = validate(&[name, other], &BTreeMap::new());
    assert_eq!(errors.len(), 1);
    assert_eq!(errors["name"], FormError::Required);
    assert_eq!(FormError::Required.message(), "Required");
}

#[test]
fn an_optional_blank_field_is_valid_and_a_valid_form_has_no_errors() {
    let fields = [field("note", FormFieldType::Text)];
    let values = BTreeMap::from([("note".to_owned(), FormValue::Text(String::new()))]);
    assert!(validate(&fields, &values).is_empty());
}

#[test]
fn a_number_is_held_to_its_bounds_and_to_being_finite() {
    let mut count = field("count", FormFieldType::Number);
    count.min = Some(1.0);
    count.max = Some(9.0);
    let fields = [count];
    assert_eq!(
        one(&fields, "count", FormValue::Number(0.0)),
        Some(FormError::BelowMin)
    );
    assert_eq!(
        one(&fields, "count", FormValue::Number(10.0)),
        Some(FormError::AboveMax)
    );
    assert_eq!(
        one(&fields, "count", FormValue::Number(f64::NAN)),
        Some(FormError::NotFinite)
    );
    assert_eq!(one(&fields, "count", FormValue::Number(5.0)), None);
}

#[test]
fn choices_must_come_from_the_declared_options() {
    let mut kind = field("kind", FormFieldType::Choice);
    kind.options = vec!["a".into(), "b".into()];
    let mut tags = field("tags", FormFieldType::Choices);
    tags.options = vec!["x".into(), "y".into()];
    let fields = [kind, tags];
    assert_eq!(
        one(&fields, "kind", FormValue::One("c".into())),
        Some(FormError::NotAnOption)
    );
    assert_eq!(one(&fields, "kind", FormValue::One("a".into())), None);
    assert_eq!(
        one(
            &fields,
            "tags",
            FormValue::Many(vec!["x".into(), "z".into()])
        ),
        Some(FormError::NotAnOption)
    );
    assert_eq!(
        one(
            &fields,
            "tags",
            FormValue::Many(vec!["x".into(), "y".into()])
        ),
        None
    );
}

#[test]
fn a_list_and_a_ref_refuse_empty_entries_and_a_wrong_shape_is_refused() {
    let fields = [
        field("steps", FormFieldType::List),
        field("parent", FormFieldType::Ref),
    ];
    assert_eq!(
        one(
            &fields,
            "steps",
            FormValue::Many(vec!["a".into(), " ".into()])
        ),
        Some(FormError::EmptyEntry)
    );
    assert_eq!(
        one(&fields, "steps", FormValue::Many(vec!["a".into()])),
        None
    );
    assert_eq!(one(&fields, "parent", FormValue::One(" ".into())), None);
    let mut required = field("parent", FormFieldType::Ref);
    required.required = true;
    assert_eq!(
        one(&[required], "parent", FormValue::One(" ".into())),
        Some(FormError::Required)
    );
    assert_eq!(
        one(&fields, "parent", FormValue::Number(1.0)),
        Some(FormError::WrongShape)
    );
}

/// The same block as the engine's `PLANTED_FORM` in
/// `registry/kind_registry.rs` tests: a field the engine adds and this
/// mirror lacks fails here.
const PLANTED_FORM: &str = "
- { key: kind, label: Kind, type: choice, required: true, options: [a, b] }
- { key: tags, label: Tags, type: choices, options: [x, y] }
- { key: name, label: Name, type: text }
- { key: count, label: Count, type: number, min: 1, max: 9 }
- { key: steps, label: Steps, type: list, of: text }
- { key: members, label: Members, type: list, of: ref, of_kind: directive }
- { key: parent, label: Parent, type: ref, of_kind: directive }
";

#[test]
fn the_engines_planted_form_deserializes_with_all_six_types() {
    let fields: Vec<FormFieldSpec> = serde_yaml::from_str(PLANTED_FORM).unwrap();
    let types: Vec<_> = fields.iter().map(|field| field.field_type).collect();
    assert_eq!(
        types,
        [
            FormFieldType::Choice,
            FormFieldType::Choices,
            FormFieldType::Text,
            FormFieldType::Number,
            FormFieldType::List,
            FormFieldType::List,
            FormFieldType::Ref,
        ]
    );
    assert_eq!(fields[5].of, Some(FormListOf::Ref));
    assert_eq!(fields[5].of_kind.as_deref(), Some("directive"));
}

#[test]
fn a_blank_text_value_is_absent_and_a_repeated_choice_is_refused() {
    let mut name = field("name", FormFieldType::Text);
    name.required = true;
    assert_eq!(
        one(&[name], "name", FormValue::Text("  ".into())),
        Some(FormError::Required)
    );
    let mut tags = field("tags", FormFieldType::Choices);
    tags.options = vec!["x".into()];
    assert_eq!(
        one(
            &[tags],
            "tags",
            FormValue::Many(vec!["x".into(), "x".into()])
        ),
        Some(FormError::WrongShape)
    );
}
