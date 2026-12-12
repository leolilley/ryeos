use super::*;

fn field(key: &str, field_type: FormFieldType) -> FormFieldSpec {
    FormFieldSpec {
        key: key.to_owned(),
        label: key.to_owned(),
        field_type,
        required: false,
        options: Vec::new(),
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
    assert_eq!(
        one(&fields, "parent", FormValue::One(" ".into())),
        Some(FormError::EmptyEntry)
    );
    assert_eq!(
        one(&fields, "parent", FormValue::Number(1.0)),
        Some(FormError::WrongShape)
    );
}
