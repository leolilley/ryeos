use super::start_confirm::confirm_unmoved;
use ryeos_state::external_content::products::qualification::QualificationRefused;

fn stale(error: &anyhow::Error) -> bool {
    error.downcast_ref::<QualificationRefused>().is_some()
}

#[test]
fn an_unmoved_binding_and_qualification_are_confirmed_without_reading_more() {
    confirm_unmoved(true, || Ok(())).unwrap();
}

#[test]
fn a_binding_that_is_no_longer_installed_is_refused_typed_and_the_qualification_is_not_read() {
    let error =
        confirm_unmoved(false, || panic!("the qualification must not be read")).unwrap_err();
    assert!(stale(&error), "{error:#}");
    assert!(
        format!("{error:#}").contains("binding changed"),
        "{error:#}"
    );
}

#[test]
fn a_qualification_that_moved_between_the_check_and_the_guard_is_refused_typed() {
    let error = confirm_unmoved(true, || {
        anyhow::bail!("qualification witness is not currently published")
    })
    .unwrap_err();
    assert!(stale(&error), "{error:#}");
    let text = format!("{error:#}");
    assert!(
        text.contains("no longer current") && text.contains("not currently published"),
        "{text}"
    );
}
