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

#[test]
fn the_confirmation_refuses_a_thread_that_holds_no_cas_guard_and_passes_one_that_does() {
    use super::start_confirm::require_launch_guard_held;
    let error = require_launch_guard_held().unwrap_err();
    assert!(format!("{error:#}").contains("holds none"), "{error:#}");
    let temp = tempfile::tempdir().unwrap();
    let guard = ryeos_state::CasMutationGuard::acquire_shared(temp.path()).unwrap();
    require_launch_guard_held().unwrap();
    drop(guard);
    require_launch_guard_held().unwrap_err();
}
