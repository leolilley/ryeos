use super::*;

fn refused(_: Vec<OsString>) -> Result<()> {
    anyhow::bail!("apparmor_parser refused the profile")
}

#[test]
fn a_failed_load_after_setup_names_the_command_that_installs_the_profile() {
    let error = install_profiles_through(std::path::Path::new("/node"), refused).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains("its user namespace profile could not be loaded"),
        "{text}"
    );
    assert!(text.contains("`ryeos node host setup`"), "{text}");
    assert!(
        text.contains("apparmor_parser refused the profile"),
        "{text}"
    );
}

#[test]
fn a_failed_removal_after_retire_says_what_is_left_and_the_command_that_removes_it() {
    let error = settle_profiles_through(refused).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains("is retired but its user namespace profile was not removed"),
        "{text}"
    );
    assert!(
        text.contains("`ryeos node host retire --confirm`"),
        "{text}"
    );
}

#[test]
fn the_administrator_step_gets_fixed_arguments() {
    let mut seen = Vec::new();
    install_profiles_through(std::path::Path::new("/node"), |a| {
        seen = a;
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec!["install", "--app-root", "/node"]);
    let mut seen = Vec::new();
    settle_profiles_through(|a| {
        seen = a;
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, vec!["settle"]);
}
