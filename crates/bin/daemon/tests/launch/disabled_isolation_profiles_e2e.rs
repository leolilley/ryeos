//! Every shipped profile that selects isolation `mode: disabled` launches
//! without running a command by its path; see the support module for what
//! each node runs. This binary proves the profiles the development bundle set
//! holds, and checks that every other one is proved by a routed binary.

#[path = "../common/disabled_isolation_profiles.rs"]
mod support;

#[test]
fn every_profile_with_isolation_off_is_proved_under_some_bundle_set() {
    let unproved: Vec<String> = support::disabled_profiles()
        .into_iter()
        .map(|(profile, _)| profile)
        .filter(|profile| support::proving_set(profile).is_none())
        .collect();
    assert!(
        unproved.is_empty(),
        "these profiles select mode: disabled but no bundle set this proof runs under holds their bundles: {unproved:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_profile_the_development_set_holds_runs_its_launches_without_running_a_path() {
    support::prove_set("development").await;
}
