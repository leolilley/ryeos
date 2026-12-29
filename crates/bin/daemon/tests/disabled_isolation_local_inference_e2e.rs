//! The `local-inference` profile's half of the proof that every shipped profile
//! selecting isolation `mode: disabled` launches without running a command
//! by its path. It runs under the `local-inference` bundle set, which the daemon
//! suite's development set does not hold.

#[path = "common/disabled_isolation_profiles.rs"]
mod support;

#[tokio::test(flavor = "multi_thread")]
async fn the_local_inference_set_profiles_run_their_launches_without_running_a_path() {
    support::prove_set("local-inference").await;
}
