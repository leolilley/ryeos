//! A respawned daemon starts even when something else took the port its
//! predecessor was given, and the harness follows it to its new address.

use std::net::TcpListener;

use ryeosd::test_support as common;

use common::DaemonHarness;

#[tokio::test(flavor = "multi_thread")]
async fn a_respawned_daemon_serves_on_a_new_address_when_its_old_port_was_taken() {
    let (mut harness, _fixture) = DaemonHarness::start_fast()
        .await
        .expect("start fast daemon");
    let first = harness.bind;

    harness.kill_daemon().await.expect("the daemon stops");
    // Anything on the machine may take a freed port before the respawn.
    let squatter = TcpListener::bind(first).expect("take the port the first daemon had");

    harness
        .respawn_with(|_| {})
        .await
        .expect("the respawn does not fail because its first port was taken");

    assert_ne!(
        harness.bind, first,
        "the harness reads the respawned daemon's own address"
    );
    assert_eq!(
        squatter.local_addr().expect("squatter address"),
        first,
        "the squatter still holds the first port"
    );
    let published = common::read_actual_bind(&harness.state_path.join("daemon.json"))
        .expect("the respawned daemon publishes its address");
    assert_eq!(harness.bind, published);

    harness.stop_gracefully().await.expect("final stop");
}
