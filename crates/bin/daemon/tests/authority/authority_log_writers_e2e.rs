//! Two live callers write the authority log at once on one running node: the
//! open first-contact path of self-enrolment appends an entry for each key it
//! admits, and `maintenance/gc` opens the log to write on every non-dry pass
//! (to trim it). Run side by side for many rounds, the node's own log must
//! still verify end to end, hold one entry for each grant the node said it
//! gave, and take no position twice.
//!
//! The race is hit by volume: no hook holds an act half-judged, so the test
//! fires many first-contact requests in parallel while gc passes repeat.

use ryeosd::test_support as common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use common::DaemonHarness;
use common::fast_fixture::{FAST_FIXTURE_TIME, FastFixture, register_presigned_fixture_bundle};
use lillux::crypto::Ed25519SigningKey;

const BUNDLE: &str = "open-contact-fixture";
const ROLE: &str = "race-open";
/// An offline operation that bears no authority, so an open role may hold it.
const SCOPE: &str = "ryeos.offline.node.allow-restart";
const OPEN_GRANT_KIND: &str = "open_grant";
const KEYS: usize = 400;
const PARALLEL: usize = 16;

fn role_body() -> String {
    format!(
        "capabilities:\n  - name: {SCOPE}\n    scope: any\nlimits:\n  open_grants_per_window: 1000000\n  \
         open_grants_window_secs: 3600\nlifetime_secs: 900\nexpiry_required: true\n\
         notice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: true\nleaver_role: none\n"
    )
}

/// A bundle that carries the open role, and a `caller_roles` section that
/// names it for a key the node holds no grant for.
fn plant(state_path: &Path, fixture: &FastFixture) -> anyhow::Result<()> {
    let bundle = state_path.join(format!(".ryeos/bundles/{BUNDLE}"));
    let roles = bundle.join(".ryeos/node/roles");
    std::fs::create_dir_all(&roles)?;
    let manifest = format!(
        "name: {BUNDLE}\nversion: 1.0.0\ndescription: an open first-contact role\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\n"
    );
    std::fs::write(
        bundle.join(".ryeos/manifest.yaml"),
        lillux::signature::sign_content_at(
            &manifest,
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    std::fs::write(
        roles.join(format!("{ROLE}.yaml")),
        lillux::signature::sign_content_at(
            &role_body(),
            &fixture.publisher,
            "#",
            None,
            FAST_FIXTURE_TIME,
        ),
    )?;
    register_presigned_fixture_bundle(state_path, BUNDLE, &bundle, fixture)?;
    let section = serde_json::json!({
        "schema": 1,
        "no_key": "no-key",
        "unknown_key": {"token": null, "listed": null, "open": ROLE},
    });
    std::fs::write(
        state_path.join(".ryeos/node/policies/caller_roles.yaml"),
        lillux::signature::sign_content(
            &serde_yaml::to_string(&section)?,
            &fixture.node,
            "#",
            None,
        ),
    )?;
    Ok(())
}

async fn enrol(
    client: &reqwest::Client,
    bind: std::net::SocketAddr,
    node: &Ed25519SigningKey,
    key: &Ed25519SigningKey,
) -> anyhow::Result<u16> {
    use base64::Engine as _;
    let path = "/identity/self-enrol";
    let body = serde_json::to_vec(&serde_json::json!({
        "public_key": format!(
            "ed25519:{}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
        ),
    }))?;
    let mut request = client
        .post(format!("http://{bind}{path}"))
        .header("content-type", "application/json")
        .body(body.clone());
    for (name, value) in common::build_signed_headers_for_bytes(key, node, "POST", path, &body) {
        request = request.header(name, value);
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    if status != 200 {
        let text = response.text().await.unwrap_or_default();
        eprintln!("first contact refused {status}: {text}");
    }
    Ok(status)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn first_contact_grants_and_gc_passes_leave_one_verifying_log() {
    let (h, fixture) =
        DaemonHarness::start_fast_with(|state_path, _, fixture| plant(state_path, fixture), |_| {})
            .await
            .expect("start a node with an open first-contact role");
    let h = Arc::new(h);
    let client = ryeos_http_egress::client_builder().build().expect("client");
    let node = Arc::new(fixture.node.clone());
    let bind = h.bind;

    let done = Arc::new(AtomicBool::new(false));
    let gc_passes = Arc::new(AtomicU64::new(0));
    let gc_failures = Arc::new(AtomicU64::new(0));
    let gc = {
        let (h, done, passes, failures) = (
            Arc::clone(&h),
            Arc::clone(&done),
            Arc::clone(&gc_passes),
            Arc::clone(&gc_failures),
        );
        tokio::spawn(async move {
            while !done.load(Ordering::SeqCst) {
                match h
                    .post_execute("service:maintenance/gc", ".", serde_json::json!({}))
                    .await
                {
                    Ok((status, _)) if status.is_success() => {
                        passes.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {
                        failures.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        })
    };

    let admitted = Arc::new(AtomicU64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for worker in 0..PARALLEL {
        let (client, node, admitted, refused) = (
            client.clone(),
            node.clone(),
            Arc::clone(&admitted),
            Arc::clone(&refused),
        );
        workers.push(tokio::spawn(async move {
            for _ in 0..(KEYS / PARALLEL) {
                let key = Ed25519SigningKey::from_seed(&rand::random::<[u8; 32]>());
                match enrol(&client, bind, &node, &key).await {
                    Ok(200) => {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                    other => {
                        refused.fetch_add(1, Ordering::SeqCst);
                        eprintln!("worker {worker}: first contact answered {other:?}");
                    }
                }
            }
        }));
    }
    for worker in workers {
        worker.await.expect("a first-contact worker");
    }
    done.store(true, Ordering::SeqCst);
    gc.await.expect("the gc loop");

    let admitted = admitted.load(Ordering::SeqCst);
    eprintln!(
        "first contacts admitted {admitted}, refused {}, gc passes {}, gc failures {}",
        refused.load(Ordering::SeqCst),
        gc_passes.load(Ordering::SeqCst),
        gc_failures.load(Ordering::SeqCst),
    );
    assert!(
        admitted > 0,
        "the open role admitted no key, so nothing raced"
    );
    assert!(
        gc_passes.load(Ordering::SeqCst) > 0,
        "no gc pass completed, so nothing raced"
    );

    // What a reader of the running node sees, recorded either way.
    let (read_status, _) = h
        .post_execute(
            "service:authority-log/read",
            ".",
            serde_json::json!({"from": 1, "limit": 1}),
        )
        .await
        .expect("the log read answers");
    eprintln!("authority-log/read on the node after the run: {read_status}");

    let log = ryeos_node_runtime::authority_log::AuthorityLog::open_read(
        &h.state_path,
        &fixture.node.public_key(),
    )
    .unwrap_or_else(|error| panic!("the authority log does not verify: {error:#}"));
    let entries = log.entries();
    let mut seqs: Vec<u64> = entries.iter().map(|entry| entry.envelope.seq).collect();
    let mut sorted = seqs.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        seqs.len(),
        "two entries took one position: {seqs:?}"
    );
    seqs.sort_unstable();
    assert!(
        seqs.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "the log has a gap in its positions"
    );
    let opened = entries
        .iter()
        .filter(|entry| entry.envelope.kind == OPEN_GRANT_KIND)
        .count() as u64;
    assert_eq!(
        opened, admitted,
        "the node answered {admitted} first contacts and its log holds {opened} open grants"
    );
}
