//! Schedule authority and bounds, end to end through the daemon.
//!
//! A schedule's signed lifetime bounds pause it by itself once used up, and a
//! fire refused because the schedule's pinned grant was revoked records a
//! typed outcome and pauses the schedule. In both cases the typed reason is
//! recorded beside `enabled: false`.

#![cfg(all(unix, feature = "scheduling"))]

use ryeosd::test_support as common;

use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use common::DaemonHarness;
use lillux::crypto::Ed25519SigningKey;
use serde_json::{Value, json};

/// POST a service through `/execute` as the harness operator; return
/// `(status, body)`.
async fn exec(h: &DaemonHarness, item_ref: &str, params: Value) -> (reqwest::StatusCode, Value) {
    h.post_execute(item_ref, ".", params)
        .await
        .unwrap_or_else(|error| panic!("post {item_ref}: {error:#}"))
}

fn result(status: reqwest::StatusCode, body: &Value, what: &str) -> Value {
    assert!(
        status.is_success(),
        "{what}: expected success, got {status}; body={body:#}"
    );
    body.get("result")
        .cloned()
        .unwrap_or_else(|| panic!("{what}: response has no result; body={body:#}"))
}

/// A projectless interval registration. Fires need not succeed: the lifetime
/// counts boundaries, not successful runs.
fn interval_registration(schedule_id: &str, interval_secs: u64) -> Value {
    json!({
        "schedule_id": schedule_id,
        "item_ref": "directive:test/hello",
        "ref_bindings": {"model": "directive:test/hello"},
        "schedule_type": "interval",
        "expression": interval_secs.to_string(),
        "params": {},
        "timezone": "UTC",
        "misfire_policy": "skip",
        "overlap_policy": "allow",
        "lateness_grace_secs": 60,
        "enabled": true,
        "capabilities": ["ryeos.execute.directive.test/*"],
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "accepted",
            "target": {"kind": "here"},
            "environment": {"kind": "none"},
            "project": {"kind": "projectless"}
        },
    })
}

/// How long a wait for the daemon's own record may take before the test gives
/// up. A wait returns the moment its record appears, so a long budget costs
/// nothing when the node is quick; it is the failure budget on a runner that is
/// starved of CPU (a fire that takes 80 s there is slow, not wrong).
fn settled_by(base: Duration) -> tokio::time::Instant {
    const STARVED_RUNNER_FACTOR: u32 = 4;
    tokio::time::Instant::now() + base * STARVED_RUNNER_FACTOR
}

/// Poll `scheduler.explain` until `done` accepts it.
async fn explain_until(
    h: &DaemonHarness,
    schedule_id: &str,
    timeout: Duration,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = settled_by(timeout);
    loop {
        let (status, body) = exec(
            h,
            "service:scheduler/explain",
            json!({"schedule_id": schedule_id}),
        )
        .await;
        let explained = result(status, &body, "scheduler.explain");
        if done(&explained) {
            return explained;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "schedule {schedule_id} did not reach the expected state in time: {explained:#}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn max_fires_pauses_the_schedule_with_a_typed_reason() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");

    let mut registration = interval_registration("bounded-by-count", 1);
    registration["max_fires"] = json!(2);
    let (status, body) = exec(&h, "service:scheduler/register", registration).await;
    let registered = result(status, &body, "register bounded schedule");
    assert_eq!(registered["max_fires"], 2, "{registered:#}");

    let explained = explain_until(&h, "bounded-by-count", Duration::from_secs(30), |e| {
        e["enabled"] == false
    })
    .await;
    assert_eq!(
        explained["paused_reason"], "max_fires_reached",
        "{explained:#}"
    );
    assert_eq!(explained["lifetime"]["max_fires"], 2, "{explained:#}");
    assert!(explained["next_fire_at"].is_null(), "{explained:#}");

    let (status, body) = exec(
        &h,
        "service:scheduler/show_fires",
        json!({"schedule_id": "bounded-by-count"}),
    )
    .await;
    let fires = result(status, &body, "show_fires");
    let fires = fires["fires"].as_array().expect("fire list");
    assert_eq!(
        fires.len(),
        2,
        "exactly the two admitted boundaries are recorded: {fires:#?}"
    );

    // Resuming a used-up lifetime is refused with the typed reason.
    let (status, body) = exec(
        &h,
        "service:scheduler/resume",
        json!({"schedule_id": "bounded-by-count"}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert!(
        body.to_string().contains("schedule_lifetime_exhausted"),
        "resume must name the typed refusal: {body:#}"
    );
}

// ── A schedule owned by a second, revocable principal ─────────────────────

/// The scopes the second principal is granted: enough to register, inspect,
/// resume and reauthorize its schedule, and the Core doctor capabilities the
/// schedule fires with.
const OWNER_SCOPES: &[&str] = &[
    "ryeos.execute.service.scheduler/explain",
    "ryeos.execute.service.scheduler/explain_fire",
    "ryeos.execute.service.scheduler/pause",
    "ryeos.execute.service.scheduler/reauthorize",
    "ryeos.execute.service.scheduler/register",
    "ryeos.execute.service.scheduler/resume",
    "ryeos.execute.service.scheduler/show_fires",
    "ryeos.execute.tool.ryeos/core/node/doctor",
    "ryeos.read.project.live",
];

struct SecondPrincipal {
    key: Ed25519SigningKey,
}

impl SecondPrincipal {
    fn new() -> Self {
        Self::from_seed(0x7c)
    }

    fn from_seed(seed: u8) -> Self {
        Self {
            key: Ed25519SigningKey::from_seed(&[seed; 32]),
        }
    }

    fn fingerprint(&self) -> String {
        lillux::signature::compute_fingerprint(&self.key.public_key())
    }

    fn grant_path(&self, h: &DaemonHarness) -> PathBuf {
        h.state_path
            .join(".ryeos/node/auth/authorized_keys")
            .join(format!("{}.toml", self.fingerprint()))
    }

    /// The operator creates this principal's grant: a new generation each
    /// time, because the grant records its creation instant.
    async fn grant(&self, h: &DaemonHarness, scopes: &[&str]) {
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(self.key.public_key().raw_bytes());
        let (status, body) = exec(
            h,
            "service:identity/authorize-key",
            json!({
                "public_key": format!("ed25519:{public_key}"),
                "label": "schedule owner",
                "scopes": scopes,
                "custody": "file",
            }),
        )
        .await;
        result(status, &body, "authorize the schedule owner");
    }

    /// Revoke by removing the grant file, as an operator does today.
    fn revoke(&self, h: &DaemonHarness) {
        std::fs::remove_file(self.grant_path(h)).expect("remove the owner grant");
    }

    /// POST a service through `/execute`, signed by this principal.
    async fn exec(
        &self,
        h: &DaemonHarness,
        item_ref: &str,
        params: Value,
    ) -> (reqwest::StatusCode, Value) {
        let body = json!({
            "item_ref": item_ref,
            "ref_bindings": {},
            "project_path": null,
            "parameters": params,
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        });
        let bytes = serde_json::to_vec(&body).expect("encode request");
        let node_key = h.node_key.as_ref().expect("fast fixture node key");
        let mut request = reqwest::Client::new()
            .post(format!("http://{}/execute", h.bind))
            .header("content-type", "application/json")
            .body(bytes.clone());
        for (name, value) in
            common::build_signed_headers_for_bytes(&self.key, node_key, "POST", "/execute", &bytes)
        {
            request = request.header(name, value);
        }
        let response = request.send().await.expect("send owner request");
        let status = response.status();
        let value = response.json().await.unwrap_or_else(|_| json!({}));
        (status, value)
    }
}

/// A live read-only project the Core doctor tool can inspect, as the doctor
/// schedule in `scheduler_e2e.rs` uses.
fn doctor_project(h: &DaemonHarness) -> PathBuf {
    let project = h.user_space.path().join("authority-schedule-project");
    let probe = project.join(".ryeos/fixtures/authority-probe/.ryeos");
    std::fs::create_dir_all(&probe).expect("create doctor probe source");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        "name: authority-schedule-project\nversion: \"0.1.0\"\n",
    )
    .expect("write project manifest");
    std::fs::write(
        probe.join("manifest.source.yaml"),
        "name: authority-probe\nversion: \"0.1.0\"\n",
    )
    .expect("write probe manifest");
    project.canonicalize().expect("resolve project root")
}

fn doctor_registration(h: &DaemonHarness, schedule_id: &str, project: &std::path::Path) -> Value {
    json!({
        "schedule_id": schedule_id,
        "item_ref": "tool:ryeos/core/node/doctor",
        "ref_bindings": {},
        "schedule_type": "interval",
        "expression": "5",
        "params": {
            "source": ".ryeos/fixtures/authority-probe",
            "registry_roots": [h.state_path.join(".ryeos/bundles/core").display().to_string()]
        },
        "timezone": "UTC",
        "misfire_policy": "skip",
        "overlap_policy": "skip",
        "lateness_grace_secs": 60,
        "enabled": true,
        "project_root": project.display().to_string(),
        "capabilities": [
            "ryeos.execute.tool.ryeos/core/node/doctor",
            "ryeos.read.project.live"
        ],
        "execution_policy": {
            "schema_version": 2,
            "ownership": "daemon_owned",
            "recovery": "restart_recoverable",
            "response": "accepted",
            "target": {"kind": "here"},
            "environment": {"kind": "none"},
            "project": {
                "kind": "live_direct",
                "access": "read_only",
                "child_policy": {"kind": "inherit"}
            }
        },
    })
}

/// Wait until the schedule's fire journal records `outcome`. The owner cannot
/// ask the daemon while its grant is revoked, so the test reads the journal.
async fn journal_records(h: &DaemonHarness, schedule_id: &str, outcome: &'static str) {
    journal_records_one_of(h, schedule_id, &[outcome]).await;
}

/// Wait until the schedule's fire journal records one of `outcomes`, and
/// return the one it recorded. The journal is printed when none arrives.
async fn journal_records_one_of(
    h: &DaemonHarness,
    schedule_id: &str,
    outcomes: &[&'static str],
) -> &'static str {
    let journal = h
        .state_path
        .join(".ryeos/state/schedules")
        .join(schedule_id)
        .join("fires.jsonl");
    let deadline = settled_by(Duration::from_secs(45));
    loop {
        let text = std::fs::read_to_string(&journal).unwrap_or_default();
        if let Some(outcome) = outcomes
            .iter()
            .find(|outcome| text.contains(&format!("\"outcome\":\"{outcome}\"")))
        {
            return outcome;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "schedule {schedule_id} never recorded a fire with outcome {outcomes:?}; journal:\n{text}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_grant_pauses_schedule_with_typed_outcome() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");

    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "revocable-owner", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    // Revoke before the first boundary: that fire is refused, typed, and the
    // schedule pauses itself.
    owner.revoke(&h);
    journal_records(&h, "revocable-owner", "authority_revoked").await;

    // Grant the key again: a new generation, so the owner can ask, and the
    // schedule's pinned generation is still not the current one.
    owner.grant(&h, OWNER_SCOPES).await;
    let explained = explain_as(&h, &owner, "revocable-owner", |e| e["enabled"] == false).await;
    assert_eq!(
        explained["paused_reason"], "authority_revoked",
        "{explained:#}"
    );
    assert_eq!(explained["authority"]["valid"], false, "{explained:#}");
    assert_eq!(
        explained["authority"]["refusal"], "grant_generation_changed",
        "{explained:#}"
    );

    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/show_fires",
            json!({"schedule_id": "revocable-owner"}),
        )
        .await;
    let fires = result(status, &body, "owner reads fire history");
    let fires = fires["fires"].as_array().expect("fire list");
    assert_eq!(fires.len(), 1, "one refused fire, then paused: {fires:#?}");
    assert_eq!(fires[0]["status"], "failed", "{fires:#?}");
    assert_eq!(fires[0]["outcome"], "authority_revoked", "{fires:#?}");
    assert!(fires[0]["admitted_capsule_hash"].is_null(), "{fires:#?}");

    // Resume refuses while the pinned generation is superseded.
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/resume",
            json!({"schedule_id": "revocable-owner"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert!(
        body.to_string().contains("schedule_authority_invalid"),
        "{body:#}"
    );
}

/// `run_owner_identity` acceptance 4, the node proof: a schedule fires under
/// its owner's grant, the grant changes between two fires, and the second
/// fire is judged by the grant as it then stands. The first fire is admitted
/// and recorded as dispatched; the second is refused with the typed outcome
/// and the schedule pauses, so no later boundary fires.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_change_between_two_fires_stops_the_second() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "two-fires", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    // The first fire runs under the grant as issued.
    await_dispatched_fire(&h, &owner, "two-fires").await;

    // The grant is withdrawn between fires: the next boundary is refused.
    owner.revoke(&h);
    journal_records(&h, "two-fires", "authority_revoked").await;
    owner.grant(&h, OWNER_SCOPES).await;
    let explained = explain_as(&h, &owner, "two-fires", |e| e["enabled"] == false).await;
    assert_eq!(
        explained["paused_reason"], "authority_revoked",
        "{explained:#}"
    );
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/show_fires",
            json!({"schedule_id": "two-fires"}),
        )
        .await;
    let fires = result(status, &body, "owner reads fire history");
    let fires = fires["fires"].as_array().expect("fire list");
    assert!(
        fires
            .iter()
            .any(|fire| matches!(fire["status"].as_str(), Some("dispatched" | "completed"))),
        "the first fire was admitted: {fires:#?}"
    );
    let refused: Vec<_> = fires
        .iter()
        .filter(|fire| fire["outcome"] == "authority_revoked")
        .collect();
    assert_eq!(
        refused.len(),
        1,
        "one refused fire, then paused: {fires:#?}"
    );
    assert_eq!(refused[0]["status"], "failed", "{fires:#?}");
    assert!(
        refused[0]["admitted_capsule_hash"].is_null(),
        "the refused fire admitted nothing: {fires:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rewritten_grant_then_reauthorize_restores_fires() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    // The grant file is absent from the revoke below until the re-issued grant
    // is written (an online replacement is refused, and two grants in one
    // second would be one generation). A boundary in that gap would be refused
    // as revoked, never as changed, which is this test's subject. A 30 s
    // interval puts the first boundary past the gap unless the runner stalls
    // for most of half a minute.
    let mut registration = doctor_registration(&h, "reauthorized-owner", &project);
    registration["expression"] = json!("30");
    let (status, body) = owner
        .exec(&h, "service:scheduler/register", registration)
        .await;
    result(status, &body, "owner registers the schedule");

    // Re-issue the grant with the same scopes before the first boundary: a
    // new generation, so the fire is refused as changed and the schedule
    // pauses.
    owner.revoke(&h);
    // A grant records its creation to the second; identical scopes in the
    // same second would be byte-identical, the same generation.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    owner.grant(&h, OWNER_SCOPES).await;
    journal_records(&h, "reauthorized-owner", "authority_changed").await;
    let explained = explain_as(&h, &owner, "reauthorized-owner", |e| e["enabled"] == false).await;
    assert_eq!(
        explained["paused_reason"], "authority_changed",
        "{explained:#}"
    );

    // Only the owner may re-pin; anyone else is told nothing exists.
    let (status, body) = exec(
        &h,
        "service:scheduler/reauthorize",
        json!({"schedule_id": "reauthorized-owner"}),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{body:#}");

    // A grant that no longer covers the schedule's capabilities cannot re-pin it.
    owner.revoke(&h);
    let narrowed: Vec<&str> = OWNER_SCOPES
        .iter()
        .copied()
        .filter(|scope| *scope != "ryeos.read.project.live")
        .collect();
    owner.grant(&h, &narrowed).await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/reauthorize",
            json!({"schedule_id": "reauthorized-owner"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert!(
        body.to_string()
            .contains("schedule_reauthorize_not_covered"),
        "{body:#}"
    );
    // The capability the grant lacks is named for the operator; the schedule's
    // owner reads the stable code above.

    // A covering grant re-pins it; resume then fires again.
    owner.revoke(&h);
    owner.grant(&h, OWNER_SCOPES).await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/reauthorize",
            json!({"schedule_id": "reauthorized-owner"}),
        )
        .await;
    let reauthorized = result(status, &body, "owner reauthorizes the schedule");
    assert_eq!(reauthorized["reauthorized"], true, "{reauthorized:#}");
    assert_eq!(reauthorized["enabled"], false, "{reauthorized:#}");
    assert_ne!(
        reauthorized["principal_grant_hash"], reauthorized["previous_principal_grant_hash"],
        "{reauthorized:#}"
    );
    let explained = explain_as(&h, &owner, "reauthorized-owner", |_| true).await;
    assert_eq!(explained["authority"]["valid"], true, "{explained:#}");

    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/resume",
            json!({"schedule_id": "reauthorized-owner"}),
        )
        .await;
    result(status, &body, "owner resumes the reauthorized schedule");

    await_dispatched_fire(&h, &owner, "reauthorized-owner").await;
}

/// Wait until the owner's fire history shows the schedule dispatched a fire.
/// The fire journal records a refusal under its `outcome`, but a fire that
/// went out is a record whose `status` is `dispatched` and later `completed`,
/// so the owner reads the history the schedule service itself reports.
async fn await_dispatched_fire(h: &DaemonHarness, owner: &SecondPrincipal, schedule_id: &str) {
    let deadline = settled_by(Duration::from_secs(45));
    loop {
        let (status, body) = owner
            .exec(
                h,
                "service:scheduler/show_fires",
                json!({"schedule_id": schedule_id}),
            )
            .await;
        let fires = result(status, &body, "owner reads fire history");
        let fires = fires["fires"].as_array().expect("fire list");
        if fires
            .iter()
            .any(|fire| matches!(fire["status"].as_str(), Some("dispatched" | "completed")))
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "schedule {schedule_id} did not dispatch a fire: {fires:#?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

impl SecondPrincipal {
    /// As [`Self::grant`], with an explicit lifetime in seconds.
    async fn grant_for(&self, h: &DaemonHarness, scopes: &[&str], lifetime_secs: u64) {
        let public_key =
            base64::engine::general_purpose::STANDARD.encode(self.key.public_key().raw_bytes());
        let (status, body) = exec(
            h,
            "service:identity/authorize-key",
            json!({
                "public_key": format!("ed25519:{public_key}"),
                "label": "schedule owner",
                "scopes": scopes,
                "custody": "file",
                "lifetime_secs": lifetime_secs,
            }),
        )
        .await;
        result(
            status,
            &body,
            "authorize the schedule owner for a short lifetime",
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_renewal_keeps_schedule_firing() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "renewed-owner", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    // A grant records its expiry to the second: renewing within the second it
    // was issued would be the same generation.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let (status, body) = exec(
        &h,
        "service:identity/renew-key",
        json!({"fingerprint": owner.fingerprint()}),
    )
    .await;
    let renewed = result(status, &body, "operator renews the owner grant");
    assert_eq!(
        renewed["schedules"]["resealed"],
        json!(["renewed-owner"]),
        "{renewed:#}"
    );
    assert_eq!(renewed["schedules"]["paused"], json!([]), "{renewed:#}");

    // The schedule is still valid and enabled under the new generation, and
    // fires.
    let explained = explain_as(&h, &owner, "renewed-owner", |_| true).await;
    assert_eq!(explained["authority"]["valid"], true, "{explained:#}");
    assert_eq!(explained["enabled"], true, "{explained:#}");
    await_dispatched_fire(&h, &owner, "renewed-owner").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_expiry_pauses_schedule_with_typed_outcome() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    // The grant outlives registration, which refuses an already-lapsed
    // authority, and lapses a few five-second boundaries later; the first fire
    // after it lapses pauses the schedule.
    owner.grant_for(&h, OWNER_SCOPES, 15).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "expiring-owner", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    journal_records(&h, "expiring-owner", "authority_expired").await;

    // Renewing the lapsed grant supersedes the generation the paused schedule
    // pins, so it is re-sealed (and stays paused until the owner resumes it).
    let (status, body) = exec(
        &h,
        "service:identity/renew-key",
        json!({"fingerprint": owner.fingerprint()}),
    )
    .await;
    let renewed = result(status, &body, "operator renews the lapsed grant");
    assert_eq!(
        renewed["schedules"]["resealed"],
        json!(["expiring-owner"]),
        "{renewed:#}"
    );
    let explained = explain_as(&h, &owner, "expiring-owner", |e| e["enabled"] == false).await;
    assert_eq!(
        explained["paused_reason"], "authority_expired",
        "{explained:#}"
    );
    assert_eq!(explained["authority"]["valid"], true, "{explained:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_pauses_schedule_before_next_boundary() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "revoked-early", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    // Revocation pauses it in the same operation, before any boundary.
    let (status, body) = exec(
        &h,
        "service:identity/revoke-key",
        json!({"fingerprint": owner.fingerprint(), "reason": "key compromised"}),
    )
    .await;
    let revoked = result(status, &body, "operator revokes the owner grant");
    assert_eq!(
        revoked["schedules"]["paused"],
        json!([{
            "schedule_id": "revoked-early",
            "reason": "authority_revoked",
            "already_paused": false,
        }]),
        "{revoked:#}"
    );

    // A new grant for the same key does not revive it.
    owner.grant(&h, OWNER_SCOPES).await;
    let explained = explain_as(&h, &owner, "revoked-early", |e| e["enabled"] == false).await;
    assert_eq!(
        explained["paused_reason"], "authority_revoked",
        "{explained:#}"
    );
    assert_eq!(explained["authority"]["valid"], false, "{explained:#}");
    tokio::time::sleep(Duration::from_secs(7)).await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/show_fires",
            json!({"schedule_id": "revoked-early"}),
        )
        .await;
    let fires = result(status, &body, "owner reads fire history");
    assert_eq!(
        fires["fires"],
        json!([]),
        "no boundary fired after the revocation: {fires:#}"
    );
}

/// `scheduler.explain_fire` is judged as `scheduler.explain` is, at the owner
/// of the fire's schedule: the owner reads their own fire, and so does the
/// operator, whose grant reaches every owner; a fire id that was never
/// recorded is not found; and a key of another identity whose grant reaches
/// only its own records is answered on the owner's fire exactly as on that
/// missing id, so a fire's existence is not readable by it.
#[tokio::test(flavor = "multi_thread")]
async fn explain_fire_is_judged_at_the_schedule_owner() {
    let (h, fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "explain-fire-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "explain-fire-owner", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");
    await_dispatched_fire(&h, &owner, "explain-fire-owner").await;

    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/show_fires",
            json!({"schedule_id": "explain-fire-owner"}),
        )
        .await;
    let fires = result(status, &body, "owner reads fire history");
    // Under load an earlier boundary can be recorded as skipped for overlap;
    // the fire that went out is the one that explains as a normal dispatch.
    let fire_id = fires["fires"]
        .as_array()
        .expect("fire list")
        .iter()
        .find(|fire| matches!(fire["status"].as_str(), Some("dispatched" | "completed")))
        .and_then(|fire| fire["fire_id"].as_str())
        .expect("a dispatched fire")
        .to_owned();
    let missing_id = "explain-fire-owner@1";

    // The owner reads their fire.
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/explain_fire",
            json!({"fire_id": fire_id}),
        )
        .await;
    let explained = result(status, &body, "owner explains their fire");
    assert_eq!(explained["fire_id"], fire_id.as_str());
    assert_eq!(explained["path_class"], "normal_dispatch", "{explained:#}");

    // The operator's grant reaches every owner, so it reads the fire of
    // another principal's schedule; an id that was never recorded is not
    // found.
    let (status, body) = exec(
        &h,
        "service:scheduler/explain_fire",
        json!({"fire_id": fire_id}),
    )
    .await;
    let explained = result(status, &body, "the operator explains the owner's fire");
    assert_eq!(explained["fire_id"], fire_id.as_str());
    let (missing_status, missing_body) = exec(
        &h,
        "service:scheduler/explain_fire",
        json!({"fire_id": missing_id}),
    )
    .await;
    assert_eq!(
        missing_status,
        reqwest::StatusCode::NOT_FOUND,
        "{missing_body:#}"
    );

    // A key of another identity holding every service at scope own: the
    // owner's fire answers as the missing id does.
    let stranger = SecondPrincipal::from_seed(0x7d);
    common::fast_fixture::write_authorized_key_with_capabilities(
        &h.state_path,
        &stranger.key,
        &fixture.node,
        &[ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any("ryeos.execute.*")
        }],
    )
    .expect("write the stranger's scope-own grant");
    let (status, body) = stranger
        .exec(
            &h,
            "service:scheduler/explain_fire",
            json!({"fire_id": fire_id}),
        )
        .await;
    let (absent_status, absent_body) = stranger
        .exec(
            &h,
            "service:scheduler/explain_fire",
            json!({"fire_id": missing_id}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{body:#}");
    assert_eq!(
        (
            status,
            body.to_string().replace(fire_id.as_str(), missing_id)
        ),
        (absent_status, absent_body.to_string()),
        "another identity's explain_fire answers on the owner's fire as on a missing one"
    );
}

/// Poll `scheduler.explain` as `owner` until `done` accepts it.
async fn explain_as(
    h: &DaemonHarness,
    owner: &SecondPrincipal,
    schedule_id: &str,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = settled_by(Duration::from_secs(30));
    loop {
        let (status, body) = owner
            .exec(
                h,
                "service:scheduler/explain",
                json!({"schedule_id": schedule_id}),
            )
            .await;
        let explained = result(status, &body, "owner explains the schedule");
        if done(&explained) {
            return explained;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "schedule {schedule_id} did not reach the expected state: {explained:#}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The typed code an error body carries, read from its own field.
fn code_of(body: &Value) -> String {
    body["code"]
        .as_str()
        .or_else(|| body["error"]["code"].as_str())
        .unwrap_or_default()
        .to_owned()
}

/// A schedule paused because its owner's grant changed is judged against the
/// grant as it stands now. The grant is replaced by a narrower one (it no
/// longer covers the schedule's read capability), so the schedule pauses.
/// Under that grant, reauthorize is refused for coverage naming the missing
/// capability, and resume is refused as invalid authority; no fire goes out
/// across later boundaries, while a control schedule of the same interval
/// keeps firing through the same window. Only a covering grant, a reauthorize
/// and a resume fire the schedule again, and that fire is admitted under the
/// grant reauthorize sealed.
#[tokio::test(flavor = "multi_thread")]
async fn a_resume_is_judged_against_the_grant_as_it_stands() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "narrowed-resume", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");
    // The control: the same interval, owned by the node's own caller, whose
    // grant is not touched. It must keep firing through the whole window.
    let (status, body) = exec(
        &h,
        "service:scheduler/register",
        interval_registration("narrowed-control", 5),
    )
    .await;
    result(status, &body, "the node registers the control schedule");

    // Replace the grant with a narrower one: a new generation that no longer
    // covers the schedule's read capability. The first boundary pauses it.
    owner.revoke(&h);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let narrowed: Vec<&str> = OWNER_SCOPES
        .iter()
        .copied()
        .filter(|scope| *scope != "ryeos.read.project.live")
        .collect();
    owner.grant(&h, &narrowed).await;
    // The grant file is absent from the revoke until the narrowed grant is
    // written: an online replacement is refused, and two grants in one second
    // would be one generation. A boundary that falls in that gap, as it can on
    // a slow runner, is refused as revoked; one after it is refused as changed.
    // Either pauses the schedule, and what this test judges is the reauthorize
    // and resume that follow, which see the narrowed grant either way.
    let paused_as = journal_records_one_of(
        &h,
        "narrowed-resume",
        &["authority_changed", "authority_revoked"],
    )
    .await;
    println!("narrowed-resume paused with fire outcome {paused_as}");
    explain_as(&h, &owner, "narrowed-resume", |e| e["enabled"] == false).await;

    // Reauthorize under the narrowed grant: refused for coverage, typed.
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/reauthorize",
            json!({"schedule_id": "narrowed-resume"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert_eq!(
        code_of(&body),
        "schedule_reauthorize_not_covered",
        "{body:#}"
    );
    // The owner reads the stable code only: the capability the grant lacks is
    // named for the node's own readers, not in the owner's answer.
    assert_eq!(
        body["message"], "the service refused the request",
        "{body:#}"
    );

    // Resume under the narrowed grant: refused, typed.
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/resume",
            json!({"schedule_id": "narrowed-resume"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert_eq!(code_of(&body), "schedule_authority_invalid", "{body:#}");
    let explained = explain_as(&h, &owner, "narrowed-resume", |_| true).await;
    assert_eq!(explained["enabled"], false, "still paused: {explained:#}");

    // Across at least two later boundaries nothing fires for it, and the
    // control proves the timer ran through the window.
    let fires_before = fire_count(&h, &owner, "narrowed-resume").await;
    let control_before = node_fire_count(&h, "narrowed-control").await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(
        fire_count(&h, &owner, "narrowed-resume").await,
        fires_before,
        "no fire after the refused resume"
    );
    let control_after = node_fire_count(&h, "narrowed-control").await;
    assert!(
        control_after >= control_before + 2,
        "the control schedule fired {} times in the window; the timer may have stalled",
        control_after - control_before
    );

    // Authority restored: a grant that covers the schedule again, reauthorize,
    // then resume. This grant still lacks `scheduler/pause`, a capability the
    // earlier grant held and the schedule does not declare, so it shows that
    // the capability that blocked reauthorize above was the read capability the
    // schedule carries, not any removed scope.
    owner.revoke(&h);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let covering: Vec<&str> = OWNER_SCOPES
        .iter()
        .copied()
        .filter(|scope| *scope != "ryeos.execute.service.scheduler/pause")
        .collect();
    owner.grant(&h, &covering).await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/reauthorize",
            json!({"schedule_id": "narrowed-resume"}),
        )
        .await;
    let sealed = result(status, &body, "owner reauthorizes under the covering grant");
    let fire_ids_before = fire_ids(&h, &owner, "narrowed-resume").await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/resume",
            json!({"schedule_id": "narrowed-resume"}),
        )
        .await;
    result(status, &body, "owner resumes once authority holds");
    // The schedule now stands under the grant reauthorize sealed: a boundary
    // refuses a schedule whose pinned generation is not the grant on disk, so a
    // fire that goes out is judged against it. (Neither the fire record nor the
    // explain view carries the grant hash, so this is the closest the API
    // shows.) `sealed` must name a new hash, and the authority must read valid.
    assert_ne!(
        sealed["principal_grant_hash"], sealed["previous_principal_grant_hash"],
        "{sealed:#}"
    );
    let explained = explain_as(&h, &owner, "narrowed-resume", |_| true).await;
    assert_eq!(explained["authority"]["valid"], true, "{explained:#}");

    // Poll until a fire with a new id has gone out (dispatched or completed,
    // and not an authority refusal), so a slow runner is not a false failure.
    let deadline = settled_by(Duration::from_secs(60));
    loop {
        let (status, body) = owner
            .exec(
                &h,
                "service:scheduler/show_fires",
                json!({"schedule_id": "narrowed-resume"}),
            )
            .await;
        let fires = result(status, &body, "owner reads fire history");
        let went_out = fires["fires"].as_array().into_iter().flatten().any(|fire| {
            fire["fire_id"]
                .as_str()
                .is_some_and(|id| !fire_ids_before.iter().any(|before| before == id))
                && matches!(fire["status"].as_str(), Some("dispatched" | "completed"))
                && !fire["outcome"]
                    .as_str()
                    .is_some_and(|o| o.starts_with("authority"))
        });
        if went_out {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no new fire went out after the resume: {fires:#}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Renewing the owner's key keeps a live schedule firing, but never renews
/// its goal: a schedule whose lifetime is used up stays paused through a
/// renewal and cannot be resumed afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn renewing_the_key_does_not_renew_a_spent_schedule() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let mut registration = doctor_registration(&h, "spent-then-renewed", &project);
    registration["max_fires"] = json!(1);
    let (status, body) = owner
        .exec(&h, "service:scheduler/register", registration)
        .await;
    result(status, &body, "owner registers the one-fire schedule");
    let explained = explain_as(&h, &owner, "spent-then-renewed", |e| e["enabled"] == false).await;
    assert_eq!(
        explained["paused_reason"], "max_fires_reached",
        "{explained:#}"
    );
    let fires_before = fire_count(&h, &owner, "spent-then-renewed").await;

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let (status, body) = exec(
        &h,
        "service:identity/renew-key",
        json!({"fingerprint": owner.fingerprint()}),
    )
    .await;
    result(status, &body, "node renews the owner grant");

    let explained = explain_as(&h, &owner, "spent-then-renewed", |_| true).await;
    assert_eq!(explained["enabled"], false, "{explained:#}");
    assert_eq!(
        explained["paused_reason"], "max_fires_reached",
        "{explained:#}"
    );
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/resume",
            json!({"schedule_id": "spent-then-renewed"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert_eq!(code_of(&body), "schedule_lifetime_exhausted", "{body:#}");
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert_eq!(
        fire_count(&h, &owner, "spent-then-renewed").await,
        fires_before,
        "no fire after the renewal"
    );
}

/// How many fires the owner's history shows for the schedule.
async fn fire_count(h: &DaemonHarness, owner: &SecondPrincipal, schedule_id: &str) -> usize {
    let (status, body) = owner
        .exec(
            h,
            "service:scheduler/show_fires",
            json!({"schedule_id": schedule_id}),
        )
        .await;
    result(status, &body, "owner reads fire history")["fires"]
        .as_array()
        .map_or(0, Vec::len)
}

/// The fire ids the owner's history shows for the schedule.
async fn fire_ids(h: &DaemonHarness, owner: &SecondPrincipal, schedule_id: &str) -> Vec<String> {
    let (status, body) = owner
        .exec(
            h,
            "service:scheduler/show_fires",
            json!({"schedule_id": schedule_id}),
        )
        .await;
    result(status, &body, "owner reads fire history")["fires"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|fire| fire["fire_id"].as_str().map(str::to_owned))
        .collect()
}

/// How many fires the node's own caller sees for a schedule it registered.
async fn node_fire_count(h: &DaemonHarness, schedule_id: &str) -> usize {
    let (status, body) = exec(
        h,
        "service:scheduler/show_fires",
        json!({"schedule_id": schedule_id}),
    )
    .await;
    result(status, &body, "node reads fire history")["fires"]
        .as_array()
        .map_or(0, Vec::len)
}

// ── Run now, judged at the schedule's owner ───────────────────────────────

/// A schedule that does not come due while a test runs.
fn idle_doctor_registration(
    h: &DaemonHarness,
    schedule_id: &str,
    project: &std::path::Path,
) -> Value {
    let mut registration = doctor_registration(h, schedule_id, project);
    registration["expression"] = json!("3600");
    registration
}

fn scopes_with_run_now() -> Vec<&'static str> {
    let mut scopes = OWNER_SCOPES.to_vec();
    scopes.push("ryeos.execute.service.scheduler/run_now");
    scopes
}

#[tokio::test(flavor = "multi_thread")]
async fn run_now_is_refused_by_the_gate_to_a_key_without_its_capability() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    // The owner holds other scheduler capabilities, not run_now's.
    owner.grant(&h, OWNER_SCOPES).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            idle_doctor_registration(&h, "run-now-gated", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/run_now",
            json!({"schedule_id": "run-now-gated"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body:#}");
    assert!(
        body.to_string().contains("missing_required_capability"),
        "the gate names the missing capability: {body:#}"
    );
    // Nothing was fired.
    assert_eq!(fire_count(&h, &owner, "run-now-gated").await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn run_now_judges_the_registering_identitys_grant_as_it_stands() {
    let (h, _fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let owner = SecondPrincipal::new();
    owner.grant(&h, &scopes_with_run_now()).await;
    let project = doctor_project(&h);
    h.register_checkout_for_key(&owner.key, &project, "authority-schedule-project")
        .expect("register the owner's checkout");
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            idle_doctor_registration(&h, "run-now-narrowed", &project),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    // A new grant generation: the schedule's pinned generation is no longer
    // the current one, so its authority cannot hold at a fire. A grant
    // records its creation to the second, so wait out the second.
    owner.revoke(&h);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    owner.grant(&h, &scopes_with_run_now()).await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/run_now",
            json!({"schedule_id": "run-now-narrowed"}),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body:#}");
    assert!(
        body.to_string().contains("authority_changed"),
        "the refusal carries the outcome a timed fire records: {body:#}"
    );
    // Nothing was claimed, and the schedule was not paused.
    assert_eq!(fire_count(&h, &owner, "run-now-narrowed").await, 0);
    let explained = explain_as(&h, &owner, "run-now-narrowed", |e| {
        e.get("enabled").is_some()
    })
    .await;
    assert_eq!(explained["enabled"], true, "{explained:#}");
}

/// Registration refuses a schedule pinned to a snapshot its registrant cannot
/// reach, with the one typed code and before any schedule is written. A
/// registrant holding its capabilities at scope own cannot reach a hash no head
/// or retained run of its own holds; a registrant at scope any cannot reach a
/// hash this node does not hold. Both refuse alike.
#[tokio::test(flavor = "multi_thread")]
async fn a_schedule_cannot_register_a_snapshot_its_registrant_cannot_reach() {
    let (h, fixture) = DaemonHarness::start_fast_core_scheduling()
        .await
        .expect("start Core+Scheduling daemon");
    let project = doctor_project(&h);
    let pinned = |h: &DaemonHarness, id: &str| {
        let mut registration = doctor_registration(h, id, &project);
        registration["execution_policy"]["project"] = serde_json::to_value(
            ryeos_engine::execution_contract::ProjectExecutionPolicy::Pinned {
                source: ryeos_engine::execution_contract::PinnedSource::Snapshot {
                    hash: "a".repeat(64),
                },
                realization: ryeos_engine::execution_contract::PinnedRealization::ReadOnly,
                child_policy: ryeos_engine::execution_contract::ChildProjectPolicy::Inherit,
            },
        )
        .expect("encode the pinned project policy");
        registration
    };

    let own = SecondPrincipal::new();
    common::fast_fixture::write_member_key(
        &h.state_path,
        &own.key,
        &fixture.node,
        OWNER_SCOPES,
        &[],
    )
    .expect("admit a member with its scopes held at scope own");
    h.register_checkout_for_key(&own.key, &project, "authority-schedule-project")
        .expect("register the member's checkout");
    let (status, body) = own
        .exec(
            &h,
            "service:scheduler/register",
            pinned(&h, "unreachable-snapshot"),
        )
        .await;
    assert!(
        !status.is_success() && body.to_string().contains("pinned_snapshot_not_reachable"),
        "a scope-own registrant must be refused with the typed code: {status}: {body:#}"
    );
    let (status, _) = own
        .exec(
            &h,
            "service:scheduler/explain",
            json!({"schedule_id": "unreachable-snapshot"}),
        )
        .await;
    assert!(!status.is_success(), "no schedule was written");

    let any = SecondPrincipal::from_seed(0x7d);
    any.grant(&h, OWNER_SCOPES).await;
    h.register_checkout_for_key(&any.key, &project, "authority-schedule-project-any")
        .expect("register the second checkout");
    let (missing_status, missing_body) = any
        .exec(
            &h,
            "service:scheduler/register",
            pinned(&h, "missing-snapshot"),
        )
        .await;
    assert!(
        !missing_status.is_success()
            && missing_body
                .to_string()
                .contains("pinned_snapshot_not_reachable"),
        "a snapshot this node does not hold is refused alike: {missing_status}: {missing_body:#}"
    );
}
