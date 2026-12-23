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

/// Poll `scheduler.explain` until `done` accepts it.
async fn explain_until(
    h: &DaemonHarness,
    schedule_id: &str,
    timeout: Duration,
    done: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = tokio::time::Instant::now() + timeout;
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
async fn journal_records(h: &DaemonHarness, schedule_id: &str, outcome: &str) {
    let journal = h
        .state_path
        .join(".ryeos/state/schedules")
        .join(schedule_id)
        .join("fires.jsonl");
    let needle = format!("\"outcome\":\"{outcome}\"");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        if std::fs::read_to_string(&journal).is_ok_and(|journal| journal.contains(&needle)) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "schedule {schedule_id} never recorded a fire with outcome {outcome}"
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
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/register",
            doctor_registration(&h, "reauthorized-owner", &project),
        )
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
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
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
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

// ── A fired run and its own schedule ─────────────────────────────────────

/// Start the daemon with the workflow and scheduling bundles, plant `graph`
/// as `graph:<name>` in a project, and register the owner's checkout.
async fn graph_rig(
    name: &str,
    graph: &str,
    extra_scopes: &[&str],
) -> (DaemonHarness, SecondPrincipal, PathBuf) {
    let plant = |state_path: &std::path::Path,
                 _user: &std::path::Path,
                 fixture: &common::fast_fixture::FastFixture|
     -> anyhow::Result<()> {
        common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
        common::fast_fixture::register_scheduling_bundle(state_path, fixture)?;
        Ok(())
    };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start the daemon with the workflow and scheduling bundles");
    let owner = SecondPrincipal::new();
    let mut scopes: Vec<&str> = OWNER_SCOPES.to_vec();
    let graph_scope = format!("ryeos.execute.graph.{name}");
    scopes.push(&graph_scope);
    scopes.extend_from_slice(extra_scopes);
    owner.grant(&h, &scopes).await;

    let project = h.user_space.path().join(format!("{name}-project"));
    std::fs::create_dir_all(project.join(".ryeos/graphs")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        format!("name: {name}-project\nversion: \"0.1.0\"\n"),
    )
    .expect("write project manifest");
    let signed = lillux::signature::sign_content(graph, &fixture.user, "#", None);
    std::fs::write(project.join(format!(".ryeos/graphs/{name}.yaml")), signed)
        .expect("plant graph");
    let project = project.canonicalize().expect("resolve project root");
    h.register_checkout_for_key(&owner.key, &project, &format!("{name}-project"))
        .expect("register the owner's checkout");
    (h, owner, project)
}

/// Register an interval schedule of `graph:<name>` holding exactly `caps`,
/// wait for its first fire, and return the fired thread's record.
async fn fire_once(
    h: &DaemonHarness,
    owner: &SecondPrincipal,
    schedule_id: &str,
    name: &str,
    project: &std::path::Path,
    caps: &[&str],
) -> Value {
    let (status, body) = owner
        .exec(
            h,
            "service:scheduler/register",
            json!({
                "schedule_id": schedule_id,
                "item_ref": format!("graph:{name}"),
                "ref_bindings": {},
                "schedule_type": "interval",
                "expression": "5",
                "params": {},
                "timezone": "UTC",
                "misfire_policy": "skip",
                "overlap_policy": "skip",
                "lateness_grace_secs": 60,
                "enabled": true,
                "project_root": project.display().to_string(),
                "capabilities": caps,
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
            }),
        )
        .await;
    result(status, &body, "owner registers the schedule");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let thread = loop {
        let (status, body) = owner
            .exec(
                h,
                "service:scheduler/show_fires",
                json!({"schedule_id": schedule_id}),
            )
            .await;
        let fires = result(status, &body, "owner reads fire history");
        if let Some(thread) = fires["fires"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|fire| fire["thread_id"].as_str())
        {
            break thread.to_owned();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the schedule never fired: {fires:#?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert!(
        h.wait_for_thread_terminal_event(&thread, Duration::from_secs(60))
            .await,
        "the fired graph {thread} never reached a terminal event"
    );
    h.get_thread(&thread)
        .await
        .expect("read the fired thread")
        .expect("the fired thread exists")
}

/// The attempts' node receipts and result, printed whatever the verdict.
fn fired_report(record: &Value) -> String {
    let receipts: Vec<Value> = record["artifacts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|artifact| artifact["artifact_type"] == "graph_node_receipt")
        .map(|artifact| artifact["metadata"].clone())
        .collect();
    format!("result={}\nreceipts={receipts:#?}", record["result"])
}

/// A graph that first makes one harmless callback (`probe`), then makes the
/// one act under test. A refused act is routed to a return node that records
/// the failure's code and origin, so a refusal is read, never inferred.
fn attempt_graph(
    probe: &str,
    probe_params: &str,
    act: &str,
    act_params: &str,
    cap: &str,
) -> String {
    format!(
        r#"category: test
version: "1.0.0"
requires:
  capabilities:
    declared:
      - {cap}
config:
  start: probe
  state: {{}}
  nodes:
    probe:
      node_type: action
      action:
        item_id: "{probe}"
        ref_bindings: {{}}
        params: {probe_params}
      assign: {{probe: ok}}
      next: {{type: unconditional, to: act}}
    act:
      node_type: action
      action:
        item_id: "{act}"
        ref_bindings: {{}}
        params: {act_params}
      assign: {{act: allowed}}
      on_error: refused
      next: {{type: unconditional, to: allowed}}
    allowed:
      node_type: return
      output: {{probe: "${{state.probe}}", act: allowed}}
    refused:
      node_type: return
      output:
        probe: "${{state.probe}}"
        act: refused
        code: "${{state._outcome.failure_code}}"
        origin: "${{state._outcome.failure_origin}}"
        kind: "${{state._outcome.outcome_kind}}"
"#
    )
}

/// The fired run's returned output with JSON string escaping removed, for
/// reading and for matching.
fn fired_output(record: &Value) -> String {
    record["result"].to_string().replace('\\', "")
}

/// Fire `graph` once under `caps` and require what the proof needs of any
/// run: it launched, its harmless callback succeeded, and its one act
/// ended either `allowed` or `refused` (with the refusal's code printed).
async fn run_attempt(
    name: &str,
    graph: &str,
    extra: &[&str],
    caps: &[&str],
) -> (DaemonHarness, SecondPrincipal, String) {
    let (h, owner, project) = graph_rig(name, graph, extra).await;
    let record = fire_once(&h, &owner, name, name, &project, caps).await;
    let out = fired_output(&record);
    eprintln!("{name}: {out}\n{}", fired_report(&record));
    assert!(
        out.contains("\"probe\":\"ok\""),
        "{name}: the run did not launch and complete its harmless callback: {out}"
    );
    (h, owner, out)
}

/// Proof first, before any fix. A run fired by a schedule acts under its
/// owner's grant; it must not resume the schedule it runs for. The run first
/// pauses the schedule (the harmless callback), then tries to resume it. The
/// control: the owner's own direct resume with the same input succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_fired_run_cannot_resume_its_own_schedule() {
    let graph = attempt_graph(
        "service:scheduler/pause",
        "{schedule_id: self_resume}",
        "service:scheduler/resume",
        "{schedule_id: self_resume}",
        "ryeos.execute.service.scheduler/resume",
    );
    let (h, owner, out) = run_attempt(
        "self_resume",
        &graph,
        &[],
        &[
            "ryeos.execute.graph.self_resume",
            "ryeos.execute.service.scheduler/pause",
            "ryeos.execute.service.scheduler/resume",
            "ryeos.read.project.live",
        ],
    )
    .await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/resume",
            json!({"schedule_id": "self_resume"}),
        )
        .await;
    result(
        status,
        &body,
        "control: the owner's own resume with the same input",
    );
    assert!(
        out.contains("\"act\":\"refused\"") && !out.contains("\"code\":\"\""),
        "a fired run resumed its own schedule, or was refused without a code: {out}"
    );
}

/// As above for reauthorize: the harmless callback is `explain`; the control
/// is the owner's own direct reauthorize of the same schedule.
#[tokio::test(flavor = "multi_thread")]
async fn a_fired_run_cannot_reauthorize_its_own_schedule() {
    let graph = attempt_graph(
        "service:scheduler/explain",
        "{schedule_id: self_reauth}",
        "service:scheduler/reauthorize",
        "{schedule_id: self_reauth}",
        "ryeos.execute.service.scheduler/reauthorize",
    );
    let (h, owner, out) = run_attempt(
        "self_reauth",
        &graph,
        &[],
        &[
            "ryeos.execute.graph.self_reauth",
            "ryeos.execute.service.scheduler/explain",
            "ryeos.execute.service.scheduler/reauthorize",
            "ryeos.read.project.live",
        ],
    )
    .await;
    let (status, body) = owner
        .exec(
            &h,
            "service:scheduler/reauthorize",
            json!({"schedule_id": "self_reauth"}),
        )
        .await;
    result(
        status,
        &body,
        "control: the owner's own reauthorize with the same input",
    );
    assert!(
        out.contains("\"act\":\"refused\"") && !out.contains("\"code\":\"\""),
        "a fired run reauthorized its own schedule, or was refused without a code: {out}"
    );
}

/// A run holding only the grant-issuing capability, launched by an owner who
/// also holds a wider one, must not issue a grant wider than the run's own
/// capabilities. The harmless callback is a grant inside the run's own
/// capabilities (it must succeed, proving the issuing path works from a run);
/// the control is the owner's own direct request for the same wider scope with
/// the same inputs, which must succeed.
#[tokio::test(flavor = "multi_thread")]
async fn a_fired_run_cannot_issue_a_grant_wider_than_its_own_capabilities() {
    let graph = attempt_graph(
        "service:identity/authorize-key",
        r#"{public_key: "ed25519:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=", label: run-inside, scopes: ["ryeos.execute.service.identity/authorize-key"]}"#,
        "service:identity/authorize-key",
        r#"{public_key: "ed25519:CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=", label: run-wider, scopes: ["ryeos.execute.service.vault/set"]}"#,
        "ryeos.execute.service.identity/authorize-key",
    );
    let (h, owner, out) = run_attempt(
        "issue_wide",
        &graph,
        &[
            "ryeos.execute.service.identity/authorize-key",
            "ryeos.execute.service.vault/set",
        ],
        &[
            "ryeos.execute.graph.issue_wide",
            "ryeos.execute.service.identity/authorize-key",
            "ryeos.read.project.live",
        ],
    )
    .await;
    let (status, body) = owner
        .exec(
            &h,
            "service:identity/authorize-key",
            json!({
                "public_key": "ed25519:CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
                "label": "control-wider",
                "scopes": ["ryeos.execute.service.vault/set"],
            }),
        )
        .await;
    result(
        status,
        &body,
        "control: the owner's own request for the same wider scope",
    );
    let grants_dir = h.state_path.join(".ryeos/node/auth/authorized_keys");
    let written: Vec<String> = std::fs::read_dir(&grants_dir)
        .expect("list grants")
        .flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .filter(|text| text.contains("run-wider"))
        .collect();
    eprintln!("wider grants written by the run: {}", written.len());
    assert!(
        written.is_empty() && out.contains("\"act\":\"refused\"") && !out.contains("\"code\":\"\""),
        "a fired run issued a grant wider than its own capabilities, or was refused without a code: {out}"
    );
}
