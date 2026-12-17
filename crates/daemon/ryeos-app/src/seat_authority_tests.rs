use std::path::PathBuf;

use lillux::crypto::Ed25519SigningKey;
use ryeos_engine::trust::{
    SignerRecord, SignerRole, SignerScope, SignerStatus, TrustEvent, TrustEventKind, TrustStore,
    compute_fingerprint,
};
use ryeos_state::objects::{
    ChildProjectAuthorityPolicy, EnvironmentAuthority, ExecutionProjectAuthority,
    LiveAccessAuthority, LiveFilesystemConfinement, LiveProjectAccess, LiveProjectIntent,
    PinnedProjectRealization, ThreadStatus,
};
use ryeos_state::principal_id::PrincipalId;
use ryeos_state::project_identity::{
    LogicalProject, LogicalProjectAbsence, ProjectIdentity, ProjectName,
};

use super::*;

/// A node registry with four keys:
/// - `alpha_root`, retired, succeeded by `alpha_now` (one principal, rotated);
/// - `beta`, active, another principal;
/// - `revoked`, revoked.
struct Keys {
    trust: TrustStore,
    alpha_root: String,
    alpha_now: String,
    beta: String,
    revoked: String,
    alpha: PrincipalId,
    beta_principal: PrincipalId,
}

fn record(key: &Ed25519SigningKey, status: SignerStatus) -> SignerRecord {
    SignerRecord::new(
        &key.verifying_key(),
        "seat-authority-test",
        SignerRole::ProjectAuthor,
        SignerScope::authoring_default(),
        status,
    )
}

fn fp(key: &Ed25519SigningKey) -> String {
    compute_fingerprint(&key.verifying_key())
}

fn solo(fingerprint: &str) -> PrincipalId {
    ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(fingerprint)
        .unwrap()
        .principal
}

fn keys() -> Keys {
    let node = Ed25519SigningKey::from_seed(&[1u8; 32]).verifying_key();
    let alpha_root = Ed25519SigningKey::from_seed(&[2u8; 32]);
    let alpha_now = Ed25519SigningKey::from_seed(&[3u8; 32]);
    let beta = Ed25519SigningKey::from_seed(&[4u8; 32]);
    let revoked = Ed25519SigningKey::from_seed(&[5u8; 32]);
    let succeeded = TrustEvent {
        schema: "x".into(),
        seq: 1,
        previous: None,
        kind: TrustEventKind::Succeeded,
        signer: fp(&alpha_now),
        record_digest: String::new(),
        request_digest: String::new(),
        operator: String::new(),
        predecessor: Some(fp(&alpha_root)),
    };
    let trust = TrustStore::from_registry(
        node,
        vec![
            record(&alpha_root, SignerStatus::Retired),
            record(&alpha_now, SignerStatus::Active),
            record(&beta, SignerStatus::Active),
            record(&revoked, SignerStatus::Revoked),
        ],
    )
    .unwrap()
    .with_succession_chain(std::slice::from_ref(&succeeded));
    Keys {
        alpha: solo(&fp(&alpha_root)),
        beta_principal: solo(&fp(&beta)),
        alpha_root: format!("fp:{}", fp(&alpha_root)),
        alpha_now: format!("fp:{}", fp(&alpha_now)),
        beta: format!("fp:{}", fp(&beta)),
        revoked: format!("fp:{}", fp(&revoked)),
        trust,
    }
}

/// The identity a launch by `key` is stamped with: the one the key acted for
/// when it was active.
fn owner_of(key: &str) -> PrincipalId {
    let k = keys();
    if key == k.alpha_root || key == k.alpha_now {
        k.alpha
    } else if key == k.beta {
        k.beta_principal
    } else {
        solo(key.strip_prefix("fp:").unwrap())
    }
}

fn project(owner: &PrincipalId, name: &str) -> ProjectIdentity {
    ProjectIdentity::new(owner.clone(), name.parse::<ProjectName>().unwrap())
}

fn subject(
    requested_by: &str,
    project_authority: ExecutionProjectAuthority,
) -> AuthoritativeThreadSubject {
    AuthoritativeThreadSubject {
        thread_id: "T-subject".to_string(),
        chain_root_id: "T-subject".to_string(),
        kind: "tool".to_string(),
        item_ref: "tool:test/subject".to_string(),
        executor_ref: "native:test".to_string(),
        launch_mode: "wait".to_string(),
        current_site_id: "site:host".to_string(),
        origin_site_id: "site:host".to_string(),
        upstream_thread_id: None,
        project_root: None,
        created_at: "created".to_string(),
        updated_at: "updated".to_string(),
        started_at: None,
        finished_at: None,
        status: ThreadStatus::Running,
        requested_by: Some(requested_by.to_string()),
        owner: Some(owner_of(requested_by)),
        project_authority,
        admitted_launch_capsule_hash: None,
        result_project_snapshot_hash: None,
        result_workspace_output_capture_hash: None,
    }
}

fn live(root: &str, signer_project: LogicalProject) -> ExecutionProjectAuthority {
    ExecutionProjectAuthority::LiveProject {
        authority_id: "authority".to_string(),
        authored_project_identity: "project".to_string(),
        canonical_root: PathBuf::from(root),
        live_access: LiveAccessAuthority {
            access: LiveProjectAccess::ReadOnly,
            intent: LiveProjectIntent::Default,
            authorized_write_namespaces: Vec::new(),
            confinement: LiveFilesystemConfinement::UnconfinedHost,
        },
        environment: EnvironmentAuthority::None,
        capability_ceiling: Vec::new(),
        child_policy: ChildProjectAuthorityPolicy::Inherit,
        signer_project,
    }
}

fn pinned(signer_project: LogicalProject) -> ExecutionProjectAuthority {
    ExecutionProjectAuthority::PinnedGeneration {
        stable_project_identity: "project".to_string(),
        display_path: None,
        base_snapshot_hash: "a".repeat(64),
        snapshot_hash: "b".repeat(64),
        realization: PinnedProjectRealization::ReadOnly,
        workspace_outputs: None,
        environment: EnvironmentAuthority::None,
        capability_ceiling: Vec::new(),
        child_policy: ChildProjectAuthorityPolicy::Inherit,
        signer_project,
    }
}

fn absent() -> LogicalProject {
    LogicalProject::Absent(LogicalProjectAbsence::NotRegistered)
}

/// A seat reader built the only way a seat reader is built: through its
/// sealed binding. `seat` names the state wanted; only states a sealed
/// binding can produce are accepted.
fn reader(key: &str, seat: SeatProjectState) -> ThreadReader {
    sealed_reader(key, seat, false)
}

fn sealed_reader(key: &str, seat: SeatProjectState, project_authored: bool) -> ThreadReader {
    let (bound, sealed) = match &seat {
        SeatProjectState::Projectless => (false, absent()),
        SeatProjectState::Stated(identity) => (true, LogicalProject::Stated(identity.clone())),
        SeatProjectState::Absent(SeatProjectAbsence::Unregistered) => (true, absent()),
        SeatProjectState::Absent(SeatProjectAbsence::NoProjectName) => (
            true,
            LogicalProject::Absent(LogicalProjectAbsence::NoProjectName),
        ),
        other => panic!("a sealed seat binding never states {other:?}"),
    };
    let reader = ThreadReader::for_sealed_seat(key, bound, &sealed, project_authored);
    assert_eq!(reader.seat_project, seat);
    reader
}

/// The hole this closes: B's seat bound to A's checkout path read every
/// thread A launched there, because the roots were equal. A path is no
/// longer authority, so B reads none of them, whatever its seat states.
#[test]
fn another_principal_on_the_same_checkout_reads_none_of_its_threads() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    let stated = subject(
        &k.alpha_now,
        live("/work/alpha", LogicalProject::Stated(alpha.clone())),
    );
    let unstated = subject(&k.alpha_now, live("/work/alpha", absent()));
    for seat in [
        SeatProjectState::Stated(alpha.clone()),
        SeatProjectState::Absent(SeatProjectAbsence::Unregistered),
        SeatProjectState::Projectless,
    ] {
        let beta = reader(&k.beta, seat.clone());
        assert!(!beta.admits(&k.trust, &stated), "{seat:?}");
        assert!(!beta.admits(&k.trust, &unstated), "{seat:?}");
    }
    // B's own launch in that checkout is still B's.
    let own = subject(&k.beta, live("/work/alpha", absent()));
    assert!(
        reader(
            &k.beta,
            SeatProjectState::Absent(SeatProjectAbsence::Unregistered)
        )
        .admits(&k.trust, &own)
    );
}

/// A stated thread is read by any key that speaks for its owner now, so a
/// rotated principal keeps its pre-rotation threads, and the retired key
/// reads nothing. The same holds for pinned generations.
#[test]
fn a_rotated_principal_keeps_its_threads_and_the_retired_key_loses_them() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    for authority in [
        live("/work/alpha", LogicalProject::Stated(alpha.clone())),
        pinned(LogicalProject::Stated(alpha.clone())),
    ] {
        let launched_before_rotation = subject(&k.alpha_root, authority);
        for seat in [
            SeatProjectState::Stated(alpha.clone()),
            SeatProjectState::Projectless,
        ] {
            assert!(
                reader(&k.alpha_now, seat.clone()).admits(&k.trust, &launched_before_rotation),
                "{seat:?}"
            );
            assert!(
                !reader(&k.alpha_root, seat.clone()).admits(&k.trust, &launched_before_rotation),
                "{seat:?}"
            );
        }
    }
}

/// A seat bound to a project is a view of that project: it reads no thread
/// of another project, even one its own principal launched, and not one of
/// the same owner under another name.
#[test]
fn a_project_seat_reads_only_its_own_project() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    let other = project(&k.alpha, "other");
    let thread = subject(
        &k.alpha_now,
        live("/work/other", LogicalProject::Stated(other.clone())),
    );
    assert!(!reader(&k.alpha_now, SeatProjectState::Stated(alpha)).admits(&k.trust, &thread));
    assert!(reader(&k.alpha_now, SeatProjectState::Stated(other)).admits(&k.trust, &thread));
    // A seat bound to no project may read across its principal's projects.
    assert!(reader(&k.alpha_now, SeatProjectState::Projectless).admits(&k.trust, &thread));
}

/// A seat bound to a checkout that states no identity now (renamed, or its
/// registration lapsed) still reads a stated thread its identity owns, from
/// any active key of that identity, and no other identity's.
#[test]
fn an_absent_seat_reads_stated_threads_its_identity_owns() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    let thread = subject(
        &k.alpha_now,
        live("/work/alpha", LogicalProject::Stated(alpha.clone())),
    );
    for absence in [
        SeatProjectAbsence::NoProjectName,
        SeatProjectAbsence::Unregistered,
    ] {
        let seat = SeatProjectState::Absent(absence);
        assert!(
            reader(&k.alpha_now, seat.clone()).admits(&k.trust, &thread),
            "{absence:?}"
        );
        assert!(
            !reader(&k.beta, seat.clone()).admits(&k.trust, &thread),
            "{absence:?}"
        );
    }
    // Launched by the key since retired: the identity still owns it, so its
    // active key reads it and the retired key does not.
    let before_rotation = subject(
        &k.alpha_root,
        live("/work/alpha", LogicalProject::Stated(alpha)),
    );
    let seat = SeatProjectState::Absent(SeatProjectAbsence::NoProjectName);
    assert!(!reader(&k.alpha_root, seat.clone()).admits(&k.trust, &before_rotation));
    assert!(reader(&k.alpha_now, seat).admits(&k.trust, &before_rotation));
}

/// A thread with no project identity, a projectless thread, and a pinned
/// generation that states none are read by the active keys of the identity
/// that owns them, and by no other identity.
#[test]
fn unstated_threads_are_read_by_the_active_keys_of_their_owner_only() {
    let k = keys();
    for authority in [
        live("/work/folder", absent()),
        pinned(LogicalProject::Absent(
            LogicalProjectAbsence::ForeignHeadNotHeld,
        )),
        ExecutionProjectAuthority::PROJECTLESS,
    ] {
        let by_beta = subject(&k.beta, authority.clone());
        assert!(reader(&k.beta, SeatProjectState::Projectless).admits(&k.trust, &by_beta));
        assert!(!reader(&k.alpha_now, SeatProjectState::Projectless).admits(&k.trust, &by_beta));
        // A thread stamped with no identity is nobody's, its launcher's
        // included.
        let unstamped = AuthoritativeThreadSubject {
            owner: None,
            ..by_beta.clone()
        };
        assert!(!reader(&k.beta, SeatProjectState::Projectless).admits(&k.trust, &unstamped));
        // Rotation carries an unstated thread: its owner is an identity.
        let by_root = subject(&k.alpha_root, authority.clone());
        assert!(reader(&k.alpha_now, SeatProjectState::Projectless).admits(&k.trust, &by_root));
        assert!(!reader(&k.alpha_root, SeatProjectState::Projectless).admits(&k.trust, &by_root));
        let by_revoked = subject(&k.revoked, authority);
        assert!(!reader(&k.revoked, SeatProjectState::Projectless).admits(&k.trust, &by_revoked));
    }
}

/// A source a project-authored item declared reads live threads of its
/// seat's own stated project, and nothing else: no unstated, pinned or
/// projectless thread, even its own launcher's.
#[test]
fn a_project_authored_source_is_confined_to_its_seat_project() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    let source = sealed_reader(&k.alpha_now, SeatProjectState::Stated(alpha.clone()), true);
    assert!(source.admits(
        &k.trust,
        &subject(
            &k.alpha_now,
            live("/work/alpha", LogicalProject::Stated(alpha.clone()))
        )
    ));
    for authority in [
        live("/work/alpha", absent()),
        live(
            "/work/other",
            LogicalProject::Stated(project(&k.alpha, "other")),
        ),
        pinned(LogicalProject::Stated(alpha.clone())),
        ExecutionProjectAuthority::PROJECTLESS,
    ] {
        assert!(
            !source.admits(&k.trust, &subject(&k.alpha_now, authority.clone())),
            "{authority:?}"
        );
    }
    let projectless_source = sealed_reader(&k.alpha_now, SeatProjectState::Projectless, true);
    assert!(!projectless_source.admits(
        &k.trust,
        &subject(
            &k.alpha_now,
            live("/work/alpha", LogicalProject::Stated(alpha))
        )
    ));
}

/// Another principal's stated thread is never read through speaks_for.
#[test]
fn another_principal_never_speaks_for_the_owner() {
    let k = keys();
    let beta_project = project(&k.beta_principal, "beta");
    let thread = subject(
        &k.beta,
        live("/work/beta", LogicalProject::Stated(beta_project.clone())),
    );
    assert!(
        reader(&k.beta, SeatProjectState::Stated(beta_project.clone())).admits(&k.trust, &thread)
    );
    assert!(
        !reader(&k.alpha_now, SeatProjectState::Stated(beta_project)).admits(&k.trust, &thread)
    );
    assert!(!reader(&k.alpha_now, SeatProjectState::Projectless).admits(&k.trust, &thread));
}

/// The wire form the client reducer matches on.
#[test]
fn seat_project_state_serializes_as_state_project_absence() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    let cases = [
        (
            SeatProjectState::Stated(alpha.clone()),
            serde_json::json!({"state": "stated", "project": alpha.to_string()}),
        ),
        (
            SeatProjectState::Absent(SeatProjectAbsence::OwnerKeyNotActive),
            serde_json::json!({"state": "absent", "absence": "owner_key_not_active"}),
        ),
        (
            SeatProjectState::Absent(SeatProjectAbsence::CheckoutNameChanged),
            serde_json::json!({"state": "absent", "absence": "checkout_name_changed"}),
        ),
        (
            SeatProjectState::Projectless,
            serde_json::json!({"state": "projectless"}),
        ),
    ];
    for (state, wire) in cases {
        assert_eq!(serde_json::to_value(&state).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<SeatProjectState>(wire).unwrap(),
            state
        );
    }
    for absence in [
        SeatProjectAbsence::Unregistered,
        SeatProjectAbsence::OwnerKeyNotActive,
        SeatProjectAbsence::NoProjectName,
        SeatProjectAbsence::CheckoutNameChanged,
    ] {
        assert_eq!(
            serde_json::to_value(absence).unwrap(),
            serde_json::json!(absence.code())
        );
    }
    for malformed in [
        serde_json::json!({"state": "stated"}),
        serde_json::json!({"state": "absent", "project": alpha.to_string(), "absence": "unregistered"}),
        serde_json::json!({"state": "projectless", "absence": "unregistered"}),
        serde_json::json!({"state": "projectless", "extra": true}),
    ] {
        assert!(
            serde_json::from_value::<SeatProjectState>(malformed.clone()).is_err(),
            "{malformed}"
        );
    }
}

/// Each outcome of the live check reaches its own seat state, and a checkout
/// that now resolves to another identity than the binding recorded is not
/// that project any more.
#[test]
fn live_outcomes_map_to_seat_states() {
    let k = keys();
    let alpha = project(&k.alpha, "alpha");
    let renamed = project(&k.alpha, "renamed");
    assert_eq!(
        seat_state_from_outcome(Some(&alpha), LiveSignerOutcome::Stated(alpha.clone())).unwrap(),
        SeatProjectState::Stated(alpha.clone())
    );
    assert_eq!(
        seat_state_from_outcome(Some(&alpha), LiveSignerOutcome::Stated(renamed.clone())).unwrap(),
        SeatProjectState::Absent(SeatProjectAbsence::Unregistered)
    );
    // A checkout sealed with no identity states whatever it is registered as.
    assert_eq!(
        seat_state_from_outcome(None, LiveSignerOutcome::Stated(renamed.clone())).unwrap(),
        SeatProjectState::Stated(renamed.clone())
    );
    // The registration-only judgement never answers no_live_write; a seat
    // refuses it rather than folding it into another state.
    assert!(seat_state_from_outcome(Some(&alpha), LiveSignerOutcome::NoLiveWrite).is_err());
    for (outcome, absence) in [
        (
            LiveSignerOutcome::NotRegistered,
            SeatProjectAbsence::Unregistered,
        ),
        (
            LiveSignerOutcome::OwnerKeyNotActive,
            SeatProjectAbsence::OwnerKeyNotActive,
        ),
        (
            LiveSignerOutcome::NoProjectName,
            SeatProjectAbsence::NoProjectName,
        ),
        (
            LiveSignerOutcome::CheckoutNameChanged {
                checkout: PathBuf::from("/work/alpha"),
                registered: alpha.clone(),
                declared: "renamed".parse().unwrap(),
            },
            SeatProjectAbsence::CheckoutNameChanged,
        ),
    ] {
        assert_eq!(
            seat_state_from_outcome(Some(&alpha), outcome).unwrap(),
            SeatProjectState::Absent(absence)
        );
    }
    assert_eq!(
        SeatProjectState::from_sealed(true, &LogicalProject::Stated(alpha.clone())),
        SeatProjectState::Stated(alpha)
    );
    assert_eq!(
        SeatProjectState::from_sealed(true, &absent()),
        SeatProjectState::Absent(SeatProjectAbsence::Unregistered)
    );
    assert_eq!(
        SeatProjectState::from_sealed(
            true,
            &LogicalProject::Absent(LogicalProjectAbsence::NoProjectName)
        ),
        SeatProjectState::Absent(SeatProjectAbsence::NoProjectName)
    );
    assert_eq!(
        SeatProjectState::from_sealed(
            false,
            &LogicalProject::Absent(LogicalProjectAbsence::Projectless)
        ),
        SeatProjectState::Projectless
    );
}

/// A signed key's reader is exactly the value the operator's seat read as
/// before readers could only be built here: its `fp:` key, no seat project,
/// not a project-authored source.
#[test]
fn a_signed_key_reads_as_its_key_with_no_seat() {
    let key = format!("fp:{}", "c3".repeat(32));
    let reader = ThreadReader::for_signed_key(&key);
    assert_eq!(reader.key.as_bytes(), key.as_bytes());
    assert_eq!(reader.seat_project, SeatProjectState::Projectless);
    assert!(!reader.project_authored_source);
}

/// A bare fingerprint is read in its `fp:` form, the form thread subjects
/// and owners name keys in.
#[test]
fn a_bare_fingerprint_is_normalised_to_its_fp_form() {
    let bare = "c3".repeat(32);
    assert_eq!(
        ThreadReader::for_signed_key(&bare),
        ThreadReader::for_signed_key(&format!("fp:{bare}"))
    );
}
