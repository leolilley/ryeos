use super::*;
use crate::act_applier::{ActRefusal, Admission, Applier};
use crate::authority_log::trim::Retention;
use crate::bundle_admission::{
    BUNDLE_ROLES_DIR, CommandRegistrationPolicy, Installer, ROLE_CHANGE_NOT_AUTHORIZED,
    admit_installed_bundle, role_change_capability, role_changes,
};
use crate::grant_body::PrincipalId;
use crate::state_lock::{StateLock, default_lock_path};
use ryeos_runtime::grant_check::{CallerGrant, EntrySource, GrantEntry, Judged, Scope};

const RETENTION: Retention = Retention {
    body_retention_secs: 1_000,
    envelope_retention_secs: 1_000,
    max_bytes: 1 << 30,
};

fn installer_holding(capabilities: &[String]) -> Installer {
    let identity: PrincipalId = format!("pid:v1:{}", "cd".repeat(32)).parse().unwrap();
    Installer {
        identity: identity.clone(),
        grant: CallerGrant {
            identity: Some(identity),
            entries: capabilities
                .iter()
                .map(|name| GrantEntry {
                    capability: name.clone(),
                    scope: Scope::Any,
                    resources: None,
                    conditions: Judged::Met,
                    source: EntrySource::Direct,
                })
                .collect(),
        },
    }
}

fn schedule(id: &str) -> ScheduleSource {
    ScheduleSource {
        id: id.to_owned(),
        bytes: format!("# signed\nschedule_id: {id}\n").into_bytes(),
    }
}

#[test]
fn the_install_act_writes_its_schedules_with_its_record_or_none_of_them() {
    let dir = tempfile::tempdir().unwrap();
    let lock = StateLock::acquire(&default_lock_path(dir.path())).unwrap();
    let key = lillux::crypto::signing_key_from_seed(&[1; 32]);
    let applier = Applier {
        authorized_keys_dir: None,
        app_root: dir.path(),
        held: &lock,
        node_key: &key,
        retention: Some(&RETENTION),
        now: 10,
    };
    let bundle = tempfile::tempdir().unwrap();
    let roles_dir = bundle.path().join(BUNDLE_ROLES_DIR);
    std::fs::create_dir_all(&roles_dir).unwrap();
    std::fs::write(roles_dir.join("reader.yaml"), "x").unwrap();
    let changes = role_changes(None, bundle.path()).unwrap();
    let policy = CommandRegistrationPolicy {
        claim_rules: Vec::new(),
        system_source_caps: Vec::new(),
    };
    let schedules = [schedule("nightly"), schedule("hourly")];
    let admit = |installer: &Installer| {
        admit_installed_bundle(
            &applier,
            Admission::Gated,
            installer,
            &policy,
            "demo",
            bundle.path(),
            &changes,
            &schedules,
        )
    };
    let source = |id: &str| dir.path().join(schedule_source_relative_path(id));

    // A refused install writes none of its schedules.
    let refused = admit(&installer_holding(&[])).unwrap_err();
    assert!(matches!(
        refused,
        ActRefusal::Refused {
            code: ROLE_CHANGE_NOT_AUTHORIZED,
            ..
        }
    ));
    assert!(!source("nightly").exists() && !source("hourly").exists());
    assert!(applier.entries().unwrap().is_empty());

    admit(&installer_holding(&[role_change_capability()])).unwrap();
    for schedule in &schedules {
        assert_eq!(std::fs::read(source(&schedule.id)).unwrap(), schedule.bytes);
    }
    let entries = applier.entries().unwrap();
    assert_eq!(
        entries.len(),
        1,
        "one act holds the record and its schedules"
    );
    let body = entries[0].body.as_ref().expect("the body is kept");
    assert_eq!(
        body.act[SCHEDULES_FIELD],
        serde_json::json!(["nightly", "hourly"])
    );
    let files = body.act["files"].to_string();
    for id in ["nightly", "hourly"] {
        assert!(files.contains(&format!("{id}.yaml")), "{files}");
    }
}
