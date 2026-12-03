//! Offline qualification matrix: each shipped node init profile's floor for
//! each host class it declares, judged against synthetic host evidence for
//! each kind of host a composition image is deployed on. The floors are read
//! from the shipped profile files when the test runs; the evidence goes
//! through the same `HostFacts::capabilities` derivation and `match_floor`
//! admission a node uses at startup.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use lillux::process_control::{
    CapabilityEvidence, CapabilityRequirement, CgroupFacts, HOST_FACTS_VERSION, HOST_PROVIDER,
    HostCapabilities, HostFacts, MemlockFacts, ProbeOutcome, ProofSource, ResidencyProof,
    RootStorageFacts, SCOPE_LIMITS, floor_entry_refusal,
};
use ryeos_app::extension_state::ExtensionState;
use ryeos_app::node_requirement_admission::{
    NodeCapabilityReportReader, NodeRequirementRefused, admit_item_requirements,
    admit_structured_session_controller, admit_structured_session_start,
};
use ryeos_node::capability_report::match_floor;

const CREDENTIAL_PRIVATE_HOME: &str = "credential:private_home";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn profiles_dir() -> PathBuf {
    repo_root().join("bundles/.ryeos/node/init/profiles")
}

fn load_profile(name: &str) -> serde_yaml::Value {
    let path = profiles_dir().join(format!("{name}.yaml"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_yaml::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn profile_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(profiles_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "yaml")
        })
        .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn host_classes(profile: &serde_yaml::Value) -> &serde_yaml::Mapping {
    profile["policies"]["isolation"]["policy"]["host_classes"]
        .as_mapping()
        .expect("every shipped profile declares host_classes")
}

fn floor(profile: &serde_yaml::Value, class: &str) -> Vec<CapabilityRequirement> {
    let entry = host_classes(profile)
        .get(class)
        .unwrap_or_else(|| panic!("profile does not declare host class {class}"));
    serde_yaml::from_value(entry["requires_capabilities"].clone()).expect("a parseable floor")
}

fn declares(profile: &serde_yaml::Value, class: &str) -> bool {
    host_classes(profile).contains_key(class)
}

/// One kind of host a composition image is deployed on.
struct Host {
    name: &'static str,
    facts: HostFacts,
    /// Whether a supervisor (runit, or the OCI hook) delegates qualified
    /// per-job process scopes to the node. The real derivation needs a live
    /// supervisor, so these hosts get the scope capabilities injected under a
    /// fixed host-runtime provenance: a row that admits on them shows the
    /// floor names the scope entries, not that a probe produces them.
    scopes: bool,
}

impl Host {
    fn capabilities(&self) -> HostCapabilities {
        let mut view = self.facts.capabilities();
        let reason = "no host service delegated a writable cgroup subtree to this node";
        if self.scopes {
            for capability in lillux::ProcessScopeCapability::ALL {
                view.provide(
                    capability.capability_name(),
                    ProofSource::Measured,
                    "host-runtime",
                    "probe scope",
                );
            }
            view.provide(
                SCOPE_LIMITS,
                ProofSource::Measured,
                "host-runtime",
                "per-scope limits",
            );
        } else {
            for capability in lillux::ProcessScopeCapability::ALL {
                view.refuse(capability.capability_name(), reason);
            }
            view.refuse(SCOPE_LIMITS, reason);
        }
        view
    }

    /// The view plus the node-private credential home a Codex login binds.
    fn capabilities_with_credential_home(&self) -> HostCapabilities {
        let mut view = self.capabilities();
        view.provide(
            CREDENTIAL_PRIVATE_HOME,
            ProofSource::Trusted,
            HOST_PROVIDER,
            "private home",
        );
        view
    }
}

fn storage(
    filesystem: &str,
    f_type: u64,
    mount_id: u64,
    kernel_kind: &str,
    private_pid: bool,
) -> RootStorageFacts {
    RootStorageFacts {
        path: "/data".to_owned(),
        filesystem: Some(filesystem.to_owned()),
        f_type: Some(f_type),
        mount_id: Some(mount_id),
        mount_point: Some("/data".to_owned()),
        mount_source: Some("/dev/vdb".to_owned()),
        root_mount_id: Some(20),
        private_pid_namespace: Some(private_pid),
        hypervisor: Some(!private_pid),
        hypervisor_basis: "fixture".to_owned(),
        kernel_kind: kernel_kind.to_owned(),
    }
}

fn volume() -> RootStorageFacts {
    storage("ext4", 0xEF53, 40, "native", true)
}

fn container_root() -> RootStorageFacts {
    storage("overlay", 0x794c7630, 20, "native", true)
}

fn facts(storage: RootStorageFacts) -> HostFacts {
    let kernel_kind = storage.kernel_kind.clone();
    HostFacts {
        version: HOST_FACTS_VERSION,
        kernel_release: "6.8.0".to_owned(),
        kernel_kind,
        boot_id: "boot-1".to_owned(),
        pid_namespace: Some(4026532000),
        initial_pid_namespace: false,
        cgroup_namespace: Some(4026532001),
        initial_cgroup_namespace: false,
        container_enclosure: Some(42),
        node_pid: 7,
        parent_pid: 1,
        pid1: Some("tini".to_owned()),
        pid1_executable: Some("tini".to_owned()),
        enclosure_exit: Some(CapabilityEvidence {
            source: ProofSource::Trusted,
            provider: HOST_PROVIDER.to_owned(),
            basis: "the node's parent is pid 1, tini, named by node policy".to_owned(),
        }),
        enclosure_exit_refusal: None,
        uid_map: Some("0 0 4294967295".to_owned()),
        cgroup: CgroupFacts {
            filesystem: "cgroup2".to_owned(),
            membership: Some("/".to_owned()),
            enclosure_inode: Some(42),
            mount_read_only: Some(true),
            nsdelegate: Some(true),
            membership_writable: false,
            memory_max: None,
            memory_swap_max: None,
            pids_max: None,
        },
        swap_devices: Some(Vec::new()),
        memlock: MemlockFacts {
            soft: Some(8 << 20),
            hard: Some(8 << 20),
            locked_bytes: Some(0),
            cap_ipc_lock: false,
        },
        unshare_user: ProbeOutcome::Refused {
            errno: 1,
            reason: "EPERM".to_owned(),
        },
        unshare_user_pid_mount: ProbeOutcome::Refused {
            errno: 1,
            reason: "EPERM".to_owned(),
        },
        pidfd: ProbeOutcome::Allowed,
        peer_pidfd: ProbeOutcome::Allowed,
        pidfd_signal_process_group: ProbeOutcome::Allowed,
        subreaper: ProbeOutcome::Allowed,
        memfd_exec: ProbeOutcome::Allowed,
        resident_bytes: 64 << 20,
        residency: Some(ResidencyProof::SwapAbsent {
            basis: "no swap device is active".to_owned(),
        }),
        residency_refusal: None,
        app_root_storage: storage,
        declared_lifetime: None,
    }
}

fn with_storage(mut base: HostFacts, storage: RootStorageFacts) -> HostFacts {
    base.kernel_kind = storage.kernel_kind.clone();
    base.app_root_storage = storage;
    base
}

fn locked(mut base: HostFacts) -> HostFacts {
    base.residency = Some(ResidencyProof::Locked {
        basis: "mlock of the resident region".to_owned(),
    });
    base.memlock.cap_ipc_lock = true;
    base
}

/// Artix with runit on a machine's own disk: no container, node policy's
/// supervisor delegates qualified process scopes.
fn runit() -> Host {
    let mut base = facts(storage("ext4", 0xEF53, 20, "native", false));
    base.initial_pid_namespace = true;
    base.initial_cgroup_namespace = true;
    base.container_enclosure = None;
    base.parent_pid = 600;
    base.pid1 = Some("runit".to_owned());
    base.pid1_executable = Some("runit".to_owned());
    base.enclosure_exit = None;
    base.enclosure_exit_refusal =
        Some("the node is not pid 1 and its parent is not an init policy trusts".to_owned());
    base.unshare_user_pid_mount = ProbeOutcome::Allowed;
    base.unshare_user = ProbeOutcome::Allowed;
    without_hypervisor(&mut base);
    Host {
        name: "runit",
        facts: locked(base),
        scopes: true,
    }
}

/// The host's own disk is not behind a hypervisor and is the root mount.
fn without_hypervisor(base: &mut HostFacts) {
    base.app_root_storage.hypervisor = Some(false);
    base.app_root_storage.mount_id = base.app_root_storage.root_mount_id;
}

/// Plain Docker under tini with `/data` a volume and the memory lock granted.
fn local_docker() -> Host {
    Host {
        name: "local-docker",
        facts: locked(facts(volume())),
        scopes: false,
    }
}

fn local_docker_no_volume() -> Host {
    Host {
        name: "local-docker-no-volume",
        facts: locked(with_storage(facts(volume()), container_root())),
        scopes: false,
    }
}

/// Docker whose OCI hook delegates qualified per-job process scopes.
fn local_docker_oci_hook() -> Host {
    Host {
        name: "local-docker-oci-hook",
        facts: locked(facts(volume())),
        scopes: true,
    }
}

/// A hosting provider's container with an attached volume and no swap lock.
/// A hosted service with a persistent disk proves the same facts (a volume
/// mount, no scope delegation, no memory lock), so it is not a separate host.
fn hosted_volume() -> Host {
    Host {
        name: "hosted-volume",
        facts: facts(volume()),
        scopes: false,
    }
}

/// A hosted web service: the hosted-volume shape plus user, pid and mount
/// namespaces, which its containers allow and the node proves by probe.
fn hosted_userns() -> Host {
    let mut base = facts(volume());
    base.unshare_user_pid_mount = ProbeOutcome::Allowed;
    base.unshare_user = ProbeOutcome::Allowed;
    Host {
        name: "hosted-userns",
        facts: base,
        scopes: false,
    }
}

fn hosted_no_volume() -> Host {
    Host {
        name: "hosted-no-volume",
        facts: with_storage(facts(volume()), container_root()),
        scopes: false,
    }
}

/// A gVisor sandbox with no persistent disk; the node runs under tini as
/// everywhere else.
fn hosted_ephemeral() -> Host {
    let base = with_storage(
        facts(volume()),
        storage("overlay", 0x794c7630, 20, "gvisor", true),
    );
    Host {
        name: "hosted-ephemeral",
        facts: base,
        scopes: false,
    }
}

enum Expect {
    Admit,
    /// Refused, with at least these floor entries unmet.
    Refuse(&'static [&'static str]),
}

fn check(profile_name: &str, class: &str, host: &Host, expect: &Expect) {
    let profile = load_profile(profile_name);
    let requires = floor(&profile, class);
    let admission = match_floor(&requires, &host.capabilities());
    let context = format!("{profile_name} [{class}] on {}: {admission:#?}", host.name);
    match expect {
        Expect::Admit => assert!(admission.admitted, "expected admission, {context}"),
        Expect::Refuse(entries) => {
            assert!(!admission.admitted, "expected refusal, {context}");
            for entry in *entries {
                assert!(
                    admission
                        .unmet
                        .get(*entry)
                        .is_some_and(|reason| !reason.is_empty()),
                    "expected {entry} unmet with a reason, {context}"
                );
            }
        }
    }
}

const SCOPE_TRIO: &[&str] = &["limits:scope", "recovery:scope", "termination:scope"];
const NO_DISK: &[&str] = &["storage:durable_root"];
const NO_NAMESPACES: &[&str] = &["isolation:namespaces"];
const NO_ENCLOSURE_LIMIT: &[&str] = &["limits:enclosure"];
const NO_ACCOUNTING: &[&str] = &["accounting"];
/// What bare runit lacks of the controller's `local` floor: a container
/// enclosure to recover and terminate jobs through.
const NO_LOCAL_ENCLOSURE: &[&str] = &[
    "recovery:enclosure_trusted_init",
    "termination:enclosure_trusted_init",
];
/// The same, for the controller's `hosted` floor.
const NO_HOSTED_ENCLOSURE: &[&str] = &[
    "recovery:enclosure_trusted_init",
    "termination:enclosure_trusted_init",
];

fn core_cases() -> Vec<(&'static str, Host, Expect)> {
    vec![
        ("local", runit(), Expect::Admit),
        ("local", local_docker(), Expect::Refuse(SCOPE_TRIO)),
        ("local", local_docker_oci_hook(), Expect::Admit),
        ("local", hosted_volume(), Expect::Refuse(SCOPE_TRIO)),
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", local_docker_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
    ]
}

/// A plain floor entry naming exactly `name` (not inside an `any_of`).
fn lists_plainly(floor: &[CapabilityRequirement], name: &str) -> bool {
    floor.iter().any(|entry| match entry {
        CapabilityRequirement::Name(entry) => entry == name,
        CapabilityRequirement::Spec(spec) => spec.name.as_deref() == Some(name),
    })
}

#[test]
fn a_host_whose_scopes_cannot_be_limited_never_meets_a_limits_scope_floor() {
    // The runit host qualifies placement, kill and recovery. When its probe
    // could not install limits, every shipped host class whose floor lists
    // limits:scope plainly is refused on exactly that entry; with limits
    // proven, that entry is met.
    let host = runit();
    let mut unlimited = host.capabilities();
    unlimited.withdraw(SCOPE_LIMITS);
    unlimited.refuse(
        SCOPE_LIMITS,
        "the probe scope could not install its own memory.max, memory.swap.max of 0 and \
         pids.max: open pids.max: No such file or directory",
    );
    let limited = host.capabilities();
    let mut checked = 0;
    for profile_name in profile_names() {
        let profile = load_profile(&profile_name);
        for class in host_classes(&profile).keys() {
            let class = class.as_str().expect("a host class name");
            let floor = floor(&profile, class);
            if !lists_plainly(&floor, SCOPE_LIMITS) {
                continue;
            }
            checked += 1;
            let refused = match_floor(&floor, &unlimited);
            assert!(!refused.admitted, "{profile_name}/{class}: {refused:?}");
            assert!(
                refused
                    .unmet
                    .iter()
                    .any(|(label, reason)| label.contains(SCOPE_LIMITS)
                        && reason.contains("pids.max")),
                "{profile_name}/{class}: {:?}",
                refused.unmet
            );
            let proven = match_floor(&floor, &limited);
            assert!(
                !proven
                    .unmet
                    .keys()
                    .any(|label| label.contains(SCOPE_LIMITS)),
                "{profile_name}/{class}: {:?}",
                proven.unmet
            );
        }
    }
    assert!(checked > 0, "no shipped host class lists limits:scope");
}

#[test]
fn the_core_compositions_follow_the_host_class_matrix() {
    for profile in ["core", "core-scheduling", "core-workflow", "core-knowledge"] {
        for (class, host, expect) in core_cases() {
            check(profile, class, &host, &expect);
        }
    }
}

#[test]
fn every_shipped_profile_declares_the_host_classes_its_composition_runs_on() {
    let both = ["hosted", "local"];
    let standard = ["hosted", "local", "local_unconfined"];
    let local_only = ["local", "local_unconfined"];
    let hosted_only = ["hosted"];
    let controller = ["hosted", "hosted_enforced", "local"];
    let development = ["hosted", "local", "local_direct"];
    let expected: [(&str, &[&str]); 16] = [
        ("core", &both),
        ("core-scheduling", &both),
        ("core-workflow", &both),
        ("core-knowledge", &both),
        ("standard", &standard),
        ("hosted-controller", &controller),
        ("standard-central-auth", &local_only),
        ("central-host", &local_only),
        ("bundle-source", &standard),
        ("local-inference", &local_only),
        ("contained-workflow", &["local"]),
        ("release-authority", &["local"]),
        ("development", &development),
        ("hosted-workflow", &hosted_only),
        ("hosted-node", &hosted_only),
        ("member", &hosted_only),
    ];
    let shipped: BTreeSet<String> = profile_names().into_iter().collect();
    let covered: BTreeSet<String> = expected
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(
        shipped, covered,
        "every shipped profile has a declared-classes row"
    );
    for (profile, classes) in expected {
        let loaded = load_profile(profile);
        let declared: BTreeSet<String> = host_classes(&loaded)
            .keys()
            .map(|key| key.as_str().unwrap().to_owned())
            .collect();
        let want: BTreeSet<String> = classes.iter().map(|class| (*class).to_owned()).collect();
        assert_eq!(declared, want, "{profile}");
    }
}

#[test]
fn a_hosted_only_profile_carries_no_ui_bundle_except_member() {
    let mut checked = 0;
    for name in profile_names() {
        let profile = load_profile(&name);
        let classes: Vec<&str> = host_classes(&profile)
            .keys()
            .map(|key| key.as_str().unwrap())
            .collect();
        if classes != ["hosted"] {
            continue;
        }
        checked += 1;
        let hosts_ui = profile["exact_bundles"]
            .as_sequence()
            .expect("exact_bundles")
            .iter()
            .any(|bundle| bundle.as_str() == Some("ryeos-ui"));
        // The member profile serves the member's UI seat.
        assert_eq!(
            hosts_ui,
            name == "member",
            "{name}: ryeos-ui in exact_bundles"
        );
    }
    assert!(checked > 0, "no hosted-only profile was checked");
}

fn class_lane(profile: &serde_yaml::Value, class: &str) -> (String, bool) {
    let entry = host_classes(profile)
        .get(class)
        .unwrap_or_else(|| panic!("profile does not declare host class {class}"));
    (
        entry["mode"].as_str().expect("a lane mode").to_owned(),
        entry["backend"].is_mapping(),
    )
}

#[test]
fn standard_local_lane_is_enforce() {
    let profile = load_profile("standard");
    let (mode, has_backend) = class_lane(&profile, "local");
    assert_eq!(mode, "enforce");
    assert!(has_backend, "an enforced lane selects its backend");
    let entry = &host_classes(&profile)["local"];
    assert_eq!(entry["backend"]["bundle"].as_str(), Some("core"));
    assert_eq!(
        entry["backend"]["implementation"].as_str(),
        Some("linux-lillux")
    );
    assert_eq!(entry["process_scopes"]["mode"].as_str(), Some("required"));
    let floor: Vec<&str> = entry["requires_capabilities"]
        .as_sequence()
        .expect("a floor list")
        .iter()
        .map(|capability| capability.as_str().expect("a named capability"))
        .collect();
    assert_eq!(
        floor,
        [
            "accounting",
            "limits:scope",
            "quiescence:scope",
            "recovery:scope",
            "storage:durable_root",
            "termination:scope",
            "time",
        ],
        "the standard local floor requires delegated per-job process scopes"
    );
}

#[test]
fn standard_local_unconfined_lane_is_disabled_and_named() {
    let profile = load_profile("standard");
    let (mode, has_backend) = class_lane(&profile, "local_unconfined");
    assert_eq!(mode, "disabled");
    assert!(!has_backend);
    // Every profile whose local lane is enforced because of this rule offers
    // the explicit opt-out; none selects it by default.
    for name in [
        "standard",
        "standard-central-auth",
        "central-host",
        "bundle-source",
        "local-inference",
    ] {
        let profile = load_profile(name);
        assert_eq!(class_lane(&profile, "local").0, "enforce", "{name}");
        assert_eq!(
            class_lane(&profile, "local_unconfined").0,
            "disabled",
            "{name}"
        );
    }
}

#[test]
fn standard_hosted_lane_unchanged() {
    let (mode, has_backend) = class_lane(&load_profile("standard"), "hosted");
    assert_eq!(mode, "disabled");
    assert!(!has_backend);
}

/// Whether a profile's host class admits trusted process-group sessions, the
/// setting Codex and opencode exclusive sessions need before they report ready.
fn trusts_process_group_sessions(profile: &str, class: &str) -> bool {
    host_classes(&load_profile(profile))
        .get(class)
        .unwrap_or_else(|| panic!("{profile} does not declare host class {class}"))
        ["trusted_process_group_sessions"]
        .as_bool()
        .unwrap_or_else(|| panic!("{profile}/{class} states no trusted session setting"))
}

#[test]
fn standard_admits_trusted_process_group_sessions_on_the_hosted_class_only() {
    // The hosted class is a hosting provider's container, where Codex and
    // opencode exclusive sessions settle by trusted process group. The local
    // classes keep their own isolation and do not admit it.
    assert!(trusts_process_group_sessions("standard", "hosted"));
    assert!(!trusts_process_group_sessions("standard", "local"));
    assert!(!trusts_process_group_sessions(
        "standard",
        "local_unconfined"
    ));
    assert!(trusts_process_group_sessions("hosted-workflow", "hosted"));
}

#[test]
fn development_hosted_class_matches_the_standard_hosted_lane() {
    let development = load_profile("development");
    let standard = load_profile("standard");
    assert_eq!(
        host_classes(&development)["hosted"],
        host_classes(&standard)["hosted"],
        "development's hosted class is the standard hosted class"
    );
    assert!(trusts_process_group_sessions("development", "hosted"));
}

#[test]
fn member_hosted_class_matches_the_standard_hosted_class_and_follows_its_matrix() {
    assert_eq!(
        host_classes(&load_profile("member"))["hosted"],
        host_classes(&load_profile("standard"))["hosted"],
        "the member profile's hosted class is the standard hosted class"
    );
    let cases: Vec<(&str, Host, Expect)> = vec![
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
    ];
    for (class, host, expect) in &cases {
        check("member", class, host, expect);
    }
}

/// The member profile is the standard profile with only its intended
/// differences: the host classes it declares (hosted only), the browser-session
/// scopes (no live project access), sign-up and its membership classes, and
/// an approval ceiling that accepts no class and pauses nothing (deny-only).
/// Any other section
/// drifting from standard fails here.
#[test]
fn member_equals_standard_except_its_intended_differences() {
    let member = load_profile("member");
    let standard = load_profile("standard");
    assert_eq!(
        member["exact_bundles"], standard["exact_bundles"],
        "member ships the standard bundle set"
    );
    let sections = |profile: &serde_yaml::Value| {
        profile["policies"]
            .as_mapping()
            .expect("policies mapping")
            .keys()
            .map(|key| key.as_str().expect("section name").to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(sections(&member), sections(&standard), "the same sections");
    for section in sections(&member) {
        let mut ours = member["policies"][section.as_str()].clone();
        let mut theirs = standard["policies"][section.as_str()].clone();
        match section.as_str() {
            "membership" => {
                for value in [&mut ours, &mut theirs] {
                    value
                        .as_mapping_mut()
                        .expect("membership section")
                        .remove("classes");
                }
            }
            "isolation" => {
                for value in [&mut ours, &mut theirs] {
                    value["policy"]
                        .as_mapping_mut()
                        .expect("isolation policy")
                        .remove("host_classes");
                }
            }
            "hosted" => {
                for value in [&mut ours, &mut theirs] {
                    value
                        .as_mapping_mut()
                        .expect("hosted section")
                        .remove("admission_enabled");
                }
            }
            "ui_browser_sessions" => {
                for value in [&mut ours, &mut theirs] {
                    value
                        .as_mapping_mut()
                        .expect("ui_browser_sessions section")
                        .remove("session_scopes");
                }
            }
            "approval_ceiling" => {
                assert_eq!(
                    ours["host_classes"],
                    serde_yaml::Value::Mapping(Default::default()),
                    "a member node accepts no worker approval class"
                );
                assert_eq!(
                    ours["max_pause_lifetime_seconds"],
                    serde_yaml::Value::Number(0.into()),
                    "a member node holds no approval paused"
                );
                for value in [&mut ours, &mut theirs] {
                    let section = value.as_mapping_mut().expect("approval_ceiling section");
                    section.remove("host_classes");
                    section.remove("max_pause_lifetime_seconds");
                }
            }
            _ => {}
        }
        assert_eq!(
            ours, theirs,
            "section `{section}` differs between member and standard"
        );
    }
}

/// Sign-up and membership classes per shipped profile. A profile gaining a
/// class, or flipping `hosted.admission_enabled`, is a reviewed edit of this
/// table.
#[test]
fn the_profile_matrix_pins_sign_up_and_forbids_a_member_class_everywhere_today() {
    let expected: [(&str, bool); 16] = [
        ("bundle-source", false),
        ("central-host", false),
        ("contained-workflow", true),
        ("core", false),
        ("core-knowledge", false),
        ("core-scheduling", false),
        ("core-workflow", false),
        ("development", true),
        ("hosted-controller", false),
        ("hosted-node", true),
        ("hosted-workflow", true),
        ("local-inference", false),
        ("member", true),
        ("release-authority", true),
        ("standard", true),
        ("standard-central-auth", false),
    ];
    let shipped: BTreeSet<String> = profile_names().into_iter().collect();
    let covered: BTreeSet<String> = expected
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(shipped, covered, "every shipped profile has a sign-up row");
    for (name, admission_enabled) in expected {
        let profile = load_profile(name);
        assert_eq!(
            profile["policies"]["hosted"]["admission_enabled"].as_bool(),
            Some(admission_enabled),
            "{name}: hosted.admission_enabled"
        );
        let classes = profile["policies"]["membership"]["classes"]
            .as_mapping()
            .unwrap_or_else(|| panic!("{name}: membership.classes is a mapping"));
        assert!(
            classes.is_empty(),
            "{name}: no shipped profile carries a membership class yet; adding one is a \
             reviewed edit of this table"
        );
        let hosts_ui = profile["exact_bundles"]
            .as_sequence()
            .expect("exact_bundles")
            .iter()
            .any(|bundle| bundle.as_str() == Some("ryeos-ui"));
        assert!(
            hosts_ui || classes.is_empty(),
            "{name}: a profile without ryeos-ui in exact_bundles cannot carry a class"
        );
    }
}

#[test]
fn standard_follows_the_host_class_matrix() {
    let cases: Vec<(&str, Host, Expect)> = vec![
        // The local class requires the per-job process scopes a runit
        // supervisor or the OCI hook delegates.
        ("local", runit(), Expect::Admit),
        ("local", local_docker(), Expect::Refuse(SCOPE_TRIO)),
        ("local", local_docker_oci_hook(), Expect::Admit),
        ("local", local_docker_no_volume(), Expect::Refuse(NO_DISK)),
        ("local", hosted_volume(), Expect::Refuse(SCOPE_TRIO)),
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
    ];
    for (class, host, expect) in &cases {
        check("standard", class, host, expect);
    }
}

/// The local floor of the central-auth, central-host and bundle-source
/// compositions: accounting, a durable root and time, no process scopes.
fn plain_local_cases() -> Vec<(&'static str, Host, Expect)> {
    vec![
        ("local", runit(), Expect::Admit),
        ("local", local_docker(), Expect::Admit),
        ("local", local_docker_oci_hook(), Expect::Admit),
        ("local", hosted_volume(), Expect::Refuse(NO_ACCOUNTING)),
        ("local", local_docker_no_volume(), Expect::Refuse(NO_DISK)),
        ("local", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
    ]
}

#[test]
fn the_central_and_bundle_source_compositions_follow_the_host_class_matrix() {
    for profile in ["standard-central-auth", "central-host", "bundle-source"] {
        for (class, host, expect) in plain_local_cases() {
            check(profile, class, &host, &expect);
        }
    }
}

/// The bundle-source composition also runs in a hosting provider's
/// container: its `hosted` floor admits a volume-backed container that
/// proves neither accounting nor process scopes, and still needs a disk.
#[test]
fn bundle_source_runs_in_a_hosted_container() {
    let cases: Vec<(&str, Host, Expect)> = vec![
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", local_docker_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
    ];
    for (class, host, expect) in &cases {
        check("bundle-source", class, host, expect);
    }
}

#[test]
fn the_hosted_compositions_follow_the_host_class_matrix() {
    let hosted_node: Vec<(&str, Host, Expect)> = vec![
        ("hosted", runit(), Expect::Admit),
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Admit),
        (
            "hosted",
            hosted_ephemeral(),
            Expect::Refuse(&["any_of(accounting, residency:swap_absent)"]),
        ),
    ];
    for (class, host, expect) in &hosted_node {
        check("hosted-node", class, host, expect);
    }
    let hosted_workflow: Vec<(&str, Host, Expect)> = vec![
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", local_docker_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
    ];
    for (class, host, expect) in &hosted_workflow {
        check("hosted-workflow", class, host, expect);
    }
}

#[test]
fn the_local_inference_and_scoped_compositions_follow_the_host_class_matrix() {
    let scoped = |isolation: Expect| -> Vec<(&'static str, Host, Expect)> {
        vec![
            ("local", runit(), Expect::Admit),
            ("local", local_docker(), Expect::Refuse(SCOPE_TRIO)),
            ("local", local_docker_oci_hook(), isolation),
            ("local", hosted_volume(), Expect::Refuse(SCOPE_TRIO)),
        ]
    };
    for (profile, cases) in [
        ("local-inference", scoped(Expect::Admit)),
        ("standard", scoped(Expect::Admit)),
        // The OCI hook delegates scopes but not user namespaces.
        ("contained-workflow", scoped(Expect::Refuse(NO_NAMESPACES))),
        ("development", scoped(Expect::Refuse(NO_NAMESPACES))),
    ] {
        for (class, host, expect) in &cases {
            check(profile, class, host, expect);
        }
    }
}

#[test]
fn the_release_authority_composition_needs_an_enclosure_limit_no_host_here_proves() {
    for host in [
        runit(),
        local_docker(),
        local_docker_oci_hook(),
        hosted_volume(),
    ] {
        check(
            "release-authority",
            "local",
            &host,
            &Expect::Refuse(NO_ENCLOSURE_LIMIT),
        );
    }
    check(
        "release-authority",
        "local",
        &local_docker(),
        &Expect::Refuse(NO_NAMESPACES),
    );
}

#[test]
fn the_hosted_controller_node_follows_the_host_class_matrix() {
    let cases: Vec<(&str, Host, Expect)> = vec![
        ("hosted", local_docker(), Expect::Admit),
        ("hosted", hosted_volume(), Expect::Admit),
        ("hosted", hosted_no_volume(), Expect::Refuse(NO_DISK)),
        ("hosted", hosted_ephemeral(), Expect::Refuse(NO_DISK)),
        ("local", local_docker(), Expect::Admit),
        ("local", hosted_volume(), Expect::Refuse(NO_ACCOUNTING)),
        ("local", local_docker_no_volume(), Expect::Refuse(NO_DISK)),
        ("local", runit(), Expect::Refuse(NO_LOCAL_ENCLOSURE)),
        ("hosted", runit(), Expect::Refuse(NO_HOSTED_ENCLOSURE)),
        ("hosted_enforced", hosted_userns(), Expect::Admit),
        (
            "hosted_enforced",
            hosted_ephemeral(),
            Expect::Refuse(NO_DISK),
        ),
        (
            "hosted_enforced",
            runit(),
            Expect::Refuse(NO_HOSTED_ENCLOSURE),
        ),
    ];
    for (class, host, expect) in &cases {
        check("hosted-controller", class, host, expect);
    }
}

#[test]
fn the_development_direct_class_admits_an_operator_host_without_a_scope_association() {
    let cases: Vec<(&str, Host, Expect)> = vec![
        ("local_direct", runit(), Expect::Admit),
        ("local_direct", local_docker(), Expect::Admit),
        (
            "local_direct",
            local_docker_no_volume(),
            Expect::Refuse(NO_DISK),
        ),
        (
            "local_direct",
            hosted_volume(),
            Expect::Refuse(NO_ACCOUNTING),
        ),
    ];
    for (class, host, expect) in &cases {
        check("development", class, host, expect);
    }
}

#[test]
fn the_admission_names_the_proof_that_met_each_enclosure_entry() {
    let profile = load_profile("hosted-controller");
    let admission = match_floor(&floor(&profile, "hosted"), &hosted_volume().capabilities());
    assert!(admission.admitted, "{admission:#?}");
    let termination = &admission.met_by["termination:enclosure_trusted_init"];
    assert_eq!(termination.name, "termination:enclosure_trusted_init");
    assert_eq!(termination.source, ProofSource::Trusted);
    let accounting = &admission.met_by["any_of(accounting, residency:swap_absent)"];
    assert_eq!(accounting.name, "residency:swap_absent");
}

#[test]
fn every_shipped_profile_declares_valid_floors_that_a_runit_host_meets_in_its_local_class() {
    let runit = runit();
    let view = runit.capabilities();
    for name in profile_names() {
        let profile = load_profile(&name);
        assert!(
            !host_classes(&profile).is_empty(),
            "{name} declares no host class"
        );
        for (class, entry) in host_classes(&profile) {
            let class = class.as_str().unwrap();
            let requires = floor(&profile, class);
            for requirement in &requires {
                assert_eq!(
                    floor_entry_refusal(requirement),
                    None,
                    "{name} [{class}]: {requirement:?}"
                );
            }
            assert!(
                entry["requires_capabilities"].is_sequence(),
                "{name} [{class}]"
            );
        }
        // The profiles that need an enclosure limit or a container enclosure
        // ask for more than a bare runit host proves.
        let beyond_runit = ["release-authority", "hosted-controller"];
        if name == "hosted-controller" {
            let admission = match_floor(&floor(&profile, "local"), &view);
            assert!(
                !admission.admitted,
                "{name} [local] on runit: {admission:#?}"
            );
            for entry in NO_LOCAL_ENCLOSURE {
                assert!(
                    admission.unmet.contains_key(*entry),
                    "{name} [local] on runit lacks {entry}: {admission:#?}"
                );
            }
        }
        if declares(&profile, "local") && !beyond_runit.contains(&name.as_str()) {
            let admission = match_floor(&floor(&profile, "local"), &view);
            assert!(
                admission.admitted,
                "{name} [local] on runit: {admission:#?}"
            );
        }
    }
}

fn node_reporting(view: HostCapabilities) -> ExtensionState {
    let extensions = ExtensionState::new();
    extensions.insert(Arc::new(NodeCapabilityReportReader::new(move || {
        Ok(view.clone())
    })));
    extensions
}

fn codex_contract() -> serde_json::Value {
    let path = repo_root()
        .join("bundles/codex/.ryeos/workers/codex/lib/hosted/external-authoring.profile.json");
    serde_json::from_slice(
        &std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display())),
    )
    .unwrap()
}

fn refusal_text(error: anyhow::Error) -> String {
    error
        .downcast_ref::<NodeRequirementRefused>()
        .unwrap_or_else(|| panic!("not a requirement refusal: {error:#}"))
        .0
        .clone()
}

#[test]
fn the_codex_controller_launch_is_judged_on_the_enclosure_each_host_proves() {
    let contract = codex_contract();
    for host in [local_docker(), hosted_volume()] {
        let node = node_reporting(host.capabilities_with_credential_home());
        admit_structured_session_controller(&node, &contract)
            .unwrap_or_else(|error| panic!("{}: {error:#}", host.name));
        admit_structured_session_start(&node, &contract, Some("credential_profile"))
            .unwrap_or_else(|error| panic!("{}: {error:#}", host.name));
    }
    for (host, unmet) in [
        (hosted_no_volume(), "persistence:durable_state"),
        (local_docker_no_volume(), "persistence:durable_state"),
        (hosted_ephemeral(), "persistence:durable_state"),
    ] {
        let node = node_reporting(host.capabilities_with_credential_home());
        let text = refusal_text(admit_structured_session_controller(&node, &contract).unwrap_err());
        assert!(text.contains(unmet), "{}: {text}", host.name);
    }
}

#[test]
fn the_codex_controller_launch_is_refused_on_bare_runit() {
    let contract = codex_contract();
    let node = node_reporting(runit().capabilities_with_credential_home());
    let text = refusal_text(admit_structured_session_controller(&node, &contract).unwrap_err());
    assert!(text.contains("requires.controller"), "{text}");
    assert!(text.contains("recovery:enclosure_trusted_init"), "{text}");
    assert!(
        text.contains("termination:enclosure_trusted_init"),
        "{text}"
    );
}

#[test]
fn a_controller_whose_enclosure_is_unproven_refuses_the_codex_launch() {
    let contract = codex_contract();
    let mut host = hosted_volume();
    host.facts.enclosure_exit = None;
    host.facts.enclosure_exit_refusal =
        Some("the node is not pid 1 and its parent is not a trusted init".to_owned());
    let node = node_reporting(host.capabilities_with_credential_home());
    let text = refusal_text(admit_structured_session_controller(&node, &contract).unwrap_err());
    assert!(text.contains("requires.controller"), "{text}");
    assert!(text.contains("recovery:enclosure_trusted_init"), "{text}");
    assert!(
        text.contains("termination:enclosure_trusted_init"),
        "{text}"
    );
}

#[test]
fn the_codex_login_is_refused_without_a_credential_private_home() {
    let contract = codex_contract();
    let node = node_reporting(hosted_volume().capabilities());
    let text = refusal_text(
        admit_structured_session_start(&node, &contract, Some("credential_profile")).unwrap_err(),
    );
    assert!(text.contains(CREDENTIAL_PRIVATE_HOME), "{text}");
}

const PROBE_REF: &str = "tool:ryeos/core/qualification/namespaces-probe";

/// The `requires` block of the signed probe item the core bundle ships,
/// read from the item file itself.
fn shipped_probe_requires() -> ryeos_bundle::runtime_authority::RuntimeRequires {
    let path = repo_root()
        .join("bundles/core/.ryeos/tools/ryeos/core/qualification/namespaces-probe.yaml");
    let document: serde_yaml::Value = serde_yaml::from_slice(
        &std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display())),
    )
    .unwrap();
    let requires = serde_json::to_value(&document["requires"]).unwrap();
    ryeos_bundle::runtime_authority::parse_runtime_requires_block(&requires)
        .unwrap_or_else(|reason| panic!("{}: {reason}", path.display()))
}

#[test]
fn the_shipped_probe_declares_namespace_isolation_as_data() {
    let requires = shipped_probe_requires();
    let node: Vec<String> = requires.node.iter().map(|entry| entry.label()).collect();
    assert_eq!(node, vec!["isolation:namespaces".to_owned()]);
    assert!(requires.credential_kinds.is_empty());
}

#[test]
fn workloads_are_admitted_or_refused_on_what_the_host_proves() {
    let none = ryeos_bundle::runtime_authority::RuntimeRequires::default();
    let probe = PROBE_REF;
    let namespaces = shipped_probe_requires();
    // An item that declares no requirement, such as
    // `tool:ryeos/core/identity/public_key`, is admitted on every host.
    for host in [runit(), local_docker(), hosted_volume(), hosted_ephemeral()] {
        let node = node_reporting(host.capabilities());
        admit_item_requirements(&node, "tool:ryeos/core/identity/public_key", &none)
            .unwrap_or_else(|error| panic!("{}: {error:#}", host.name));
    }
    // An item that needs namespace isolation is admitted only where the
    // host allows the unshare.
    let node = node_reporting(runit().capabilities());
    admit_item_requirements(&node, probe, &namespaces).unwrap();
    for host in [local_docker(), hosted_volume()] {
        let node = node_reporting(host.capabilities());
        let text = refusal_text(admit_item_requirements(&node, probe, &namespaces).unwrap_err());
        assert!(
            text.contains("isolation:namespaces"),
            "{}: {text}",
            host.name
        );
    }
}

#[test]
fn core_carries_no_scheduling_item_and_the_scheduling_bundle_does() {
    // A scheduling item is refused on a core image because the item is not
    // there to resolve: the scheduler services live only in the scheduling
    // bundle that core-scheduling adds.
    let services = |bundle: &str| {
        repo_root()
            .join("bundles")
            .join(bundle)
            .join(".ryeos/services/scheduler")
    };
    assert!(!services("core").exists(), "core ships scheduler services");
    assert!(services("scheduling").join("register.yaml").is_file());
}
