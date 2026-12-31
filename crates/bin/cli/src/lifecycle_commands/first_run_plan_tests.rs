use super::*;
use lillux::host_floor::InitSystem;

fn signed(path: &str) -> SignedSource {
    SignedSource {
        path: PathBuf::from(path),
        content_hash: "ab".repeat(32),
        signer: "fp:".to_owned() + &"cd".repeat(32),
    }
}

/// A profile with a class for each answer, `local` sandboxed and `hosted`
/// not.
fn two_class_facts(has_host_service: bool) -> ProfilePlanFacts {
    let (class, field) = if has_host_service {
        ("local", "host_class.with_host_service")
    } else {
        ("hosted", "host_class.without_host_service")
    };
    ProfilePlanFacts {
        path: PathBuf::from("share/ryeos/.ryeos/node/init/profiles/standard.yaml"),
        content_hash: "ef".repeat(32),
        signer: "fp:".to_owned() + &"cd".repeat(32),
        class: Some((class.to_owned(), field)),
        node_may_be_sealed: Some(false),
        isolation_modes: [
            ("local".to_owned(), "enforce".to_owned()),
            ("hosted".to_owned(), "disabled".to_owned()),
        ]
        .into(),
    }
}

fn plan_on(init_system: InitSystem, facts: ProfilePlanFacts) -> FirstRunPlan {
    let (class, field) = facts.class.clone().unwrap();
    FirstRunPlan::build(PlanInputs {
        item: signed("share/ryeos/core/.ryeos/node/commands/init.yaml"),
        profile: ("standard".to_owned(), Origin::Item("profile".to_owned())),
        facts,
        host_class: (class, Origin::Profile(field.to_owned())),
        init_system,
        source: (
            PathBuf::from("share/ryeos"),
            Origin::Item("bundle_source".to_owned()),
        ),
    })
}

fn rendered_lines(plan: &FirstRunPlan) -> Vec<String> {
    let document = plan.document();
    document
        .sections
        .iter()
        .flat_map(|section| {
            section.rows.iter().map(move |row| {
                format!(
                    "{:?}: {}: {}",
                    section.heading,
                    row.key.clone().unwrap_or_default(),
                    row.value
                )
            })
        })
        .collect()
}

#[test]
fn the_plan_names_each_value_and_where_it_came_from() {
    let plan = plan_on(InitSystem::Runit, two_class_facts(true));
    let lines = rendered_lines(&plan);
    for expected in [
        "profile: standard (from the init item's profile)",
        "host service: runit (from measured on this machine)",
        "host class: local (from the profile's host_class.with_host_service)",
        "bundle source: share/ryeos (from the init item's bundle_source)",
        "whether the node can be sealed: no (from the profile's policies.authority_change.node_may_be_sealed)",
    ] {
        assert!(
            lines.iter().any(|line| line.ends_with(expected)),
            "{expected} not in {lines:#?}"
        );
    }
    let read_from = lines
        .iter()
        .filter(|line| line.starts_with("Some(\"read from\")"))
        .collect::<Vec<_>>();
    assert_eq!(read_from.len(), 2, "{lines:#?}");
    assert!(read_from[0].contains("commands/init.yaml, content sha256 abab"));
    assert!(read_from[0].contains("signed by fp:cdcd"));
    assert!(read_from[1].contains("profiles/standard.yaml, content sha256 efef"));
    assert!(plan.sandbox.is_none(), "local enforces the sandbox");
    assert!(
        plan.document().hints[0]
            .0
            .contains("less share/ryeos/.ryeos/node/init/profiles/standard.yaml")
    );
    assert_eq!(plan.json()["lines"][0]["from"]["kind"], "item");
}

#[test]
fn with_and_without_a_host_service_the_plans_differ_only_in_the_machine_lines() {
    let with = rendered_lines(&plan_on(InitSystem::Systemd, two_class_facts(true)));
    let without = rendered_lines(&plan_on(InitSystem::None, two_class_facts(false)));
    let differing = |a: &[String], b: &[String]| {
        a.iter()
            .filter(|line| !b.contains(line))
            .map(|line| line.split(": ").nth(1).unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        differing(&with, &without),
        ["host service", "host class", "supervision"]
    );
    assert_eq!(
        differing(&without, &with),
        ["host service", "host class", "supervision", ""],
        "the plan without a host service adds only the sandbox sentence: {without:#?}"
    );
    let sandbox = plan_on(InitSystem::None, two_class_facts(false))
        .sandbox
        .unwrap();
    assert!(
        sandbox.contains("without the node's process sandbox")
            && sandbox.contains("policies.isolation.policy.host_classes.hosted.mode (disabled)"),
        "{sandbox}"
    );
}

#[test]
fn a_one_class_profile_gives_that_class_on_both_machines() {
    let one_class = |_: bool| ProfilePlanFacts {
        class: Some(("local".to_owned(), "host_class")),
        ..two_class_facts(true)
    };
    let with = plan_on(InitSystem::Runit, one_class(true));
    let without = plan_on(InitSystem::None, one_class(false));
    let class = |plan: &FirstRunPlan| {
        plan.lines
            .iter()
            .find(|line| line.label == "host class")
            .unwrap()
            .clone()
    };
    assert_eq!(class(&with), class(&without));
    assert!(with.sandbox.is_none() && without.sandbox.is_none());
}

fn init_args(words: &[&str]) -> InitArgs {
    InitArgs::try_parse_from(words).unwrap()
}

fn a_plan() -> anyhow::Result<FirstRunPlan> {
    Ok(plan_on(InitSystem::Runit, two_class_facts(true)))
}

#[test]
fn every_first_initialization_asks_and_an_existing_node_is_never_asked() {
    let none = init_args(&[]);
    assert!(matches!(
        plan_step(&none, true, true, a_plan).unwrap(),
        PlanStep::Ask(_)
    ));
    for words in [&["--non-interactive"][..], &["--json"][..]] {
        assert!(matches!(
            plan_step(&init_args(words), true, true, a_plan).unwrap(),
            PlanStep::Refuse(_)
        ));
    }
    assert!(matches!(
        plan_step(&none, true, false, a_plan).unwrap(),
        PlanStep::Refuse(_)
    ));
    for terminal in [true, false] {
        assert!(matches!(
            plan_step(
                &init_args(&["--confirm-plan", "--json"]),
                true,
                terminal,
                a_plan
            )
            .unwrap(),
            PlanStep::Confirmed(_)
        ));
        // An initialized node: no plan is built and nothing is asked.
        assert!(matches!(
            plan_step(&none, false, terminal, || panic!(
                "no plan for an existing node"
            ))
            .unwrap(),
            PlanStep::None
        ));
    }
}

#[test]
fn only_yes_confirms() {
    for yes in ["y\n", "Y", " yes \n"] {
        assert!(answered_yes(yes), "{yes:?}");
    }
    for no in ["", "\n", "n", "no", "yess", "ok"] {
        assert!(!answered_yes(no), "{no:?}");
    }
}
