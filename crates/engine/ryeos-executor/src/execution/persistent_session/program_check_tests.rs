use std::collections::{BTreeMap, HashMap};

use ryeos_app::thread_lifecycle::PlanProgram;
use ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling as Ceiling;
use ryeos_state::objects::SessionProcessEnvironmentValue;

use super::program_check::refuse_unrunnable_program;

fn is_dynamic(path: &std::path::Path) -> bool {
    matches!(
        lillux::elf_linkage::read_linkage(&std::fs::read(path).unwrap()),
        lillux::elf_linkage::ElfLinkage::Dynamic(_)
    )
}

#[test]
fn a_dynamic_program_runs_where_the_host_is_shown_and_is_refused_where_nothing_is() {
    // A small program of this host's own: the test executable itself is too
    // large to be judged.
    let exe = std::path::PathBuf::from("/bin/sh");
    let env = HashMap::new();
    let program = || {
        Some(PlanProgram {
            source_path: &exe,
            env: &env,
        })
    };
    let session = BTreeMap::new();
    // The host's own shell runs on this host.
    refuse_unrunnable_program(program(), Ceiling::NodePolicy, &session)
        .expect("the host shows everything its shell needs");
    let refused = refuse_unrunnable_program(program(), Ceiling::CapturedExecution, &session);
    if is_dynamic(&exe) {
        let error = refused.expect_err("an enclosure showing nothing has no loader");
        let text = error.to_string();
        assert!(text.contains("program interpreter"), "{text}");
        assert!(text.contains(&exe.display().to_string()), "{text}");
    } else {
        refused.expect("a static program asks nothing of a loader");
    }
}

#[test]
fn what_cannot_be_judged_is_not_refused() {
    let missing = std::path::PathBuf::from("/nonexistent/worker");
    let env = HashMap::new();
    let session = BTreeMap::new();
    // No program, an unreadable one, and a session that sets the loader's path.
    refuse_unrunnable_program(None, Ceiling::CapturedExecution, &session).unwrap();
    refuse_unrunnable_program(
        Some(PlanProgram {
            source_path: &missing,
            env: &env,
        }),
        Ceiling::CapturedExecution,
        &session,
    )
    .unwrap();
    let exe = std::path::PathBuf::from("/bin/sh");
    let with_path = BTreeMap::from([(
        "LD_LIBRARY_PATH".to_owned(),
        SessionProcessEnvironmentValue::Literal {
            value: "/opt/libs".to_owned(),
        },
    )]);
    refuse_unrunnable_program(
        Some(PlanProgram {
            source_path: &exe,
            env: &env,
        }),
        Ceiling::CapturedExecution,
        &with_path,
    )
    .unwrap();
}
