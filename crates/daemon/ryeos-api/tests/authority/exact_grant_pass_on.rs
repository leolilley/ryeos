//! A first holder holds each exact-grant service by an entry that is kept: its
//! wildcard role may pass things on, but the exact entry decides for the
//! service by name, so a grant the first holder issues to a second identity
//! cannot carry any of them.

#[test]
fn a_first_holder_cannot_pass_any_exact_grant_service_on_to_a_second_identity() {
    use ryeos_node_runtime::condition::Condition;
    use ryeos_node_runtime::issuer_chain::{Holding, issuer_holds};
    use ryeos_runtime::grant_check::Scope;
    let holder: ryeos_state::principal_id::PrincipalId =
        format!("pid:v1:{}", "1".repeat(64)).parse().unwrap();
    for name in ryeos_node::init::genesis::EXACT_LOCAL_SERVICE_CAPABILITIES {
        // The first holder's role holds everything and may pass it on; its
        // exact entry for the service is kept, so it is the one that decides.
        let held = vec![
            Holding {
                capability: "*".to_owned(),
                scope: Scope::Any,
                resources: None,
                conditions: Vec::new(),
                pass_on: true,
                max_hops: None,
                hops: 0,
            },
            Holding {
                capability: name.to_owned(),
                scope: Scope::Any,
                resources: None,
                conditions: vec![Condition::LocalSocket {}],
                pass_on: false,
                max_hops: None,
                hops: 0,
            },
        ];
        for conditions in [Vec::new(), vec![Condition::LocalSocket {}]] {
            let passed = Holding {
                capability: name.to_owned(),
                scope: Scope::Any,
                resources: None,
                conditions,
                pass_on: false,
                max_hops: None,
                hops: 0,
            };
            assert!(
                !issuer_holds(&holder, &held, &passed),
                "{name} must not be passed on"
            );
        }
    }
}
