use super::*;

/// Exercise realization admission before managed effect lookup on an actual
/// daemon, using the existing small workspace-output producer fixture. This
/// does not repeat the completed Codex runtime producer or qualify a guest.
#[tokio::test(flavor = "multi_thread")]
async fn recorded_managed_realization_replays_after_daemon_restart() -> anyhow::Result<()> {
    use ryeos_runtime::callback_contract::{
        RuntimeDispatchEffectClass, RuntimeDispatchEvidence, RuntimeDispatchPublication,
        RuntimeDispatchSource,
    };

    let (mut harness, fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            common::fast_fixture::register_workflow_bundles(state_path, fixture)?;
            let path = state_path.join(".ryeos/node/policies/isolation.yaml");
            let mut document: Value = serde_yaml::from_str(
                &lillux::signature::strip_signature_lines(&std::fs::read_to_string(&path)?),
            )?;
            let document_policy: ryeos_engine::isolation::IsolationPolicyDocument =
                serde_json::from_value(document["policy"].clone())?;
            let mut isolation = document_policy
                .into_selected_policy()
                .map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                !isolation.trusted_process_group_sessions,
                "unexpected trusted fixture"
            );
            isolation.mode = ryeos_engine::isolation::IsolationMode::Enforce;
            isolation.backend = Some(ryeos_isolation_protocol::IsolationBackendSelection {
                bundle: "core".into(),
                implementation: "linux-lillux".into(),
            });
            isolation.filesystem.proc_filesystem =
                ryeos_isolation_protocol::IsolationProcFilesystem::PidNamespace;
            isolation.network.mode = ryeos_engine::isolation::IsolationNetworkMode::Isolated;
            isolation.network.runtime_files.clear();
            ryeos_engine::isolation::IsolationRuntime::validate_policy(&isolation)?;
            document["policy"] = serde_json::to_value(
                ryeos_engine::isolation::IsolationPolicyDocument::from_selected_policy(isolation),
            )?;
            // Disposable node setup, before bootstrap seals its signed policy.
            // No installed policy or process-scope requirement is weakened.
            std::fs::write(
                &path,
                lillux::signature::sign_content_at(
                    &serde_yaml::to_string(&document)?,
                    &fixture.node,
                    "#",
                    None,
                    common::fast_fixture::FAST_FIXTURE_TIME,
                ),
            )?;
            Ok(())
        },
        |_| {},
    )
    .await?;
    harness.retain_evidence_on_drop(true);
    let mut project = tempfile::tempdir()?;
    project.disable_cleanup(true);
    eprintln!(
        "managed replay fixture: node={}, project={}",
        harness.state_path.display(),
        project.path().display()
    );
    for (relative, source) in [
        (
            ".ryeos/graphs/test/two-products.yaml",
            include_str!(
                "../../../../../../tests/e2e/environment-products/project/.ryeos/graphs/test/two-products.yaml"
            ),
        ),
        (
            ".ryeos/graphs/test/recorded-producer.yaml",
            include_str!(
                "../../../../../../tests/e2e/environment-products/project/.ryeos/graphs/test/recorded-producer.yaml"
            ),
        ),
        (
            ".ryeos/config/test/two-products.yaml",
            include_str!(
                "../../../../../../tests/e2e/environment-products/project/.ryeos/config/test/two-products.yaml"
            ),
        ),
        (
            ".ryeos/tools/test/produce.yaml",
            include_str!(
                "../../../../../../tests/e2e/environment-products/project/.ryeos/tools/test/produce.yaml"
            ),
        ),
    ] {
        let path = project.path().join(relative);
        std::fs::create_dir_all(path.parent().context("fixture definition parent")?)?;
        std::fs::write(
            path,
            lillux::signature::sign_content(source, &fixture.publisher, "#", None),
        )?;
    }

    let mut prior: Option<(Value, RuntimeDispatchEvidence, Value)> = None;
    for pass in 0..3 {
        let launch_id = [
            "L-f87889391aeb628e19d2cf0ab3444301",
            "L-f87889391aeb628e19d2cf0ab3444302",
            "L-f87889391aeb628e19d2cf0ab3444303",
        ][pass];
        if pass == 2 {
            // The project's content changes: this launch is a different
            // subject and must run its producer again.
            std::fs::write(project.path().join("changed.txt"), "a changed file\n")?;
        }
        let (status, accepted) = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            harness.post_json("/execute/launch", json!({
                "launch_id": launch_id,
                "item_ref": "graph:test/recorded-producer",
                "ref_bindings": {}, "project_path": project.path(), "parameters": {},
                "execution_policy": ExecutionPolicy::local_pinned_capture(ExecutionResponse::Accepted)
                    .exclude_operator_vault(),
            })),
        ).await.context("managed probe acceptance uncertain; retain launch id, never relaunch")??;
        anyhow::ensure!(
            status == reqwest::StatusCode::ACCEPTED,
            "managed probe refused: {status}: {accepted}"
        );
        assert_eq!(accepted["launch_id"], launch_id);
        let root = accepted["thread_id"]
            .as_str()
            .context("accepted probe root")?
            .to_owned();
        eprintln!("managed replay accepted: launch_id={launch_id}, root={root}, pass={pass}");
        let detail = tokio::time::timeout(std::time::Duration::from_secs(90), async {
            loop {
                let response =
                    production_service(&harness, "service:threads/get", json!({"thread_id":root}))
                        .await?;
                let thread = response.get("thread").context("exact probe thread")?;
                let status = thread["status"].as_str().context("probe thread status")?;
                if ryeos_state::objects::ThreadStatus::from_str_lossy(status)
                    .is_some_and(|status| status.is_terminal())
                {
                    return Ok::<_, anyhow::Error>(response);
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await
        .context("accepted managed probe did not settle; inspect retained root, never retry")??;
        let thread = detail.get("thread").context("terminal probe thread")?;
        let receipts = production_service(
            &harness,
            "service:threads/receipts",
            json!({"thread_id":root}),
        )
        .await?;
        let chain =
            production_service(&harness, "service:threads/chain", json!({"thread_id":root}))
                .await?;
        // Test-only observation of this exact parent's operational launch
        // links. The public continuation chain is not a child-process
        // inventory: a dispatched managed child has its own chain root. The
        // links are read while the daemon is stopped; it restarts at once,
        // with all node state kept, after authoritative completion. Both
        // passes restart it, so the loop's closing stop acts on a live
        // daemon.
        harness.kill_daemon().await?;
        let linked_children = ordinary_linked_children(&harness.state_path, &root);
        harness.respawn_with(|_| {}).await?;
        eprintln!(
            "managed replay evidence: {}",
            json!({
                "pass":pass, "launch_id":launch_id, "detail":detail, "receipts":receipts, "chain":chain,
                "managed_children":linked_children,
            })
        );
        assert_eq!(thread["status"], "completed");
        assert_eq!(thread["thread_id"], root);
        assert_eq!(thread["chain_root_id"], root);
        let authority: ryeos_state::objects::ExecutionProjectAuthority =
            serde_json::from_value(thread["project_authority"].clone())?;
        let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            base_snapshot_hash,
            ..
        } = authority
        else {
            anyhow::bail!("managed probe lost its pinned generation")
        };
        let result = detail
            .pointer("/result/result/result")
            .context("authored graph return")?;
        let products = ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult::from_value(result)?;
        assert_eq!(products.producer_ref, "graph:test/two-products");
        assert_eq!(
            products
                .products
                .iter()
                .map(|product| product.product_name.as_str())
                .collect::<Vec<_>>(),
            vec!["distribution", "runtime"]
        );
        assert!(
            products
                .products
                .iter()
                .all(|product| product.qualification_hash.is_none())
        );
        let nodes = receipts["receipts"].as_array().context("probe receipts")?;
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["node"], "produce");
        assert!(nodes[0]["error"].is_null());
        let dispatch: RuntimeDispatchEvidence =
            serde_json::from_value(nodes[0]["dispatch"].clone())?;
        dispatch.validate()?;
        assert_eq!(dispatch.effect_class, RuntimeDispatchEffectClass::Recorded);
        assert!(dispatch.effect_identity.is_some());
        assert!(dispatch.record_hash.is_some());
        let cas = lillux::CasStore::new(harness.state_path.join(".ryeos/state/objects"));
        let observed = json!({
            "snapshot": cas.get_object(&base_snapshot_hash)?,
            "effect_record": match &dispatch.record_hash {
                Some(hash) => cas.get_object(hash)?,
                None => None,
            },
        });
        if pass == 2 {
            let (_, _, first_observed) = prior.as_ref().context("the first launch's evidence")?;
            assert_ne!(
                observed["snapshot"]["project_tree_hash"],
                first_observed["snapshot"]["project_tree_hash"],
                "the changed file did not change the project tree"
            );
            assert_eq!(dispatch.source, RuntimeDispatchSource::Executed);
            assert_eq!(dispatch.publication, RuntimeDispatchPublication::Inserted);
            assert_eq!(dispatch.replayed_from, None);
            assert_eq!(
                linked_children.len(),
                1,
                "a changed project must run its producer again"
            );
        } else if let Some((first_detail, first_dispatch, first_observed)) = &prior {
            // What differs between the launches, in full: the snapshots'
            // tree, policy, parent and creation time, and every field of the
            // two effect identities.
            eprintln!("managed replay first: {first_observed}");
            eprintln!("managed replay second: {observed}");
            let first_authority: ryeos_state::objects::ExecutionProjectAuthority =
                serde_json::from_value(first_detail["thread"]["project_authority"].clone())?;
            let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                base_snapshot_hash: first_base,
                ..
            } = first_authority
            else {
                anyhow::bail!("original probe lost its pinned generation")
            };
            // The generation hash differs on every launch by design (creation
            // time and parent); the project it pins is what must not.
            for field in ["project_tree_hash", "effective_policy_hash"] {
                assert_eq!(
                    observed["snapshot"][field], first_observed["snapshot"][field],
                    "{field} differs between the two launches (snapshots {first_base} and {base_snapshot_hash})"
                );
            }
            assert_eq!(dispatch.source, RuntimeDispatchSource::EffectRecord);
            assert_eq!(
                dispatch.publication,
                RuntimeDispatchPublication::NotApplicable
            );
            assert_eq!(dispatch.action_digest, first_dispatch.action_digest);
            assert_eq!(dispatch.effect_identity, first_dispatch.effect_identity);
            assert_eq!(dispatch.record_hash, first_dispatch.record_hash);
            assert_eq!(dispatch.replayed_from, first_dispatch.record_hash);
            assert_eq!(
                result,
                first_detail
                    .pointer("/result/result/result")
                    .context("original graph return")?
            );
            assert!(
                linked_children.is_empty(),
                "effect replay launched a managed child"
            );
            // No continuation is expected either. This is separate from the
            // exact-parent launch-link assertion above.
            assert!(
                chain["edges"]
                    .as_array()
                    .context("replay chain edges")?
                    .is_empty()
            );
            let threads = chain["threads"]
                .as_array()
                .context("replay chain threads")?;
            assert_eq!(threads.len(), 1);
            assert_eq!(threads[0]["thread_id"], root);
        } else {
            assert_eq!(dispatch.source, RuntimeDispatchSource::Executed);
            assert_eq!(dispatch.publication, RuntimeDispatchPublication::Inserted);
            assert_eq!(dispatch.replayed_from, None);
            assert_eq!(
                linked_children.len(),
                1,
                "first action must execute its managed producer"
            );
            let child = production_service(
                &harness,
                "service:threads/get",
                json!({"thread_id":linked_children[0]}),
            )
            .await?;
            assert_eq!(child["thread"]["status"], "completed");
            assert_eq!(child["thread"]["item_ref"], "graph:test/two-products");
            eprintln!("managed producer child evidence: {child}");
            // The daemon was restarted above, after confirmed completion, with
            // all node state and the unchanged source kept; the next pass is a
            // new equivalent action, not retry of uncertain work.
            prior = Some((detail, dispatch, observed));
        }
    }
    harness.kill_daemon().await?;
    harness.retain_evidence_on_drop(false);
    project.disable_cleanup(false);
    Ok(())
}
