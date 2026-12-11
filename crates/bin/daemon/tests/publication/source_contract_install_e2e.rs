//! A bundle that ships a kind with a `source_value_contract`, and an item of
//! that kind whose parsed source breaks it, is refused at install with the
//! source-contract label, naming the item and the field. A clean item of the
//! same kind installs.

use ryeosd::test_support as common;

use common::StandaloneHarness;

const KIND_SCHEMA: &str = "\
category: \"engine/kinds/testkind\"
version: \"1.0.0\"
location:
  directory: testkind
effective_trust:
  include_references: false
resolution: []
formats:
  - extensions: [\".yaml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
composer: handler:ryeos/core/identity
source_value_contract:
  root_type: mapping
  required:
    owner:
      type: single
      prim: string
composed_value_contract:
  root_type: mapping
  required: {}
";

const MANIFEST: &str = "name: testbundle\nversion: '1.0'\nprovides_kinds:\n  - testkind\nrequires_kinds:\n  - config\n  - parser\nuses_kinds: []\n";

fn sign(harness: &StandaloneHarness, content: &str) -> String {
    lillux::signature::sign_content_at(
        content,
        &harness.fixture.publisher,
        "#",
        None,
        common::fast_fixture::FAST_FIXTURE_TIME,
    )
}

/// A candidate bundle with the kind above and one item of it.
fn candidate(harness: &StandaloneHarness, item_body: &str) -> tempfile::TempDir {
    let src = tempfile::tempdir().expect("candidate directory");
    let kind_dir = src.path().join(".ryeos/node/engine/kinds/testkind");
    std::fs::create_dir_all(&kind_dir).unwrap();
    std::fs::write(
        kind_dir.join("testkind.kind-schema.yaml"),
        sign(harness, KIND_SCHEMA),
    )
    .unwrap();
    let items = src.path().join(".ryeos/testkind");
    std::fs::create_dir_all(&items).unwrap();
    std::fs::write(items.join("sample.yaml"), sign(harness, item_body)).unwrap();
    std::fs::write(
        src.path().join(".ryeos/manifest.yaml"),
        sign(harness, MANIFEST),
    )
    .unwrap();
    src
}

async fn install(harness: &StandaloneHarness, src: &tempfile::TempDir) -> std::process::Output {
    let path = src.path().to_str().unwrap();
    harness
        .run_service(
            "service:bundle/install",
            Some(&format!(
                r#"{{"name":"testbundle","source_path":"{path}"}}"#
            )),
        )
        .await
        .expect("install spawn")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_that_breaks_its_kinds_source_contract_is_refused_at_install() {
    let harness = StandaloneHarness::new_initialized_authorizing(&["testbundle"])
        .await
        .expect("standalone harness init");

    let broken = candidate(&harness, "title: no owner here\n");
    let refused = install(&harness, &broken).await;
    assert!(
        !refused.status.success(),
        "a broken source must not install"
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(
        text.contains("source contract violation"),
        "the refusal carries the source-contract label: {text}"
    );
    assert!(
        text.contains("sample.yaml") && text.contains("owner"),
        "the refusal names the item and the field: {text}"
    );
    assert!(
        !harness
            .app_root
            .join(".ryeos/node/bundles/testbundle.yaml")
            .exists(),
        "nothing was installed"
    );

    let clean = candidate(&harness, "owner: someone\n");
    let installed = install(&harness, &clean).await;
    assert!(
        installed.status.success(),
        "a clean source installs: stdout={} stderr={}",
        String::from_utf8_lossy(&installed.stdout),
        String::from_utf8_lossy(&installed.stderr)
    );
}
