//! A bundle whose keyless routes the node's current `public_routes` policy
//! does not name installs only when it names every one of them.
//!
//! On a stopped node whose policy does not name a bundle's keyless route,
//! installing the bundle is refused with `public_route_limits_missing`, the
//! route named in the refusal, and nothing is registered.

use ryeosd::test_support as common;

use common::StandaloneHarness;

const BUNDLE: &str = "publicpage";

fn write_public_bundle_source(harness: &StandaloneHarness) -> tempfile::TempDir {
    use base64::Engine as _;
    let sign = |body: &str| {
        lillux::signature::sign_content_at(
            body,
            &harness.fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        )
    };
    let src = tempfile::tempdir().expect("src tempdir");
    let routes = src.path().join(".ryeos/node/routes/public");
    std::fs::create_dir_all(&routes).unwrap();
    let route = format!(
        "id: public/front\npath: /front\nmethods:\n  - GET\nauth: none\nlimits:\n  body_bytes_max: 0\nresponse:\n  mode: static\n  status: 200\n  content_type: \"text/plain; charset=utf-8\"\n  body_b64: {}\n",
        base64::engine::general_purpose::STANDARD.encode("public page")
    );
    std::fs::write(routes.join("front.yaml"), sign(&route)).unwrap();
    let manifest = format!(
        "name: {BUNDLE}\nversion: '1.0'\nprovides_kinds: []\nrequires_kinds:\n  - config\nuses_kinds: []\n"
    );
    std::fs::write(src.path().join(".ryeos/manifest.yaml"), sign(&manifest)).unwrap();
    src
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_with_a_keyless_route_the_policy_does_not_name_is_refused() {
    let harness = StandaloneHarness::new_initialized()
        .await
        .expect("standalone harness init");
    let src = write_public_bundle_source(&harness);
    let src_path = src.path().to_str().unwrap().to_string();

    let refused = harness
        .run_service(
            "service:bundle/install",
            Some(&format!(
                r#"{{"name":"{BUNDLE}","source_path":"{src_path}"}}"#
            )),
        )
        .await
        .expect("install spawn");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "the install was not refused:\n{stderr}"
    );
    assert!(
        stderr.contains("public_route_limits_missing"),
        "typed refusal:\n{stderr}"
    );
    assert!(stderr.contains("public/front"), "route named:\n{stderr}");
    assert!(
        !harness
            .app_root
            .join(".ryeos/node/bundles")
            .join(format!("{BUNDLE}.yaml"))
            .exists(),
        "a refused install registered the bundle"
    );
    assert!(
        !harness
            .app_root
            .join(".ryeos/bundles")
            .join(BUNDLE)
            .exists(),
        "a refused install left the bundle in the bundle root"
    );
}

/// Copy the shipped `ryeos-public` bundle into a fresh tree, every signed item
/// signed again by the harness's publisher with its body unchanged.
fn shipped_public_bundle_source(harness: &StandaloneHarness) -> tempfile::TempDir {
    fn copy(from: &std::path::Path, to: &std::path::Path, harness: &StandaloneHarness) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target, harness);
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap();
            let body = lillux::signature::strip_signature_lines(&text);
            let out = if text.starts_with("# ryeos:signed:") {
                lillux::signature::sign_content_at(
                    &body,
                    &harness.fixture.publisher,
                    "#",
                    None,
                    common::fast_fixture::FAST_FIXTURE_TIME,
                )
            } else {
                text
            };
            std::fs::write(target, out).unwrap();
        }
    }
    let src = tempfile::tempdir().expect("src tempdir");
    copy(
        &common::workspace_root().join("bundles/ryeos-public/.ryeos"),
        &src.path().join(".ryeos"),
        harness,
    );
    src
}

/// The shipped bundle declares the kind its role needs, so the install check
/// reaches the page's keyless route and stops there: the node's policy does
/// not name it. Before the bundle declared the kind, the check refused its
/// role and route as undeclared namespaces.
#[tokio::test(flavor = "multi_thread")]
async fn the_shipped_public_bundle_reaches_the_public_route_check() {
    let harness = StandaloneHarness::new_initialized()
        .await
        .expect("standalone harness init");
    let src = shipped_public_bundle_source(&harness);
    let src_path = src.path().to_str().unwrap().to_string();

    let refused = harness
        .run_service(
            "service:bundle/install",
            Some(&format!(
                r#"{{"name":"ryeos-public","source_path":"{src_path}"}}"#
            )),
        )
        .await
        .expect("install spawn");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "the install was not refused:\n{stderr}"
    );
    assert!(
        !stderr.contains("undeclared item namespace"),
        "the shipped bundle's items are refused as undeclared:\n{stderr}"
    );
    assert!(
        stderr.contains("public_route_limits_missing") && stderr.contains("public/front"),
        "the install did not reach the public route check:\n{stderr}"
    );
}
