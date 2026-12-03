//! A harness node that can take `service:bundle-release/*` calls.
//!
//! [`enable_bundle_release`] runs in a harness `plant` closure, before the
//! node's initialization is sealed. It does two things:
//!
//! * registers the workspace `bundles/bundle-release` bundle on the node, from
//!   a copy made under the caller's scratch directory (the checkout is never
//!   written to, and the node never runs out of the checkout);
//! * plants one `bundle_publication` catalog namespace with
//!   [`super::catalog_policy_fixture::plant_catalog_authority`], naming the node's
//!   own key as the namespace's publisher (a node that publishes catalogs must
//!   name its own key) and the fixture operator as the only authorized uploader.
//!
//! The bundle must be prepared: its `.ryeos/refs` and `.ryeos/objects` (and
//! any binaries the populate step places) are populate outputs, present when
//! the suite runs with the branch's bundles populated. When they are absent
//! this fails with the message from
//! [`super::require_bundles_prepared`] rather than registering a bundle that
//! cannot work.

use std::path::Path;

use anyhow::{Context as _, Result};

use super::catalog_policy_fixture::{CatalogAuthority, plant_catalog_authority};
use super::fast_fixture::{FastFixture, register_presigned_fixture_bundle};

/// The bundle that serves `service:bundle-release/*`.
const BUNDLE: &str = "bundle-release";

/// Make the node under construction accept bundle-release service calls for
/// `catalog_namespace`. `scratch` is a writable directory owned by the test
/// (for instance a temp dir that outlives the harness); the bundle copy is
/// placed in it.
pub fn enable_bundle_release(
    state_path: &Path,
    fixture: &FastFixture,
    scratch: &Path,
    catalog_namespace: &str,
) -> Result<()> {
    super::require_bundles_prepared(&[BUNDLE]).context(
        "the bundle-release bundle is not prepared; populate it before running this test",
    )?;

    let source = super::workspace_root().join("bundles").join(BUNDLE);
    let copy = scratch.join(BUNDLE);
    anyhow::ensure!(
        !copy.exists(),
        "the scratch directory already holds a {BUNDLE} copy at {}",
        copy.display()
    );
    super::copy_dir_recursive(&source, &copy)
        .with_context(|| format!("copy {} to {}", source.display(), copy.display()))?;
    register_presigned_fixture_bundle(state_path, BUNDLE, &copy, fixture)
        .context("register the copied bundle-release bundle")?;

    let publisher = fixture.node.verifying_key();
    let operator = lillux::crypto::fingerprint(&fixture.user.verifying_key());
    plant_catalog_authority(
        state_path,
        fixture,
        &[CatalogAuthority {
            namespace: catalog_namespace,
            publisher: &publisher,
            authorized_uploaders: &[operator],
        }],
    )
}
