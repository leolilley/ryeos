//! A harness node that can take `service:bundle-release/*` calls.
//!
//! The node must start on a composition that includes the bundle-release
//! bundle, which is what `DaemonHarness::start_fast_release_authority_with`
//! does: the profile registers every bundle it selects.
//! [`plant_release_catalog`] then runs in the harness `plant` closure, before
//! the node's initialization is sealed, and plants one `bundle_publication`
//! catalog namespace with [`super::catalog_policy_fixture::plant_catalog_authority`],
//! naming the node's own key as the namespace's publisher (a node that
//! publishes catalogs must name its own key) and the fixture operator as the
//! only authorized uploader.

use std::path::Path;

use anyhow::Result;

use super::catalog_policy_fixture::{CatalogAuthority, plant_catalog_authority};
use super::fast_fixture::FastFixture;

/// Make the node under construction accept bundle-release service calls for
/// `catalog_namespace`.
pub fn plant_release_catalog(
    state_path: &Path,
    fixture: &FastFixture,
    catalog_namespace: &str,
) -> Result<()> {
    plant_release_catalog_frozen(state_path, fixture, catalog_namespace, false)
}

/// [`plant_release_catalog`], with the namespace frozen or not.
pub fn plant_release_catalog_frozen(
    state_path: &Path,
    fixture: &FastFixture,
    catalog_namespace: &str,
    frozen: bool,
) -> Result<()> {
    let publisher = fixture.node.public_key();
    let operator = lillux::crypto::fingerprint(&fixture.user.public_key());
    plant_catalog_authority(
        state_path,
        fixture,
        &[CatalogAuthority {
            namespace: catalog_namespace,
            publisher: &publisher,
            authorized_uploaders: &[operator],
            frozen,
        }],
    )
}
