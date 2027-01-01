//! Exact node-owned semantic policy.
//!
//! Operational registrations and executable declarations belong to
//! the App node-configuration loader. This module owns the distinct authority boundary:
//! one complete atomic node-signed generation under `.ryeos/node/policies/`.

use std::any::Any;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde_json::Value;

pub mod generation;
pub mod host_setup_rules;
pub mod sections;

/// Exact source identity supplied to a registered policy compiler.
pub struct NodePolicyContext {
    pub section: String,
    pub source_file: PathBuf,
    pub signer_fingerprint: String,
}

/// Implemented by every typed policy value. Its associated section name is
/// the only identity used by the generic registry and snapshot.
pub trait TypedNodePolicy: Any + Send + Sync + 'static {
    const SECTION_NAME: &'static str;
}

/// Object-safe erased policy value retained by the generic snapshot.
pub trait ErasedNodePolicy: Send + Sync {
    fn section_name(&self) -> &'static str;
    fn as_any(&self) -> &dyn Any;
}

impl<T: TypedNodePolicy> ErasedNodePolicy for T {
    fn section_name(&self) -> &'static str {
        T::SECTION_NAME
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Compiler for one mandatory member of the complete policy generation.
pub trait NodePolicySection: Send + Sync {
    fn name(&self) -> &'static str;
    /// The `schema` numbers this build reads for the section; empty for a
    /// section whose body carries none.
    fn accepted_schemas(&self) -> &'static [u32];
    fn parse(
        &self,
        context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>>;

    /// What an owner does after replacing the generation when this section
    /// was the stale one, if the replacement alone leaves work undone. Shown
    /// in the stale-schema refusal after the replacement command.
    fn after_reset(&self) -> Option<&'static str> {
        None
    }

    /// The typed value a generation that carries no body for this section
    /// compiles to. `None` (the default) makes the section mandatory: a
    /// generation without it is refused. A section that returns a value here
    /// states, as a typed value, what its absence means.
    fn when_absent(&self) -> Option<Arc<dyn ErasedNodePolicy>> {
        None
    }

    /// Read the body's schema number before the body itself, so a record of
    /// another schema is refused by its number and never by whichever field
    /// its shape happens to miss; then compile it.
    fn parse_record(
        &self,
        context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        generation::check_section_schema(self.name(), self.accepted_schemas(), body)?;
        self.parse(context, body)
    }
}

/// Closed registry of every current node policy. Registration makes a section
/// mandatory unless the section states, through `when_absent`, the typed value
/// its absence compiles to; there is no other optional cardinality or fallback.
pub struct NodePolicyTable {
    sections: Vec<Box<dyn NodePolicySection>>,
    indexes: BTreeMap<&'static str, usize>,
}

impl NodePolicyTable {
    pub fn new() -> Self {
        Self::from_sections(vec![
            Box::new(sections::accounting::NodeAccountingPolicySection),
            Box::new(sections::approval_ceiling::ApprovalCeilingPolicySection),
            Box::new(sections::authority_change::AuthorityChangePolicySection),
            Box::new(sections::authority_log::AuthorityLogPolicySection),
            Box::new(sections::authorization::NodeAuthorizationPolicySection),
            Box::new(sections::bundle_publication::BundlePublicationPolicySection),
            Box::new(sections::bundle_staging::BundleStagingPolicySection),
            Box::new(sections::caller_roles::CallerRolesPolicySection),
            Box::new(sections::candidate_integration::CandidateIntegrationPolicySection),
            Box::new(sections::client_address::ClientAddressPolicySection),
            Box::new(sections::command_registration::CommandRegistrationPolicySection),
            Box::new(sections::event_storage::EventStoragePolicySection),
            Box::new(sections::execution::NodeExecutionPolicySection),
            Box::new(sections::external_content::ExternalContentImportPolicySection),
            Box::new(sections::host_access::NodeHostAccessPolicySection),
            Box::new(sections::host_resources::HostResourcesPolicySection),
            Box::new(sections::hosted::HostedNodePolicySection),
            Box::new(sections::ingest_ignore::IngestIgnorePolicySection),
            Box::new(sections::input_request::InputRequestPolicySection),
            Box::new(sections::isolation::IsolationPolicySection),
            Box::new(sections::key_custody::KeyCustodyPolicySection),
            Box::new(sections::launch_trust::NodeLaunchTrustPolicySection),
            Box::new(sections::maintenance::NodeMaintenancePolicySection),
            Box::new(sections::native_capacity::NodeNativeCapacityPolicySection),
            Box::new(sections::object_closure::NodeObjectClosurePolicySection),
            Box::new(sections::own_bundles::OwnBundlesPolicySection),
            Box::new(sections::persistent_sessions::PersistentSessionPolicySection),
            Box::new(sections::process_scopes::ProcessScopesPolicySection),
            Box::new(sections::provider_environment::ProviderEnvironmentPolicySection),
            Box::new(sections::public_routes::PublicRoutesPolicySection),
            Box::new(sections::publication::PublicationPolicySection),
            Box::new(sections::publication_lane::PublicationLanePolicySection),
            Box::new(sections::sealed_vault_names::SealedVaultNamesPolicySection),
            Box::new(sections::thread_attachments::ThreadAttachmentsPolicySection),
            Box::new(sections::thread_history::ThreadHistoryPolicySection),
            Box::new(sections::trace::TracePolicySection),
            Box::new(sections::ui_browser_sessions::UiBrowserSessionPolicySection),
            Box::new(sections::ui_inspection::UiInspectionPolicySection),
            Box::new(sections::read_disclosure::ReadDisclosurePolicySection),
            Box::new(sections::self_enrolment::SelfEnrolmentPolicySection),
        ])
        .expect("built-in node-policy table is valid")
    }

    fn from_sections(sections: Vec<Box<dyn NodePolicySection>>) -> anyhow::Result<Self> {
        let mut indexes = BTreeMap::new();
        for (index, section) in sections.iter().enumerate() {
            generation::validate_policy_name("node policy section", section.name())?;
            if indexes.insert(section.name(), index).is_some() {
                bail!("duplicate node-policy compiler `{}`", section.name());
            }
        }
        Ok(Self { sections, indexes })
    }

    pub fn get(&self, name: &str) -> Option<&dyn NodePolicySection> {
        self.indexes
            .get(name)
            .and_then(|index| self.sections.get(*index))
            .map(|section| section.as_ref())
    }

    pub fn sections(&self) -> impl Iterator<Item = &dyn NodePolicySection> {
        self.sections.iter().map(|section| section.as_ref())
    }
}

/// The one rule for which absent sections refuse a generation: among the
/// `candidates` a release names, those `held` does not hold and that are
/// mandatory under `table`. A section the table registers with a value for its
/// own absence is optional; one the table does not register is mandatory,
/// since only a release that registers a section can say its absence is
/// harmless. The loader judges the generation against its own table's names
/// with this, and a consumer's update judges a shipped profile's names with
/// it, so both refuse the same absence the same way.
pub fn mandatory_sections_absent<'a>(
    table: &NodePolicyTable,
    candidates: impl IntoIterator<Item = &'a str>,
    held: impl Fn(&str) -> bool,
) -> Vec<String> {
    candidates
        .into_iter()
        .filter(|name| !held(name))
        .filter(|name| {
            table
                .get(name)
                .is_none_or(|section| section.when_absent().is_none())
        })
        .map(str::to_owned)
        .collect()
}

impl Default for NodePolicyTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Fully compiled semantic authority for one node generation.
#[derive(Clone)]
pub struct NodePolicySnapshot {
    records: BTreeMap<&'static str, Arc<dyn ErasedNodePolicy>>,
    source_files: BTreeMap<&'static str, PathBuf>,
    generation_digest: String,
    /// Each section's own canonical content digest, so a consumer bound to one
    /// section is not invalidated by an edit to another.
    section_digests: BTreeMap<&'static str, String>,
    /// The app root the generation was compiled for. Policy that ends its own
    /// effect by reading node state (the `launch_trust` admission) reads it
    /// from here; a snapshot built for a test carries none and has no end
    /// check.
    app_root: Option<PathBuf>,
    /// The directory the node authenticates grants against, bound by the
    /// daemon that serves launches. Unbound, the `launch_trust` admission
    /// cannot judge whether it has ended and so has no effect.
    authorized_keys_dir: Option<PathBuf>,
}

/// What the operator admits for one kind at this moment: the policy's classes,
/// or none when the admission has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorLaunchTrust {
    pub admitted: Vec<ryeos_engine::resolution::TrustClass>,
    /// Why a non-empty admission no longer applies.
    pub ended: Option<crate::launch_trust_admit::AdmitEnd>,
}

impl std::fmt::Debug for NodePolicySnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NodePolicySnapshot")
            .field("sections", &self.records.keys().collect::<Vec<_>>())
            .field("source_files", &self.source_files)
            .field("generation_digest", &self.generation_digest)
            .finish()
    }
}

impl NodePolicySnapshot {
    pub fn require<T: TypedNodePolicy>(&self) -> anyhow::Result<&T> {
        let record = self
            .records
            .get(T::SECTION_NAME)
            .with_context(|| format!("compiled node policy omits `{}`", T::SECTION_NAME))?;
        record.as_any().downcast_ref::<T>().with_context(|| {
            format!(
                "compiled node policy `{}` has an inconsistent registered type",
                T::SECTION_NAME
            )
        })
    }

    pub fn generation_digest(&self) -> &str {
        &self.generation_digest
    }

    /// The canonical content digest of one section's own signed body. Unlike
    /// [`generation_digest`](Self::generation_digest) it does not change when a
    /// different section is edited.
    pub fn section_digest<T: TypedNodePolicy>(&self) -> anyhow::Result<&str> {
        self.section_digests
            .get(T::SECTION_NAME)
            .map(String::as_str)
            .with_context(|| format!("compiled node policy omits `{}` digest", T::SECTION_NAME))
    }

    /// The trust classes the `launch_trust` policy admits for `kind`, judged
    /// against node state now: while the policy names classes for the kind and
    /// the node holds more than the operator's history, the admission has
    /// ended, so none are admitted and the reason is returned. Read on every
    /// call; nothing is cached.
    pub fn operator_launch_trust(&self, kind: &str) -> anyhow::Result<OperatorLaunchTrust> {
        let configured = self
            .require::<sections::launch_trust::NodeLaunchTrustPolicy>()?
            .admitted_for(kind);
        if configured.is_empty() {
            return Ok(OperatorLaunchTrust {
                admitted: Vec::new(),
                ended: None,
            });
        }
        let ended = self.app_root.as_deref().and_then(|app_root| {
            match self.authorized_keys_dir.as_deref() {
                Some(grants) => crate::launch_trust_admit::admit_end(app_root, grants),
                None => Some(crate::launch_trust_admit::AdmitEnd::Unreadable {
                    what: "the directory this node authenticates grants against is not bound"
                        .to_owned(),
                }),
            }
        });
        Ok(OperatorLaunchTrust {
            admitted: if ended.is_some() {
                Vec::new()
            } else {
                configured.to_vec()
            },
            ended,
        })
    }

    /// Bind the directory the serving daemon authenticates grants against,
    /// which the `launch_trust` admission reads to judge whether it has ended.
    pub fn with_authorized_keys_dir(mut self, authorized_keys_dir: PathBuf) -> Self {
        self.authorized_keys_dir = Some(authorized_keys_dir);
        self
    }

    pub fn source_file<T: TypedNodePolicy>(&self) -> anyhow::Result<&std::path::Path> {
        self.source_files
            .get(T::SECTION_NAME)
            .map(PathBuf::as_path)
            .with_context(|| format!("compiled node policy omits `{}` source", T::SECTION_NAME))
    }

    /// Construct only the exact typed records a test exercises. Production
    /// snapshots can only be created by compiling a complete generation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn from_test_records(records: Vec<Arc<dyn ErasedNodePolicy>>) -> Self {
        let records = records
            .into_iter()
            .map(|record| (record.section_name(), record))
            .collect();
        Self {
            records,
            source_files: BTreeMap::new(),
            generation_digest: "test-only-node-policy-snapshot".to_owned(),
            section_digests: BTreeMap::new(),
            app_root: None,
            authorized_keys_dir: None,
        }
    }
}

impl NodePolicySnapshot {
    /// This snapshot with one test record replacing the record of the same
    /// section, or added when the section is absent.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_test_record(mut self, record: Arc<dyn ErasedNodePolicy>) -> Self {
        self.records.insert(record.section_name(), record);
        self
    }

    /// This snapshot naming `source` as the file section `T` was compiled
    /// from, which a compiled generation records for every section.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_test_source<T: TypedNodePolicy>(mut self, source: PathBuf) -> Self {
        self.source_files.insert(T::SECTION_NAME, source);
        self
    }
}

/// The shipped `launch_trust` policy record, admitting nothing beyond each
/// kind's default. Exact test snapshots include it wherever a launch is judged.
pub fn default_launch_trust_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::launch_trust::NodeLaunchTrustPolicy::admitting_nothing())
}

/// The shipped `event_storage` policy record. Exact test snapshots include
/// it wherever runtime events are appended.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_event_storage_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::event_storage::EventStoragePolicy::as_shipped())
}

/// The shipped `approval_ceiling` policy record: no class listed, so no accept
/// is allowed. Test snapshots include it wherever an approval is judged.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_approval_ceiling_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::approval_ceiling::ApprovalCeilingPolicy::as_shipped())
}

/// The shipped `input_request` policy record. Test snapshots include it
/// wherever a request for input is judged.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_input_request_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::input_request::InputRequestPolicy::as_shipped())
}

/// The shipped `candidate_integration` policy record: no capability listed, so
/// no integration wrapper holding a capability is admitted. Test snapshots
/// include it wherever a candidate integration is judged.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_candidate_integration_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::candidate_integration::CandidateIntegrationPolicy::as_shipped())
}

/// The shipped `bundle_staging` policy record, with the bounds the shipped
/// profiles state. Test snapshots include it wherever a bundle is staged.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_bundle_staging_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::bundle_staging::BundleStagingPolicy {
        schema: sections::bundle_staging::CURRENT_SCHEMA,
        max_node_bytes: 2 * 1024 * 1024 * 1024,
        max_node_stages: 64,
        max_owner_bytes: 512 * 1024 * 1024,
        max_owner_stages: 16,
    })
}

/// The shipped `own_bundles` policy record (4 GiB node-wide).
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_own_bundles_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::own_bundles::OwnBundlesPolicy {
        schema: 1,
        max_node_bytes: 4 * 1024 * 1024 * 1024,
    })
}

/// The shipped `publication_lane` policy record. Test snapshots include it
/// wherever a publication-lane bundle is staged or applied.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_publication_lane_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::publication_lane::PublicationLanePolicy::as_shipped())
}

/// The shipped `thread_attachments` policy record. Exact test snapshots
/// include it wherever runtime events are appended.
#[cfg(any(test, feature = "test-support"))]
pub fn shipped_thread_attachments_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::thread_attachments::ThreadAttachmentsPolicy::as_shipped())
}

/// The shipped `authorization` policy record with the standard grant
/// lifetimes. Exact test snapshots include it wherever a grant is issued.
pub fn default_authorization_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::authorization::NodeAuthorizationPolicy::standard())
}

/// The `caller_roles` record a node without the UI ships: a caller with no key
/// holds the core `no-key` role, and no unknown key is given one. Exact test
/// snapshots include it wherever a keyless request is dispatched.
pub fn shipped_caller_roles_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::caller_roles::CallerRolesPolicy {
        schema: sections::caller_roles::CURRENT_SCHEMA,
        no_key: "no-key".to_owned(),
        unknown_key: sections::caller_roles::UnknownKeyRoles {
            token: None,
            listed: None,
            open: None,
        },
    })
}

/// [`shipped_caller_roles_record`] on a node that admits keys by token, with
/// `ceiling` the most a token's role may hold.
pub fn caller_roles_record_with_token_ceiling(ceiling: &str) -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::caller_roles::CallerRolesPolicy {
        schema: sections::caller_roles::CURRENT_SCHEMA,
        no_key: "no-key".to_owned(),
        unknown_key: sections::caller_roles::UnknownKeyRoles {
            token: Some(ceiling.to_owned()),
            listed: None,
            open: None,
        },
    })
}

/// A `client_address` policy record that trusts no proxy: the socket peer is
/// the address. Exact test snapshots include it wherever a request is
/// dispatched.
pub fn shipped_client_address_record() -> Arc<dyn ErasedNodePolicy> {
    Arc::new(sections::client_address::ClientAddressPolicy {
        schema: 1,
        trusted_proxies: Vec::new(),
        header: sections::client_address::ClientAddressHeader::Forwarded,
    })
}

/// Compile one already validated raw generation through every registered
/// policy compiler. Missing, duplicate, or unknown sections fail closed.
pub fn compile_generation(
    app_root: &std::path::Path,
    table: &NodePolicyTable,
    generation: &generation::NodePolicyGeneration,
    signer_fingerprint: &str,
) -> anyhow::Result<NodePolicySnapshot> {
    let mut records: BTreeMap<&'static str, Arc<dyn ErasedNodePolicy>> = BTreeMap::new();
    let mut source_files = BTreeMap::new();
    let mut section_digests = BTreeMap::new();
    let mut present = 0_usize;
    for section in table.sections() {
        let name = section.name();
        let source_file = generation::policy_directory(app_root).join(format!("{name}.yaml"));
        let Some(body) = generation.policies().get(name) else {
            let record = section
                .when_absent()
                .with_context(|| format!("node policy generation has no `{name}` authority"))?;
            if record.section_name() != name {
                bail!(
                    "node-policy compiler `{name}` returned an absent value for `{}`",
                    record.section_name()
                );
            }
            records.insert(name, record);
            source_files.insert(name, source_file);
            continue;
        };
        present += 1;
        let context = NodePolicyContext {
            section: name.to_owned(),
            source_file,
            signer_fingerprint: signer_fingerprint.to_owned(),
        };
        let record = section
            .parse_record(&context, body)
            .with_context(|| format!("compile `{name}` node policy"))?;
        if record.section_name() != name {
            bail!(
                "node-policy compiler `{name}` returned a value for `{}`",
                record.section_name()
            );
        }
        if records.insert(name, record).is_some() {
            bail!("duplicate compiled node policy `{name}`");
        }
        source_files.insert(name, context.source_file);
        section_digests.insert(name, ryeos_state::objects::canonical_value_digest(body)?);
    }
    if present != generation.policies().len() {
        bail!("node policy generation contains an unregistered policy");
    }

    Ok(NodePolicySnapshot {
        records,
        source_files,
        generation_digest: generation.digest().to_owned(),
        section_digests,
        app_root: Some(app_root.to_path_buf()),
        authorized_keys_dir: None,
    })
}

/// Load and compile the exact live node-signed policy generation.
pub fn load_snapshot(
    app_root: &std::path::Path,
    trust_store: &ryeos_engine::trust::TrustStore,
    table: &NodePolicyTable,
) -> anyhow::Result<NodePolicySnapshot> {
    let generation = generation::load_policy_generation(app_root, trust_store, table)?;
    let fingerprint = crate::identity::NodeIdentity::load(
        &ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path(),
    )?
    .fingerprint()
    .to_owned();
    compile_generation(app_root, table, &generation, &fingerprint)
}

#[cfg(test)]
mod schema_refusal_tests {
    use super::generation::{SectionSchemaMissing, SectionSchemaNewer, SectionSchemaStale};
    use super::*;

    fn refusal(section: &dyn NodePolicySection, body: Value) -> anyhow::Error {
        let context = NodePolicyContext {
            section: section.name().to_owned(),
            source_file: std::path::PathBuf::from("/policies/section.yaml"),
            signer_fingerprint: String::new(),
        };
        match section.parse_record(&context, &body) {
            Ok(_) => panic!("`{}` accepted {body}", section.name()),
            Err(error) => error,
        }
    }

    /// Every section that has a schema refuses an older record, a newer one
    /// and one with none by its number alone, whatever the body's shape.
    #[test]
    fn every_section_refuses_another_schema_by_its_number_before_the_body() {
        let table = NodePolicyTable::new();
        let mut checked = 0;
        let mut without_schema = Vec::new();
        for section in table.sections() {
            let accepted = section.accepted_schemas();
            let (Some(&oldest), Some(&current)) = (accepted.iter().min(), accepted.iter().max())
            else {
                without_schema.push(section.name());
                continue;
            };
            checked += 1;
            let older = refusal(section, serde_json::json!({ "schema": oldest - 1 }));
            let stale = older
                .downcast_ref::<SectionSchemaStale>()
                .unwrap_or_else(|| panic!("`{}`: {older:#}", section.name()));
            assert_eq!(
                (stale.section.as_str(), stale.stored, stale.required),
                (section.name(), oldest - 1, current)
            );
            let newer = refusal(section, serde_json::json!({ "schema": current + 1 }));
            assert!(
                newer.downcast_ref::<SectionSchemaNewer>().is_some(),
                "`{}`: {newer:#}",
                section.name()
            );
            let none = refusal(section, serde_json::json!({}));
            assert!(
                none.downcast_ref::<SectionSchemaMissing>().is_some(),
                "`{}`: {none:#}",
                section.name()
            );
        }
        assert_eq!(without_schema, ["maintenance"]);
        assert_eq!(checked + without_schema.len(), table.sections().count());
    }
}
