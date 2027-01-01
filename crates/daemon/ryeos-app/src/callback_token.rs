use lillux::time::{Duration, MonotonicDeadline};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{Result, bail};
use serde_json::Value;

use crate::execution_provenance::ExecutionProvenance;
use ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose;

/// Protected root intent for one daemon-owned producer. This is a live bearer
/// projection of the sealed qualification purpose, not permission to launch
/// from an arbitrary Tool callback. The scoped-child handler must additionally
/// recheck the durable owner and signed recipe before its irreversible cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedScopedProducerGrant {
    pub purpose: QualificationLaunchPurpose,
    pub root_thread_id: String,
    pub launch_owner: String,
    /// Node isolation class captured before this root may launch a producer.
    pub isolation_class: ryeos_engine::isolation::IsolationLaunchProvenance,
}

impl AdmittedScopedProducerGrant {
    pub fn validate(&self) -> Result<()> {
        self.purpose.validate()?;
        if self.root_thread_id.is_empty() || self.launch_owner.is_empty() {
            bail!("scoped producer grant has no exact root launch owner");
        }
        if self.isolation_class.plan_digest.is_some()
            || self.isolation_class.mode != ryeos_engine::isolation::IsolationMode::Enforce
            || self.isolation_class.backend_status
                != ryeos_engine::isolation::IsolationBackendStatus::Available
            || self.isolation_class.backend.is_none()
        {
            bail!("scoped producer grant has no available enforced isolation class");
        }
        Ok(())
    }
}

/// Sealed remote-consumer root authority, not a local isolation promise.
/// Launcher construction must come from the admitted capsule; request data
/// cannot manufacture this non-serializable bearer projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedRemoteConsumerGrant {
    pub purpose: QualificationLaunchPurpose,
    pub root_thread_id: String,
    pub launch_owner: String,
    pub admitted_capsule_hash: String,
    pub root_raw_content_digest: String,
}

impl AdmittedRemoteConsumerGrant {
    pub fn validate(&self) -> Result<()> {
        self.purpose.validate()?;
        ryeos_runtime::validate_runtime_thread_id(&self.root_thread_id)
            .map_err(anyhow::Error::msg)?;
        let owner: crate::runtime_db::LaunchOwner = serde_json::from_str(&self.launch_owner)?;
        if owner.thread_id != self.root_thread_id
            || owner.monotonic_launch_epoch == 0
            || owner.unpredictable_nonce.is_empty()
            || owner.daemon_generation_id != crate::runtime_db::daemon_generation_id()
            || !lillux::valid_hash(&self.admitted_capsule_hash)
            || !lillux::valid_hash(&self.root_raw_content_digest)
            || self.purpose.remote_verifier_sources.is_empty()
        {
            bail!("remote consumer grant differs from its exact live root authority");
        }
        Ok(())
    }
}

/// Hook identity admitted at the same launch boundary that mints callback
/// authority. Runtime callback input may select one of these identities; it
/// cannot author a new provenance label for durable hook evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDispatchAuthorization {
    pub owner_kind: String,
    pub hook_id: String,
    pub event: String,
    pub layer: ryeos_engine::hooks::HookLayer,
    pub result_mode: ryeos_engine::hooks::HookResultMode,
    pub context_contract: ryeos_engine::hooks::HookContextContract,
    /// Exact source-owned authority for this hook. Callback child dispatches
    /// are bounded by this set rather than the launching root's capabilities.
    pub dispatch_caps: Vec<String>,
}

/// Default TTL for callback tokens when no explicit duration is requested.
const DEFAULT_CALLBACK_TTL_SECS: u64 = 300;

/// Runtime-method ceiling carried by one live callback bearer.
///
/// Ordinary managed runtimes retain the pre-existing complete callback
/// protocol. A hosted workload client receives an exact finite surface. This
/// remains part of the existing callback capability so method authority,
/// project authority, principal authority, expiry, and revocation cannot
/// diverge across separate bearer stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackRuntimeMethodSurface {
    exact: Option<Vec<String>>,
}

impl CallbackRuntimeMethodSurface {
    pub fn complete_runtime_protocol() -> Self {
        Self { exact: None }
    }

    /// The only runtime methods admitted for a product-qualification verifier
    /// with an exact scoped-producer grant. It may drive and settle that one
    /// daemon-owned attempt, but it cannot dispatch managed children, publish,
    /// or acquire unrelated runtime authority through its callback bearer.
    pub fn qualification_scoped_producer() -> Self {
        Self::exact(vec![
            "runtime.scoped_child_expected_source".into(),
            "runtime.scoped_child_expected_isolation_class".into(),
            "runtime.scoped_child_start".into(),
            "runtime.scoped_child_resume".into(),
            "runtime.scoped_child_observe".into(),
            "runtime.scoped_child_abort".into(),
            "runtime.scoped_child_write".into(),
            "runtime.scoped_child_read".into(),
            "runtime.scoped_child_close_input".into(),
        ])
        .expect("fixed qualification callback surface is canonical")
    }

    /// Finite remote-consumer protocol, distinct from local process authority.
    /// This surface alone grants nothing: the launcher and each handler must
    /// join the actual verifier root, sealed purpose and retained occurrence.
    pub fn qualification_remote_consumer() -> Self {
        Self::exact(vec![
            "runtime.consumer_verification_inputs".into(),
            "runtime.consumer_verification_start".into(),
            "runtime.consumer_verification_observe".into(),
            "runtime.consumer_verification_settle".into(),
        ])
        .expect("fixed remote qualification callback surface is canonical")
    }

    /// The closed surface the daemon issues for one qualification callback
    /// authority. A protocol that declares itself captured-compatible names
    /// this surface by digest; admission compares against this function, never
    /// against anything the protocol or tool supplies.
    pub fn for_qualification_authority(
        authority: ryeos_engine::protocols::QualificationCallbackAuthority,
    ) -> Self {
        use ryeos_engine::protocols::QualificationCallbackAuthority;
        match authority {
            QualificationCallbackAuthority::ScopedProducer => Self::qualification_scoped_producer(),
            QualificationCallbackAuthority::RemoteConsumer => Self::qualification_remote_consumer(),
        }
    }

    pub fn exact(mut methods: Vec<String>) -> Result<Self> {
        if methods.is_empty() {
            bail!("exact callback runtime-method surface is empty");
        }
        methods.sort();
        methods.dedup();
        for method in &methods {
            if method.len() > 128
                || !method.starts_with("runtime.")
                || method
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            {
                bail!("callback runtime method `{method}` is not canonical");
            }
        }
        Ok(Self {
            exact: Some(methods),
        })
    }

    /// Whether the token's method list names `method`. It judges which runtime
    /// methods a token may call, nothing about a caller's capabilities: the
    /// capability check is `Authorizer::check`.
    pub fn permits_runtime_method(&self, method: &str) -> Result<()> {
        let Some(methods) = self.exact.as_ref() else {
            return Ok(());
        };
        if methods
            .binary_search_by(|value| value.as_str().cmp(method))
            .is_ok()
        {
            return Ok(());
        }
        bail!("callback capability does not authorize runtime method `{method}`")
    }

    /// Stable evidence identity for a closed callback surface. Qualification
    /// retains this digest so a later verifier cannot silently widen or
    /// reinterpret the methods available to its producer-driving bearer.
    pub fn exact_surface_digest(&self) -> Result<String> {
        let methods = self.exact.as_ref().ok_or_else(|| {
            anyhow::anyhow!("unbounded callback surface has no evidence identity")
        })?;
        let coordinate = serde_json::json!({
            "schema": "ryeos.callback_runtime_method_surface.v1",
            "methods": methods,
        });
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&coordinate)?.as_bytes(),
        ))
    }

    fn is_exact(&self) -> bool {
        self.exact.is_some()
    }
}

/// Exact target-local authority retained for one hosted-worker boot.
///
/// The project declaration, worker root, ingress principal, and node policy
/// are inputs to admission, never independent live grants. This record is the
/// resulting intersection and is attached to the existing callback
/// capability so runtime-method, child-dispatch, expiry, and revocation
/// authority cannot diverge across parallel stores.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedWorkloadClientGrant {
    pub schema: u32,
    pub protocol: String,
    pub chain_root_id: String,
    pub placement_thread_id: String,
    pub owner_principal: String,
    pub origin_site_id: String,
    pub worker_instance_id: String,
    pub worker_boot_epoch: u64,
    pub worker_boot_identity_hash: String,
    pub root_launch_capsule_hash: String,
    pub session_capsule_hash: String,
    pub project_authority_digest: String,
    pub request_digest: String,
    pub caller_scope_digest: String,
    pub operator_grant_digest: String,
    pub root_delegation_digest: String,
    pub node_policy_generation_digest: String,
    pub ingresses: Vec<ryeos_runtime::workload_client::WorkloadClientIngress>,
    pub executions: Vec<ryeos_runtime::workload_client::WorkloadClientExecutionCeiling>,
    /// Exact destination-local selectors admitted for child operations at
    /// worker boot. Keys are a complete subset of `executions`; values are
    /// normalized ordinary root selections and are never client controls.
    pub execution_product_selections: std::collections::BTreeMap<
        String,
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    >,
    pub execution_presentation: serde_json::Value,
    pub effective_caps: Vec<String>,
    pub max_in_flight: u16,
    pub max_invocations_per_boot: u32,
    pub max_lifetime_seconds: u64,
    pub max_request_bytes: u32,
    /// Most bytes of a collected child's result and error together, fixed
    /// at admission from the node policy.
    pub max_collect_result_bytes: u32,
}

impl AdmittedWorkloadClientGrant {
    pub const SCHEMA: u32 = 4;

    pub fn validate(&self) -> Result<()> {
        ryeos_runtime::workload_client::validate_execution_presentation(
            &self.execution_presentation,
        )?;
        let presented = self
            .execution_presentation
            .as_array()
            .expect("validated presentation array");
        if presented.len() != self.executions.len()
            || presented
                .iter()
                .zip(&self.executions)
                .any(|(item, ceiling)| {
                    item.get("authority")
                        != Some(
                            &ryeos_runtime::workload_client::execution_ceiling_presentation(
                                ceiling,
                            ),
                        )
                })
        {
            bail!("workload presentation contradicts its admitted execution ceiling");
        }
        if self.schema != Self::SCHEMA
            || self.protocol != ryeos_runtime::workload_client::WORKLOAD_CLIENT_PROTOCOL
            || self.chain_root_id.is_empty()
            || self.chain_root_id.len() > 256
            || self.placement_thread_id.is_empty()
            || self.placement_thread_id.len() > 256
            || self
                .owner_principal
                .strip_prefix("fp:")
                .is_none_or(|fingerprint| lillux::crypto::Fingerprint::parse(fingerprint).is_err())
            || ryeos_node_runtime::identity::validate_canonical_site_id(&self.origin_site_id)
                .is_err()
            || self.worker_instance_id.is_empty()
            || self.worker_instance_id.len() > 256
            || self.worker_boot_epoch == 0
            || self.max_request_bytes == 0
            || self.max_request_bytes as usize
                > ryeos_runtime::workload_client::MAX_WORKLOAD_CLIENT_FRAME_BYTES
            || self.max_collect_result_bytes == 0
            || self.max_collect_result_bytes as usize
                > ryeos_runtime::workload_client::MAX_WORKLOAD_CLIENT_COLLECT_RESULT_BYTES
        {
            bail!("admitted workload-client grant is outside its closed structural bounds");
        }
        for (label, digest) in [
            (
                "worker boot identity",
                self.worker_boot_identity_hash.as_str(),
            ),
            (
                "root launch capsule",
                self.root_launch_capsule_hash.as_str(),
            ),
            ("session capsule", self.session_capsule_hash.as_str()),
            ("project authority", self.project_authority_digest.as_str()),
            ("request", self.request_digest.as_str()),
            ("caller scope", self.caller_scope_digest.as_str()),
            ("operator grant", self.operator_grant_digest.as_str()),
            ("root delegation", self.root_delegation_digest.as_str()),
            (
                "node policy generation",
                self.node_policy_generation_digest.as_str(),
            ),
        ] {
            if !lillux::valid_hash(digest) {
                bail!("admitted workload-client {label} digest is not canonical");
            }
        }
        ryeos_runtime::workload_client::validate_workload_client_ingresses(&self.ingresses)?;
        ryeos_runtime::workload_client::validate_execution_ceilings(&self.executions)?;
        for (item_ref, selections) in &self.execution_product_selections {
            if self
                .executions
                .binary_search_by(|entry| entry.item_ref.as_str().cmp(item_ref))
                .is_err()
            {
                bail!("workload product selection names an ungranted execution");
            }
            ryeos_state::external_content::products::composition::validate_product_selection_inputs(
                selections,
            )?;
            if selections.is_empty()
                || selections.iter().any(|input| {
                    !matches!(
                        input.target,
                        ryeos_state::external_content::products::composition::ProductSelectionTarget::Root {}
                    )
                })
            {
                bail!("workload product selections are not a nonempty normalized root batch");
            }
        }
        ryeos_runtime::workload_client::validate_workload_client_limits(
            self.max_in_flight,
            self.max_invocations_per_boot,
            self.max_lifetime_seconds,
        )?;
        if self.effective_caps.is_empty()
            || self
                .effective_caps
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self.effective_caps.iter().any(|capability| {
                !capability.starts_with("ryeos.execute.")
                    || ryeos_runtime::authorizer::validate_scope_pattern(capability).is_err()
                    || capability.contains('*')
                    || capability.contains('?')
            })
        {
            bail!("admitted workload-client capabilities are not exact, sorted, and unique");
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        let value = serde_json::to_value(self)?;
        let canonical = lillux::canonical_json(&value)?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    pub fn authorize_action(&self, action: &ryeos_runtime::callback::ActionPayload) -> Result<()> {
        if action.thread != "inline" || action.facets.is_some() || action.launch_window.is_some() {
            bail!("workload-client grant admits only unary inline execution");
        }
        self.authorize_execution_surface(action).map(|_| ())
    }

    /// Admit a detached launch of one granted item. Only an execution whose
    /// ceiling opts in admits it; the item, ref-binding and call surface are
    /// judged exactly as for an inline call. `authorize_action` is untouched
    /// and still refuses every detached action, so nothing reaches this
    /// function until a later change routes the broker to it.
    pub fn authorize_detached_ceiling(
        &self,
        action: &ryeos_runtime::callback::ActionPayload,
    ) -> Result<()> {
        if action.thread != "detached" || action.facets.is_some() || action.launch_window.is_some()
        {
            bail!("workload-client detached admission applies only to a plain detached launch");
        }
        let execution = self.authorize_execution_surface(action)?;
        if !execution.detached {
            return Err(anyhow::Error::new(ThreadCeilingRefusal {
                code: WORKLOAD_DETACH_NOT_OPTED_IN,
                message: format!(
                    "the grant does not allow `{}` to be launched detached",
                    action.item_id
                ),
            }));
        }
        Ok(())
    }

    /// Whether any execution of the grant both launches detached children and
    /// lets the session collect their results.
    pub fn admits_collect(&self) -> bool {
        self.executions
            .iter()
            .any(|execution| execution.detached && execution.collect)
    }

    /// Admit the collection of one child's result. The facts come from the
    /// daemon's own records, never from the request: `link` is the child's
    /// recorded `(chain root of the link's parent thread, relation)` and
    /// `child_requested_by` is the key that launched the child. Collectable is
    /// exactly a `dispatch` child linked to a thread of THIS session's chain
    /// that was launched by the grant's own owner. The session is its chain,
    /// not one segment of it, so a session that continued still collects what
    /// an earlier segment launched, and the same key scopes the session's
    /// spend and its end-of-session stop. A detached child is its own chain
    /// root, so a grandchild is linked to a thread outside the session's chain
    /// and is refused. Every other case, including a child that does not
    /// exist, is the same refusal with the same text, so the answer is no
    /// oracle for which thread ids exist or who owns them.
    pub fn authorize_collect(
        &self,
        link: Option<(&str, &str)>,
        child_requested_by: Option<&str>,
    ) -> std::result::Result<(), ThreadCeilingRefusal> {
        let permitted = self.admits_collect()
            && link.is_some_and(|(parent_chain_root, relation)| {
                parent_chain_root == self.chain_root_id && relation == "dispatch"
            })
            && child_requested_by == Some(self.owner_principal.as_str());
        if permitted {
            Ok(())
        } else {
            Err(ThreadCeilingRefusal {
                code: ryeos_runtime::workload_client::WORKLOAD_COLLECT_NOT_PERMITTED_CODE,
                message: ryeos_runtime::workload_client::WORKLOAD_COLLECT_NOT_PERMITTED_MESSAGE
                    .to_owned(),
            })
        }
    }

    /// The item, product-selection, ref-binding and call checks shared by
    /// every action mode. Mode and facet handling belong to the callers.
    fn authorize_execution_surface(
        &self,
        action: &ryeos_runtime::callback::ActionPayload,
    ) -> Result<&ryeos_runtime::workload_client::WorkloadClientExecutionCeiling> {
        let execution = self
            .executions
            .binary_search_by(|entry| entry.item_ref.as_str().cmp(&action.item_id))
            .ok()
            .and_then(|index| self.executions.get(index))
            .ok_or_else(|| anyhow::anyhow!("workload-client item is outside the admitted grant"))?;
        if action.product_selections != self.product_selections_for_action(&action.item_id) {
            bail!("workload-client action contradicts its daemon-admitted product selections");
        }
        for (name, item_ref) in &action.ref_bindings {
            let allowed = execution.ref_bindings.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "workload-client ref binding `{name}` is outside the admitted grant"
                )
            })?;
            if allowed.binary_search(item_ref).is_err() {
                bail!("workload-client ref binding `{name}` value is outside the admitted grant");
            }
        }
        let admitted_call = match action.call.as_ref().and_then(|call| call.method()) {
            Some(name) => ryeos_runtime::workload_client::WorkloadClientCallCeiling::Method {
                name: name.to_owned(),
            },
            None => ryeos_runtime::workload_client::WorkloadClientCallCeiling::Default,
        };
        if execution.calls.binary_search(&admitted_call).is_err() {
            bail!("workload-client method is outside the admitted grant");
        }
        Ok(execution)
    }

    /// Judge a detached child's own declared projections against the grant and
    /// derive the workload ceiling its launch is sealed under.
    ///
    /// The child's declared effect class and workspace access are judged by
    /// the same functions an inline call of the item is judged by
    /// ([`Self::authorize_effect_class`], [`Self::authorize_workspace_access`]),
    /// so a detached child is never admitted where the inline call would not
    /// be. A child that declares no workspace-access projection executes
    /// without any declared bound and is refused, whatever its kind, and
    /// exclusive access is refused outright: exclusivity needs the parent
    /// quiesced for the child's lifetime, and a detached child outlives the
    /// call. An undeclared effect class is refused the same way: nothing
    /// bounds what the child may do. A declared `none` of either kind passes
    /// its gate; a detached child with no direct workspace use runs on the
    /// immutable current generation. The returned ceiling is built from the
    /// grant's own entry for the item and bounds every call the child and its
    /// descendants make.
    pub fn authorize_detached_child(
        &self,
        item_ref: &str,
        effect_class: ryeos_engine::kind_registry::ProjectedEffectClass,
        workspace_access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess,
    ) -> Result<(
        ryeos_engine::kind_registry::WorkspaceAccess,
        ryeos_state::objects::ThreadWorkloadCeiling,
    )> {
        let execution = self
            .executions
            .binary_search_by(|entry| entry.item_ref.as_str().cmp(item_ref))
            .ok()
            .and_then(|index| self.executions.get(index))
            .ok_or_else(|| anyhow::anyhow!("workload-client item is outside the admitted grant"))?;
        if !execution.detached {
            return Err(anyhow::Error::new(ThreadCeilingRefusal {
                code: WORKLOAD_DETACH_NOT_OPTED_IN,
                message: format!("the grant does not allow `{item_ref}` to be launched detached"),
            }));
        }
        if effect_class == ryeos_engine::kind_registry::ProjectedEffectClass::Undeclared {
            return Err(anyhow::Error::new(ThreadCeilingRefusal {
                code: WORKLOAD_DETACH_NO_DECLARED_PROJECTION,
                message: format!(
                    "`{item_ref}` declares no signed effect-class projection, so nothing \
                     bounds a detached child of it"
                ),
            }));
        }
        match workspace_access {
            ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Undeclared => {
                return Err(anyhow::Error::new(ThreadCeilingRefusal {
                    code: WORKLOAD_DETACH_NO_DECLARED_PROJECTION,
                    message: format!(
                        "`{item_ref}` declares no signed workspace-access projection, so nothing \
                         bounds a detached child of it"
                    ),
                }));
            }
            ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Access(
                ryeos_engine::kind_registry::WorkspaceAccess::SharedExclusive,
            ) => {
                return Err(anyhow::Error::new(ThreadCeilingRefusal {
                    code: WORKLOAD_DETACH_SHARED_EXCLUSIVE,
                    message: format!(
                        "`{item_ref}` declares exclusive workspace access, which a detached child \
                         cannot hold"
                    ),
                }));
            }
            ryeos_engine::kind_registry::ProjectedWorkspaceAccess::NoDirect
            | ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Access(
                ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration,
            ) => {}
        }
        self.authorize_effect_class(item_ref, effect_class)?;
        let access = self.authorize_workspace_access(item_ref, workspace_access)?;
        let max_effect_class = [
            ryeos_state::objects::ThreadEffectCeiling::Live,
            ryeos_state::objects::ThreadEffectCeiling::Sealed,
            ryeos_state::objects::ThreadEffectCeiling::Recorded,
        ]
        .into_iter()
        .find(|candidate| {
            candidate.admitted_labels().iter().all(|label| {
                execution
                    .effect_classes
                    .iter()
                    .any(|admitted| admitted == label)
            })
        })
        .ok_or_else(|| {
            anyhow::Error::new(ThreadCeilingRefusal {
                code: WORKLOAD_DETACH_EFFECT_CEILING_UNREPRESENTABLE,
                message: format!(
                    "the effect classes the grant lists for `{item_ref}` do not include every \
                     class a thread ceiling of any height admits, so no ceiling can be sealed \
                     for its detached child"
                ),
            })
        })?;
        Ok((
            access,
            ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
                max_effect_class,
                workspace_access:
                    ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
            },
        ))
    }

    pub fn product_selections_for_action(
        &self,
        item_ref: &str,
    ) -> ryeos_state::external_content::products::composition::ProductSelectionInputs {
        self.execution_product_selections
            .get(item_ref)
            .cloned()
            .unwrap_or_default()
    }

    pub fn authorize_effect_class(
        &self,
        item_ref: &str,
        effect_class: ryeos_engine::kind_registry::ProjectedEffectClass,
    ) -> Result<()> {
        let execution = self
            .executions
            .binary_search_by(|entry| entry.item_ref.as_str().cmp(item_ref))
            .ok()
            .and_then(|index| self.executions.get(index))
            .ok_or_else(|| anyhow::anyhow!("workload-client item is outside the admitted grant"))?;
        authorize_effect_class_within(&execution.effect_classes, effect_class)
    }

    pub fn authorize_workspace_access(
        &self,
        item_ref: &str,
        access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess,
    ) -> Result<ryeos_engine::kind_registry::WorkspaceAccess> {
        let execution = self
            .executions
            .binary_search_by(|entry| entry.item_ref.as_str().cmp(item_ref))
            .ok()
            .and_then(|index| self.executions.get(index))
            .ok_or_else(|| anyhow::anyhow!("workload-client item is outside the admitted grant"))?;
        authorize_workspace_access_within(execution.workspace_access, access)
    }
}

/// Compare a child's declared durable-effect class with the classes a ceiling
/// admits. A child whose class is undeclared, or declared live, runs live. A
/// child that declares no direct effect is at or below every class and always
/// fits. The grant's per-item lookup and a thread's workload ceiling both
/// decide through this function.
pub fn authorize_effect_class_within<S: AsRef<str>>(
    admitted_classes: &[S],
    effect_class: ryeos_engine::kind_registry::ProjectedEffectClass,
) -> Result<()> {
    use ryeos_engine::kind_registry::ProjectedEffectClass;
    let class = match effect_class {
        ProjectedEffectClass::NoDirectEffect => return Ok(()),
        ProjectedEffectClass::Undeclared | ProjectedEffectClass::Live => "live",
        ProjectedEffectClass::Class(class) => class.as_str(),
    };
    if !admitted_classes
        .iter()
        .any(|value| AsRef::<str>::as_ref(value) == class)
    {
        bail!("child effect class `{class}` exceeds the admitted ceiling");
    }
    Ok(())
}

/// Compare a child's signed workspace-access projection with the one a
/// ceiling admits. A child with no signed projection is refused. A child that
/// declares no direct workspace use fits any ceiling and holds the weakest
/// access, the immutable current generation. The grant's per-item lookup and a
/// thread's workload ceiling both decide through this function.
pub fn authorize_workspace_access_within(
    admitted_access: ryeos_engine::kind_registry::WorkspaceAccess,
    access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess,
) -> Result<ryeos_engine::kind_registry::WorkspaceAccess> {
    use ryeos_engine::kind_registry::{ProjectedWorkspaceAccess, WorkspaceAccess};
    let access = match access {
        ProjectedWorkspaceAccess::Undeclared => {
            bail!("child has no signed shared-workspace access projection")
        }
        ProjectedWorkspaceAccess::NoDirect => {
            return Ok(WorkspaceAccess::ImmutableCurrentGeneration);
        }
        ProjectedWorkspaceAccess::Access(access) => access,
    };
    if access != admitted_access {
        bail!("child workspace access contradicts the admitted ceiling");
    }
    Ok(access)
}

/// A detached launch the grant does not allow for the item.
pub const WORKLOAD_DETACH_NOT_OPTED_IN: &str = "workload_detach_not_opted_in";
/// A detached launch of an item that declares no signed workspace-access
/// projection.
pub const WORKLOAD_DETACH_NO_DECLARED_PROJECTION: &str = "workload_detach_no_declared_projection";
/// A detached launch of an item that declares exclusive workspace access.
pub const WORKLOAD_DETACH_SHARED_EXCLUSIVE: &str = "workload_detach_shared_exclusive";
/// A detached launch from a parent whose project is the live project.
pub const WORKLOAD_DETACH_LIVE_PROJECT_PARENT: &str = "workload_detach_live_project_parent";
/// A detached launch from a parent that does not run in a private pinned
/// copy-on-write workspace the daemon can capture an input generation from.
pub const WORKLOAD_DETACH_PARENT_NOT_PRIVATE_WORKSPACE: &str =
    "workload_detach_parent_not_private_workspace";
/// A detached launch on a node that cannot quiesce the parent's workspace
/// borrowers to capture the input generation.
pub const WORKLOAD_DETACH_NO_QUIESCENCE: &str = "workload_detach_no_quiescence";
/// A grant whose listed effect classes cannot be sealed as a thread ceiling.
pub const WORKLOAD_DETACH_EFFECT_CEILING_UNREPRESENTABLE: &str =
    "workload_detach_effect_ceiling_unrepresentable";

pub const THREAD_CEILING_EFFECT_CLASS_EXCEEDED: &str = "thread_ceiling_effect_class_exceeded";
pub const THREAD_CEILING_WORKSPACE_ACCESS_EXCEEDED: &str =
    "thread_ceiling_workspace_access_exceeded";
pub const THREAD_CEILING_NO_DECLARED_PROJECTION: &str = "thread_ceiling_no_declared_projection";
pub const THREAD_CEILING_ROUTE_REFUSED: &str = "thread_ceiling_route_refused";
pub const THREAD_CEILING_SPAWN_MODE_REFUSED: &str = "thread_ceiling_spawn_mode_refused";

/// A call refused by a thread's workload ceiling, with the stable code the
/// refusal is reported under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCeilingRefusal {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for ThreadCeilingRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ThreadCeilingRefusal {}

/// Judge a child's own declared projections against a thread's ceiling. An
/// `Unbounded` ceiling admits everything. Under a `Bounded` ceiling a child
/// that declares no workspace-access projection, or no effect-class
/// projection, executes without any declared bound and is refused, whatever
/// its kind; a declared `none` passes; the declared effect class and
/// workspace access are then checked by the same functions the workload-client
/// grant uses. The values come from the child's own preflight, never from the
/// caller.
pub fn authorize_thread_ceiling(
    ceiling: &ryeos_state::objects::ThreadWorkloadCeiling,
    effect_class: ryeos_engine::kind_registry::ProjectedEffectClass,
    workspace_access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess,
) -> std::result::Result<(), ThreadCeilingRefusal> {
    let ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
        max_effect_class,
        workspace_access: max_workspace_access,
    } = ceiling
    else {
        return Ok(());
    };
    if workspace_access == ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Undeclared {
        return Err(ThreadCeilingRefusal {
            code: THREAD_CEILING_NO_DECLARED_PROJECTION,
            message: "the child declares no signed workspace-access projection, so nothing \
                      bounds it under this thread's workload ceiling"
                .to_owned(),
        });
    }
    if effect_class == ryeos_engine::kind_registry::ProjectedEffectClass::Undeclared {
        return Err(ThreadCeilingRefusal {
            code: THREAD_CEILING_NO_DECLARED_PROJECTION,
            message: "the child declares no signed effect-class projection, so nothing \
                      bounds it under this thread's workload ceiling"
                .to_owned(),
        });
    }
    authorize_effect_class_within(max_effect_class.admitted_labels(), effect_class).map_err(
        |error| ThreadCeilingRefusal {
            code: THREAD_CEILING_EFFECT_CLASS_EXCEEDED,
            message: error.to_string(),
        },
    )?;
    let admitted_access = match max_workspace_access {
        ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration => {
            ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration
        }
    };
    authorize_workspace_access_within(admitted_access, workspace_access).map_err(|error| {
        ThreadCeilingRefusal {
            code: THREAD_CEILING_WORKSPACE_ACCESS_EXCEEDED,
            message: error.to_string(),
        }
    })?;
    Ok(())
}

pub const THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED: &str = "thread_ceiling_launch_effect_exceeded";

/// Judge the external-effect authority a launch seals for its own provider
/// calls against the ceiling it will run under. A launch that seals none has
/// no external effect of its own; one that seals a durable class must fit
/// under the ceiling, and one that seals no class acts live and fits only
/// under a ceiling that admits live. An `Unbounded` ceiling admits any.
pub fn authorize_thread_ceiling_launch_effect(
    ceiling: &ryeos_state::objects::ThreadWorkloadCeiling,
    authority: Option<&ryeos_effect_contract::AdmittedExternalEffectAuthority>,
) -> std::result::Result<(), ThreadCeilingRefusal> {
    let ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
        max_effect_class, ..
    } = ceiling
    else {
        return Ok(());
    };
    let Some(authority) = authority else {
        return Ok(());
    };
    authorize_effect_class_within(
        max_effect_class.admitted_labels(),
        authority.admitted_effect_class.map_or(
            ryeos_engine::kind_registry::ProjectedEffectClass::Live,
            ryeos_engine::kind_registry::ProjectedEffectClass::Class,
        ),
    )
    .map_err(|error| ThreadCeilingRefusal {
        code: THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED,
        message: format!(
            "the launch's own sealed external-effect authority exceeds the thread's \
                 workload ceiling: {error}"
        ),
    })
}

/// Callback methods a thread under a `Bounded` workload ceiling may call.
/// Every other method is refused, so a method added to the callback surface
/// is refused under a ceiling until it is classified here.
///
/// Classification of the whole `runtime.*` callback surface. "Judged" means
/// the ceiling is applied by the method's own handler or at launch; "refused"
/// means the method can execute something or cause an external effect that no
/// declared projection of the caller bounds, so it is not available under a
/// ceiling.
///
/// | method                                                        | class                                   | under a ceiling |
/// |---------------------------------------------------------------|-----------------------------------------|-----------------|
/// | dispatch_action                                               | executes a child                        | judged per call against the child's declared projections |
/// | provider_attempt_prepare / mark_issued / settle / release_unissued / local_stream_start / local_stream_next / local_stream_control | provider calls, budget transitions | allowed: the launch's sealed external-effect authority was judged against the ceiling at launch, and a launch that sealed none has no attempt to prepare |
/// | request_continuation                                          | launches own successor                  | allowed: the successor reseals the same ceiling and is judged at its launch |
/// | append_event / append_events                                 | own-thread log                          | allowed for the event types in [`THREAD_CEILING_ALLOWED_EVENT_TYPES`] only; any other type is refused before it is written |
/// | mark_running / finalize_thread / attach_process / poll_input / claim_commands / complete_command | own-thread lifecycle bookkeeping | allowed |
/// | get_thread / get_thread_events / replay_events / get_facets / get_delegate / read_attachment / provider_attempt_get | reads | allowed |
/// | spawn_follow_child                                            | launches a child                        | refused |
/// | start_dedicated_session / dedicated_session_command / terminate_dedicated_session | launch or drive a hosted session | refused |
/// | dedicated_session_status / wait_dedicated_session / dedicated_session_command_observation | observe a hosted session | refused (reach only sessions this thread could not have started) |
/// | submit_command                                                | acts on a thread                        | refused |
/// | vault_put / vault_get / vault_delete / vault_list             | secret access                           | refused |
/// | author_item / project_snapshot                                | durable project writes                  | refused |
/// | request_input                                                 | parks the run for a person's answer     | refused |
/// | publish_artifact / publish_state_anchor / publish_project_observation | durable publication              | refused |
/// | bundle_events_append / read_chain / scan / materialize_attachment | bundle-scoped event authority       | refused |
/// | consumer_verification_* / scoped_child_*                      | qualification producers and verifiers   | refused |
/// | test_phase_cut                                                | test-only fault injection               | refused |
pub const THREAD_CEILING_ALLOWED_RUNTIME_METHODS: &[&str] = &[
    "runtime.dispatch_action",
    "runtime.provider_attempt_prepare",
    "runtime.provider_attempt_mark_issued",
    "runtime.provider_attempt_settle",
    "runtime.provider_attempt_release_unissued",
    "runtime.provider_attempt_local_stream_start",
    "runtime.provider_attempt_local_stream_next",
    "runtime.provider_attempt_local_stream_control",
    "runtime.request_continuation",
    "runtime.append_event",
    "runtime.append_events",
    "runtime.mark_running",
    "runtime.finalize_thread",
    "runtime.attach_process",
    "runtime.poll_input",
    "runtime.claim_commands",
    "runtime.complete_command",
    "runtime.get_delegate",
    "runtime.get_thread",
    "runtime.get_thread_events",
    "runtime.replay_events",
    "runtime.get_facets",
    "runtime.read_attachment",
    "runtime.provider_attempt_get",
];

/// The callback methods a ceiling refuses, kept explicit so the classification
/// table above and the callback server's method set can be checked against
/// each other.
pub const THREAD_CEILING_REFUSED_RUNTIME_METHODS: &[&str] = &[
    "runtime.spawn_follow_child",
    "runtime.start_dedicated_session",
    "runtime.dedicated_session_status",
    "runtime.wait_dedicated_session",
    "runtime.dedicated_session_command",
    "runtime.dedicated_session_command_observation",
    "runtime.terminate_dedicated_session",
    "runtime.submit_command",
    "runtime.vault_put",
    "runtime.vault_get",
    "runtime.vault_delete",
    "runtime.vault_list",
    "runtime.author_item",
    "runtime.request_input",
    "runtime.project_snapshot",
    "runtime.publish_artifact",
    "runtime.publish_state_anchor",
    "runtime.publish_project_observation",
    "runtime.bundle_events_append",
    "runtime.bundle_events_read_chain",
    "runtime.bundle_events_scan",
    "runtime.bundle_events_materialize_attachment",
    "runtime.consumer_verification_inputs",
    "runtime.consumer_verification_observe",
    "runtime.consumer_verification_settle",
    "runtime.consumer_verification_start",
    "runtime.scoped_child_expected_source",
    "runtime.scoped_child_expected_isolation_class",
    "runtime.scoped_child_start",
    "runtime.scoped_child_resume",
    "runtime.scoped_child_observe",
    "runtime.scoped_child_abort",
    "runtime.scoped_child_write",
    "runtime.scoped_child_read",
    "runtime.scoped_child_close_input",
    "runtime.test_phase_cut",
];

/// Gate one callback method against a thread's workload ceiling before the
/// method body runs. An `Unbounded` ceiling admits every method; a `Bounded`
/// one admits only the methods in [`THREAD_CEILING_ALLOWED_RUNTIME_METHODS`].
pub fn authorize_runtime_method_under_thread_ceiling(
    ceiling: &ryeos_state::objects::ThreadWorkloadCeiling,
    method: &str,
) -> std::result::Result<(), ThreadCeilingRefusal> {
    if !ceiling.is_bounded() || THREAD_CEILING_ALLOWED_RUNTIME_METHODS.contains(&method) {
        return Ok(());
    }
    Err(ThreadCeilingRefusal {
        code: THREAD_CEILING_ROUTE_REFUSED,
        message: format!(
            "callback method `{method}` is refused in a thread under a workload ceiling"
        ),
    })
}

pub const THREAD_CEILING_EVENT_TYPE_REFUSED: &str = "thread_ceiling_event_type_refused";

/// The event types a thread under a `Bounded` workload ceiling may append to
/// its own log through `runtime.append_event` and `runtime.append_events`:
/// transcript, stream and observation records that nothing in the daemon
/// reads as authority. Every other type is refused, so a type added to the
/// runtime vocabulary is refused under a ceiling until it is listed here.
/// `thread_stop_observed` is listed so a bounded runtime can say it saw its
/// stop; the state store admits it only after the stop's fence.
///
/// The types left out are the ones a projection or recovery reads as state:
/// lifecycle (`thread_*`), child links and settlements (`child_thread_*`,
/// `edge_recorded`), continuation and command records, `artifact_published`
/// (derives an artifact row), `thread_facet_set` (derives a facet),
/// `thread_usage` (derives the usage row), `worker_continuation_admitted`,
/// the launch-fact records, `milestone` (free-form domain events) and the
/// graph lifecycle records.
pub const THREAD_CEILING_ALLOWED_EVENT_TYPES: &[&str] = &[
    ryeos_state::event_types::COGNITION_IN,
    ryeos_state::event_types::COGNITION_OUT,
    ryeos_state::event_types::COGNITION_REASONING,
    ryeos_state::event_types::COGNITION_FRAME,
    ryeos_state::event_types::COGNITION_COMPACTION,
    ryeos_state::event_types::COGNITION_INPUT_DROPPED,
    ryeos_state::event_types::TOOL_CALL_START,
    ryeos_state::event_types::TOOL_CALL_RESULT,
    ryeos_state::event_types::STREAM_OPENED,
    ryeos_state::event_types::TOKEN_DELTA,
    ryeos_state::event_types::STREAM_SNAPSHOT,
    ryeos_state::event_types::STREAM_CLOSED,
    ryeos_state::event_types::OBSERVATION,
    ryeos_state::event_types::PROVIDER_RETRY,
    ryeos_state::event_types::COST_UNTRACKED,
    ryeos_state::event_types::THREAD_STOP_OBSERVED,
];

/// Refuse a callback admission that would start new budgeted work (an inline
/// dispatch, a provider stream) for a thread whose stop was requested. The
/// bearer stays valid for what a stopped runtime still owes (its events
/// inside the stop window and its finalization); this only narrows what a
/// callback may begin.
pub fn refuse_callback_admission_after_stop(
    store: &crate::state_store::StateStore,
    thread_id: &str,
) -> Result<()> {
    let thread = store
        .get_thread(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("callback thread {thread_id} does not exist"))?;
    if let Some(intent) = thread.runtime.stop_intent {
        bail!(
            "callback admission refused after {} request for thread {thread_id}",
            intent.as_str()
        );
    }
    Ok(())
}

/// Gate the event types of one runtime append against a thread's workload
/// ceiling before anything is written. An `Unbounded` ceiling admits every
/// type the append validation itself admits; a `Bounded` one admits only
/// [`THREAD_CEILING_ALLOWED_EVENT_TYPES`].
pub fn authorize_event_types_under_thread_ceiling<'a>(
    ceiling: &ryeos_state::objects::ThreadWorkloadCeiling,
    event_types: impl IntoIterator<Item = &'a str>,
) -> std::result::Result<(), ThreadCeilingRefusal> {
    if !ceiling.is_bounded() {
        return Ok(());
    }
    for event_type in event_types {
        if !THREAD_CEILING_ALLOWED_EVENT_TYPES.contains(&event_type) {
            return Err(ThreadCeilingRefusal {
                code: THREAD_CEILING_EVENT_TYPE_REFUSED,
                message: format!(
                    "event type `{event_type}` cannot be appended by a thread under a \
                     workload ceiling"
                ),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CallbackCapability {
    // This is the process-local bearer projection for every runtime-origin
    // callback, including a boot-bound hosted-workload client. Its exact
    // method surface lives below; future action/project/boot constraints also
    // extend this record rather than creating a parallel workload-token store.
    // Durable identity belongs in the launch/session capsule and worker rows,
    // while this store retains only the live bearer needed by the attached
    // process.
    pub token: String,
    pub invocation_id: String,
    pub thread_id: String,
    /// Exact durable launch owner allowed to use this token. Production
    /// managed launches bind it before the token is exposed to a runtime.
    pub launch_owner: Option<String>,
    /// Exact runtime RPC surface admitted for this bearer. This is checked in
    /// the UDS prelude before routing and again at security-sensitive handlers.
    pub runtime_method_surface: CallbackRuntimeMethodSurface,
    /// Chain root of the minting thread. Carried so the daemon can key
    /// cross-chain wiring from a callback without re-deriving it. It is NOT an
    /// authority source by itself — callers that act on it MUST confirm it
    /// against the authoritative thread row via
    /// [`CallbackCapability::assert_chain_root`].
    pub chain_root_id: String,
    pub project_path: PathBuf,
    pub expires_at: MonotonicDeadline,
    /// V5.5 P2: composed effective capabilities the parent thread
    /// holds. Carried on the callback token so the daemon-side
    /// dispatcher can enforce caps at the trust boundary instead of
    /// trusting the runtime to self-police. Empty = deny-all.
    pub effective_caps: Vec<String>,
    /// Required provenance from the parent dispatch. Callback children
    /// are derived from this value with `clone_for_borrowed_child()`;
    /// there is no deploy-window fallback or daemon-engine fallback.
    pub provenance: ExecutionProvenance,
    /// Bundle identity derived by the launcher from the verified root item.
    /// Runtime bundle-event APIs use this instead of trusting caller-supplied
    /// bundle IDs.
    pub effective_bundle_id: Option<String>,
    /// Root item ref that minted this callback token, used for attribution.
    pub item_ref: Option<String>,
    /// Verified raw-content digest of `item_ref`, captured at launch. Callback
    /// hook identity must match this value; resolving live during a callback
    /// would reintroduce a source-mutation race.
    pub root_raw_content_digest: String,
    /// Exact effective executable identity captured with a managed program.
    /// Non-program and deny-all callback tokens carry no invented identity.
    pub effective_definition_digest: Option<String>,
    /// Exact hook identities captured from the verified definition and
    /// configured hook roots before the runtime starts. Empty is deny-all for
    /// hook dispatch while remaining valid for ordinary callbacks.
    pub hook_dispatch_authorizations: Vec<HookDispatchAuthorization>,
    /// Kind-validator effect grants captured from the finalized program before
    /// the runtime starts. Empty is deny-all. Runtime input may select only an
    /// opaque `authorization_id`; every other identity dimension comes from
    /// this server-side list.
    pub effect_dispatch_authorizations: Vec<ryeos_effect_contract::AdmittedEffectAuthorization>,
    /// Parent thread's resolved hard limits, serialized by the launcher. The
    /// daemon passes this through out-of-band on callback-dispatched child
    /// launches so runtimes cannot spoof parent budget inheritance.
    pub hard_limits: Value,
    /// Parent thread's current spawn-tree depth. Children launch at `depth + 1`.
    pub depth: u32,
    /// Immutable accounting scope of the minting thread. Paid callback-
    /// dispatched descendants inherit this execution budget authority; it is
    /// never accepted from runtime-supplied fields.
    pub accounting_scope: Option<ryeos_state::objects::AdmittedAccountingScope>,
    /// Bound on the workload authority of every tool call dispatched through
    /// this bearer and of every thread it spawns. Sealed with the launch and
    /// only ever narrowed for a child; never accepted from runtime-supplied
    /// fields.
    pub thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    /// Chain the minting thread's own launch originated from, read from the
    /// sealed launch identity when the bearer is minted. `None` for a thread
    /// that is a person's root launch. Never accepted from runtime-supplied
    /// fields; a child launched through this bearer inherits it through
    /// [`CallbackCapability::launch_origin_chain`].
    pub evaluator_origin_chain: Option<String>,
    /// Optional boot-local narrowing for the generic hosted workload client.
    /// Absence preserves the ordinary callback contract. This is bound once
    /// before the protected child channel is exposed and can never be widened.
    pub workload_client_grant: Option<AdmittedWorkloadClientGrant>,
    /// Absent on every ordinary Tool and managed runtime. Bound at most once,
    /// before a protected verifier's callback token is exposed.
    pub scoped_producer_grant: Option<AdmittedScopedProducerGrant>,
    /// Distinct remote product edge; carries no enforced local scope claim.
    pub remote_consumer_grant: Option<AdmittedRemoteConsumerGrant>,
}

impl CallbackCapability {
    /// The origin chain every launch made through this bearer records: the
    /// minting thread's own origin when it has one, otherwise its own chain.
    /// Lineage is ancestry, so a child launched from anywhere inside an
    /// execution names the chain that execution originated from.
    pub fn launch_origin_chain(&self) -> String {
        crate::launch_metadata::child_launch_origin_chain(
            self.evaluator_origin_chain.as_deref(),
            &self.chain_root_id,
        )
    }

    /// Confirm this cap's carried `chain_root_id` against the authoritative
    /// chain root from state. The cap value is a convenience carrier, never
    /// trusted on its own — cross-chain wiring keys on the validated result of
    /// this check, not the raw token value.
    pub fn assert_chain_root(&self, authoritative_chain_root_id: &str) -> Result<()> {
        if self.chain_root_id != authoritative_chain_root_id {
            bail!(
                "callback capability chain_root_id mismatch: cap={}, state={}",
                self.chain_root_id,
                authoritative_chain_root_id
            );
        }
        Ok(())
    }
}

/// Original transport custody only. These strings confer no selected admission.
/// No Clone, Debug or serialization can copy bearer custody into evidence.
pub struct DedicatedWorkerCredentialTransport {
    callback: String,
    thread_auth: String,
}

impl DedicatedWorkerCredentialTransport {
    pub fn from_transport(callback: String, thread_auth: String) -> Result<Self> {
        anyhow::ensure!(
            !callback.is_empty() && !thread_auth.is_empty(),
            "dedicated worker requires both original transport credentials"
        );
        Ok(Self {
            callback,
            thread_auth,
        })
    }

    /// Re-check, read-only, that both original bearer credentials are still
    /// live in their stores and name `thread_id`. Neither string leaves the
    /// transport.
    pub fn require_current_for_thread(
        &self,
        callbacks: &CallbackCapabilityStore,
        thread_auth: &ThreadAuthStore,
        thread_id: &str,
    ) -> Result<()> {
        callbacks.validate_token_and_thread(&self.callback, thread_id)?;
        thread_auth.validate(&self.thread_auth, thread_id)?;
        Ok(())
    }
}

// Credential records are stored behind a transparent wrapper so a record is
// removed, pruned or expired exactly like its projection.
struct CredentialRecord<T> {
    projection: T,
}

impl<T> CredentialRecord<T> {
    fn new(projection: T) -> Self {
        Self { projection }
    }
}
impl<T> std::ops::Deref for CredentialRecord<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.projection
    }
}
impl<T> std::ops::DerefMut for CredentialRecord<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.projection
    }
}

pub struct CallbackCapabilityStore {
    // Keep one callback-capability owner. A long-lived worker may receive a
    // freshly minted pair for each attached boot, but its bearer still uses
    // this same validation/revocation path. A second store would split method,
    // project, principal, expiry, and detach authority across competing
    // implementations.
    capabilities: Mutex<HashMap<String, CredentialRecord<CallbackCapability>>>,
}

impl Default for CallbackCapabilityStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CallbackCapabilityStore {
    pub fn new() -> Self {
        Self {
            capabilities: Mutex::new(HashMap::new()),
        }
    }

    /// Mint a bearer for a root launch. It carries the node-root ceiling, so
    /// a mint made on behalf of a parent must use [`Self::generate_with_context`]
    /// and pass the narrowed ceiling.
    pub fn generate(
        &self,
        thread_id: &str,
        project_path: PathBuf,
        ttl: Duration,
        effective_caps: Vec<String>,
        provenance: ExecutionProvenance,
        root_raw_content_digest: String,
    ) -> CallbackCapability {
        self.generate_with_context(
            thread_id,
            project_path,
            ttl,
            effective_caps,
            provenance,
            None,
            None,
            root_raw_content_digest,
            None,
            Value::Null,
            0,
            ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        )
    }

    // One argument per capability field; launch boundaries bind them
    // positionally so every authority-bearing value is explicit at mint time.
    pub fn generate_with_context(
        &self,
        thread_id: &str,
        project_path: PathBuf,
        ttl: Duration,
        effective_caps: Vec<String>,
        provenance: ExecutionProvenance,
        effective_bundle_id: Option<String>,
        item_ref: Option<String>,
        root_raw_content_digest: String,
        effective_definition_digest: Option<String>,
        hard_limits: Value,
        depth: u32,
        thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    ) -> CallbackCapability {
        // Lillux owns OS entropy at the same boundary where it owns time and
        // descriptor authority. Higher layers consume opaque random bytes;
        // they must not grow a second direct platform RNG dependency.
        let random_bytes = lillux::crypto::generate_random_bytes::<32>();
        let hex = lillux::cas::sha256_hex(&random_bytes);
        let token = format!("cbt-{hex}");

        let inv_bytes = lillux::crypto::generate_random_bytes::<16>();
        let inv_hex = lillux::cas::sha256_hex(&inv_bytes);
        let invocation_id = format!("inv-{}", &inv_hex[..12]);

        let cap = CallbackCapability {
            token: token.clone(),
            invocation_id,
            thread_id: thread_id.to_string(),
            launch_owner: None,
            runtime_method_surface: CallbackRuntimeMethodSurface::complete_runtime_protocol(),
            // Defaults to root (chain_root == thread_id). The managed launch
            // path overrides this via `set_chain_root` with the thread's
            // authoritative chain root from state.
            chain_root_id: thread_id.to_string(),
            project_path,
            expires_at: MonotonicDeadline::after(ttl),
            effective_caps,
            provenance,
            effective_bundle_id,
            item_ref,
            root_raw_content_digest,
            effective_definition_digest,
            hook_dispatch_authorizations: Vec::new(),
            effect_dispatch_authorizations: Vec::new(),
            hard_limits,
            depth,
            accounting_scope: None,
            thread_ceiling,
            evaluator_origin_chain: None,
            workload_client_grant: None,
            scoped_producer_grant: None,
            remote_consumer_grant: None,
        };

        self.capabilities
            .lock()
            .unwrap()
            .insert(token, CredentialRecord::new(cap.clone()));
        cap
    }

    /// Bind the launch-captured hook identity allow-list before the token is
    /// exposed to a runtime. Returns whether the token was still present.
    pub fn set_hook_dispatch_authorizations(
        &self,
        token: &str,
        mut authorizations: Vec<HookDispatchAuthorization>,
    ) -> bool {
        authorizations.sort_by(|left, right| {
            left.hook_id
                .cmp(&right.hook_id)
                .then_with(|| left.event.cmp(&right.event))
                .then_with(|| left.layer.cmp(&right.layer))
                .then_with(|| left.result_mode.as_str().cmp(right.result_mode.as_str()))
        });
        authorizations.dedup();
        match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                cap.hook_dispatch_authorizations = authorizations;
                true
            }
            None => false,
        }
    }

    pub fn set_effect_dispatch_authorizations(
        &self,
        token: &str,
        authorizations: Vec<ryeos_effect_contract::AdmittedEffectAuthorization>,
    ) -> Result<bool> {
        let mut prior: Option<&str> = None;
        for authorization in &authorizations {
            authorization.validate()?;
            if prior.is_some_and(|value| value >= authorization.authorization_id.as_str()) {
                bail!("effect dispatch authorizations must be sorted and unique by id");
            }
            prior = Some(&authorization.authorization_id);
        }
        Ok(match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                cap.effect_dispatch_authorizations = authorizations;
                true
            }
            None => false,
        })
    }

    /// Bind the minting thread's accounting scope to a freshly-minted cap.
    /// Returns whether the token was found.
    pub fn set_accounting_scope(
        &self,
        token: &str,
        scope: ryeos_state::objects::AdmittedAccountingScope,
    ) -> bool {
        match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                cap.accounting_scope = Some(scope);
                true
            }
            None => false,
        }
    }

    /// Override the carried chain root for a freshly-minted cap. Returns whether
    /// the token was found. Root mints default `chain_root == thread_id`; the
    /// managed launch path sets the thread's authoritative chain root (from
    /// state) here so the cap reflects real chain lineage.
    pub fn set_chain_root(&self, token: &str, chain_root_id: &str) -> bool {
        match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                cap.chain_root_id = chain_root_id.to_string();
                true
            }
            None => false,
        }
    }

    /// Bind the minting thread's sealed origin chain to a freshly minted cap.
    /// Returns whether the token was found.
    pub fn set_evaluator_origin_chain(&self, token: &str, origin: Option<String>) -> bool {
        match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                cap.evaluator_origin_chain = origin;
                true
            }
            None => false,
        }
    }

    pub fn set_launch_owner(&self, token: &str, launch_owner: String) -> bool {
        match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                cap.launch_owner = Some(launch_owner);
                true
            }
            None => false,
        }
    }

    /// Narrow a freshly minted callback bearer to one exact runtime-method
    /// surface before it is exposed to a process. This operation never widens
    /// an already-exact surface.
    pub fn restrict_runtime_methods(
        &self,
        token: &str,
        surface: CallbackRuntimeMethodSurface,
    ) -> Result<bool> {
        if !surface.is_exact() {
            bail!("callback runtime-method restriction must be exact");
        }
        Ok(match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                if cap.runtime_method_surface.is_exact() {
                    bail!("callback runtime-method surface was already restricted");
                }
                cap.runtime_method_surface = surface;
                true
            }
            None => false,
        })
    }

    /// Bind one already-admitted workload-client intersection to a freshly
    /// minted callback capability. Rebinding is forbidden even to an equal
    /// value so no live bearer can change authority after exposure.
    pub fn set_workload_client_grant(
        &self,
        token: &str,
        grant: AdmittedWorkloadClientGrant,
    ) -> Result<bool> {
        grant.validate()?;
        Ok(match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                if cap.workload_client_grant.is_some() || cap.remote_consumer_grant.is_some() {
                    bail!("callback workload-client grant was already bound");
                }
                cap.workload_client_grant = Some(grant);
                true
            }
            None => false,
        })
    }

    /// Bind protected qualification intent once, while the newly minted token
    /// remains private to the launcher. A later callback cannot create or
    /// replace this authority.
    pub fn set_scoped_producer_grant(
        &self,
        token: &str,
        grant: AdmittedScopedProducerGrant,
    ) -> Result<bool> {
        grant.validate()?;
        Ok(match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                if cap.scoped_producer_grant.is_some() || cap.remote_consumer_grant.is_some() {
                    bail!("callback scoped-producer grant was already bound");
                }
                if cap.thread_id != grant.root_thread_id
                    || cap.launch_owner.as_deref() != Some(grant.launch_owner.as_str())
                    || cap.item_ref.as_deref() != Some(grant.purpose.verifier_ref.as_str())
                {
                    bail!("callback scoped-producer grant contradicts its root bearer");
                }
                cap.scoped_producer_grant = Some(grant);
                true
            }
            None => false,
        })
    }

    /// Bind the remote purpose and its method ceiling atomically, before the
    /// freshly minted token is exposed. There is no second bearer store.
    pub fn set_remote_consumer_grant(
        &self,
        token: &str,
        grant: AdmittedRemoteConsumerGrant,
    ) -> Result<bool> {
        grant.validate()?;
        Ok(match self.capabilities.lock().unwrap().get_mut(token) {
            Some(cap) => {
                if cap.expires_at.has_elapsed()
                    || cap.remote_consumer_grant.is_some()
                    || cap.scoped_producer_grant.is_some()
                    || cap.workload_client_grant.is_some()
                    || cap.runtime_method_surface.is_exact()
                {
                    bail!("remote consumer grant requires a fresh exclusive callback bearer");
                }
                if cap.thread_id != grant.root_thread_id
                    || cap.chain_root_id != grant.root_thread_id
                    || cap.launch_owner.as_deref() != Some(grant.launch_owner.as_str())
                    || cap.item_ref.as_deref() != Some(grant.purpose.verifier_ref.as_str())
                    || cap.root_raw_content_digest != grant.root_raw_content_digest
                    || cap.effective_definition_digest.as_deref()
                        != Some(grant.purpose.verifier_realized_definition_digest.as_str())
                {
                    bail!("remote consumer grant contradicts its admitted root bearer");
                }
                cap.runtime_method_surface =
                    CallbackRuntimeMethodSurface::qualification_remote_consumer();
                cap.remote_consumer_grant = Some(grant);
                true
            }
            None => false,
        })
    }

    pub fn validate(
        &self,
        token: &str,
        thread_id: &str,
        project_path: &std::path::Path,
    ) -> Result<CallbackCapability> {
        let map = self.capabilities.lock().unwrap();
        let cap = map
            .get(token)
            .ok_or_else(|| anyhow::anyhow!("invalid callback capability"))?;

        if cap.expires_at.has_elapsed() {
            bail!("callback capability expired");
        }

        if cap.thread_id != thread_id {
            bail!("callback capability does not match thread_id");
        }

        if cap.project_path != project_path {
            bail!("callback capability does not match project_path");
        }

        Ok(cap.projection.clone())
    }

    /// Validate a callback token without binding it to a thread. Returns the
    /// capability if the token exists and has not expired. The caller is
    /// responsible for any access-scope check (e.g. chain membership for a
    /// read). Never use this for a write or lifecycle method — those require an
    /// exact-thread match via [`Self::validate_token_and_thread`].
    pub fn validate_token_only(&self, token: &str) -> Result<CallbackCapability> {
        let map = self.capabilities.lock().unwrap();
        let cap = map
            .get(token)
            .ok_or_else(|| anyhow::anyhow!("invalid callback capability"))?;

        if cap.expires_at.has_elapsed() {
            bail!("callback capability expired");
        }

        Ok(cap.projection.clone())
    }

    pub fn invalidate(&self, token: &str) {
        self.capabilities.lock().unwrap().remove(token);
    }

    /// Linearize a short durable admission against bearer revocation. Never
    /// perform provider contact or CAS traversal while holding this gate.
    /// Lock order is callback store, then StateStore, then runtime transaction.
    pub(crate) fn with_remote_consumer_admission<T>(
        &self,
        token: &str,
        grant: &AdmittedRemoteConsumerGrant,
        admit: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.with_live_admission(token, |cap| {
            if cap.remote_consumer_grant.as_ref() != Some(grant)
                || cap.runtime_method_surface
                    != CallbackRuntimeMethodSurface::qualification_remote_consumer()
            {
                bail!("consumer callback lost its exact live admission");
            }
            admit()
        })
    }

    fn with_live_admission<T>(
        &self,
        token: &str,
        admit: impl FnOnce(&CallbackCapability) -> Result<T>,
    ) -> Result<T> {
        let map = self.capabilities.lock().unwrap();
        let cap = map
            .get(token)
            .ok_or_else(|| anyhow::anyhow!("revoked consumer callback"))?;
        if cap.expires_at.has_elapsed() {
            bail!("consumer callback expired before durable admission");
        }
        let result = admit(cap);
        drop(map);
        result
    }

    /// Validate callback token + thread_id without requiring project_path.
    /// Used by runtime.* UDS methods that don't carry project_path in params.
    pub fn validate_token_and_thread(
        &self,
        token: &str,
        thread_id: &str,
    ) -> Result<CallbackCapability> {
        let map = self.capabilities.lock().unwrap();
        let cap = map
            .get(token)
            .ok_or_else(|| anyhow::anyhow!("invalid callback capability"))?;

        if cap.expires_at.has_elapsed() {
            bail!("callback capability expired");
        }

        if cap.thread_id != thread_id {
            bail!("callback capability does not match thread_id");
        }

        Ok(cap.projection.clone())
    }

    pub fn invalidate_for_thread(&self, thread_id: &str) {
        let mut map = self.capabilities.lock().unwrap();
        map.retain(|_, cap| cap.thread_id != thread_id);
    }

    pub fn prune_expired(&self) -> usize {
        let mut map = self.capabilities.lock().unwrap();
        let before = map.len();
        map.retain(|_, cap| !cap.expires_at.has_elapsed());
        before - map.len()
    }
}

/// Margin added to a run's hard timeout so the run-scoped token outlives the
/// finalization callback that fires at/just after the deadline.
const LAUNCH_TTL_MARGIN_SECS: u64 = 300;

/// Absolute backstop for a run-scoped token — far above any realistic run — so a
/// zombie run cannot hold its credential indefinitely, without re-introducing
/// the sub-run cap that caused tokens to expire mid-run.
const MAX_LAUNCH_TTL_SECS: u64 = 7 * 24 * 3600;

/// TTL for a **run-scoped** launch token (the callback + thread-auth tokens a
/// launched runtime holds for its whole life).
///
/// The token must outlive the run's hard timeout (`duration_seconds`) plus the
/// finalization window, or a run allowed
/// to exceed 3600s loses callback/auth authority before it can finalize — a
/// silent mid-run failure. The token is thread-scoped and invalidated at run
/// end, so a TTL that tracks the run's duration is the correct lifetime; a
/// generous absolute backstop bounds the pathological zombie case.
///
/// A `duration_seconds` value of 0 is the launch hard-limit sentinel for
/// "unlimited". The token still needs an explicit authority lifetime, so it gets
/// the absolute launch-token backstop rather than the short default TTL.
///
/// CAVEAT: a run whose effective finite `duration_seconds` exceeds
/// `MAX_LAUNCH_TTL_SECS` (7 days), or an unlimited run that actually lives
/// that long, can outlive callback authority. Longer runs need renewal rather
/// than a silent larger constant here.
pub fn launch_token_ttl(duration_seconds: Option<u64>) -> Duration {
    let Some(secs) = duration_seconds else {
        return Duration::from_secs(DEFAULT_CALLBACK_TTL_SECS + LAUNCH_TTL_MARGIN_SECS);
    };
    if secs == 0 {
        return Duration::from_secs(MAX_LAUNCH_TTL_SECS);
    }
    Duration::from_secs(
        secs.saturating_add(LAUNCH_TTL_MARGIN_SECS)
            .min(MAX_LAUNCH_TTL_SECS),
    )
}

pub fn effective_bundle_id_from_item_ref(item_ref: &str) -> Option<String> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref).ok()?;
    canonical
        .bare_id
        .split('/')
        .next()
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
}

/// Single source of truth for an execution request's effective bundle id.
///
/// Derived from the **resolved** canonical ref (the post-resolution identity of
/// the item that will actually run), not the requested `item_ref` which may be
/// an alias or non-canonical form. The runtime-cap minter, the manifest
/// namespace check, and the callback token's `effective_bundle_id` MUST all use
/// this one value so the minted caps and the token that carries them claim the
/// same bundle identity.
pub fn effective_bundle_id_for_request(
    resolved: &crate::thread_lifecycle::ResolvedExecutionRequest,
) -> Option<String> {
    effective_bundle_id_from_item_ref(&resolved.resolved_item.canonical_ref.to_string())
}

#[derive(Debug, Clone)]
pub struct ThreadAuthState {
    pub token: String,
    pub thread_id: String,
    pub acting_principal: String,
    pub caller_scopes: Vec<String>,
    /// Exact ingress-authenticated handler authority retained for callbacks.
    /// `None` is intentional for node-internal executions that did not enter
    /// through an authenticated handler boundary; those executions must never
    /// synthesize transport verification during a callback.
    handler_context: Option<crate::handler_context::HandlerContext>,
    pub expires_at: MonotonicDeadline,
}

impl ThreadAuthState {
    pub fn handler_context(&self) -> Option<&crate::handler_context::HandlerContext> {
        self.handler_context.as_ref()
    }

    pub fn narrowed_handler_context(
        &self,
        scopes: Vec<String>,
        current_site_id: &str,
        origin_site_id: &str,
    ) -> Result<Option<crate::handler_context::HandlerContext>> {
        self.handler_context
            .as_ref()
            .map(|context| context.narrowed_for_execution(scopes, current_site_id, origin_site_id))
            .transpose()
    }
}

pub struct ThreadAuthStore {
    // This is the paired ingress-principal proof for runtime callbacks. Hosted
    // workload clients reuse it and narrow the retained handler authority;
    // they must not invent a workload-specific principal or signing key.
    states: Mutex<HashMap<String, CredentialRecord<ThreadAuthState>>>,
}

/// Observation of the actual paired stores and admitted born root. This is
/// not an original bound issuer, reservation or native contact permission.
/// No public fields, serde, Clone or caller-data constructor.
pub struct PairedRemoteConsumerCustody {
    callback_token: String,
    callback_invocation_id: String,
    thread_auth_token: String,
    grant: AdmittedRemoteConsumerGrant,
    callback_expiry: MonotonicDeadline,
    thread_auth_expiry: MonotonicDeadline,
}

impl PairedRemoteConsumerCustody {
    pub fn matches_guarded_issuer(
        &self,
        callback: &str,
        thread_auth: &str,
        thread_id: &str,
        launch_owner: &str,
    ) -> bool {
        self.callback_token == callback
            && self.thread_auth_token == thread_auth
            && self.grant.root_thread_id == thread_id
            && self.grant.launch_owner == launch_owner
            && !self.callback_invocation_id.is_empty()
            && self.grant.validate().is_ok()
            && !self.credential_expiry().has_elapsed()
    }

    /// Only a narrowing input to a separately issued original service bound.
    pub fn credential_expiry(&self) -> MonotonicDeadline {
        self.callback_expiry.min(self.thread_auth_expiry)
    }
}

impl CallbackCapabilityStore {
    /// Revalidate actual paired records. CAS/capsule decode is completed before
    /// locking credentials. Nested lock order: callback -> TAT -> StateStore.
    /// No closure, native contact or token reentrant operation runs under locks.
    pub fn paired_remote_consumer_custody(
        &self,
        thread_auth: &ThreadAuthStore,
        store: &crate::state_store::StateStore,
        callback_token: &str,
        thread_auth_token: &str,
        grant: &AdmittedRemoteConsumerGrant,
    ) -> Result<PairedRemoteConsumerCustody> {
        grant.validate()?;
        let capsule = store
            .admitted_launch_capsule(&grant.root_thread_id)?
            .ok_or_else(|| anyhow::anyhow!("paired consumer has no admitted capsule"))?;
        let capsule_hash = capsule.content_hash()?;
        let sealed =
            crate::thread_lifecycle::SealedRootExecutionRequest::decode_from_admitted_capsule(
                &capsule,
            )?;
        let subject = sealed.admitted_program_subject()?;
        let expected_handler = sealed
            .handler_context()
            .map(|handler| {
                handler.narrowed_for_execution(
                    capsule.effective_caps.clone(),
                    sealed.handoff_current_site_id(),
                    sealed.origin_site_id(),
                )
            })
            .transpose()?;
        if capsule.launch_driver != ryeos_state::objects::ExecutionLaunchDriver::DirectItemExecutor
            || capsule_hash != grant.admitted_capsule_hash
            || sealed.qualification_purpose() != Some(&grant.purpose)
            || subject.canonical_ref != grant.purpose.verifier_ref
            || subject.raw_content_digest != grant.root_raw_content_digest
        {
            bail!("paired consumer differs from actual admitted direct root");
        }
        let callbacks = self
            .capabilities
            .lock()
            .map_err(|_| anyhow::anyhow!("callback store poisoned"))?;
        let auths = thread_auth
            .states
            .lock()
            .map_err(|_| anyhow::anyhow!("thread auth store poisoned"))?;
        let cap = callbacks
            .get(callback_token)
            .ok_or_else(|| anyhow::anyhow!("paired callback revoked"))?;
        let auth = auths
            .get(thread_auth_token)
            .ok_or_else(|| anyhow::anyhow!("paired thread auth revoked"))?;
        require_remote_consumer_pair(cap, auth, grant)?;
        if sealed.requested_by() != Some(auth.acting_principal.as_str())
            || auth.caller_scopes != capsule.effective_caps
            || auth.handler_context != expected_handler
            || cap.provenance.project_authority() != &capsule.project_authority
        {
            bail!("paired thread auth differs from admitted principal");
        }
        let planning = store
            .launch_planning_record_for_owner(
                &grant.purpose.launch_id,
                &grant.purpose.owner_fingerprint,
            )?
            .ok_or_else(|| anyhow::anyhow!("paired consumer planning row absent"))?;
        let root = store
            .get_authoritative_root_thread_snapshot(&grant.root_thread_id)?
            .ok_or_else(|| anyhow::anyhow!("paired consumer born root absent"))?;
        if planning.state != "bound"
            || planning.reserved_thread_id != grant.root_thread_id
            || planning.bound_thread_id.as_deref() != Some(grant.root_thread_id.as_str())
            || root.chain_root_id != grant.root_thread_id
            || root.admitted_launch_capsule_hash.as_deref() != Some(capsule_hash.as_str())
        {
            bail!("paired consumer lost actual planning/root/capsule binding");
        }
        store.assert_launch_owner(&grant.root_thread_id, &grant.launch_owner)?;
        // Existing grant validation checks actual current daemon generation;
        // the DB owner assertion alone does not. Neither is a root-slot fence.
        grant.validate()?;
        require_remote_consumer_pair(cap, auth, grant)?;
        // No atomic StateStore reservation or contact claim is made here.
        Ok(PairedRemoteConsumerCustody {
            callback_token: cap.token.clone(),
            callback_invocation_id: cap.invocation_id.clone(),
            thread_auth_token: auth.token.clone(),
            grant: grant.clone(),
            callback_expiry: cap.expires_at,
            thread_auth_expiry: auth.expires_at,
        })
    }
}

fn require_remote_consumer_pair(
    cap: &CallbackCapability,
    auth: &ThreadAuthState,
    grant: &AdmittedRemoteConsumerGrant,
) -> Result<()> {
    require_actual_pair_roles(cap, auth)?;
    if cap.invocation_id.is_empty()
        || cap.thread_id != grant.root_thread_id
        || cap.chain_root_id != grant.root_thread_id
        || cap.launch_owner.as_deref() != Some(grant.launch_owner.as_str())
        || cap.remote_consumer_grant.as_ref() != Some(grant)
        || cap.scoped_producer_grant.is_some()
        || cap.workload_client_grant.is_some()
        || cap.runtime_method_surface
            != CallbackRuntimeMethodSurface::qualification_remote_consumer()
        || cap.item_ref.as_deref() != Some(grant.purpose.verifier_ref.as_str())
        || cap.root_raw_content_digest != grant.root_raw_content_digest
        || cap.effective_definition_digest.as_deref()
            != Some(grant.purpose.verifier_realized_definition_digest.as_str())
    {
        bail!("remote consumer credential pair expired or contradicts actual issuer");
    }
    Ok(())
}

fn require_actual_pair_roles(cap: &CallbackCapability, auth: &ThreadAuthState) -> Result<()> {
    if cap.expires_at.has_elapsed()
        || auth.expires_at.has_elapsed()
        || cap.thread_id != auth.thread_id
        || cap.effective_caps != auth.caller_scopes
    {
        bail!("actual credential records are expired or unpaired");
    }
    Ok(())
}

impl Default for ThreadAuthStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreadAuthStore {
    pub fn new() -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
        }
    }

    pub fn mint(
        &self,
        thread_id: &str,
        acting_principal: String,
        caller_scopes: Vec<String>,
        handler_context: Option<crate::handler_context::HandlerContext>,
        current_site_id: &str,
        origin_site_id: &str,
        ttl: Duration,
    ) -> Result<ThreadAuthState> {
        if let Some(context) = handler_context.as_ref() {
            context.validate_execution_authority(
                &acting_principal,
                &caller_scopes,
                current_site_id,
                origin_site_id,
            )?;
        }
        let random_bytes = lillux::crypto::generate_random_bytes::<32>();
        let hex = lillux::cas::sha256_hex(&random_bytes);
        let token = format!("tat-{hex}");

        let state = ThreadAuthState {
            token: token.clone(),
            thread_id: thread_id.to_string(),
            acting_principal,
            caller_scopes,
            handler_context,
            expires_at: MonotonicDeadline::after(ttl),
        };

        self.states
            .lock()
            .unwrap()
            .insert(token, CredentialRecord::new(state.clone()));
        Ok(state)
    }

    pub fn validate(&self, token: &str, thread_id: &str) -> Result<ThreadAuthState> {
        let map = self.states.lock().unwrap();
        let state = map
            .get(token)
            .ok_or_else(|| anyhow::anyhow!("invalid thread auth token"))?;

        if state.expires_at.has_elapsed() {
            bail!("thread auth token expired");
        }

        if state.thread_id != thread_id {
            bail!("thread auth token does not match thread_id");
        }

        Ok(state.projection.clone())
    }

    pub fn invalidate(&self, token: &str) {
        self.states.lock().unwrap().remove(token);
    }

    pub fn invalidate_for_thread(&self, thread_id: &str) {
        let mut map = self.states.lock().unwrap();
        map.retain(|_, s| s.thread_id != thread_id);
    }

    pub fn prune_expired(&self) -> usize {
        let mut map = self.states.lock().unwrap();
        let before = map.len();
        map.retain(|_, state| !state.expires_at.has_elapsed());
        before - map.len()
    }
}

#[cfg(test)]
#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::Arc;

    use crate::execution_provenance::{ExecutionProvenance, ProjectSourceKind};
    use crate::temp_dir_guard::TempDirGuard;
    use ryeos_engine::engine::Engine;

    type TestProvenance = ExecutionProvenance;

    #[test]
    fn paired_record_roles_refuse_wrong_thread_and_expired_auth_before_any_grant() {
        let callbacks = CallbackCapabilityStore::new();
        let auths = ThreadAuthStore::new();
        let callback = callbacks.generate(
            "T-pair",
            PathBuf::from("/p"),
            Duration::from_secs(60),
            vec![],
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        let wrong = mint_test(&auths, "T-other", "fp:u", vec![], Duration::from_secs(60));
        let expired = mint_test(&auths, "T-pair", "fp:u", vec![], Duration::ZERO);
        assert!(require_actual_pair_roles(&callback, &wrong).is_err());
        assert!(require_actual_pair_roles(&callback, &expired).is_err());
        let good = mint_test(&auths, "T-pair", "fp:u", vec![], Duration::from_secs(60));
        require_actual_pair_roles(&callback, &good).unwrap();
        // Neither record can manufacture a remote grant or admitted root.
        assert!(callback.remote_consumer_grant.is_none());
        auths.invalidate(&wrong.token);
        assert!(auths.validate(&wrong.token, "T-other").is_err());
    }

    fn minimal_engine() -> Arc<Engine> {
        Arc::new(Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::dispatcher::ParserDispatcher::new(
                ryeos_engine::parsers::registry::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::registry::HandlerRegistry::empty()),
            ),
            vec![],
        ))
    }

    fn provenance(path: PathBuf) -> TestProvenance {
        let authority =
            crate::execution_policy::synthetic_test_live_project_authority(path.as_path());
        ExecutionProvenance::root_live_fs(
            crate::live_project_path::AdmittedLiveProject::for_test_named(&path).unwrap(),
            minimal_engine(),
            authority,
        )
        .unwrap()
    }

    #[test]
    fn generate_and_validate_round_trip() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-test123",
            PathBuf::from("/project"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/project")),
            "0".repeat(64),
        );
        assert!(cap.token.starts_with("cbt-"));
        assert!(cap.invocation_id.starts_with("inv-"));
        assert_eq!(cap.invocation_id.len(), 16);

        let validated = store
            .validate(&cap.token, "T-test123", PathBuf::from("/project").as_path())
            .unwrap();
        assert_eq!(validated.thread_id, "T-test123");
        assert!(validated.scoped_producer_grant.is_none());
    }

    #[test]
    fn exact_runtime_method_surface_narrows_existing_callback_bearer() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-workload",
            PathBuf::from("/project"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/project")),
            "0".repeat(64),
        );
        let surface = CallbackRuntimeMethodSurface::exact(vec![
            ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD.to_owned(),
        ])
        .unwrap();
        assert!(store.restrict_runtime_methods(&cap.token, surface).unwrap());

        let narrowed = store
            .validate_token_and_thread(&cap.token, "T-workload")
            .unwrap();
        narrowed
            .runtime_method_surface
            .permits_runtime_method(ryeos_runtime::RUNTIME_DISPATCH_ACTION_METHOD)
            .unwrap();
        assert!(
            narrowed
                .runtime_method_surface
                .permits_runtime_method("runtime.vault_get")
                .is_err()
        );
        assert!(
            store
                .restrict_runtime_methods(
                    &cap.token,
                    CallbackRuntimeMethodSurface::exact(vec!["runtime.vault_get".to_owned()])
                        .unwrap(),
                )
                .is_err(),
            "an exact bearer must never be widened or replaced in place"
        );
    }

    #[test]
    fn remote_qualification_surface_does_not_inherit_local_or_publication_authority() {
        let remote = CallbackRuntimeMethodSurface::qualification_remote_consumer();
        let local = CallbackRuntimeMethodSurface::qualification_scoped_producer();
        assert_ne!(
            remote.exact_surface_digest().unwrap(),
            local.exact_surface_digest().unwrap()
        );
        for method in [
            "runtime.consumer_verification_inputs",
            "runtime.consumer_verification_start",
            "runtime.consumer_verification_observe",
            "runtime.consumer_verification_settle",
        ] {
            remote.permits_runtime_method(method).unwrap();
            assert!(local.permits_runtime_method(method).is_err());
        }
        for method in [
            "runtime.scoped_child_start",
            "runtime.scoped_child_read",
            "runtime.dispatch_action",
            "runtime.spawn_follow_child",
            "runtime.author_item",
            "runtime.publish_artifact",
            "runtime.provider_attempt_prepare",
        ] {
            assert!(remote.permits_runtime_method(method).is_err());
        }
    }

    #[test]
    fn captured_compatible_qualification_surfaces_carry_no_mutable_path_dispatch_or_publication_authority()
     {
        // Every runtime method that can write project or durable state, author or
        // publish content, dispatch or continue work, or touch secrets. The thread-auth
        // credential only pairs with a callback bearer; it never authorizes a method
        // the bearer's closed surface omits, so these stay refused on the bearer.
        let state_changing = [
            "runtime.append_event",
            "runtime.append_events",
            "runtime.attach_process",
            "runtime.author_item",
            "runtime.bundle_events_append",
            "runtime.bundle_events_materialize_attachment",
            "runtime.claim_commands",
            "runtime.complete_command",
            "runtime.dedicated_session_command",
            "runtime.dispatch_action",
            "runtime.finalize_thread",
            "runtime.mark_running",
            "runtime.project_snapshot",
            "runtime.provider_attempt_prepare",
            "runtime.publish_artifact",
            "runtime.publish_project_observation",
            "runtime.publish_state_anchor",
            "runtime.request_continuation",
            "runtime.spawn_follow_child",
            "runtime.start_dedicated_session",
            "runtime.submit_command",
            "runtime.vault_delete",
            "runtime.vault_get",
            "runtime.vault_list",
            "runtime.vault_put",
        ];
        let remote = CallbackRuntimeMethodSurface::qualification_remote_consumer();
        for method in state_changing {
            assert!(remote.permits_runtime_method(method).is_err(), "{method}");
        }
        // The only methods a captured-compatible remote verifier holds are the
        // verification methods, each joined to the admitted grant by its handler.
        for method in [
            "runtime.consumer_verification_inputs",
            "runtime.consumer_verification_start",
            "runtime.consumer_verification_observe",
            "runtime.consumer_verification_settle",
        ] {
            remote.permits_runtime_method(method).unwrap();
        }
        // The scoped surface drives a daemon-owned producer process; it is not
        // a captured-compatible class and must not overlap the remote surface.
        let scoped = CallbackRuntimeMethodSurface::qualification_scoped_producer();
        for method in state_changing {
            assert!(scoped.permits_runtime_method(method).is_err(), "{method}");
        }
        // The class is bound by digest to the surface the daemon issues.
        use ryeos_engine::protocols::QualificationCallbackAuthority::{
            RemoteConsumer, ScopedProducer,
        };
        assert_eq!(
            CallbackRuntimeMethodSurface::for_qualification_authority(RemoteConsumer),
            remote
        );
        assert_eq!(
            CallbackRuntimeMethodSurface::for_qualification_authority(ScopedProducer),
            scoped
        );
    }

    #[test]
    fn qualification_callback_surface_excludes_managed_work_and_publication() {
        let surface = CallbackRuntimeMethodSurface::qualification_scoped_producer();
        let digest = surface.exact_surface_digest().unwrap();
        assert!(lillux::valid_hash(&digest));
        assert_eq!(
            digest,
            CallbackRuntimeMethodSurface::qualification_scoped_producer()
                .exact_surface_digest()
                .unwrap()
        );
        assert_ne!(
            digest,
            CallbackRuntimeMethodSurface::exact(vec!["runtime.scoped_child_start".into()])
                .unwrap()
                .exact_surface_digest()
                .unwrap()
        );
        assert!(
            CallbackRuntimeMethodSurface::complete_runtime_protocol()
                .exact_surface_digest()
                .is_err()
        );
        for method in [
            "runtime.scoped_child_expected_source",
            "runtime.scoped_child_expected_isolation_class",
            "runtime.scoped_child_start",
            "runtime.scoped_child_resume",
            "runtime.scoped_child_observe",
            "runtime.scoped_child_abort",
            "runtime.scoped_child_write",
            "runtime.scoped_child_read",
            "runtime.scoped_child_close_input",
        ] {
            surface.permits_runtime_method(method).unwrap();
        }
        for method in [
            "runtime.dispatch_action",
            "runtime.spawn_follow_child",
            "runtime.author_item",
            "runtime.publish_artifact",
            "runtime.provider_attempt_prepare",
            "runtime.vault_get",
        ] {
            assert!(
                surface.permits_runtime_method(method).is_err(),
                "unexpected method: {method}"
            );
        }
    }

    #[test]
    fn chain_root_defaults_to_thread_id_then_set_chain_root_overrides() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate_with_context(
            "T-succ",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            None,
            None,
            "0".repeat(64),
            Some("0".repeat(64)),
            serde_json::Value::Null,
            0,
            ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        );
        // Defaults to root (chain_root == thread_id).
        assert_eq!(cap.chain_root_id, "T-succ");
        // The managed launch path overrides with the authoritative chain root.
        store.set_chain_root(&cap.token, "T-root");
        let v = store
            .validate(&cap.token, "T-succ", PathBuf::from("/p").as_path())
            .unwrap();
        assert_eq!(v.chain_root_id, "T-root");
    }

    #[test]
    fn generate_uses_thread_id_as_chain_root() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-root",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        assert_eq!(cap.chain_root_id, "T-root");
    }

    #[test]
    fn assert_chain_root_rejects_mismatch() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-succ",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        store.set_chain_root(&cap.token, "T-root");
        let cap = store
            .validate(&cap.token, "T-succ", PathBuf::from("/p").as_path())
            .unwrap();
        assert!(cap.assert_chain_root("T-root").is_ok());
        assert!(cap.assert_chain_root("T-other").is_err());
    }

    #[test]
    fn generate_with_context_round_trips_parent_limits_and_depth() {
        let store = CallbackCapabilityStore::new();
        let hard_limits = serde_json::json!({
            "turns": 6,
            "tokens": 1000,
            "spend_usd": "0.25",
            "spawns": 2,
            "depth": 3,
            "duration_seconds": 45,
        });
        let cap = store.generate_with_context(
            "T-parent",
            PathBuf::from("/project"),
            Duration::from_secs(300),
            vec!["ryeos.*".to_string()],
            provenance(PathBuf::from("/project")),
            Some("bundle-123".to_string()),
            Some("directive:team/parent".to_string()),
            "1".repeat(64),
            Some("1".repeat(64)),
            hard_limits.clone(),
            4,
            ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        );

        let validated = store
            .validate(&cap.token, "T-parent", PathBuf::from("/project").as_path())
            .unwrap();
        assert_eq!(validated.thread_id, "T-parent");
        assert_eq!(validated.hard_limits, hard_limits);
        assert_eq!(validated.depth, 4);
        assert_eq!(validated.effective_bundle_id.as_deref(), Some("bundle-123"));
        assert_eq!(validated.item_ref.as_deref(), Some("directive:team/parent"));
        assert_eq!(validated.root_raw_content_digest, "1".repeat(64));
        assert_eq!(validated.effective_definition_digest, Some("1".repeat(64)));
    }

    #[test]
    fn validate_rejects_unknown_token() {
        let store = CallbackCapabilityStore::new();
        let err = store
            .validate("cbt-nonexistent", "T-x", PathBuf::from("/p").as_path())
            .unwrap_err();
        assert!(err.to_string().contains("invalid callback capability"));
    }

    #[test]
    fn invalidate_removes_capability() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-test",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        store.invalidate(&cap.token);
        assert!(
            store
                .validate(&cap.token, "T-test", PathBuf::from("/p").as_path())
                .is_err()
        );
    }

    #[test]
    fn remote_consumer_live_gate_serializes_revocation_and_refuses_expiry() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-test",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        store
            .with_live_admission(&cap.token, |live| {
                assert_eq!(live.thread_id, "T-test");
                assert!(
                    store.capabilities.try_lock().is_err(),
                    "revocation gate must remain held through admission"
                );
                Ok(())
            })
            .unwrap();
        store.invalidate(&cap.token);
        assert!(
            store
                .with_live_admission::<()>(&cap.token, |_| panic!(
                    "revoked callback reached admission"
                ))
                .is_err()
        );
        let expired = store.generate(
            "T-test",
            PathBuf::from("/p"),
            Duration::ZERO,
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        assert!(
            store
                .with_live_admission::<()>(&expired.token, |_| panic!(
                    "expired callback reached admission"
                ))
                .is_err()
        );
    }

    #[test]
    fn invalidate_for_thread_removes_matching() {
        let store = CallbackCapabilityStore::new();
        let cap1 = store.generate(
            "T-1",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        let cap2 = store.generate(
            "T-2",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        store.invalidate_for_thread("T-1");
        assert!(
            store
                .validate(&cap1.token, "T-1", PathBuf::from("/p").as_path())
                .is_err()
        );
        assert!(
            store
                .validate(&cap2.token, "T-2", PathBuf::from("/p").as_path())
                .is_ok()
        );
    }

    #[test]
    fn expired_capability_is_rejected() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-test",
            PathBuf::from("/p"),
            Duration::from_secs(0),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
        let err = store
            .validate(&cap.token, "T-test", PathBuf::from("/p").as_path())
            .unwrap_err();
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn wrong_thread_id_is_rejected() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-1",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        let err = store
            .validate(&cap.token, "T-2", PathBuf::from("/p").as_path())
            .unwrap_err();
        assert!(err.to_string().contains("thread_id"));
    }

    #[test]
    fn wrong_project_path_is_rejected() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-1",
            PathBuf::from("/project-a"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/project-a")),
            "0".repeat(64),
        );
        let err = store
            .validate(&cap.token, "T-1", PathBuf::from("/project-b").as_path())
            .unwrap_err();
        assert!(err.to_string().contains("project_path"));
    }

    #[test]
    fn prune_expired_removes_stale() {
        let store = CallbackCapabilityStore::new();
        store.generate(
            "T-1",
            PathBuf::from("/p"),
            Duration::from_secs(0),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
        store.generate(
            "T-2",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        let pruned = store.prune_expired();
        assert_eq!(pruned, 1);
    }

    #[test]
    fn provenance_lifeline_arc_identity_preserved_across_generate_validate() {
        let store = CallbackCapabilityStore::new();
        let engine = minimal_engine();
        let tmp = tempfile::tempdir().unwrap();
        let lifeline = Arc::new(TempDirGuard::new(tmp.path().to_path_buf()));
        let snapshot_hash = "a".repeat(64);
        let project_authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "site:test:/original".to_string(),
            Some(PathBuf::from("/original")),
            snapshot_hash.clone(),
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::RetainResult,
            },
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let provenance = ExecutionProvenance::root_pushed_head_for_test(
            tmp.path().to_path_buf(),
            PathBuf::from("/original"),
            engine.clone(),
            lifeline.clone(),
            snapshot_hash,
            project_authority,
        )
        .unwrap();

        let cap = store.generate(
            "T-test",
            tmp.path().to_path_buf(),
            Duration::from_secs(300),
            vec!["ryeos.*".to_string()],
            provenance,
            "0".repeat(64),
        );
        let validated = store.validate(&cap.token, "T-test", tmp.path()).unwrap();

        assert!(Arc::ptr_eq(validated.provenance.request_engine(), &engine));
        assert_eq!(
            validated.provenance.original_project_path(),
            Path::new("/original")
        );
        assert_eq!(
            validated.provenance.project_source(),
            ProjectSourceKind::PushedHead
        );
        assert_eq!(validated.provenance.effective_path(), tmp.path());
        match &validated.provenance {
            ExecutionProvenance::RootPinnedGeneration {
                workspace_lifeline, ..
            } => assert!(Arc::ptr_eq(workspace_lifeline, &lifeline)),
            other => panic!("expected RootPinnedGeneration, got {other:?}"),
        }
    }

    #[test]
    fn provenance_engine_arc_identity_preserved_across_clone() {
        let engine = minimal_engine();
        let cap = CallbackCapability {
            token: "cbt-test".to_string(),
            invocation_id: "inv-test".to_string(),
            thread_id: "T-test".to_string(),
            launch_owner: None,
            runtime_method_surface: CallbackRuntimeMethodSurface::complete_runtime_protocol(),
            chain_root_id: "T-test".to_string(),
            project_path: PathBuf::from("/project"),
            expires_at: MonotonicDeadline::after(Duration::from_secs(300)),
            effective_caps: vec![],
            provenance: ExecutionProvenance::root_live_fs(
                crate::live_project_path::AdmittedLiveProject::for_test_named(&PathBuf::from(
                    "/project",
                ))
                .unwrap(),
                engine.clone(),
                crate::execution_policy::synthetic_test_live_project_authority(Path::new(
                    "/project",
                )),
            )
            .unwrap(),
            effective_bundle_id: None,
            item_ref: None,
            root_raw_content_digest: "0".repeat(64),
            effective_definition_digest: None,
            hook_dispatch_authorizations: Vec::new(),
            effect_dispatch_authorizations: Vec::new(),
            hard_limits: serde_json::Value::Null,
            depth: 0,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            evaluator_origin_chain: None,
            workload_client_grant: None,
            scoped_producer_grant: None,
            remote_consumer_grant: None,
        };

        let cloned = cap.clone();
        assert!(Arc::ptr_eq(cloned.provenance.request_engine(), &engine));
    }

    #[test]
    fn provenance_required_round_trips_through_validate() {
        let store = CallbackCapabilityStore::new();
        let cap = store.generate(
            "T-test",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        let validated = store
            .validate(&cap.token, "T-test", PathBuf::from("/p").as_path())
            .unwrap();
        assert_eq!(validated.provenance.effective_path(), Path::new("/p"));
    }

    #[test]
    fn launch_token_ttl_outlives_a_run_past_3600() {
        // The bug: a run allowed to exceed 3600s must NOT lose its callback
        // token before it finalizes. The run-scoped TTL covers the run duration
        // plus a finalization margin, not the sub-run 3600 cap.
        let run = 7200u64;
        let ttl = launch_token_ttl(Some(run));
        assert!(
            ttl >= Duration::from_secs(run),
            "run-scoped token must outlive the run's hard timeout: {ttl:?}"
        );
        assert_eq!(ttl, Duration::from_secs(run + LAUNCH_TTL_MARGIN_SECS));
    }

    #[test]
    fn launch_token_ttl_has_absolute_backstop() {
        // A pathological duration is bounded, but the backstop is far above any
        // realistic run (so it never clips a real run the way 3600 did).
        assert_eq!(
            launch_token_ttl(Some(u64::MAX)),
            Duration::from_secs(MAX_LAUNCH_TTL_SECS)
        );
        const _: () = assert!(MAX_LAUNCH_TTL_SECS > 3600);
    }

    #[test]
    fn launch_token_ttl_zero_duration_uses_backstop() {
        // Launch hard-limits use 0 as the unlimited sentinel. The run token must
        // not collapse unlimited runtime authority to only the finalization
        // margin.
        assert_eq!(
            launch_token_ttl(Some(0)),
            Duration::from_secs(MAX_LAUNCH_TTL_SECS)
        );
    }

    #[test]
    fn launch_token_ttl_defaults_when_unset() {
        assert_eq!(
            launch_token_ttl(None),
            Duration::from_secs(DEFAULT_CALLBACK_TTL_SECS + LAUNCH_TTL_MARGIN_SECS)
        );
    }

    // ── ThreadAuthStore ──────────────────────────────────────────────

    fn mint_test(
        store: &ThreadAuthStore,
        thread_id: &str,
        principal: &str,
        scopes: Vec<String>,
        ttl: Duration,
    ) -> ThreadAuthState {
        store
            .mint(
                thread_id,
                principal.to_string(),
                scopes,
                None,
                "site:test",
                "site:test",
                ttl,
            )
            .unwrap()
    }

    #[test]
    fn thread_auth_mint_and_validate_round_trip() {
        let store = ThreadAuthStore::new();
        let state = mint_test(
            &store,
            "T-abc",
            "fp:user123",
            vec!["execute".to_string()],
            Duration::from_secs(300),
        );
        assert!(state.token.starts_with("tat-"));
        assert_eq!(state.acting_principal, "fp:user123");

        let validated = store.validate(&state.token, "T-abc").unwrap();
        assert_eq!(validated.thread_id, "T-abc");
        assert_eq!(validated.acting_principal, "fp:user123");
        assert_eq!(validated.caller_scopes, vec!["execute"]);
    }

    #[test]
    fn thread_auth_rejects_unknown_token() {
        let store = ThreadAuthStore::new();
        let err = store.validate("tat-nonexistent", "T-x").unwrap_err();
        assert!(err.to_string().contains("invalid thread auth token"));
    }

    #[test]
    fn thread_auth_rejects_wrong_thread() {
        let store = ThreadAuthStore::new();
        let state = mint_test(&store, "T-1", "fp:u", vec![], Duration::from_secs(300));
        let err = store.validate(&state.token, "T-2").unwrap_err();
        assert!(err.to_string().contains("thread_id"));
    }

    #[test]
    fn thread_auth_rejects_expired() {
        let store = ThreadAuthStore::new();
        let state = mint_test(&store, "T-1", "fp:u", vec![], Duration::from_secs(0));
        std::thread::sleep(std::time::Duration::from_millis(10));
        let err = store.validate(&state.token, "T-1").unwrap_err();
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn thread_auth_invalidate_removes_token() {
        let store = ThreadAuthStore::new();
        let state = mint_test(&store, "T-1", "fp:u", vec![], Duration::from_secs(300));
        store.invalidate(&state.token);
        assert!(store.validate(&state.token, "T-1").is_err());
    }

    #[test]
    fn thread_auth_invalidate_for_thread() {
        let store = ThreadAuthStore::new();
        let s1 = mint_test(&store, "T-1", "fp:u", vec![], Duration::from_secs(300));
        let s2 = mint_test(&store, "T-2", "fp:u", vec![], Duration::from_secs(300));
        store.invalidate_for_thread("T-1");
        assert!(store.validate(&s1.token, "T-1").is_err());
        assert!(store.validate(&s2.token, "T-2").is_ok());
    }

    #[test]
    fn thread_auth_prune_expired() {
        let store = ThreadAuthStore::new();
        mint_test(&store, "T-1", "fp:u", vec![], Duration::from_secs(0));
        std::thread::sleep(std::time::Duration::from_millis(10));
        mint_test(&store, "T-2", "fp:u", vec![], Duration::from_secs(300));
        let pruned = store.prune_expired();
        assert_eq!(pruned, 1);
    }

    #[test]
    fn thread_auth_preserves_and_narrows_remote_principal_authority() {
        let store = ThreadAuthStore::new();
        let context = crate::handler_context::HandlerContext::new_with_authority(
            "fp:operator".to_string(),
            vec!["cap:a".to_string(), "cap:b".to_string()],
            true,
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemotePrincipal),
            Some("site:source".to_string()),
        );
        let state = store
            .mint(
                "T-remote",
                "fp:operator".to_string(),
                vec!["cap:a".to_string(), "cap:b".to_string()],
                Some(context),
                "site:target",
                "site:source",
                Duration::from_secs(300),
            )
            .unwrap();

        let narrowed = state
            .narrowed_handler_context(vec!["cap:a".to_string()], "site:target", "site:source")
            .unwrap()
            .unwrap();
        assert_eq!(narrowed.scopes, vec!["cap:a"]);
        assert_eq!(
            narrowed.authorized_key_class,
            Some(ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::RemotePrincipal)
        );
        assert_eq!(
            narrowed.authenticated_origin_site_id.as_deref(),
            Some("site:source")
        );
    }

    fn workload_client_grant() -> AdmittedWorkloadClientGrant {
        let mut grant = AdmittedWorkloadClientGrant {
            schema: AdmittedWorkloadClientGrant::SCHEMA,
            protocol: ryeos_runtime::workload_client::WORKLOAD_CLIENT_PROTOCOL.to_owned(),
            chain_root_id: "T-root".to_owned(),
            placement_thread_id: "T-placement".to_owned(),
            owner_principal: format!("fp:{}", "a".repeat(64)),
            origin_site_id: "site:source".to_owned(),
            worker_instance_id: "worker-1".to_owned(),
            worker_boot_epoch: 1,
            worker_boot_identity_hash: "b".repeat(64),
            root_launch_capsule_hash: "c".repeat(64),
            session_capsule_hash: "d".repeat(64),
            project_authority_digest: "e".repeat(64),
            request_digest: "f".repeat(64),
            caller_scope_digest: "1".repeat(64),
            operator_grant_digest: "2".repeat(64),
            root_delegation_digest: "3".repeat(64),
            node_policy_generation_digest: "4".repeat(64),
            ingresses: vec![ryeos_runtime::workload_client::WorkloadClientIngress::Cli],
            execution_presentation: serde_json::Value::Null,
            executions: vec![
                ryeos_runtime::workload_client::WorkloadClientExecutionCeiling {
                    item_ref: "tool:project/check".to_owned(),
                    ref_bindings: std::collections::BTreeMap::from([(
                        "input".to_owned(),
                        vec!["knowledge:project/source".to_owned()],
                    )]),
                    calls: vec![
                        ryeos_runtime::workload_client::WorkloadClientCallCeiling::Default,
                        ryeos_runtime::workload_client::WorkloadClientCallCeiling::Method {
                            name: "inspect".to_owned(),
                        },
                    ],
                    effect_classes: vec!["live".to_owned(), "recorded".to_owned()],
                    workspace_access:
                        ryeos_engine::kind_registry::WorkspaceAccess::ImmutableCurrentGeneration,
                    detached: false,
                    collect: false,
                },
            ],
            execution_product_selections: std::collections::BTreeMap::new(),
            effective_caps: vec!["ryeos.execute.tool.project/check".to_owned()],
            max_in_flight: 2,
            max_invocations_per_boot: 8,
            max_lifetime_seconds: 300,
            max_request_bytes: 4096,
            max_collect_result_bytes: 4096,
        };
        grant.execution_presentation = serde_json::Value::Array(
            grant
                .executions
                .iter()
                .map(|ceiling| {
                    serde_json::json!({
                        "authority": ryeos_runtime::workload_client::execution_ceiling_presentation(ceiling)
                    })
                })
                .collect(),
        );
        grant
    }

    fn workload_client_action() -> ryeos_runtime::callback::ActionPayload {
        ryeos_runtime::callback::ActionPayload {
            product_selections: Vec::new(),
            operation_id: Some("5".repeat(64)),
            item_id: "tool:project/check".to_owned(),
            ref_bindings: std::collections::BTreeMap::from([(
                "input".to_owned(),
                "knowledge:project/source".to_owned(),
            )]),
            params: serde_json::json!({"focused": true}),
            thread: "inline".to_owned(),
            call: None,
            facets: None,
            launch_window: None,
        }
    }

    #[test]
    fn an_uppercase_owner_fingerprint_is_not_an_admitted_workload_grant() {
        let mut grant = workload_client_grant();
        grant.validate().unwrap();
        grant.owner_principal = format!("fp:{}", "A".repeat(64));
        assert!(grant.validate().is_err());
    }

    #[test]
    fn workload_client_grant_admits_only_exact_action_surface() {
        let grant = workload_client_grant();
        grant.validate().unwrap();
        grant.authorize_action(&workload_client_action()).unwrap();

        let mut wrong_ref = workload_client_action();
        wrong_ref
            .ref_bindings
            .insert("input".to_owned(), "knowledge:project/other".to_owned());
        assert!(grant.authorize_action(&wrong_ref).is_err());

        let mut wrong_method = workload_client_action();
        wrong_method.call = Some(ryeos_runtime::callback::MethodCall {
            method: Some("write".to_owned()),
            args: None,
        });
        assert!(grant.authorize_action(&wrong_method).is_err());

        let mut detached = workload_client_action();
        detached.thread = "detached".to_owned();
        assert!(grant.authorize_action(&detached).is_err());
    }

    fn detached_action() -> ryeos_runtime::callback::ActionPayload {
        let mut action = workload_client_action();
        action.thread = "detached".to_owned();
        action
    }

    fn typed_refusal_code(error: anyhow::Error) -> &'static str {
        error
            .downcast_ref::<ThreadCeilingRefusal>()
            .unwrap_or_else(|| panic!("expected a typed refusal, got {error:#}"))
            .code
    }

    fn detached_grant(effect_classes: &[&str]) -> AdmittedWorkloadClientGrant {
        let mut grant = workload_client_grant();
        grant.executions[0].detached = true;
        grant.executions[0].effect_classes = effect_classes
            .iter()
            .map(|class| (*class).to_owned())
            .collect();
        // The presentation is derived from the ceilings; rebuild it after the
        // fixture's ceiling changed.
        grant.execution_presentation = serde_json::Value::Array(
            grant
                .executions
                .iter()
                .map(|ceiling| {
                    serde_json::json!({
                        "authority": ryeos_runtime::workload_client::execution_ceiling_presentation(ceiling)
                    })
                })
                .collect(),
        );
        grant.validate().unwrap();
        grant
    }

    fn collecting_grant() -> AdmittedWorkloadClientGrant {
        let mut grant = detached_grant(&["live", "recorded"]);
        grant.executions[0].collect = true;
        grant.validate().unwrap();
        grant
    }

    #[test]
    fn collect_is_admitted_only_for_a_dispatch_child_of_this_sessions_chain_by_its_owner() {
        use ryeos_runtime::workload_client::WORKLOAD_COLLECT_NOT_PERMITTED_CODE;
        let grant = collecting_grant();
        assert!(grant.admits_collect());
        let owner = grant.owner_principal.clone();
        // The link's parent is a thread of the session's chain: the chain
        // root is what the broker reads from the parent's thread record, so a
        // child launched by an earlier segment of a continued session and one
        // launched by the current segment present the same chain root.
        let chain = grant.chain_root_id.clone();
        assert_ne!(chain, grant.placement_thread_id);
        grant
            .authorize_collect(Some((chain.as_str(), "dispatch")), Some(owner.as_str()))
            .unwrap();

        let refusals = [
            // A child id that was never given: no link, and no thread.
            grant.authorize_collect(None, None),
            // A thread that exists and is the owner's but was never linked.
            grant.authorize_collect(None, Some(owner.as_str())),
            // Another session's child: its link's parent is in another chain.
            grant.authorize_collect(Some(("T-other-session", "dispatch")), Some(owner.as_str())),
            // A grandchild: its link names the child, a detached child that is
            // its own chain root and so not in this session's chain.
            grant.authorize_collect(Some(("T-child", "dispatch")), Some(owner.as_str())),
            // This session's own link under another relation.
            grant.authorize_collect(Some((chain.as_str(), "continuation")), Some(owner.as_str())),
            // A child of the session launched by another key.
            grant.authorize_collect(Some((chain.as_str(), "dispatch")), Some("fp:someone-else")),
            grant.authorize_collect(Some((chain.as_str(), "dispatch")), None),
        ];
        let first = refusals[0].as_ref().unwrap_err();
        assert_eq!(first.code, WORKLOAD_COLLECT_NOT_PERMITTED_CODE);
        for refusal in &refusals {
            // One code and one message: no answer tells absent from not yours.
            assert_eq!(refusal.as_ref().unwrap_err(), first);
        }
    }

    #[test]
    fn collect_needs_the_grant_to_launch_detached_and_to_collect() {
        let owner_link = |grant: &AdmittedWorkloadClientGrant| {
            grant.authorize_collect(
                Some((grant.chain_root_id.as_str(), "dispatch")),
                Some(grant.owner_principal.as_str()),
            )
        };
        // Detached but not collecting.
        let detached_only = detached_grant(&["live", "recorded"]);
        assert!(!detached_only.admits_collect());
        assert!(owner_link(&detached_only).is_err());
        // Neither.
        assert!(owner_link(&workload_client_grant()).is_err());
        // Collecting without a detached execution is not a valid ceiling and
        // admits nothing even when the validation is bypassed.
        let mut collect_only = workload_client_grant();
        collect_only.executions[0].collect = true;
        assert!(
            ryeos_runtime::workload_client::validate_execution_ceilings(&collect_only.executions)
                .is_err()
        );
        assert!(!collect_only.admits_collect());
        assert!(owner_link(&collect_only).is_err());
        assert!(owner_link(&collecting_grant()).is_ok());
    }

    #[test]
    fn detached_is_admitted_only_when_the_item_ceiling_opts_in() {
        // Absent opt-in: the detached surface refuses with its own code, and
        // the production surface refuses detached outright.
        let plain = workload_client_grant();
        assert!(plain.authorize_action(&detached_action()).is_err());
        assert_eq!(
            typed_refusal_code(
                plain
                    .authorize_detached_ceiling(&detached_action())
                    .unwrap_err()
            ),
            WORKLOAD_DETACH_NOT_OPTED_IN
        );

        let opted_in = detached_grant(&["live", "recorded"]);
        opted_in
            .authorize_detached_ceiling(&detached_action())
            .unwrap();
        // The production surface still refuses it, whatever the ceiling says.
        assert!(opted_in.authorize_action(&detached_action()).is_err());
        // The detached surface is not an inline surface and admits neither
        // follow, facets nor a launch window.
        assert!(
            opted_in
                .authorize_detached_ceiling(&workload_client_action())
                .is_err()
        );
        let mut follow = detached_action();
        follow.thread = "follow".to_owned();
        assert!(opted_in.authorize_detached_ceiling(&follow).is_err());
        let mut faceted = detached_action();
        faceted.facets = Some(serde_json::json!({"fleet": "a"}));
        assert!(opted_in.authorize_detached_ceiling(&faceted).is_err());
        let mut windowed = detached_action();
        windowed.launch_window = Some(ryeos_runtime::callback::LaunchWindow {
            key: "k".to_owned(),
            width: 1,
        });
        assert!(opted_in.authorize_detached_ceiling(&windowed).is_err());
    }

    /// A detached child now receives its parent's workspace generation as a
    /// sealed, mounted, GC-rooted input, but nothing may launch one until the
    /// units that bound its spend, lifetime and collection land. The
    /// production surface refuses every detached action whatever the grant
    /// says, and node policy admits no detached opt-in.
    #[test]
    fn detach_stays_unreachable_on_the_production_surface() {
        for grant in [
            workload_client_grant(),
            detached_grant(&["live", "recorded"]),
            collecting_grant(),
        ] {
            assert!(grant.authorize_action(&detached_action()).is_err());
        }
        let source = include_str!("callback_token.rs");
        let production = super::rust_source_text::production_text("callback_token.rs", source);
        assert!(production.contains("workload-client grant admits only unary inline execution"));
    }

    #[test]
    fn detached_ref_bindings_outside_the_grant_are_refused_like_inline() {
        let grant = detached_grant(&["live", "recorded"]);
        let mut outside = detached_action();
        outside
            .ref_bindings
            .insert("input".to_owned(), "knowledge:project/other".to_owned());
        assert!(grant.authorize_detached_ceiling(&outside).is_err());
        let mut unnamed = detached_action();
        unnamed
            .ref_bindings
            .insert("extra".to_owned(), "knowledge:project/source".to_owned());
        assert!(grant.authorize_detached_ceiling(&unnamed).is_err());
        let mut elsewhere = detached_action();
        elsewhere.item_id = "tool:project/unlisted".to_owned();
        assert!(grant.authorize_detached_ceiling(&elsewhere).is_err());
    }

    #[test]
    fn detached_child_is_judged_by_the_same_gates_as_the_inline_call() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        let grant = detached_grant(&["live", "recorded"]);
        let projections = [
            Effect::Undeclared,
            Effect::NoDirectEffect,
            Effect::Live,
            Effect::Class(EffectClass::Recorded),
            Effect::Class(EffectClass::Sealed),
        ];
        let access = [
            Workspace::Undeclared,
            Workspace::NoDirect,
            Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration),
            Workspace::Access(WorkspaceAccess::SharedExclusive),
        ];
        for effect in projections {
            for workspace in access {
                let inline = grant
                    .authorize_effect_class("tool:project/check", effect)
                    .and_then(|()| {
                        grant.authorize_workspace_access("tool:project/check", workspace)
                    });
                let detached =
                    grant.authorize_detached_child("tool:project/check", effect, workspace);
                // A detached child is never admitted where the inline call
                // of the same item would be refused.
                if inline.is_err() {
                    assert!(detached.is_err(), "{effect:?} {workspace:?}");
                }
                if let Ok((admitted_access, ceiling)) = detached {
                    assert_eq!(admitted_access, WorkspaceAccess::ImmutableCurrentGeneration);
                    assert!(ceiling.is_bounded());
                    assert_ne!(effect, Effect::Undeclared);
                    assert_ne!(workspace, Workspace::Undeclared);
                }
            }
        }
    }

    #[test]
    fn detached_child_with_a_sealed_class_the_grant_lists_only_live_is_refused() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::WorkspaceAccess;
        let grant = detached_grant(&["live", "recorded"]);
        let error = grant
            .authorize_detached_child(
                "tool:project/check",
                ryeos_engine::kind_registry::ProjectedEffectClass::Class(EffectClass::Sealed),
                ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Access(
                    WorkspaceAccess::ImmutableCurrentGeneration,
                ),
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("exceeds the admitted ceiling"),
            "{error:#}"
        );
    }

    #[test]
    fn detached_child_without_a_declared_projection_or_with_exclusive_access_is_refused_typed() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        let grant = detached_grant(&["live", "recorded"]);
        let recorded = Effect::Class(EffectClass::Recorded);
        let immutable = Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration);
        assert_eq!(
            typed_refusal_code(
                grant
                    .authorize_detached_child("tool:project/check", recorded, Workspace::Undeclared)
                    .unwrap_err()
            ),
            WORKLOAD_DETACH_NO_DECLARED_PROJECTION
        );
        assert_eq!(
            typed_refusal_code(
                grant
                    .authorize_detached_child("tool:project/check", Effect::Undeclared, immutable)
                    .unwrap_err()
            ),
            WORKLOAD_DETACH_NO_DECLARED_PROJECTION,
            "an undeclared effect class is refused, not read as live"
        );
        assert_eq!(
            typed_refusal_code(
                grant
                    .authorize_detached_child(
                        "tool:project/check",
                        recorded,
                        Workspace::Access(WorkspaceAccess::SharedExclusive),
                    )
                    .unwrap_err()
            ),
            WORKLOAD_DETACH_SHARED_EXCLUSIVE
        );
        // A declared `none` of both kinds is bounded and admitted, holding the
        // immutable generation whatever the grant lists.
        let (access, ceiling) = grant
            .authorize_detached_child(
                "tool:project/check",
                Effect::NoDirectEffect,
                Workspace::NoDirect,
            )
            .unwrap();
        assert_eq!(access, WorkspaceAccess::ImmutableCurrentGeneration);
        assert!(ceiling.is_bounded());
        // An item the grant does not let the session detach is refused before
        // its projections are read.
        let plain = workload_client_grant();
        assert_eq!(
            typed_refusal_code(
                plain
                    .authorize_detached_child("tool:project/check", recorded, immutable)
                    .unwrap_err()
            ),
            WORKLOAD_DETACH_NOT_OPTED_IN
        );
    }

    #[test]
    fn detached_child_ceiling_is_sealed_from_the_grants_own_entry() {
        use ryeos_engine::kind_registry::WorkspaceAccess;
        use ryeos_state::objects::{
            ThreadEffectCeiling, ThreadWorkloadCeiling, ThreadWorkspaceCeiling,
        };
        let sealed_for = |classes: &[&str]| {
            detached_grant(classes).authorize_detached_child(
                "tool:project/check",
                ryeos_engine::kind_registry::ProjectedEffectClass::Class(
                    ryeos_effect_contract::EffectClass::Recorded,
                ),
                ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Access(
                    WorkspaceAccess::ImmutableCurrentGeneration,
                ),
            )
        };
        let expected = |max_effect_class| ThreadWorkloadCeiling::Bounded {
            max_effect_class,
            workspace_access: ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        };
        assert_eq!(
            sealed_for(&["live", "recorded", "sealed"]).unwrap().1,
            expected(ThreadEffectCeiling::Live)
        );
        assert_eq!(
            sealed_for(&["recorded", "sealed"]).unwrap().1,
            expected(ThreadEffectCeiling::Sealed)
        );
        assert_eq!(
            sealed_for(&["recorded"]).unwrap().1,
            expected(ThreadEffectCeiling::Recorded)
        );
        // A list with a gap cannot be sealed as a wider ceiling than it
        // names: live without sealed seals the narrower recorded ceiling.
        assert_eq!(
            sealed_for(&["live", "recorded"]).unwrap().1,
            expected(ThreadEffectCeiling::Recorded)
        );
        // The ceiling can only narrow what the calling thread carries.
        let narrowed =
            ThreadWorkloadCeiling::node_root().meet(sealed_for(&["recorded", "sealed"]).unwrap().1);
        assert_eq!(narrowed, expected(ThreadEffectCeiling::Sealed));
        // A list naming no class a ceiling can be built from is refused.
        let unrepresentable = detached_grant(&["live"]).authorize_detached_child(
            "tool:project/check",
            ryeos_engine::kind_registry::ProjectedEffectClass::Live,
            ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Access(
                WorkspaceAccess::ImmutableCurrentGeneration,
            ),
        );
        assert_eq!(
            typed_refusal_code(unrepresentable.unwrap_err()),
            WORKLOAD_DETACH_EFFECT_CEILING_UNREPRESENTABLE
        );
    }

    #[test]
    fn detached_refusal_codes_are_distinct() {
        let codes = [
            WORKLOAD_DETACH_NOT_OPTED_IN,
            WORKLOAD_DETACH_NO_DECLARED_PROJECTION,
            WORKLOAD_DETACH_SHARED_EXCLUSIVE,
            WORKLOAD_DETACH_LIVE_PROJECT_PARENT,
            WORKLOAD_DETACH_PARENT_NOT_PRIVATE_WORKSPACE,
            WORKLOAD_DETACH_NO_QUIESCENCE,
            WORKLOAD_DETACH_EFFECT_CEILING_UNREPRESENTABLE,
        ];
        let distinct: std::collections::BTreeSet<_> = codes.iter().collect();
        assert_eq!(distinct.len(), codes.len());
    }

    #[test]
    fn workload_client_grant_injects_but_never_delegates_product_selection_control() {
        use ryeos_state::external_content::products::composition::{
            ProductSelection, ProductSelectionInput, ProductSelectionTarget,
        };
        let mut grant = workload_client_grant();
        let selection = ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: "platform".to_owned(),
                witness_hash: "6".repeat(64),
                witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                qualification_hash: Some("7".repeat(64)),
                remote_testimony: None,
            },
        };
        grant
            .execution_product_selections
            .insert("tool:project/check".to_owned(), vec![selection.clone()]);
        grant.validate().unwrap();

        let mut injected = workload_client_action();
        injected.product_selections = vec![selection];
        grant.authorize_action(&injected).unwrap();
        assert!(grant.authorize_action(&workload_client_action()).is_err());

        injected.product_selections[0].selection.witness_hash = "8".repeat(64);
        assert!(grant.authorize_action(&injected).is_err());
    }

    #[test]
    fn workload_client_grant_rechecks_resolved_child_effect_class() {
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let grant = workload_client_grant();
        // An undeclared class and a declared live are the same for an inline
        // call: both run live.
        grant
            .authorize_effect_class("tool:project/check", Effect::Undeclared)
            .unwrap();
        grant
            .authorize_effect_class("tool:project/check", Effect::Live)
            .unwrap();
        grant
            .authorize_effect_class("tool:project/check", Effect::NoDirectEffect)
            .unwrap();
        grant
            .authorize_effect_class(
                "tool:project/check",
                Effect::Class(ryeos_effect_contract::EffectClass::Recorded),
            )
            .unwrap();
        assert!(
            grant
                .authorize_effect_class(
                    "tool:project/check",
                    Effect::Class(ryeos_effect_contract::EffectClass::Sealed),
                )
                .is_err()
        );
    }

    #[test]
    fn workload_client_grant_requires_the_exact_child_workspace_projection() {
        use ryeos_engine::kind_registry::{ProjectedWorkspaceAccess as Workspace, WorkspaceAccess};
        let grant = workload_client_grant();
        assert_eq!(
            grant
                .authorize_workspace_access(
                    "tool:project/check",
                    Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration),
                )
                .unwrap(),
            WorkspaceAccess::ImmutableCurrentGeneration
        );
        assert!(
            grant
                .authorize_workspace_access(
                    "tool:project/check",
                    Workspace::Access(WorkspaceAccess::SharedExclusive),
                )
                .is_err()
        );
        assert!(
            grant
                .authorize_workspace_access("tool:project/check", Workspace::Undeclared)
                .is_err()
        );
        assert_eq!(
            grant
                .authorize_workspace_access("tool:project/check", Workspace::NoDirect)
                .unwrap(),
            WorkspaceAccess::ImmutableCurrentGeneration
        );
    }

    fn bounded_thread_ceiling(
        max_effect_class: ryeos_state::objects::ThreadEffectCeiling,
    ) -> ryeos_state::objects::ThreadWorkloadCeiling {
        ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
            max_effect_class,
            workspace_access:
                ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        }
    }

    fn refusal_code(result: std::result::Result<(), ThreadCeilingRefusal>) -> &'static str {
        result.expect_err("the ceiling must refuse this child").code
    }

    #[test]
    fn thread_ceiling_refuses_child_above_effect_class() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        use ryeos_state::objects::ThreadEffectCeiling;
        let immutable = Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration);

        let recorded = bounded_thread_ceiling(ThreadEffectCeiling::Recorded);
        authorize_thread_ceiling(&recorded, Effect::Class(EffectClass::Recorded), immutable)
            .unwrap();
        authorize_thread_ceiling(&recorded, Effect::NoDirectEffect, immutable).unwrap();
        assert_eq!(
            refusal_code(authorize_thread_ceiling(
                &recorded,
                Effect::Class(EffectClass::Sealed),
                immutable
            )),
            THREAD_CEILING_EFFECT_CLASS_EXCEEDED
        );
        assert_eq!(
            refusal_code(authorize_thread_ceiling(&recorded, Effect::Live, immutable)),
            THREAD_CEILING_EFFECT_CLASS_EXCEEDED,
            "a child that declares live runs live"
        );
        assert_eq!(
            refusal_code(authorize_thread_ceiling(
                &recorded,
                Effect::Undeclared,
                immutable
            )),
            THREAD_CEILING_NO_DECLARED_PROJECTION,
            "a child that declares no effect class is refused, not read as live"
        );

        let sealed = bounded_thread_ceiling(ThreadEffectCeiling::Sealed);
        authorize_thread_ceiling(&sealed, Effect::Class(EffectClass::Sealed), immutable).unwrap();
        authorize_thread_ceiling(&sealed, Effect::Class(EffectClass::Recorded), immutable).unwrap();
        assert_eq!(
            refusal_code(authorize_thread_ceiling(&sealed, Effect::Live, immutable)),
            THREAD_CEILING_EFFECT_CLASS_EXCEEDED
        );

        let live = bounded_thread_ceiling(ThreadEffectCeiling::Live);
        authorize_thread_ceiling(&live, Effect::Live, immutable).unwrap();
        authorize_thread_ceiling(&live, Effect::Class(EffectClass::Sealed), immutable).unwrap();
        assert_eq!(
            refusal_code(authorize_thread_ceiling(
                &live,
                Effect::Undeclared,
                immutable
            )),
            THREAD_CEILING_NO_DECLARED_PROJECTION
        );
    }

    #[test]
    fn thread_ceiling_refuses_a_launch_whose_own_effect_authority_is_above_it() {
        use ryeos_effect_contract::{AdmittedExternalEffectAuthority, EffectClass};
        use ryeos_state::objects::ThreadEffectCeiling;
        let authority = |class: Option<EffectClass>| AdmittedExternalEffectAuthority {
            authority_family: "provider".to_owned(),
            admitted_effect_class: class,
            unknown_outcome_retry_ceiling: 0,
        };
        let recorded = bounded_thread_ceiling(ThreadEffectCeiling::Recorded);
        authorize_thread_ceiling_launch_effect(&recorded, None).unwrap();
        authorize_thread_ceiling_launch_effect(
            &recorded,
            Some(&authority(Some(EffectClass::Recorded))),
        )
        .unwrap();
        for above in [Some(EffectClass::Sealed), None] {
            assert_eq!(
                refusal_code(authorize_thread_ceiling_launch_effect(
                    &recorded,
                    Some(&authority(above))
                )),
                THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED
            );
        }
        let sealed = bounded_thread_ceiling(ThreadEffectCeiling::Sealed);
        authorize_thread_ceiling_launch_effect(
            &sealed,
            Some(&authority(Some(EffectClass::Sealed))),
        )
        .unwrap();
        assert_eq!(
            refusal_code(authorize_thread_ceiling_launch_effect(
                &sealed,
                Some(&authority(None))
            )),
            THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED
        );
        let live = bounded_thread_ceiling(ThreadEffectCeiling::Live);
        authorize_thread_ceiling_launch_effect(&live, Some(&authority(None))).unwrap();
        authorize_thread_ceiling_launch_effect(
            &ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            Some(&authority(None)),
        )
        .unwrap();
    }

    #[test]
    fn bounded_ceiling_appends_only_observation_and_log_event_types() {
        let bounded = bounded_thread_ceiling(ryeos_state::objects::ThreadEffectCeiling::Recorded);
        let unbounded = ryeos_state::objects::ThreadWorkloadCeiling::node_root();
        // The pinned allow-list: transcript, stream and observation records.
        assert_eq!(
            THREAD_CEILING_ALLOWED_EVENT_TYPES,
            [
                "cognition_in",
                "cognition_out",
                "cognition_reasoning",
                "cognition_frame",
                "cognition_compaction",
                "cognition_input_dropped",
                "tool_call_start",
                "tool_call_result",
                "stream_opened",
                "token_delta",
                "stream_snapshot",
                "stream_closed",
                "observation",
                "provider_retry",
                "cost_untracked",
                "thread_stop_observed",
            ]
        );
        authorize_event_types_under_thread_ceiling(
            &bounded,
            THREAD_CEILING_ALLOWED_EVENT_TYPES.iter().copied(),
        )
        .unwrap();
        // Every other registered type is refused under a ceiling, including
        // each one a projection or recovery reads as authority.
        for event_type in ryeos_state::event_types::ALL {
            if THREAD_CEILING_ALLOWED_EVENT_TYPES.contains(event_type) {
                continue;
            }
            assert_eq!(
                refusal_code(authorize_event_types_under_thread_ceiling(
                    &bounded,
                    [*event_type]
                )),
                THREAD_CEILING_EVENT_TYPE_REFUSED,
                "{event_type}"
            );
        }
        for authority in [
            ryeos_state::event_types::ARTIFACT_PUBLISHED,
            ryeos_state::event_types::CHILD_THREAD_SPAWNED,
            ryeos_state::event_types::THREAD_COMPLETED,
            ryeos_state::event_types::THREAD_USAGE,
            ryeos_state::event_types::THREAD_FACET_SET,
            ryeos_state::event_types::COMMAND_COMPLETED,
            ryeos_state::event_types::CONTINUATION_REQUESTED,
        ] {
            assert!(
                authorize_event_types_under_thread_ceiling(&bounded, [authority]).is_err(),
                "{authority}"
            );
            authorize_event_types_under_thread_ceiling(&unbounded, [authority]).unwrap();
        }
        // One refused type in a batch refuses the whole batch.
        assert!(
            authorize_event_types_under_thread_ceiling(
                &bounded,
                ["observation", "artifact_published"]
            )
            .is_err()
        );
    }

    #[test]
    fn a_bounded_thread_may_record_a_dropped_input_and_a_type_left_off_the_list_is_refused() {
        let bounded = bounded_thread_ceiling(ryeos_state::objects::ThreadEffectCeiling::Recorded);
        authorize_event_types_under_thread_ceiling(
            &bounded,
            [ryeos_state::event_types::COGNITION_INPUT_DROPPED],
        )
        .unwrap();
        assert_eq!(
            refusal_code(authorize_event_types_under_thread_ceiling(
                &bounded,
                ["cognition_input_dropped_unlisted"]
            )),
            THREAD_CEILING_EVENT_TYPE_REFUSED
        );
    }

    #[test]
    fn bounded_ceiling_admits_only_classified_allowed_callback_methods() {
        let bounded = bounded_thread_ceiling(ryeos_state::objects::ThreadEffectCeiling::Recorded);
        let unbounded = ryeos_state::objects::ThreadWorkloadCeiling::node_root();
        for method in THREAD_CEILING_ALLOWED_RUNTIME_METHODS {
            authorize_runtime_method_under_thread_ceiling(&bounded, method).unwrap();
        }
        for method in THREAD_CEILING_REFUSED_RUNTIME_METHODS {
            assert_eq!(
                refusal_code(authorize_runtime_method_under_thread_ceiling(
                    &bounded, method
                )),
                THREAD_CEILING_ROUTE_REFUSED,
                "{method}"
            );
            authorize_runtime_method_under_thread_ceiling(&unbounded, method).unwrap();
        }
        // A method nobody classified is refused by default.
        assert_eq!(
            refusal_code(authorize_runtime_method_under_thread_ceiling(
                &bounded,
                "runtime.some_future_method"
            )),
            THREAD_CEILING_ROUTE_REFUSED
        );
        for method in THREAD_CEILING_ALLOWED_RUNTIME_METHODS {
            assert!(
                !THREAD_CEILING_REFUSED_RUNTIME_METHODS.contains(method),
                "{method} is classified both ways"
            );
        }
    }

    #[test]
    fn thread_ceiling_refuses_child_above_workspace_access() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        use ryeos_state::objects::ThreadEffectCeiling;
        let live = bounded_thread_ceiling(ThreadEffectCeiling::Live);
        authorize_thread_ceiling(
            &live,
            Effect::Class(EffectClass::Recorded),
            Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration),
        )
        .unwrap();
        authorize_thread_ceiling(&live, Effect::NoDirectEffect, Workspace::NoDirect).unwrap();
        // Exclusive access to the live workspace is refused under any ceiling.
        assert_eq!(
            refusal_code(authorize_thread_ceiling(
                &live,
                Effect::Class(EffectClass::Recorded),
                Workspace::Access(WorkspaceAccess::SharedExclusive),
            )),
            THREAD_CEILING_WORKSPACE_ACCESS_EXCEEDED
        );
    }

    #[test]
    fn thread_ceiling_refuses_a_child_with_no_declared_projection() {
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace,
        };
        use ryeos_state::objects::ThreadEffectCeiling;
        // A kind that declares neither projection executes without any bound.
        let live = bounded_thread_ceiling(ThreadEffectCeiling::Live);
        assert_eq!(
            refusal_code(authorize_thread_ceiling(
                &live,
                Effect::Undeclared,
                Workspace::Undeclared
            )),
            THREAD_CEILING_NO_DECLARED_PROJECTION
        );
        assert_eq!(
            refusal_code(authorize_thread_ceiling(
                &live,
                Effect::Class(ryeos_effect_contract::EffectClass::Recorded),
                Workspace::Undeclared
            )),
            THREAD_CEILING_NO_DECLARED_PROJECTION
        );
        // A declared `none` is a declaration: it is not refused for want of one.
        authorize_thread_ceiling(&live, Effect::NoDirectEffect, Workspace::NoDirect).unwrap();
        // An unceilinged thread is not asked for a projection.
        authorize_thread_ceiling(
            &ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            Effect::Undeclared,
            Workspace::Undeclared,
        )
        .unwrap();
    }

    #[test]
    fn thread_ceiling_and_grant_decide_through_the_same_functions() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        // The shared gates take the admitted values directly; the grant's
        // per-item lookup and the thread ceiling both reduce to them.
        authorize_effect_class_within(&["recorded"], Effect::Class(EffectClass::Recorded)).unwrap();
        assert!(authorize_effect_class_within(&["recorded"], Effect::Undeclared).is_err());
        assert!(authorize_effect_class_within(&["recorded"], Effect::Live).is_err());
        authorize_effect_class_within(&["live", "recorded"], Effect::Undeclared).unwrap();
        authorize_effect_class_within(&["live", "recorded"], Effect::Live).unwrap();
        authorize_effect_class_within(&["recorded"], Effect::NoDirectEffect).unwrap();
        authorize_workspace_access_within(
            WorkspaceAccess::ImmutableCurrentGeneration,
            Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration),
        )
        .unwrap();
        assert!(
            authorize_workspace_access_within(
                WorkspaceAccess::ImmutableCurrentGeneration,
                Workspace::Undeclared
            )
            .is_err()
        );
        assert_eq!(
            authorize_workspace_access_within(
                WorkspaceAccess::ImmutableCurrentGeneration,
                Workspace::NoDirect
            )
            .unwrap(),
            WorkspaceAccess::ImmutableCurrentGeneration
        );
    }

    #[test]
    fn minted_bearer_carries_the_ceiling_it_was_given() {
        let store = CallbackCapabilityStore::new();
        let bounded = bounded_thread_ceiling(ryeos_state::objects::ThreadEffectCeiling::Recorded);
        let cap = store.generate_with_context(
            "T-ceilinged",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            None,
            None,
            "0".repeat(64),
            None,
            serde_json::Value::Null,
            0,
            bounded,
        );
        let validated = store
            .validate(&cap.token, "T-ceilinged", PathBuf::from("/p").as_path())
            .unwrap();
        assert_eq!(validated.thread_ceiling, bounded);
        let root = store.generate(
            "T-root-ceiling",
            PathBuf::from("/p"),
            Duration::from_secs(300),
            Vec::new(),
            provenance(PathBuf::from("/p")),
            "0".repeat(64),
        );
        assert_eq!(
            root.thread_ceiling,
            ryeos_state::objects::ThreadWorkloadCeiling::node_root()
        );
    }
}
