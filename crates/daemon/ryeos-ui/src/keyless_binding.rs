//! A binding compiled for a caller with no key.
//!
//! Such a binding names no principal and carries no authority beyond what a
//! request with no key already holds: its sources are publication reads, each
//! one a read `/published` answers, judged against the no-key role the node's
//! policy names. Anything else a Surface names (an affordance, a stream, a
//! per-session read, a source that is not a publication) refuses the compile.
//! Nothing is attenuated: a keyless compile either holds every source or
//! refuses with a typed code.

use std::collections::BTreeMap;

use serde_json::Value;

use ryeos_api::published::PublishedRead;
use ryeos_api::surface_views::EmbeddedSurfaceIdentity;
use ryeos_client_base::ui::content::SourceBinding;

use crate::binding_principal::Principal;
use crate::compiled_binding::{
    CompiledUiBinding, EffectiveUiPosture, SessionCompiledUiBinding, missing_capabilities,
};

/// The reference namespace of the closed publication-read source form:
/// `published:list`, `published:describe`, `published:blob`.
pub const PUBLISHED_FORM_PREFIX: &str = "published:";

/// Why a keyless compile refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeylessRefusal {
    /// A `published:` source whose op is not on the closed list.
    UnknownSourceForm { coordinate: String, form: String },
    /// A source that is not a publication read.
    SourceNotPublication { coordinate: String },
    /// An affordance or an input route.
    AffordanceRefused { coordinate: String },
    /// A live stream.
    StreamRefused { coordinate: String },
    /// A publication source whose parameters are not exactly the read's.
    ParamsInvalid { coordinate: String, detail: String },
    /// A publication source the no-key role does not hold the capability for.
    CapabilityMissing {
        coordinate: String,
        missing: Vec<String>,
    },
    /// The node's policy names no no-key role.
    RoleUnnamed,
    /// The named no-key role could not be read: the role read's own typed
    /// failure, with its cause.
    RoleUnreadable { code: &'static str, cause: String },
}

impl KeylessRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownSourceForm { .. } => "keyless_unknown_source_form",
            Self::SourceNotPublication { .. } => "keyless_source_not_publication",
            Self::AffordanceRefused { .. } => "keyless_affordance_refused",
            Self::StreamRefused { .. } => "keyless_stream_refused",
            Self::ParamsInvalid { .. } => "keyless_params_invalid",
            Self::CapabilityMissing { .. } => "keyless_capability_missing",
            Self::RoleUnnamed => "no_key_role_unnamed",
            Self::RoleUnreadable { code, .. } => code,
        }
    }
}

impl std::fmt::Display for KeylessRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.code())?;
        match self {
            Self::UnknownSourceForm { coordinate, form } => {
                write!(formatter, ": {coordinate} names the unknown form `{form}`")
            }
            Self::SourceNotPublication { coordinate }
            | Self::AffordanceRefused { coordinate }
            | Self::StreamRefused { coordinate } => write!(formatter, ": {coordinate}"),
            Self::ParamsInvalid { coordinate, detail } => {
                write!(formatter, ": {coordinate}: {detail}")
            }
            Self::CapabilityMissing {
                coordinate,
                missing,
            } => write!(
                formatter,
                ": {coordinate} needs {} and the no-key role does not hold it",
                missing.join(", ")
            ),
            Self::RoleUnnamed => write!(formatter, ": the node's policy names no no-key role"),
            Self::RoleUnreadable { cause, .. } => write!(formatter, ": {cause}"),
        }
    }
}

impl std::error::Error for KeylessRefusal {}

/// The capabilities the node's no-key role holds, read now. The policy's
/// own absence of a role is its own code, never an empty role.
pub fn no_key_capabilities(
    state: &ryeos_app::state::AppState,
) -> Result<Vec<String>, KeylessRefusal> {
    use ryeos_node_runtime::node_policy::sections::caller_roles::CallerRolesPolicy;
    let policy = state
        .node_policy
        .require::<CallerRolesPolicy>()
        .map_err(|error| KeylessRefusal::RoleUnreadable {
            code: "no_key_role_unreadable",
            cause: format!("{error:#}"),
        })?;
    if policy.no_key.trim().is_empty() {
        return Err(KeylessRefusal::RoleUnnamed);
    }
    ryeos_node_runtime::role_gate::no_key_grant(&state.engine, policy, state.identity.fingerprint())
        .map(|grant| grant.unnarrowed_names())
        .map_err(|refusal| KeylessRefusal::RoleUnreadable {
            code: refusal.code(),
            cause: refusal.to_string(),
        })
}

/// What a keyless compile is given: nothing about a caller.
pub struct KeylessCompileContext<'a> {
    pub contract_revision: &'a str,
    pub signer_project: &'a ryeos_engine::contracts::LogicalProject,
    pub node_policy_generation_digest: &'a str,
    pub identities: EmbeddedSurfaceIdentity,
    /// The no-key role's capabilities, as [`no_key_capabilities`] read them.
    pub no_key_capabilities: &'a [String],
}

fn publication_read(
    coordinate: &str,
    source: &Value,
    capabilities: &[String],
) -> Result<PublishedRead, KeylessRefusal> {
    let authored: SourceBinding =
        serde_json::from_value(source.clone()).map_err(|error| KeylessRefusal::ParamsInvalid {
            coordinate: coordinate.to_owned(),
            detail: format!("{error}"),
        })?;
    let Some(op) = authored.item_ref.strip_prefix(PUBLISHED_FORM_PREFIX) else {
        return Err(KeylessRefusal::SourceNotPublication {
            coordinate: coordinate.to_owned(),
        });
    };
    if !PublishedRead::OPS.contains(&op) {
        return Err(KeylessRefusal::UnknownSourceForm {
            coordinate: coordinate.to_owned(),
            form: authored.item_ref.clone(),
        });
    }
    if !authored.refresh.is_null() && authored.refresh != serde_json::json!({}) {
        return Err(KeylessRefusal::StreamRefused {
            coordinate: coordinate.to_owned(),
        });
    }
    if !authored.dynamic_parameters.is_empty() || authored.requires_project {
        return Err(KeylessRefusal::ParamsInvalid {
            coordinate: coordinate.to_owned(),
            detail: "a publication read takes exactly its own parameters, all fixed".to_owned(),
        });
    }
    let mut body = serde_json::Map::new();
    if let Some(params) = authored.params.as_object() {
        body.extend(params.clone());
    }
    body.insert("op".to_owned(), Value::from(op));
    let read: PublishedRead = serde_json::from_value(Value::Object(body)).map_err(|error| {
        KeylessRefusal::ParamsInvalid {
            coordinate: coordinate.to_owned(),
            detail: format!("{error}"),
        }
    })?;
    let missing = missing_capabilities(capabilities, &[read.capability().to_owned()]);
    if !missing.is_empty() {
        return Err(KeylessRefusal::CapabilityMissing {
            coordinate: coordinate.to_owned(),
            missing,
        });
    }
    Ok(read)
}

fn compile_owner_sources(
    owner_ref: &str,
    owner: &Value,
    capabilities: &[String],
    out: &mut BTreeMap<String, BTreeMap<String, PublishedRead>>,
) -> Result<(), KeylessRefusal> {
    if owner
        .get("affordances")
        .and_then(Value::as_object)
        .is_some_and(|map| !map.is_empty())
        || owner
            .get("affordances")
            .and_then(Value::as_array)
            .is_some_and(|list| !list.is_empty())
        || owner.get("input").is_some_and(|input| !input.is_null())
    {
        return Err(KeylessRefusal::AffordanceRefused {
            coordinate: owner_ref.to_owned(),
        });
    }
    if owner
        .get("instruments")
        .and_then(Value::as_array)
        .is_some_and(|list| !list.is_empty())
    {
        return Err(KeylessRefusal::StreamRefused {
            coordinate: owner_ref.to_owned(),
        });
    }
    let Some(sources) = owner.get("sources").and_then(Value::as_object) else {
        return Ok(());
    };
    for (channel, source) in sources {
        let coordinate = format!("source:{owner_ref}:{channel}");
        let read = publication_read(&coordinate, source, capabilities)?;
        out.entry(owner_ref.to_owned())
            .or_default()
            .insert(channel.clone(), read);
    }
    Ok(())
}

impl SessionCompiledUiBinding {
    /// Compile `effective_surface` for a caller with no key. Every source of
    /// the Surface and of each view it embeds must be a publication read the
    /// no-key role holds; anything else refuses, so the binding holds exactly
    /// what the Surface asked for.
    pub fn compile_keyless(
        context: KeylessCompileContext<'_>,
        effective_surface: &Value,
    ) -> Result<Self, KeylessRefusal> {
        let surface_ref = context.identities.surface.canonical_ref.clone();
        let mut published_sources = BTreeMap::new();
        compile_owner_sources(
            &surface_ref,
            effective_surface,
            context.no_key_capabilities,
            &mut published_sources,
        )?;
        if let Some(views) = effective_surface.get("views").and_then(Value::as_object) {
            for (view_ref, view) in views {
                compile_owner_sources(
                    view_ref,
                    view,
                    context.no_key_capabilities,
                    &mut published_sources,
                )?;
            }
        }
        let binding = CompiledUiBinding {
            contract_revision: context.contract_revision.to_owned(),
            principal: Principal::Absent,
            signer_project: context.signer_project.clone(),
            project_root: None,
            request_engine_generation_identity: context
                .identities
                .request_engine_generation_identity
                .clone(),
            node_policy_generation_digest: context.node_policy_generation_digest.to_owned(),
            surface: context.identities.surface,
            views: context.identities.views,
            view_sets: context.identities.view_sets,
            sources: BTreeMap::new(),
            published_sources,
            affordances: BTreeMap::new(),
            surface_route: None,
            attenuated: Vec::new(),
            art: BTreeMap::new(),
            project_source_ceiling_digest: String::new(),
            forms: BTreeMap::new(),
        };
        let binding_digest = ryeos_state::objects::canonical_value_digest(
            &serde_json::to_value(&binding).map_err(|error| KeylessRefusal::RoleUnreadable {
                code: "keyless_binding_unserializable",
                cause: error.to_string(),
            })?,
        )
        .map_err(|error| KeylessRefusal::RoleUnreadable {
            code: "keyless_binding_unserializable",
            cause: format!("{error:#}"),
        })?;
        Ok(Self {
            binding_digest,
            posture: EffectiveUiPosture::ObservationOnly,
            binding,
        })
    }
}

#[cfg(test)]
mod tests;
