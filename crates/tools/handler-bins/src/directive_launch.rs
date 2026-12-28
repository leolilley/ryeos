use std::collections::BTreeMap;

use ryeos_directive_definition::{
    CAPABILITY_RISK_FLOOR_INPUT, CAPABILITY_RISK_FLOOR_KEY, CAPABILITY_RISK_INPUT,
    CAPABILITY_RISK_KEY, CONTINUATION_CEILING_INPUT, CONTINUATION_INPUT, DirectiveDiagnosticScalar,
    DirectiveLaunchPreparationInput, DirectivePreparationError, DirectivePreparationErrorClass,
    EFFECTIVE_CONTINUATION_KEY, EFFECTIVE_EXECUTION_KEY, EXECUTION_CEILING_INPUT, EXECUTION_INPUT,
    MODEL_BINDING, MODEL_PROVIDERS_INPUT, MODEL_ROUTING_INPUT, PROVIDER_CONFIG_PREFIX,
    PROVIDER_SNAPSHOT_KEY, ProviderConfigSource, SnapshotItemSpace, SnapshotTrustClass,
    VerifiedConfigItem, prepare_directive_launch,
};
use ryeos_handler_protocol::{
    ConfigMergeModeWire, ContinuationRebindWire, ExternalEffectAuthorityDeclWire,
    ExternalEffectAuthorityResultWire, FinancialAuthorityDeclWire, FinancialAuthorityResultWire,
    HandlerResponse, ItemSpaceWire, LaunchConfigContributorWire, LaunchConfigInputDeclWire,
    LaunchConfigOtherSpacesWire, LaunchConfigSnapshotWire, LaunchDiagnosticScalarWire,
    LaunchExecutionDependencyRequestWire, LaunchPrepareError, LaunchPrepareErrorClass,
    LaunchPrepareRequest, LaunchPrepareResponse, LaunchPrepareSuccess, LaunchSecretOriginWire,
    LaunchSecretRequirement, RefBindingDeclWire, RefBindingSourceWire, RuntimeFactKindWire,
    TrustClassWire, ValidateLaunchPreparerConfigRequest, ValidateLaunchPreparerConfigResponse,
    ValidateLaunchPreparerConfigSuccess,
};

// A 64-byte lowercase SHA-256 hex string occupies 66 bytes as canonical JSON:
// one byte for each surrounding quote plus the 64-byte value.
const SHA256_HEX_CANONICAL_JSON_BYTES: u32 = 66;
const PROVIDER_TRANSPORT_DEPENDENCY: &str = "provider_transport";

/// Every config input the directive launch contract declares.
const CONFIG_INPUTS: [&str; 8] = [
    MODEL_ROUTING_INPUT,
    MODEL_PROVIDERS_INPUT,
    EXECUTION_INPUT,
    EXECUTION_CEILING_INPUT,
    CONTINUATION_INPUT,
    CONTINUATION_CEILING_INPUT,
    CAPABILITY_RISK_INPUT,
    CAPABILITY_RISK_FLOOR_INPUT,
];

/// Every runtime data key the directive launch contract requires.
const RUNTIME_DATA_KEYS: [&str; 5] = [
    PROVIDER_SNAPSHOT_KEY,
    EFFECTIVE_EXECUTION_KEY,
    EFFECTIVE_CONTINUATION_KEY,
    CAPABILITY_RISK_KEY,
    CAPABILITY_RISK_FLOOR_KEY,
];

const PROJECT_MERGED_SPACES: &[ItemSpaceWire] = &[
    ItemSpaceWire::Bundle,
    ItemSpaceWire::Project,
    ItemSpaceWire::Node,
];
const PROJECT_MERGED_TRUST: &[TrustClassWire] = &[
    TrustClassWire::TrustedBundle,
    TrustClassWire::TrustedProject,
    TrustClassWire::TrustedNode,
];
const NODE_OR_BUNDLE_SPACES: &[ItemSpaceWire] = &[ItemSpaceWire::Bundle, ItemSpaceWire::Node];
const NODE_OR_BUNDLE_TRUST: &[TrustClassWire] =
    &[TrustClassWire::TrustedBundle, TrustClassWire::TrustedNode];

/// The config item ids behind the item inputs, with the spaces each may come
/// from. A project-merged input and its ceiling or floor name the same item;
/// the ceiling or floor never reads project space, and skips a project
/// contributor of the item, which its project-merged sibling admits.
const ITEM_INPUTS: [(&str, &str, bool); 7] = [
    (MODEL_ROUTING_INPUT, "ryeos-runtime/model_routing", true),
    (EXECUTION_INPUT, "ryeos-runtime/execution", true),
    (EXECUTION_CEILING_INPUT, "ryeos-runtime/execution", false),
    (CONTINUATION_INPUT, "ryeos-runtime/continuation", true),
    (
        CONTINUATION_CEILING_INPUT,
        "ryeos-runtime/continuation",
        false,
    ),
    (CAPABILITY_RISK_INPUT, "ryeos-runtime/capability_risk", true),
    (
        CAPABILITY_RISK_FLOOR_INPUT,
        "ryeos-runtime/capability_risk",
        false,
    ),
];

pub fn prepare(request: LaunchPrepareRequest) -> HandlerResponse {
    HandlerResponse::LaunchPrepare {
        response: match prepare_inner(request) {
            Ok(result) => LaunchPrepareResponse::Success { result },
            Err(error) => LaunchPrepareResponse::Error { error },
        },
    }
}

pub fn validate(request: ValidateLaunchPreparerConfigRequest) -> HandlerResponse {
    let response = match validate_contract(&request) {
        Ok(()) => ValidateLaunchPreparerConfigResponse::Valid {
            result: ValidateLaunchPreparerConfigSuccess {},
        },
        Err(message) => ValidateLaunchPreparerConfigResponse::Invalid {
            code: "directive_launch_contract_invalid".to_string(),
            message,
        },
    };
    HandlerResponse::ValidateLaunchPreparerConfig { response }
}

pub fn wrong_request() -> HandlerResponse {
    HandlerResponse::LaunchPrepare {
        response: LaunchPrepareResponse::Error {
            error: wire_error(
                "directive_launch_protocol_mismatch",
                "directive launch preparer received a parser or composer request",
                LaunchPrepareErrorClass::Internal,
                None,
            ),
        },
    }
}

fn prepare_inner(
    request: LaunchPrepareRequest,
) -> Result<LaunchPrepareSuccess, LaunchPrepareError> {
    require_empty_handler_config(&request.handler_config).map_err(|message| {
        wire_error(
            "directive_launch_config_invalid",
            message,
            LaunchPrepareErrorClass::Internal,
            None,
        )
    })?;

    if request.ref_bindings.len() != 1 || !request.ref_bindings.contains_key(MODEL_BINDING) {
        return Err(wire_error(
            "model_binding_invalid",
            "directive launch preparation requires exactly the model binding",
            LaunchPrepareErrorClass::Internal,
            Some(MODEL_BINDING),
        ));
    }
    if request.config_inputs.len() != CONFIG_INPUTS.len()
        || !CONFIG_INPUTS
            .iter()
            .all(|name| request.config_inputs.contains_key(*name))
    {
        return Err(wire_error(
            "directive_config_inputs_invalid",
            format!(
                "directive launch preparation requires exactly the config inputs {}",
                CONFIG_INPUTS.join(", ")
            ),
            LaunchPrepareErrorClass::Internal,
            None,
        ));
    }

    let directive =
        ryeos_directive_definition::parse_effective_header(&request.primary.composed.composed)
            .map_err(|error| {
                wire_error(
                    "directive_effective_header_invalid",
                    format!("{error:#}"),
                    LaunchPrepareErrorClass::Configuration,
                    None,
                )
            })?;

    let model_item = request
        .ref_bindings
        .get(MODEL_BINDING)
        .expect("binding key checked");
    let routing = input_item(&request.config_inputs, MODEL_ROUTING_INPUT)?;
    let providers = catalog_snapshot(
        request
            .config_inputs
            .get(MODEL_PROVIDERS_INPUT)
            .expect("config key checked"),
        MODEL_PROVIDERS_INPUT,
    )?;
    let sealed = sealed_runtime_config(&request.config_inputs)?;

    let prepared = prepare_directive_launch(DirectiveLaunchPreparationInput {
        primary_ref: &request.primary.canonical_ref,
        primary_composed: &request.primary.composed.composed,
        model_ref: &model_item.canonical_ref,
        model_composed: &model_item.composed.composed,
        model_routing: routing.as_ref(),
        provider_catalog: &providers,
        execution: Some(&sealed.execution),
    })
    .map_err(domain_error)?;

    ryeos_directive_definition::validate_tool_choice_support(
        &directive,
        &prepared.snapshot.provider,
    )
    .map_err(|error| {
        wire_error(
            "tool_choice_unsupported",
            format!("{error:#}"),
            LaunchPrepareErrorClass::Configuration,
            Some(MODEL_BINDING),
        )
    })?;

    let unknown_outcome_policy =
        ryeos_directive_definition::resolve_unknown_outcome_policy(Some(&sealed.execution))
            .map_err(domain_error)?;
    let external_effect_authority = ryeos_directive_definition::resolve_external_effect_authority(
        &directive,
        &prepared.snapshot.provider,
        unknown_outcome_policy.as_ref(),
    )
    .map_err(|error| {
        wire_error(
            "external_effect_authority_invalid",
            format!("{error:#}"),
            LaunchPrepareErrorClass::Configuration,
            Some(MODEL_BINDING),
        )
    })?;

    // Which secret names a launch may request is the signed runtime
    // descriptor's `launch_contract.secret_policy.allowed_names`; the daemon
    // checks every requirement this preparer returns against it. The names a
    // provider needs come from that provider's own signed `auth.env_var`.

    let snapshot = serde_json::to_value(&prepared.snapshot).map_err(|error| {
        wire_error(
            "provider_snapshot_serialize_failed",
            format!("could not serialize provider snapshot: {error}"),
            LaunchPrepareErrorClass::Internal,
            None,
        )
    })?;
    let mut runtime_data = BTreeMap::new();
    runtime_data.insert(PROVIDER_SNAPSHOT_KEY.to_string(), snapshot);
    runtime_data.insert(EFFECTIVE_EXECUTION_KEY.to_string(), sealed.execution);
    runtime_data.insert(EFFECTIVE_CONTINUATION_KEY.to_string(), sealed.continuation);
    runtime_data.insert(CAPABILITY_RISK_KEY.to_string(), sealed.capability_risk);
    runtime_data.insert(
        CAPABILITY_RISK_FLOOR_KEY.to_string(),
        sealed.capability_risk_floor,
    );

    let execution_dependencies = prepared
        .snapshot
        .provider
        .transport
        .admitted_local_worker_ref()
        .map(|item_ref| {
            BTreeMap::from([(
                PROVIDER_TRANSPORT_DEPENDENCY.to_string(),
                LaunchExecutionDependencyRequestWire {
                    item_ref: item_ref.to_string(),
                },
            )])
        })
        .unwrap_or_default();

    let required_secrets = prepared
        .required_secret
        .into_iter()
        .map(|secret| LaunchSecretRequirement {
            name: secret.name,
            origin: LaunchSecretOriginWire::ConfigInput {
                name: secret.config_input.to_string(),
                canonical_id: secret.canonical_id,
                value_digest: secret.value_digest,
            },
        })
        .collect();

    let authority = serde_json::to_value(&prepared.accounting_authority).map_err(|error| {
        wire_error(
            "accounting_authority_serialize_failed",
            format!("could not serialize accounting authority: {error}"),
            LaunchPrepareErrorClass::Internal,
            None,
        )
    })?;

    Ok(LaunchPrepareSuccess {
        runtime_data,
        required_secrets,
        runtime_facts: prepared.runtime_facts,
        execution_dependencies,
        content_dependencies: BTreeMap::new(),
        environment_contributions: BTreeMap::new(),
        financial_authority: FinancialAuthorityResultWire::Accounting { authority },
        external_effect_authority: ExternalEffectAuthorityResultWire::External {
            authority: serde_json::to_value(external_effect_authority).map_err(|error| {
                wire_error(
                    "external_effect_authority_serialize_failed",
                    error.to_string(),
                    LaunchPrepareErrorClass::Internal,
                    None,
                )
            })?,
        },
    })
}

/// The runtime config a launch seals into its runtime data. Execution and
/// continuation are the project-merged values with each ceiling field clamped
/// under the bundle-and-node ceiling; the two risk policies pass through whole
/// (`null` when absent) and the runtime takes the stricter assessment.
#[derive(Debug)]
struct SealedRuntimeConfig {
    execution: serde_json::Value,
    continuation: serde_json::Value,
    capability_risk: serde_json::Value,
    capability_risk_floor: serde_json::Value,
}

fn sealed_runtime_config(
    inputs: &BTreeMap<String, LaunchConfigSnapshotWire>,
) -> Result<SealedRuntimeConfig, LaunchPrepareError> {
    let value = |name: &str| -> Result<Option<serde_json::Value>, LaunchPrepareError> {
        Ok(input_item(inputs, name)?.map(|item| item.value))
    };
    let execution = ryeos_directive_definition::effective_execution(
        value(EXECUTION_INPUT)?.as_ref(),
        value(EXECUTION_CEILING_INPUT)?.as_ref(),
    )
    .map_err(domain_error)?;
    let continuation = ryeos_directive_definition::effective_continuation(
        value(CONTINUATION_INPUT)?.as_ref(),
        value(CONTINUATION_CEILING_INPUT)?.as_ref(),
    )
    .map_err(domain_error)?;
    Ok(SealedRuntimeConfig {
        execution,
        continuation,
        capability_risk: value(CAPABILITY_RISK_INPUT)?.unwrap_or(serde_json::Value::Null),
        capability_risk_floor: value(CAPABILITY_RISK_FLOOR_INPUT)?
            .unwrap_or(serde_json::Value::Null),
    })
}

fn input_item(
    inputs: &BTreeMap<String, LaunchConfigSnapshotWire>,
    name: &str,
) -> Result<Option<VerifiedConfigItem>, LaunchPrepareError> {
    let snapshot = inputs.get(name).ok_or_else(|| {
        wire_error(
            "directive_config_inputs_invalid",
            format!("config input {name} is missing"),
            LaunchPrepareErrorClass::Internal,
            None,
        )
    })?;
    item_snapshot(snapshot, name)
}

fn item_snapshot(
    snapshot: &LaunchConfigSnapshotWire,
    name: &str,
) -> Result<Option<VerifiedConfigItem>, LaunchPrepareError> {
    let LaunchConfigSnapshotWire::Item {
        present,
        value,
        value_digest,
        contributors,
    } = snapshot
    else {
        return Err(wire_error(
            "directive_config_input_kind_invalid",
            format!("config input {name} must be an item snapshot"),
            LaunchPrepareErrorClass::Internal,
            None,
        ));
    };

    if !present {
        if value.is_some() || value_digest.is_some() || !contributors.is_empty() {
            return Err(wire_error(
                "directive_config_snapshot_invalid",
                format!("absent config input {name} has value or provenance"),
                LaunchPrepareErrorClass::Internal,
                None,
            ));
        }
        return Ok(None);
    }

    let value = value.clone().ok_or_else(|| {
        wire_error(
            "directive_config_snapshot_invalid",
            format!("present config input {name} has no value"),
            LaunchPrepareErrorClass::Internal,
            None,
        )
    })?;
    let value_digest = value_digest.clone().ok_or_else(|| {
        wire_error(
            "directive_config_snapshot_invalid",
            format!("present config input {name} has no value digest"),
            LaunchPrepareErrorClass::Internal,
            None,
        )
    })?;
    Ok(Some(VerifiedConfigItem {
        value,
        value_digest,
        contributors: contributors.iter().map(convert_contributor).collect(),
    }))
}

fn catalog_snapshot(
    snapshot: &LaunchConfigSnapshotWire,
    name: &str,
) -> Result<BTreeMap<String, VerifiedConfigItem>, LaunchPrepareError> {
    let LaunchConfigSnapshotWire::Catalog { entries } = snapshot else {
        return Err(wire_error(
            "directive_config_input_kind_invalid",
            format!("config input {name} must be a catalog snapshot"),
            LaunchPrepareErrorClass::Internal,
            None,
        ));
    };
    Ok(entries
        .iter()
        .map(|(canonical_id, entry)| {
            (
                canonical_id.clone(),
                VerifiedConfigItem {
                    value: entry.value.clone(),
                    value_digest: entry.value_digest.clone(),
                    contributors: entry.contributors.iter().map(convert_contributor).collect(),
                },
            )
        })
        .collect())
}

fn convert_contributor(value: &LaunchConfigContributorWire) -> ProviderConfigSource {
    ProviderConfigSource {
        space: match value.space {
            ItemSpaceWire::Bundle => SnapshotItemSpace::Bundle,
            ItemSpaceWire::Project => SnapshotItemSpace::Project,
            ItemSpaceWire::Node => SnapshotItemSpace::Node,
        },
        root_label: value.root_label.clone(),
        canonical_id: value.canonical_id.clone(),
        content_digest: value.content_digest.clone(),
        trust_class: match value.trust_class {
            TrustClassWire::TrustedBundle => SnapshotTrustClass::TrustedBundle,
            TrustClassWire::TrustedProject => SnapshotTrustClass::TrustedProject,
            TrustClassWire::TrustedNode => SnapshotTrustClass::TrustedNode,
            TrustClassWire::UntrustedProject => SnapshotTrustClass::UntrustedProject,
            TrustClassWire::Unsigned => SnapshotTrustClass::Unsigned,
        },
    }
}

fn domain_error(error: DirectivePreparationError) -> LaunchPrepareError {
    let classification = match error.classification {
        DirectivePreparationErrorClass::Caller => LaunchPrepareErrorClass::Caller,
        DirectivePreparationErrorClass::Configuration => LaunchPrepareErrorClass::Configuration,
        DirectivePreparationErrorClass::Internal => LaunchPrepareErrorClass::Internal,
    };
    LaunchPrepareError {
        code: error.code.to_string(),
        message: safe_message(error.message),
        classification,
        binding: error.binding.map(str::to_string),
        details: error
            .details
            .into_iter()
            .map(|(key, value)| {
                let value = match value {
                    DirectiveDiagnosticScalar::Bool(value) => {
                        LaunchDiagnosticScalarWire::Bool(value)
                    }
                    DirectiveDiagnosticScalar::Integer(value) => {
                        LaunchDiagnosticScalarWire::Integer(value)
                    }
                    DirectiveDiagnosticScalar::String(value) => {
                        LaunchDiagnosticScalarWire::String(value)
                    }
                };
                (key, value)
            })
            .collect(),
    }
}

fn wire_error(
    code: impl Into<String>,
    message: impl Into<String>,
    classification: LaunchPrepareErrorClass,
    binding: Option<&str>,
) -> LaunchPrepareError {
    LaunchPrepareError {
        code: code.into(),
        message: safe_message(message.into()),
        classification,
        binding: binding.map(str::to_string),
        details: BTreeMap::new(),
    }
}

fn safe_message(value: String) -> String {
    let mut value: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    if value.len() <= 512 {
        return value;
    }
    let mut end = 512;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value
}

fn validate_contract(request: &ValidateLaunchPreparerConfigRequest) -> Result<(), String> {
    require_empty_handler_config(&request.handler_config)?;
    exact_strings(
        "primary_allowed_kinds",
        &request.primary_allowed_kinds,
        &["directive"],
    )?;
    exact_values(
        "primary_allowed_spaces",
        &request.primary_allowed_spaces,
        &[ItemSpaceWire::Bundle, ItemSpaceWire::Project],
    )?;
    exact_trust_values(
        "primary_allowed_trust",
        &request.primary_allowed_trust,
        &[
            TrustClassWire::TrustedBundle,
            TrustClassWire::TrustedProject,
        ],
    )?;

    if request.ref_bindings.len() != 1 {
        return Err("ref_bindings must declare exactly model".to_string());
    }
    let model = request
        .ref_bindings
        .get(MODEL_BINDING)
        .ok_or_else(|| "ref_bindings.model is required".to_string())?;
    validate_model_binding(model)?;

    validate_config_inputs(&request.config_inputs)?;
    if request.financial_authority != FinancialAuthorityDeclWire::Accounting {
        return Err("financial_authority must declare accounting".into());
    }
    if request.external_effect_authority != ExternalEffectAuthorityDeclWire::External {
        return Err("external_effect_authority must declare external".into());
    }
    if request.execution_dependencies.max_dependencies != 1 {
        return Err("execution_dependencies.max_dependencies must be 1".into());
    }
    exact_strings(
        "execution_dependencies.allowed_kinds",
        &request.execution_dependencies.allowed_kinds,
        &["worker"],
    )?;
    exact_values(
        "execution_dependencies.allowed_spaces",
        &request.execution_dependencies.allowed_spaces,
        &[ItemSpaceWire::Bundle],
    )?;
    exact_trust_values(
        "execution_dependencies.allowed_trust",
        &request.execution_dependencies.allowed_trust,
        &[TrustClassWire::TrustedBundle],
    )?;
    if request.content_dependencies.max_dependencies != 0
        || !request.content_dependencies.allowed_bindings.is_empty()
        || request.content_dependencies.max_targets_per_dependency != 0
        || request.content_dependencies.max_executable_search_entries != 0
        || request.content_dependencies.external_content.is_some()
    {
        return Err("content_dependencies must be disabled".into());
    }
    if request.evidence_attachments.max_attachments != 0
        || request.evidence_attachments.max_total_bytes != 0
        || request.evidence_attachments.target.is_some()
        || request.evidence_attachments.destination_prefix.is_some()
        || !request.evidence_attachments.allowed_access.is_empty()
    {
        return Err("evidence_attachments must be disabled".into());
    }
    if request.environment_contributions.max_contributions != 0
        || request
            .environment_contributions
            .max_targets_per_contribution
            != 0
        || request
            .environment_contributions
            .max_variables_per_contribution
            != 0
        || request.environment_contributions.max_delivered_secrets != 0
    {
        return Err("environment_contributions must be disabled".into());
    }

    if request.secret_policy.max_requirements != 4 {
        return Err("secret_policy.max_requirements must be 4".into());
    }
    exact_strings(
        "required_runtime_data",
        &request.required_runtime_data,
        &RUNTIME_DATA_KEYS,
    )?;

    if request.runtime_facts.len() != 12 {
        return Err("runtime_facts must declare the twelve directive fact fields".into());
    }
    fact(
        request,
        "provider_id",
        true,
        RuntimeFactKindWire::String,
        128,
    )?;
    fact(
        request,
        "model_name",
        true,
        RuntimeFactKindWire::String,
        256,
    )?;
    fact(
        request,
        "context_window",
        true,
        RuntimeFactKindWire::Integer,
        32,
    )?;
    fact(request, "sampling", true, RuntimeFactKindWire::Json, 4096)?;
    fact(request, "reasoning", true, RuntimeFactKindWire::Json, 4096)?;
    fact(
        request,
        "request_url",
        false,
        RuntimeFactKindWire::String,
        2048,
    )?;
    fact(
        request,
        "matched_profile",
        false,
        RuntimeFactKindWire::String,
        128,
    )?;
    fact(
        request,
        "config_hash",
        true,
        RuntimeFactKindWire::String,
        SHA256_HEX_CANONICAL_JSON_BYTES,
    )?;
    fact(
        request,
        "config_value_digest",
        true,
        RuntimeFactKindWire::String,
        SHA256_HEX_CANONICAL_JSON_BYTES,
    )?;
    fact(
        request,
        "config_sources",
        true,
        RuntimeFactKindWire::Json,
        4096,
    )?;
    fact(
        request,
        "authority_digest",
        true,
        RuntimeFactKindWire::String,
        SHA256_HEX_CANONICAL_JSON_BYTES,
    )?;
    fact(
        request,
        "spend_bound",
        true,
        RuntimeFactKindWire::String,
        32,
    )?;
    Ok(())
}

/// The config inputs of the directive launch contract: the optional
/// deep-merged items, each project-merged input beside a bundle-and-node-only
/// ceiling or floor of the same item, and the trusted provider catalog.
fn validate_config_inputs(
    inputs: &BTreeMap<String, LaunchConfigInputDeclWire>,
) -> Result<(), String> {
    if inputs.len() != CONFIG_INPUTS.len() {
        return Err(format!(
            "config_inputs must declare exactly {}",
            CONFIG_INPUTS.join(", ")
        ));
    }
    for (name, expected_id, project) in ITEM_INPUTS {
        let (spaces, trust, expected_other_spaces) = if project {
            (
                PROJECT_MERGED_SPACES,
                PROJECT_MERGED_TRUST,
                LaunchConfigOtherSpacesWire::Refuse,
            )
        } else {
            (
                NODE_OR_BUNDLE_SPACES,
                NODE_OR_BUNDLE_TRUST,
                LaunchConfigOtherSpacesWire::Skip,
            )
        };
        match inputs.get(name) {
            Some(LaunchConfigInputDeclWire::Item {
                id,
                required,
                merge,
                allowed_spaces,
                allowed_trust,
                other_spaces,
            }) if id == expected_id
                && !required
                && *merge == ConfigMergeModeWire::DeepMerge
                && *other_spaces == expected_other_spaces =>
            {
                exact_values(&format!("{name}.allowed_spaces"), allowed_spaces, spaces)?;
                exact_trust_values(&format!("{name}.allowed_trust"), allowed_trust, trust)?;
            }
            _ => {
                return Err(format!(
                    "{name} must be the optional deep-merged {expected_id} item with other_spaces {expected_other_spaces:?}"
                ));
            }
        }
    }
    match inputs.get(MODEL_PROVIDERS_INPUT) {
        Some(LaunchConfigInputDeclWire::Catalog {
            prefix,
            required,
            entry_merge,
            allowed_spaces,
            allowed_trust,
        }) if prefix == PROVIDER_CONFIG_PREFIX
            && *required
            && *entry_merge == ConfigMergeModeWire::DeepMerge =>
        {
            exact_values(
                "model_providers.allowed_spaces",
                allowed_spaces,
                &[ItemSpaceWire::Bundle, ItemSpaceWire::Node],
            )?;
            exact_trust_values(
                "model_providers.allowed_trust",
                allowed_trust,
                &[TrustClassWire::TrustedBundle, TrustClassWire::TrustedNode],
            )?;
        }
        _ => {
            return Err(
                "model_providers must be the trusted node-or-bundle provider catalog".into(),
            );
        }
    }
    Ok(())
}

fn require_empty_handler_config(value: &serde_json::Value) -> Result<(), String> {
    match value.as_object() {
        Some(config) if config.is_empty() => Ok(()),
        _ => Err("handler_config must be an empty object".to_string()),
    }
}

fn exact_strings(label: &str, actual: &[String], expected: &[&str]) -> Result<(), String> {
    if actual.len() == expected.len()
        && expected
            .iter()
            .all(|expected| actual.iter().any(|actual| actual.as_str() == *expected))
    {
        Ok(())
    } else {
        Err(format!(
            "{label} does not match the directive launch contract"
        ))
    }
}

fn exact_trust_values(
    label: &str,
    actual: &[TrustClassWire],
    expected: &[TrustClassWire],
) -> Result<(), String> {
    if actual.len() == expected.len()
        && expected.iter().all(|expected| {
            actual
                .iter()
                .any(|actual| trust_class_key(actual) == trust_class_key(expected))
        })
    {
        Ok(())
    } else {
        Err(format!(
            "{label} does not match the directive launch contract"
        ))
    }
}

fn trust_class_key(value: &TrustClassWire) -> u8 {
    match value {
        TrustClassWire::TrustedBundle => 0,
        TrustClassWire::TrustedProject => 1,
        TrustClassWire::TrustedNode => 2,
        TrustClassWire::UntrustedProject => 3,
        TrustClassWire::Unsigned => 4,
    }
}

fn exact_values<T: PartialEq>(label: &str, actual: &[T], expected: &[T]) -> Result<(), String> {
    if actual.len() == expected.len()
        && expected
            .iter()
            .all(|expected| actual.iter().any(|actual| actual == expected))
    {
        Ok(())
    } else {
        Err(format!(
            "{label} does not match the directive launch contract"
        ))
    }
}

/// The one ref binding the directive launch contract declares. An operator
/// may rebind it on a continuation, so a runtime descriptor that seals the
/// binding for the whole chain is not this contract.
fn validate_model_binding(model: &RefBindingDeclWire) -> Result<(), String> {
    if !model.required {
        return Err("ref_bindings.model must be required".to_string());
    }
    if model.source != RefBindingSourceWire::CallerOrPrimaryRef {
        return Err(
            "ref_bindings.model must be caller-sourced with the primary ref as default".to_string(),
        );
    }
    if model.project_result_requirement != ryeos_handler_protocol::ProjectResultRequirement::None {
        return Err("ref_bindings.model must not require a retained project result".to_string());
    }
    if model.continuation_rebind != ContinuationRebindWire::ByCapability {
        return Err(
            "ref_bindings.model must allow a continuation rebind by capability".to_string(),
        );
    }
    exact_strings("model.allowed_kinds", &model.allowed_kinds, &["directive"])?;
    exact_values(
        "model.allowed_spaces",
        &model.allowed_spaces,
        &[ItemSpaceWire::Bundle, ItemSpaceWire::Project],
    )?;
    exact_trust_values(
        "model.allowed_trust",
        &model.allowed_trust,
        &[
            TrustClassWire::TrustedBundle,
            TrustClassWire::TrustedProject,
        ],
    )
}

fn fact(
    request: &ValidateLaunchPreparerConfigRequest,
    name: &str,
    required: bool,
    kind: RuntimeFactKindWire,
    max_bytes: u32,
) -> Result<(), String> {
    let declaration = request
        .runtime_facts
        .get(name)
        .ok_or_else(|| format!("runtime_facts.{name} is required"))?;
    if declaration.required != required
        || declaration.kind != kind
        || declaration.max_bytes != max_bytes
    {
        return Err(format!(
            "runtime_facts.{name} does not match the directive launch contract"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn repository_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    fn model_binding() -> super::RefBindingDeclWire {
        use ryeos_handler_protocol::{ItemSpaceWire, TrustClassWire};
        super::RefBindingDeclWire {
            required: true,
            source: super::RefBindingSourceWire::CallerOrPrimaryRef,
            project_result_requirement: ryeos_handler_protocol::ProjectResultRequirement::None,
            allowed_kinds: vec!["directive".to_owned()],
            allowed_spaces: vec![ItemSpaceWire::Bundle, ItemSpaceWire::Project],
            allowed_trust: vec![
                TrustClassWire::TrustedBundle,
                TrustClassWire::TrustedProject,
            ],
            continuation_rebind: super::ContinuationRebindWire::ByCapability,
        }
    }

    #[test]
    fn model_binding_contract_requires_a_continuation_rebind_by_capability() {
        super::validate_model_binding(&model_binding()).expect("the directive contract's binding");

        let mut sealed = model_binding();
        sealed.continuation_rebind = super::ContinuationRebindWire::Never;
        let error = super::validate_model_binding(&sealed).unwrap_err();
        assert!(
            error.contains("continuation rebind by capability"),
            "{error}"
        );

        let mut optional = model_binding();
        optional.required = false;
        assert!(super::validate_model_binding(&optional).is_err());

        let mut caller_only = model_binding();
        caller_only.source = super::RefBindingSourceWire::Caller;
        assert!(super::validate_model_binding(&caller_only).is_err());
    }

    #[test]
    fn bundled_directive_runtime_declares_the_model_binding_contract() {
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(
                repository_root().join("bundles/directive/.ryeos/runtimes/directive-runtime.yaml"),
            )
            .expect("read directive runtime descriptor"),
        )
        .expect("parse directive runtime descriptor");
        let bindings = runtime["launch_contract"]["ref_bindings"]
            .as_mapping()
            .expect("directive runtime ref bindings");
        assert_eq!(bindings.len(), 1);
        let model = &runtime["launch_contract"]["ref_bindings"][super::MODEL_BINDING];
        assert_eq!(model["continuation_rebind"].as_str(), Some("by_capability"));
        assert_eq!(
            model["source"]["kind"].as_str(),
            Some("caller_or_primary_ref")
        );
        assert_eq!(model["required"].as_bool(), Some(true));
    }

    #[test]
    fn bundled_provider_credentials_are_allowed_by_directive_launch() {
        let repository = repository_root();
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(
                repository.join("bundles/directive/.ryeos/runtimes/directive-runtime.yaml"),
            )
            .expect("read directive runtime descriptor"),
        )
        .expect("parse directive runtime descriptor");
        let descriptor_allowed = runtime["launch_contract"]["secret_policy"]["allowed_names"]
            .as_sequence()
            .expect("directive runtime secret allow-list")
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .expect("secret allow-list entries must be strings")
                    .to_owned()
            })
            .collect::<BTreeSet<_>>();
        let providers =
            repository.join("bundles/directive/.ryeos/config/ryeos-runtime/model-providers");
        for entry in std::fs::read_dir(providers).expect("read bundled provider configs") {
            let path = entry.expect("provider config entry").path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("yaml") {
                continue;
            }
            let provider: serde_yaml::Value = serde_yaml::from_str(
                &std::fs::read_to_string(&path).expect("read bundled provider config"),
            )
            .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
            if let Some(env_var) = provider["auth"]["env_var"].as_str() {
                assert!(
                    descriptor_allowed.contains(env_var),
                    "{} requests provider secret {env_var} outside the signed runtime descriptor's allow-list",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn bundled_deepseek_provider_is_strict_and_hard_spend_capable() {
        let path = repository_root()
            .join("bundles/directive/.ryeos/config/ryeos-runtime/model-providers/deepseek.yaml");
        let provider: ryeos_directive_definition::ProviderConfig = serde_yaml::from_str(
            &std::fs::read_to_string(&path).expect("read DeepSeek provider config"),
        )
        .expect("strictly parse DeepSeek provider config");

        provider
            .validate(" deepseek")
            .expect("validate DeepSeek provider");
        assert_eq!(
            provider.transport.remote_base_url(),
            Some("https://api.deepseek.com")
        );
        assert_eq!(provider.auth.env_var.as_deref(), Some("DEEPSEEK_API_KEY"));
        let reasoning = provider
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.reasoning.as_ref())
            .expect("DeepSeek must declare its signed reasoning wire mapping");
        let mode = reasoning.mode.as_ref().expect("DeepSeek reasoning mode");
        assert_eq!(mode.path, "thinking.type");
        assert_eq!(mode.values.enabled, serde_json::json!("enabled"));
        assert_eq!(mode.values.disabled, serde_json::json!("disabled"));
        let effort = reasoning
            .effort
            .as_ref()
            .expect("DeepSeek reasoning effort");
        assert_eq!(effort.path, "reasoning_effort");
        assert_eq!(effort.values.get("high"), Some(&serde_json::json!("high")));
        assert_eq!(effort.values.get("max"), Some(&serde_json::json!("max")));

        for model in ["deepseek-v4-pro", "deepseek-v4-flash"] {
            let profile = provider
                .matched_profile(model)
                .unwrap_or_else(|| panic!("missing spend profile for {model}"));
            assert!(
                profile.spend_authority.is_some(),
                "{model} must carry signed hard-spend authority"
            );
            let resolved = provider.resolve_for_model(model);
            resolved
                .validate(&format!(" deepseek profile {model}"))
                .unwrap_or_else(|error| panic!("validate {model}: {error:#}"));
        }
    }

    #[test]
    fn bundled_directive_runtime_declares_the_config_input_contract() {
        let runtime: serde_yaml::Value = serde_yaml::from_str(
            &std::fs::read_to_string(
                repository_root().join("bundles/directive/.ryeos/runtimes/directive-runtime.yaml"),
            )
            .expect("read directive runtime descriptor"),
        )
        .expect("parse directive runtime descriptor");
        let inputs: std::collections::BTreeMap<String, super::LaunchConfigInputDeclWire> =
            serde_yaml::from_value(runtime["launch_contract"]["config_inputs"].clone())
                .expect("decode directive runtime config inputs");
        super::validate_config_inputs(&inputs).expect("the bundled config inputs");

        let runtime_data: Vec<String> =
            serde_yaml::from_value(runtime["launch_contract"]["required_runtime_data"].clone())
                .expect("decode required runtime data");
        super::exact_strings(
            "required_runtime_data",
            &runtime_data,
            &super::RUNTIME_DATA_KEYS,
        )
        .expect("the bundled runtime data keys");

        // A ceiling or floor that admits project space would let a project
        // author its own ceiling.
        for name in [
            super::EXECUTION_CEILING_INPUT,
            super::CONTINUATION_CEILING_INPUT,
            super::CAPABILITY_RISK_FLOOR_INPUT,
        ] {
            let mut widened = inputs.clone();
            if let Some(super::LaunchConfigInputDeclWire::Item {
                allowed_spaces,
                allowed_trust,
                ..
            }) = widened.get_mut(name)
            {
                allowed_spaces.push(super::ItemSpaceWire::Project);
                allowed_trust.push(super::TrustClassWire::TrustedProject);
            }
            let error = super::validate_config_inputs(&widened).unwrap_err();
            assert!(error.contains(name), "{error}");

            // A ceiling or floor that refuses other spaces would refuse every
            // launch of a project that sets its own value of the item.
            let mut refusing = inputs.clone();
            if let Some(super::LaunchConfigInputDeclWire::Item { other_spaces, .. }) =
                refusing.get_mut(name)
            {
                *other_spaces = super::LaunchConfigOtherSpacesWire::Refuse;
            }
            let error = super::validate_config_inputs(&refusing).unwrap_err();
            assert!(error.contains(name), "{error}");
        }

        // A project-merged input never skips: it is the one that admits the
        // project contributor.
        for name in [
            super::EXECUTION_INPUT,
            super::CONTINUATION_INPUT,
            super::CAPABILITY_RISK_INPUT,
            super::MODEL_ROUTING_INPUT,
        ] {
            let mut skipping = inputs.clone();
            if let Some(super::LaunchConfigInputDeclWire::Item { other_spaces, .. }) =
                skipping.get_mut(name)
            {
                *other_spaces = super::LaunchConfigOtherSpacesWire::Skip;
            }
            let error = super::validate_config_inputs(&skipping).unwrap_err();
            assert!(error.contains(name), "{error}");
        }

        let mut missing = inputs.clone();
        missing.remove(super::CONTINUATION_CEILING_INPUT);
        assert!(super::validate_config_inputs(&missing).is_err());
    }

    mod sealed_config {
        use std::collections::BTreeMap;

        use ryeos_directive_definition::{
            CONTINUATION_CEILING_FIELDS, CeilingField, EXECUTION_CEILING_FIELDS, ZeroMeans,
        };
        use ryeos_handler_protocol::{LaunchConfigSnapshotWire, LaunchDiagnosticScalarWire};
        use serde_json::{Value, json};

        use super::super::{
            CAPABILITY_RISK_FLOOR_INPUT, CAPABILITY_RISK_INPUT, CONTINUATION_CEILING_INPUT,
            CONTINUATION_INPUT, EXECUTION_CEILING_INPUT, EXECUTION_INPUT, LaunchPrepareError,
            SealedRuntimeConfig, sealed_runtime_config,
        };

        const N: u64 = 7;

        fn item(value: Option<Value>) -> LaunchConfigSnapshotWire {
            match value {
                None => LaunchConfigSnapshotWire::Item {
                    present: false,
                    value: None,
                    value_digest: None,
                    contributors: Vec::new(),
                },
                Some(value) => LaunchConfigSnapshotWire::Item {
                    present: true,
                    value: Some(value),
                    value_digest: Some("0".repeat(64)),
                    contributors: Vec::new(),
                },
            }
        }

        #[derive(Default)]
        struct Inputs {
            execution: Option<Value>,
            execution_ceiling: Option<Value>,
            continuation: Option<Value>,
            continuation_ceiling: Option<Value>,
            capability_risk: Option<Value>,
            capability_risk_floor: Option<Value>,
        }

        fn seal(inputs: Inputs) -> Result<SealedRuntimeConfig, LaunchPrepareError> {
            let map = BTreeMap::from([
                (EXECUTION_INPUT.to_string(), item(inputs.execution)),
                (
                    EXECUTION_CEILING_INPUT.to_string(),
                    item(inputs.execution_ceiling),
                ),
                (CONTINUATION_INPUT.to_string(), item(inputs.continuation)),
                (
                    CONTINUATION_CEILING_INPUT.to_string(),
                    item(inputs.continuation_ceiling),
                ),
                (
                    CAPABILITY_RISK_INPUT.to_string(),
                    item(inputs.capability_risk),
                ),
                (
                    CAPABILITY_RISK_FLOOR_INPUT.to_string(),
                    item(inputs.capability_risk_floor),
                ),
            ]);
            sealed_runtime_config(&map)
        }

        /// A mapping holding `value` at the field's path.
        fn at(field: &CeilingField, value: Value) -> Value {
            field.path.iter().rev().fold(value, |inner, segment| {
                Value::Object(serde_json::Map::from_iter([(segment.to_string(), inner)]))
            })
        }

        fn read<'a>(value: &'a Value, field: &CeilingField) -> Option<&'a Value> {
            field
                .path
                .iter()
                .try_fold(value, |inner, segment| inner.get(*segment))
        }

        /// Seal one config under a ceiling of `N` at `field`, with the project
        /// value given (`None` omits the key), and read the sealed field.
        fn sealed_field(
            config: &'static str,
            field: &CeilingField,
            project: Option<Value>,
        ) -> Option<Value> {
            let project = Some(project.map_or_else(|| json!({}), |value| at(field, value)));
            let ceiling = Some(at(field, json!(N)));
            let sealed = if config == EXECUTION_INPUT {
                seal(Inputs {
                    execution: project,
                    execution_ceiling: ceiling,
                    ..Inputs::default()
                })
                .expect("seal execution")
                .execution
            } else {
                seal(Inputs {
                    continuation: project,
                    continuation_ceiling: ceiling,
                    ..Inputs::default()
                })
                .expect("seal continuation")
                .continuation
            };
            read(&sealed, field).cloned()
        }

        fn assert_ceiling_holds(config: &'static str, fields: &[CeilingField]) {
            for field in fields {
                let name = field.path.join(".");
                assert_eq!(
                    sealed_field(config, field, Some(json!(N + 1))),
                    Some(json!(N)),
                    "{config}.{name}: a higher project value takes the ceiling"
                );
                let zero = if field.zero == ZeroMeans::Unlimited {
                    N
                } else {
                    0
                };
                assert_eq!(
                    sealed_field(config, field, Some(json!(0))),
                    Some(json!(zero)),
                    "{config}.{name}: a zero project value"
                );
                assert_eq!(
                    sealed_field(config, field, None),
                    Some(json!(N)),
                    "{config}.{name}: an omitted project value takes the ceiling"
                );
                assert_eq!(
                    sealed_field(config, field, Some(json!(N - 1))),
                    Some(json!(N - 1)),
                    "{config}.{name}: a lower project value takes effect"
                );
            }
        }

        #[test]
        fn a_project_execution_value_cannot_raise_a_node_ceiling() {
            assert_ceiling_holds(EXECUTION_INPUT, EXECUTION_CEILING_FIELDS);
        }

        #[test]
        fn a_project_continuation_value_cannot_raise_a_node_ceiling() {
            assert_ceiling_holds(CONTINUATION_INPUT, CONTINUATION_CEILING_FIELDS);
        }

        #[test]
        fn the_unlimited_fields_read_zero_as_unlimited() {
            let unlimited: Vec<String> = EXECUTION_CEILING_FIELDS
                .iter()
                .chain(CONTINUATION_CEILING_FIELDS)
                .filter(|field| field.zero == ZeroMeans::Unlimited)
                .map(|field| field.path.join("."))
                .collect();
            assert_eq!(
                unlimited,
                [
                    "max_provider_output_tokens_per_turn",
                    "max_stream_output_bytes_per_turn",
                    "max_provider_stream_frame_bytes",
                ]
            );
        }

        fn assert_refused(error: LaunchPrepareError, input: &str, field: &CeilingField) {
            assert_eq!(error.code, "launch_config_value_invalid");
            assert!(
                error.message.contains(input) && error.message.contains(&field.path.join(".")),
                "{}",
                error.message
            );
            assert!(matches!(
                error.details.get("config_input"),
                Some(LaunchDiagnosticScalarWire::String(name)) if name == input
            ));
        }

        fn refuse(config: &'static str, project: Value, ceiling: Value) -> LaunchPrepareError {
            let inputs = if config == EXECUTION_INPUT {
                Inputs {
                    execution: Some(project),
                    execution_ceiling: Some(ceiling),
                    ..Inputs::default()
                }
            } else {
                Inputs {
                    continuation: Some(project),
                    continuation_ceiling: Some(ceiling),
                    ..Inputs::default()
                }
            };
            seal(inputs).expect_err("the value must be refused")
        }

        fn each_field(mut check: impl FnMut(&'static str, &'static str, &CeilingField)) {
            for field in EXECUTION_CEILING_FIELDS {
                check(EXECUTION_INPUT, EXECUTION_CEILING_INPUT, field);
            }
            for field in CONTINUATION_CEILING_FIELDS {
                check(CONTINUATION_INPUT, CONTINUATION_CEILING_INPUT, field);
            }
        }

        #[test]
        fn a_null_value_is_refused_naming_the_input() {
            each_field(|config, ceiling_input, field| {
                let error = refuse(config, at(field, Value::Null), at(field, json!(N)));
                assert_refused(error, config, field);
                let error = refuse(config, at(field, json!(N)), at(field, Value::Null));
                assert_refused(error, ceiling_input, field);
            });
        }

        #[test]
        fn a_wrong_typed_value_is_refused_naming_the_input() {
            each_field(|config, _, field| {
                for wrong in [json!("7"), json!(-1), json!(1.5), json!(true), json!([7])] {
                    let error = refuse(config, at(field, wrong), at(field, json!(N)));
                    assert_refused(error, config, field);
                }
                if field.width == ryeos_directive_definition::FieldWidth::U32 {
                    let wide = json!(u64::from(u32::MAX) + 1);
                    let error = refuse(config, at(field, wide), at(field, json!(N)));
                    assert_refused(error, config, field);
                }
            });
        }

        #[test]
        fn a_non_mapping_parent_is_refused_naming_the_input() {
            let error = seal(Inputs {
                continuation: Some(json!({"compaction": 5})),
                ..Inputs::default()
            })
            .expect_err("compaction must be a mapping");
            assert_eq!(error.code, "launch_config_value_invalid");
            assert!(
                error.message.contains(CONTINUATION_INPUT),
                "{}",
                error.message
            );
        }

        #[test]
        fn a_node_execution_value_takes_effect() {
            let sealed = seal(Inputs {
                execution_ceiling: Some(json!({
                    "max_provider_output_tokens_per_turn": 1000,
                    "retries": 1,
                    "loop_guards": {"enabled": false},
                })),
                ..Inputs::default()
            })
            .expect("seal");
            // The ceiling contributes its ceiling fields only.
            assert_eq!(
                sealed.execution,
                json!({"max_provider_output_tokens_per_turn": 1000, "retries": 1})
            );
            assert_eq!(sealed.continuation, json!({}));
        }

        #[test]
        fn an_unbounded_ceiling_leaves_the_project_value_alone() {
            let project = json!({
                "max_provider_output_tokens_per_turn": 0,
                "max_stream_output_bytes_per_turn": 9000,
                "retries": 9,
                "retry_status_codes": [429],
            });
            let sealed = seal(Inputs {
                execution: Some(project.clone()),
                execution_ceiling: Some(json!({
                    "max_provider_output_tokens_per_turn": 0,
                    "max_stream_output_bytes_per_turn": 0,
                })),
                ..Inputs::default()
            })
            .expect("seal");
            assert_eq!(sealed.execution, project);
        }

        #[test]
        fn the_risk_policies_pass_through_whole() {
            let floor = json!({"policies": [
                {"pattern": "directive:*", "level": "high", "requires_ack": true}
            ]});
            let project = json!({"policies": [
                {"pattern": "directive:auth/*", "level": "low", "requires_ack": false}
            ]});
            let sealed = seal(Inputs {
                capability_risk: Some(project.clone()),
                capability_risk_floor: Some(floor.clone()),
                ..Inputs::default()
            })
            .expect("seal");
            assert_eq!(sealed.capability_risk, project);
            assert_eq!(sealed.capability_risk_floor, floor);

            let sealed = seal(Inputs::default()).expect("seal");
            assert_eq!(sealed.capability_risk, Value::Null);
            assert_eq!(sealed.capability_risk_floor, Value::Null);
        }
    }
}
