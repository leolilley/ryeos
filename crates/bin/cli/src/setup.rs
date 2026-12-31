//! Typed setup-domain operations used by onboarding and `ryeos setup`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ryeos_directive_definition::{
    FiniteSpendSupport, ModelRoutingConfig, ProviderConfig, ProviderSetupModelProjection,
    ProviderSetupProjection,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{CliError, CliTransportError};

const SUPPORTED_PROVIDER_VALIDATION_REF: &str = "service:model-providers/validate";
const MODEL_ROUTING_PATH: &str = "ryeos-runtime/model_routing.yaml";

#[derive(Debug)]
pub(crate) struct ProviderCatalog {
    pub providers: Vec<ProviderSetupProjection>,
    /// Every provider record that parsed and validated, by provider id, so a
    /// route to any model can be checked for spend support.
    pub configs: BTreeMap<String, ProviderConfig>,
    /// The effective model routing, when it resolved.
    pub routing: Option<ModelRoutingConfig>,
    pub warnings: Vec<String>,
}

/// Read one provider's resolved value as setup does: the typed schema, its
/// validation, then its setup projection. A schema or validation failure drops
/// the provider (`Err`); a failed projection keeps the provider's config but
/// offers nothing from it (the inner `Err`). Both carry the warning text.
type ReadProvider = (ProviderConfig, Result<ProviderSetupProjection, String>);

fn read_provider(
    id: &str,
    location: &str,
    value: serde_json::Value,
) -> Result<ReadProvider, String> {
    ryeos_directive_definition::require_reviewed_field(id, location, &value)?;
    let provider: ProviderConfig = serde_json::from_value(value)
        .map_err(|error| format!("verified provider '{id}' has invalid schema: {error}"))?;
    provider
        .validate(&format!(" for '{id}'"))
        .map_err(|error| format!("{error:#}"))?;
    let projection = provider
        .setup_projection(id)
        .map_err(|error| format!("{error:#}"));
    Ok((provider, projection))
}

pub(crate) fn discover_verified_providers(app_root: &Path) -> Result<ProviderCatalog, CliError> {
    let snapshot = crate::node_descriptors::load_verified_snapshot(app_root).map_err(|error| {
        CliError::Local {
            detail: format!("load verified provider registrations: {error:#}"),
            fix: crate::error::fix::NODE.into(),
        }
    })?;
    let bundle_roots = crate::effective_metadata::snapshot_bundle_roots(&snapshot);
    let engine =
        crate::effective_metadata::build_effective_item_engine(app_root, None, &bundle_roots)
            .map_err(|error| CliError::Local {
                detail: format!("build verified provider projection: {error:#}"),
                fix: crate::error::fix::NODE.into(),
            })?;
    let mut ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut warnings = Vec::new();
    for root in &bundle_roots {
        let directory = root
            .join(ryeos_engine::AI_DIR)
            .join("config/ryeos-runtime/model-providers");
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                warnings.push(format!(
                    "read provider catalog {}: {error}",
                    directory.display()
                ));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_file() => metadata,
                _ => continue,
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if !matches!(
                path.extension().and_then(|value| value.to_str()),
                Some("yaml" | "yml")
            ) {
                continue;
            }
            if let Some(id) = path.file_stem().and_then(|value| value.to_str()) {
                ids.entry(id.to_string())
                    .or_default()
                    .push(path.display().to_string());
            }
        }
    }
    let mut providers = Vec::new();
    let mut configs = BTreeMap::new();
    for (id, files) in ids {
        let location = files.join("; ");
        let item_ref = format!("config:ryeos-runtime/model-providers/{id}");
        let value = match crate::effective_metadata::resolve_effective_composed_value(
            app_root, &engine, &item_ref, None,
        ) {
            Ok(Some(value)) => value,
            Ok(None) => {
                warnings.push(format!("verified provider '{id}' did not resolve"));
                continue;
            }
            Err(error) => {
                warnings.push(format!(
                    "verified provider '{id}' failed resolution: {error:#}"
                ));
                continue;
            }
        };
        let (provider, projection) = match read_provider(&id, &location, value) {
            Ok(read) => read,
            Err(warning) => {
                warnings.push(warning);
                continue;
            }
        };
        match projection {
            Ok(projection) => providers.push(projection),
            Err(warning) => warnings.push(warning),
        }
        configs.insert(id, provider);
    }
    // Read the routing as a launch sees it: the node's managed route over the
    // bundles' routing. An ordinary item read sees the bundles only, so a
    // route setup wrote would look unwritten.
    let routing = match engine.load_trusted_node_over_bundle_config(MODEL_ROUTING_PATH) {
        Ok(Some(value)) => match serde_json::from_value::<ModelRoutingConfig>(value) {
            Ok(routing) => Some(routing),
            Err(error) => {
                warnings.push(format!(
                    "verified model routing has invalid schema: {error}"
                ));
                None
            }
        },
        Ok(None) => None,
        Err(error) => {
            warnings.push(format!(
                "verified model routing failed resolution: {error:#}"
            ));
            None
        }
    };
    providers.sort_by(|left, right| {
        right
            .recommended
            .cmp(&left.recommended)
            .then_with(|| left.priority.cmp(&right.priority))
            .then_with(|| left.display_name.cmp(&right.display_name))
    });
    Ok(ProviderCatalog {
        providers,
        configs,
        routing,
        warnings,
    })
}

/// One tier first-run setup would write, with what a finite spend limit does
/// on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedTier {
    pub tier: String,
    pub model: String,
    pub context_window: u64,
    pub spend: FiniteSpendSupport,
}

/// A tier setup leaves on the current routing, on a model no signed spend
/// authority bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnboundedTier {
    pub tier: String,
    pub provider_id: String,
    pub model: String,
}

/// Everything setup would write, and what it would leave unbounded, shown
/// before anything is saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SetupRoutePlan {
    pub provider_id: String,
    /// `general` first, then the provider's setup tiers by name.
    pub tiers: Vec<PlannedTier>,
    /// Models of the chosen provider whose spend limits work, for a chosen
    /// model that has none.
    pub bounded_alternatives: Vec<String>,
    /// Routed tiers outside the plan whose model has no spend bound.
    pub unbounded_elsewhere: Vec<UnboundedTier>,
    /// The current routing did not resolve, so the tiers outside the plan
    /// could not be checked.
    pub routing_unread: bool,
}

/// Build the route plan for a chosen provider and model. `general` is the
/// chosen model; every other tier the provider names in its `setup_tiers` is
/// added beside it. Routed tiers outside the plan are checked against the
/// verified provider records.
pub(crate) fn build_setup_route_plan(
    provider: &ProviderSetupProjection,
    chosen: &ProviderSetupModelProjection,
    routing: Option<&ModelRoutingConfig>,
    configs: &BTreeMap<String, ProviderConfig>,
) -> Result<SetupRoutePlan, String> {
    let context_window = chosen.context_window.ok_or_else(|| {
        format!(
            "verified setup model '{}' does not declare context_window",
            chosen.name
        )
    })?;
    let mut tiers = vec![PlannedTier {
        tier: ryeos_node::DEFAULT_MODEL_TIER.to_string(),
        model: chosen.name.clone(),
        context_window,
        spend: chosen.spend.clone(),
    }];
    for tier in &provider.tiers {
        if tier.tier == ryeos_node::DEFAULT_MODEL_TIER {
            continue;
        }
        tiers.push(PlannedTier {
            tier: tier.tier.clone(),
            model: tier.model.clone(),
            context_window: tier.context_window,
            spend: tier.spend.clone(),
        });
    }
    let bounded_alternatives = if chosen.spend.supports_finite_spend() {
        Vec::new()
    } else {
        provider
            .models
            .iter()
            .filter(|model| model.spend.supports_finite_spend())
            .map(|model| model.name.clone())
            .collect()
    };
    let planned: BTreeSet<&str> = tiers.iter().map(|tier| tier.tier.as_str()).collect();
    let unbounded_elsewhere = routing
        .map(|routing| {
            routing
                .tiers
                .iter()
                .filter(|(tier, _)| !planned.contains(tier.as_str()))
                .filter(|(_, route)| {
                    !configs.get(&route.provider).is_some_and(|config| {
                        config
                            .finite_spend_support(&route.model)
                            .supports_finite_spend()
                    })
                })
                .map(|(tier, route)| UnboundedTier {
                    tier: tier.clone(),
                    provider_id: route.provider.clone(),
                    model: route.model.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(SetupRoutePlan {
        provider_id: provider.provider_id.clone(),
        tiers,
        bounded_alternatives,
        unbounded_elsewhere,
        routing_unread: routing.is_none(),
    })
}

/// What a finite `spend_usd` does on one route, in one line.
pub(crate) fn spend_status_line(spend: &FiniteSpendSupport) -> String {
    match spend {
        FiniteSpendSupport::Tariff {
            input_per_million: Some(input),
            output_per_million: Some(output),
        } => format!(
            "spend limits work: ${} in / ${} out per million",
            input.to_canonical_string(),
            output.to_canonical_string()
        ),
        FiniteSpendSupport::Tariff { .. } => "spend limits work: signed tariff".to_string(),
        FiniteSpendSupport::ChargeCap { maximum } => format!(
            "spend limits work: provider-enforced cap ${} per request",
            maximum.to_canonical_string()
        ),
        FiniteSpendSupport::ExplicitlyFree => {
            "spend limits work: the route is signed explicitly free".to_string()
        }
        FiniteSpendSupport::Unsupported => {
            "no signed spend tariff: a directive with a finite spend_usd is refused on it"
                .to_string()
        }
    }
}

/// The plan as the lines setup shows before it asks to save.
pub(crate) fn setup_route_plan_lines(plan: &SetupRoutePlan) -> Vec<String> {
    let mut lines = vec![format!("Routes to {}:", plan.provider_id)];
    for tier in &plan.tiers {
        lines.push(format!(
            "  {}: {} - {}",
            tier.tier,
            tier.model,
            spend_status_line(&tier.spend)
        ));
    }
    if !plan.bounded_alternatives.is_empty() {
        lines.push(format!(
            "Models on {} with a signed tariff: {}",
            plan.provider_id,
            plan.bounded_alternatives.join(", ")
        ));
    }
    // Grouped by provider so a routing with many tiers stays a few lines.
    let mut unbounded: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for tier in &plan.unbounded_elsewhere {
        unbounded
            .entry(tier.provider_id.as_str())
            .or_default()
            .push(tier.tier.as_str());
    }
    for (provider_id, tiers) in unbounded {
        lines.push(format!(
            "Still routed to {provider_id} with no tariff: {}",
            tiers.join(", ")
        ));
    }
    if plan.routing_unread {
        lines.push(
            "The current model routing did not resolve, so the tiers setup leaves as they are were not checked for a tariff."
                .to_string(),
        );
    }
    lines
}

pub(crate) struct LocalSetupClient {
    base_url: String,
    audience: String,
    signer: crate::transport::signing::Signer,
}

impl LocalSetupClient {
    pub(crate) async fn connect(app_root: &Path) -> Result<Self, CliError> {
        crate::daemon_preflight::lifecycle_preflight(app_root).await?;
        let daemon_url = crate::transport::http::resolve_daemon_url(app_root).await?;
        let discovered = crate::transport::discovery::discover_audience(&daemon_url).await?;
        Ok(Self {
            base_url: discovered.base_url,
            audience: discovered.principal_id,
            signer: crate::transport::signing::Signer::resolve(app_root)?,
        })
    }

    pub(crate) async fn vault_keys(&self) -> Result<Vec<String>, CliError> {
        let value = self.get("/vault/list").await?;
        let mut keys = value
            .get("secrets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        keys.sort();
        Ok(keys)
    }

    pub(crate) async fn store_credential(
        &self,
        secret_name: &str,
        secret: &str,
    ) -> Result<(), CliError> {
        #[derive(serde::Serialize)]
        struct StoreCredential<'a> {
            name: &'a str,
            value: &'a str,
        }
        self.post(
            "/vault/set",
            &StoreCredential {
                name: secret_name,
                value: secret,
            },
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn validate_provider(
        &self,
        projection: &ProviderSetupProjection,
        model: Option<&str>,
    ) -> Result<Value, CliError> {
        let validation = projection
            .validation
            .as_ref()
            .ok_or_else(|| CliError::Local {
                detail: format!(
                    "provider '{}' does not declare a validation operation",
                    projection.display_name
                ),
                fix: crate::error::fix::BUNDLE.into(),
            })?;
        let validation_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(&validation.r#ref)
            .map_err(|error| CliError::Local {
                detail: format!(
                    "provider '{}' declares invalid validation ref '{}': {error}",
                    projection.display_name, validation.r#ref
                ),
                fix: crate::error::fix::BUNDLE.into(),
            })?;
        if validation_ref.to_string() != SUPPORTED_PROVIDER_VALIDATION_REF {
            return Err(CliError::Local {
                detail: format!(
                    "provider '{}' declares unsupported validation operation '{}'",
                    projection.display_name, validation.r#ref
                ),
                fix: crate::error::fix::BUNDLE.into(),
            });
        }
        self.post(
            "/execute",
            &provider_validation_request(
                validation.r#ref.as_str(),
                projection.provider_id.as_str(),
                model,
            ),
        )
        .await
    }

    async fn get(&self, path: &str) -> Result<Value, CliError> {
        let headers = self.signer.sign("GET", path, &[], &self.audience)?;
        crate::transport::http::get_json(&format!("{}{}", self.base_url, path), &headers)
            .await
            .map_err(CliError::from)
    }

    async fn post<T: serde::Serialize + ?Sized>(
        &self,
        path: &str,
        value: &T,
    ) -> Result<Value, CliError> {
        let body = Zeroizing::new(serde_json::to_vec(value).map_err(|error| {
            CliError::Transport(CliTransportError::BodyDecode {
                detail: error.to_string(),
            })
        })?);
        let headers = self
            .signer
            .sign("POST", path, body.as_slice(), &self.audience)?;
        let result = crate::transport::http::post_json(
            &format!("{}{}", self.base_url, path),
            &headers,
            body.as_slice(),
        )
        .await
        .map_err(CliError::from);
        drop(body);
        result
    }
}

/// The `/execute` body that runs a provider's validation service. The daemon
/// refuses a body without `execution_policy` while reading it, before the
/// call is routed or authorised, so the policy is part of the body: the
/// validation reads the provider's records and runs outside any project.
fn provider_validation_request(
    validation_ref: &str,
    provider_id: &str,
    model: Option<&str>,
) -> Value {
    serde_json::json!({
        "item_ref": validation_ref,
        "ref_bindings": {},
        "product_selections": [],
        "parameters": {
            "provider_id": provider_id,
            "model": model,
        },
        "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
            ryeos_app::execution_policy::ExecutionResponse::Wait,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARIFF: &str = r#"
    spend_authority:
      billing_principal: p
      credential_authority_generation: g
      pricing_contract_subject: s
      tariff:
        schema_version: 2
        unit: usd
        pricing_generation: t
        input_per_million: "1"
        output_per_million: "5"
        covered_dimensions: [input_tokens, output_tokens]"#;

    fn provider(setup_tiers: &str, models: &str) -> ProviderConfig {
        let yaml = format!(
            r#"
family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport: {{kind: remote_http, base_url: "https://example.invalid"}}
schemas:
  streaming: {{mode: delta_merge}}
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
body_template: {{model: "{{model}}", messages: "{{messages}}", stream: "{{stream}}"}}
profiles:
  - name: priced
    match: ["priced-*"]{TARIFF}
{setup_tiers}
extra:
  setup:
    display_name: Fixture
    models:
{models}
"#
        );
        let provider: ProviderConfig =
            serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
                .expect("provider config");
        provider.validate("").expect("valid provider");
        provider
    }

    fn routing(entries: &[(&str, &str, &str)]) -> ModelRoutingConfig {
        let tiers = entries
            .iter()
            .map(|(tier, provider, model)| {
                (
                    tier.to_string(),
                    serde_json::json!({"provider": provider, "model": model, "context_window": 1000}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        serde_json::from_value(serde_json::json!({ "tiers": tiers })).expect("routing")
    }

    fn catalog(entries: &[(&str, ProviderConfig)]) -> BTreeMap<String, ProviderConfig> {
        entries
            .iter()
            .map(|(id, config)| (id.to_string(), config.clone()))
            .collect()
    }

    const MODELS: &str = "      - {name: priced-small, context_window: 100000}
      - {name: priced-large, context_window: 200000}
      - {name: plain-1, context_window: 50000}";

    #[test]
    fn the_shipped_contract_fixture_routes_offer_no_setup_tier() {
        // The qwen3-0.6b routes named here are a contract fixture (Qwen3-0.6B on CPU): proves the local-inference route contract; not a usable model.
        for profile in ["qwen3-0.6b-cpu-2048", "qwen3-0.6b-cpu-4096"] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../../../bundles/local-inference/.ryeos/config/ryeos-runtime/model-providers/{profile}.yaml"
            ));
            let text = fs::read_to_string(&path).expect("shipped provider file");
            let value: Value =
                serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text))
                    .expect("provider yaml");
            let (_provider, projection) =
                read_provider(profile, "bundle", value).expect("the shipped provider reads");
            let projection = projection.expect("the shipped provider projects for setup");
            assert!(
                projection.tiers.is_empty(),
                "{profile} offers setup tiers: {:?}",
                projection.tiers
            );
        }
    }

    #[test]
    fn setup_writes_general_and_every_provider_tier_with_its_tariff() {
        let chosen_provider = provider(
            "setup_tiers: {general: priced-small, high: priced-large}",
            MODELS,
        );
        let projection = chosen_provider.setup_projection("chosen").unwrap();
        let chosen = projection
            .models
            .iter()
            .find(|model| model.name == "priced-large")
            .unwrap();
        let unpriced = provider("", "      - {name: other-1, context_window: 1000}");
        let routes = routing(&[
            ("general", "unpriced", "other-1"),
            ("high", "unpriced", "other-1"),
            ("fast", "unpriced", "other-1"),
            ("code", "chosen", "priced-small"),
        ]);
        let configs = catalog(&[("chosen", chosen_provider.clone()), ("unpriced", unpriced)]);
        let plan = build_setup_route_plan(&projection, chosen, Some(&routes), &configs).unwrap();
        let tiers: Vec<_> = plan
            .tiers
            .iter()
            .map(|tier| (tier.tier.as_str(), tier.model.as_str(), tier.context_window))
            .collect();
        // The chosen model wins `general`; the provider's other tiers follow.
        assert_eq!(
            tiers,
            vec![
                ("general", "priced-large", 200_000),
                ("high", "priced-large", 200_000)
            ]
        );
        assert!(
            plan.tiers
                .iter()
                .all(|tier| tier.spend.supports_finite_spend())
        );
        assert!(plan.bounded_alternatives.is_empty());
        assert!(!plan.routing_unread);
        // `code` is on a tariffed model; only `fast` stays unbounded.
        assert_eq!(
            plan.unbounded_elsewhere,
            vec![UnboundedTier {
                tier: "fast".to_string(),
                provider_id: "unpriced".to_string(),
                model: "other-1".to_string(),
            }]
        );
        let lines = setup_route_plan_lines(&plan);
        assert!(
            lines.iter().any(|line| line
                == "  general: priced-large - spend limits work: $1 in / $5 out per million"),
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line == "Still routed to unpriced with no tariff: fast"),
            "{lines:#?}"
        );
    }

    #[test]
    fn setup_reports_a_model_without_a_tariff() {
        let chosen_provider = provider("", MODELS);
        let projection = chosen_provider.setup_projection("chosen").unwrap();
        let chosen = projection
            .models
            .iter()
            .find(|model| model.name == "plain-1")
            .unwrap();
        let configs = catalog(&[("chosen", chosen_provider.clone())]);
        let plan = build_setup_route_plan(&projection, chosen, None, &configs).unwrap();
        assert_eq!(plan.tiers.len(), 1);
        assert!(plan.routing_unread);
        assert_eq!(plan.tiers[0].tier, "general");
        assert_eq!(plan.tiers[0].spend, FiniteSpendSupport::Unsupported);
        assert_eq!(
            plan.bounded_alternatives,
            vec!["priced-small".to_string(), "priced-large".to_string()]
        );
        let lines = setup_route_plan_lines(&plan);
        assert!(
            lines.iter().any(|line| line
                == "  general: plain-1 - no signed spend tariff: a directive with a finite spend_usd is refused on it"),
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line
                    == "Models on chosen with a signed tariff: priced-small, priced-large"),
            "{lines:#?}"
        );
    }

    #[test]
    fn a_chosen_model_without_a_context_window_has_no_plan() {
        let chosen_provider = provider("", "      - {name: priced-small}");
        let projection = chosen_provider.setup_projection("chosen").unwrap();
        let error =
            build_setup_route_plan(&projection, &projection.models[0], None, &BTreeMap::new())
                .unwrap_err();
        assert!(error.contains("context_window"), "{error}");
    }

    #[test]
    fn the_provider_validation_request_is_a_body_the_daemon_accepts() {
        let body = provider_validation_request(
            SUPPORTED_PROVIDER_VALIDATION_REF,
            "anthropic",
            Some("claude-sonnet-4-5-20250929"),
        );
        // The daemon's own request type, with its unknown-field refusal: a
        // body that omits `execution_policy` or names a field it does not
        // know fails here, not on a first run.
        let request: ryeos_api::routes::response_modes::execute_mode::ExecuteRequest =
            serde_json::from_value(body).expect("the daemon reads the validation request");
        assert_eq!(request.item_ref, SUPPORTED_PROVIDER_VALIDATION_REF);
        assert_eq!(request.parameters["provider_id"], "anthropic");
        assert_eq!(
            request.execution_policy.response,
            ryeos_app::execution_policy::ExecutionResponse::Wait
        );
        let without_model =
            provider_validation_request(SUPPORTED_PROVIDER_VALIDATION_REF, "anthropic", None);
        serde_json::from_value::<ryeos_api::routes::response_modes::execute_mode::ExecuteRequest>(
            without_model,
        )
        .expect("a validation without a model is also readable");
    }
}
