//! Doctor row `default_route_spend`: whether a finite `spend_usd` can run on
//! the node's default (`general`) route.
//!
//! A finite spend limit is admitted only on a route whose signed provider
//! record bounds a request's charge: a spend tariff with a non-zero rate, a
//! provider-enforced charge cap, or an explicitly free route. On any other
//! route the launch is refused. This row reads the effective model routing
//! and the verified provider records and reports which case the `general`
//! tier is in. An unbounded default is legal, so the row WARNs, naming the
//! provider and model and the way out.

use std::collections::BTreeMap;
use std::path::Path;

use ryeos_core_tools::actions::doctor::{CheckResult, NA, OK, WARN};
use ryeos_directive_definition::{ModelRoutingConfig, ProviderConfig};
use serde_json::{Value, json};

pub(crate) const ROW: &str = "default_route_spend";

fn row(status: &str, detail: Value) -> CheckResult {
    CheckResult {
        name: ROW.to_owned(),
        status: status.to_owned(),
        detail,
    }
}

/// The row for a node whose routing was not read.
pub(crate) fn not_checked(note: &str) -> CheckResult {
    row(NA, json!({ "state": "not_checked", "note": note }))
}

/// The row for an initialized node, read from its verified records.
pub(crate) fn check(app_root: &Path) -> CheckResult {
    match crate::setup::discover_verified_providers(app_root) {
        Ok(catalog) => from_records(
            catalog.routing.as_ref(),
            &catalog.configs,
            &catalog.warnings,
        ),
        Err(error) => row(
            WARN,
            json!({
                "state": "not_checked",
                "error": error.to_string(),
                "note": "the verified provider records could not be read",
            }),
        ),
    }
}

fn from_records(
    routing: Option<&ModelRoutingConfig>,
    configs: &BTreeMap<String, ProviderConfig>,
    warnings: &[String],
) -> CheckResult {
    let Some(route) = routing.and_then(|routing| routing.tiers.get(ryeos_node::DEFAULT_MODEL_TIER))
    else {
        return row(
            WARN,
            json!({
                "code": "default_route_missing",
                "note": "the effective model routing has no general tier",
                "fix": "run `ryeos setup` to choose a provider and model",
                // Routing that failed to resolve or parse reads as no route;
                // the catalog's own warnings say which it was.
                "reasons": warnings,
            }),
        );
    };
    let Some(config) = configs.get(&route.provider) else {
        return row(
            WARN,
            json!({
                "code": "default_route_provider_unverified",
                "provider": route.provider,
                "model": route.model,
                "note": "the general tier routes to a provider with no verified provider record",
                "fix": "run `ryeos setup` to choose a verified provider and model",
                // Why the record did not verify, when the catalog said so.
                "reasons": warnings
                    .iter()
                    .filter(|warning| warning.contains(&format!("'{}'", route.provider)))
                    .collect::<Vec<_>>(),
            }),
        );
    };
    let spend = config.finite_spend_support(&route.model);
    if spend.supports_finite_spend() {
        return row(
            OK,
            json!({
                "provider": route.provider,
                "model": route.model,
                "finite_spend": "supported",
                "note": crate::setup::spend_status_line(&spend),
            }),
        );
    }
    row(
        WARN,
        json!({
            "code": "default_route_finite_spend_refused",
            "provider": route.provider,
            "model": route.model,
            "finite_spend": "refused",
            "note": format!(
                "no signed spend tariff on {}/{}: a directive with a finite spend_usd on the general tier is refused",
                route.provider, route.model
            ),
            "fix": "run `ryeos setup` and choose a model with a signed tariff, or run without spend_usd",
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(profiles: &str) -> ProviderConfig {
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
{profiles}
"#
        );
        serde_json::from_value(serde_yaml::from_str::<Value>(&yaml).expect("yaml"))
            .expect("provider config")
    }

    fn tariffed() -> ProviderConfig {
        provider(
            r#"profiles:
  - name: priced
    match: ["priced-*"]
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
        covered_dimensions: [input_tokens, output_tokens]"#,
        )
    }

    fn routing(provider: &str, model: &str) -> ModelRoutingConfig {
        serde_json::from_value(json!({
            "tiers": {"general": {"provider": provider, "model": model, "context_window": 1000}}
        }))
        .expect("routing")
    }

    fn configs() -> BTreeMap<String, ProviderConfig> {
        BTreeMap::from([
            ("tariffed".to_string(), tariffed()),
            ("plain".to_string(), provider("")),
        ])
    }

    #[test]
    fn a_tariffed_default_route_is_ok() {
        let check = from_records(Some(&routing("tariffed", "priced-1")), &configs(), &[]);
        assert_eq!(check.status, OK);
        assert_eq!(check.detail["finite_spend"], "supported");
        assert_eq!(
            check.detail["note"],
            "spend limits work: $1 in / $5 out per million"
        );
    }

    #[test]
    fn an_untariffed_default_route_warns_and_names_the_route() {
        let check = from_records(Some(&routing("plain", "model-1")), &configs(), &[]);
        assert_eq!(check.status, WARN);
        assert_eq!(check.detail["code"], "default_route_finite_spend_refused");
        assert_eq!(check.detail["finite_spend"], "refused");
        assert!(
            check.detail["note"]
                .as_str()
                .unwrap()
                .contains("plain/model-1")
        );
        assert!(
            check.detail["fix"]
                .as_str()
                .unwrap()
                .contains("ryeos setup")
        );
    }

    #[test]
    fn a_missing_default_route_carries_the_catalogs_reasons() {
        let warnings = ["verified model routing failed resolution: bad signature".to_string()];
        let missing = from_records(None, &configs(), &warnings);
        assert_eq!(missing.detail["code"], "default_route_missing");
        assert_eq!(missing.detail["reasons"], json!(warnings));
    }

    #[test]
    fn a_missing_or_unverified_default_route_warns() {
        let missing = from_records(None, &configs(), &[]);
        assert_eq!(missing.status, WARN);
        assert_eq!(missing.detail["code"], "default_route_missing");
        let unverified = from_records(Some(&routing("absent", "model-1")), &configs(), &[]);
        assert_eq!(unverified.status, WARN);
        assert_eq!(
            unverified.detail["code"],
            "default_route_provider_unverified"
        );
    }
}
