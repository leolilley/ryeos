//! Purpose-owned Core seed production, before an OCI substrate image exists.
//! No image digest or substrate receipt is an input: those are measured only
//! after this exact signed/qualified Core generation is packaged.

use anyhow::Context as _;
use ryeos_bundle_publication_contract::{
    CORE_SEED_QUALIFICATION_CLAIM, CORE_SEED_QUALIFICATION_POLICY, CORE_SEED_QUALIFIER,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const BUILD_GRAPH: &str = "graph:ryeos/bundle-release/core-seed-build";
pub const CAPTURE_GRAPH: &str = "graph:ryeos/bundle-release/core-seed-capture";
pub const BUILD_RECIPE: &str =
    ryeos_bundle::release_execution_recipe_ref!("core-seed-build-products");
pub const CAPTURE_RECIPE: &str =
    ryeos_bundle::release_execution_recipe_ref!("core-seed-capture-products");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreSeedBuildRequest {
    pub catalog_namespace: String,
    pub bundle_publication_policy_section_digest: String,
    pub trust_epoch: u64,
    pub release_input: Value,
    #[serde(default)]
    pub child_product_selections: super::recipe::ReleaseChildProductSelections,
}

impl CoreSeedBuildRequest {
    /// Validate the request and require its release input to be exactly the
    /// selection the signed payload ownership makes for Core, payload
    /// features included.
    pub fn validate_with_ownership(
        &self,
        ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<()> {
        self.validate_wire()?;
        super::admitted_build::AdmittedReleaseInput::from_core_seed_value_with_ownership(
            &self.release_input,
            ownership,
        )?;
        Ok(())
    }

    /// Wire-form checks only. They do not attest the payload features, so
    /// nothing may treat a request as admitted on this alone.
    pub(crate) fn validate_wire(&self) -> anyhow::Result<()> {
        super::recipe::validate_child_product_selections(&self.child_product_selections)?;
        anyhow::ensure!(
            !self.catalog_namespace.is_empty()
                && self.catalog_namespace.len() <= 64
                && self
                    .catalog_namespace
                    .bytes()
                    .all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'-' | b'_')),
            "invalid Core seed catalog namespace"
        );
        require_hash(&self.bundle_publication_policy_section_digest)?;
        anyhow::ensure!(
            self.trust_epoch > 0,
            "Core seed trust epoch must be nonzero"
        );
        let input =
            super::admitted_build::AdmittedReleaseInput::from_core_seed_value(&self.release_input)?;
        require_hash(&input.source_snapshot_hash)?;
        let path = std::path::Path::new(&input.project_path);
        anyhow::ensure!(
            path.is_absolute()
                && !path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)),
            "Core seed source must be an absolute path without traversal"
        );
        anyhow::ensure!(
            serde_json::to_vec(self)?.len() <= 128 * 1024,
            "Core seed input exceeds bound"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreSeedCaptureRecipeRequest {
    pub build: CoreSeedBuildRequest,
    pub materialization_result_hash: String,
    pub signed_tree_manifest_hash: String,
    pub manifest_item_hash: String,
    pub signed_manifest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoreSeedRecipeRequest {
    Build(CoreSeedBuildRequest),
    Capture(CoreSeedCaptureRecipeRequest),
}

impl CoreSeedRecipeRequest {
    pub fn build(&self) -> &CoreSeedBuildRequest {
        match self {
            Self::Build(build) => build,
            Self::Capture(capture) => &capture.build,
        }
    }
    pub fn validate_with_ownership(
        &self,
        ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<()> {
        self.build().validate_with_ownership(ownership)?;
        self.validate_stage()
    }
    /// Wire-form checks only; see `CoreSeedBuildRequest::validate_wire`.
    pub(crate) fn validate_wire(&self) -> anyhow::Result<()> {
        self.build().validate_wire()?;
        self.validate_stage()
    }
    fn validate_stage(&self) -> anyhow::Result<()> {
        if let Self::Capture(capture) = self {
            for value in [
                &capture.materialization_result_hash,
                &capture.signed_tree_manifest_hash,
                &capture.manifest_item_hash,
            ] {
                require_hash(value)?;
            }
            anyhow::ensure!(
                capture.signed_manifest.len() <= 128 * 1024
                    && lillux::sha256_hex(capture.signed_manifest.as_bytes())
                        == capture.manifest_item_hash,
                "Core seed signed manifest identity changed"
            );
        }
        Ok(())
    }
    pub fn canonical_ref(&self) -> &'static str {
        match self {
            Self::Build(_) => BUILD_RECIPE,
            Self::Capture(_) => CAPTURE_RECIPE,
        }
    }
    pub fn parameters(&self) -> Value {
        match self {
            Self::Build(build) => json!({"release_input":build.release_input,
                "child_product_selections":build.child_product_selections}),
            Self::Capture(capture) => json!({"release_input":capture.build.release_input,
                "child_product_selections":capture.build.child_product_selections,
                "materialization_result_hash":capture.materialization_result_hash,
                "signed_tree_manifest_hash":capture.signed_tree_manifest_hash,
                "manifest_item_hash":capture.manifest_item_hash,"signed_manifest":capture.signed_manifest}),
        }
    }
    pub fn require_policy(
        &self,
        namespace: &str,
        digest: &str,
        epoch: u64,
        ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<()> {
        self.validate_with_ownership(ownership)?;
        let build = self.build();
        anyhow::ensure!(
            build.catalog_namespace == namespace
                && build.bundle_publication_policy_section_digest == digest
                && build.trust_epoch == epoch,
            "Core seed recipe violates pinned publisher policy"
        );
        Ok(())
    }
    pub fn config_body(
        &self,
        ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<String> {
        self.validate_with_ownership(ownership)?;
        let (producer, product, path, relationship, consumer, slot, qualification) = match self {
            Self::Build(_) => (
                BUILD_GRAPH,
                "core_seed",
                "products/core-seed",
                "core_seed_to_signed_capture",
                CAPTURE_GRAPH,
                "unsigned_core",
                json!({"policy_ref":null,"required_claims":[]}),
            ),
            Self::Capture(_) => (
                CAPTURE_GRAPH,
                "signed_core_seed",
                "products/signed-core-seed",
                "signed_core_seed_to_qualification",
                CORE_SEED_QUALIFIER,
                "subject",
                json!({"policy_ref":CORE_SEED_QUALIFICATION_POLICY,"required_claims":[CORE_SEED_QUALIFICATION_CLAIM]}),
            ),
        };
        let bounds = json!({"maximum_entries":4096,"maximum_depth":32,
            "maximum_file_bytes":ryeos_state::external_content::MAX_CAPTURE_FILE_BYTES,
            "maximum_total_bytes":ryeos_state::external_content::MAX_CAPTURE_BYTES});
        let build = self.build();
        let mut relationships = vec![json!({
            "name":relationship,"producer":{"canonical_ref":producer,"recipe_binding":"product_recipe","product_name":product,"parameters":self.parameters()},
            "consumer":{"canonical_ref":consumer,"declaration_id":slot},
            "required_product":{"shape":"tree","storage":"content","bounds":bounds},"qualification":qualification
        })];
        if matches!(self, Self::Build(_)) {
            relationships.push(json!({
                "name":"core_seed_to_signed_capture_tool",
                "producer":{"canonical_ref":producer,"recipe_binding":"product_recipe","product_name":product,"parameters":self.parameters()},
                "consumer":{"canonical_ref":"tool:ryeos/bundle-release/core-seed-capture","declaration_id":"unsigned_core"},
                "required_product":{"shape":"tree","storage":"content","bounds":bounds},
                "qualification":{"policy_ref":null,"required_claims":[]}
            }));
        } else {
            relationships.push(json!({
                "name":"signed_core_seed_to_qualifier_input",
                "producer":{"canonical_ref":producer,"recipe_binding":"product_recipe","product_name":product,"parameters":self.parameters()},
                "consumer":{"canonical_ref":consumer,"declaration_id":slot},
                "required_product":{"shape":"tree","storage":"content","bounds":bounds},
                "qualification":{"policy_ref":null,"required_claims":[]}
            }));
        }
        let value = json!({"category":ryeos_bundle::RELEASE_EXECUTION_NAMESPACE,"version":"1.0.0","description":"Exact substrate Core seed producer recipe.",
            "recipe_purpose":"bundle_release_v1",
            "release_recipe_authorization":{"catalog_namespace":build.catalog_namespace,
                "bundle_publication_policy_section_digest":build.bundle_publication_policy_section_digest,"trust_epoch":build.trust_epoch},
            "build_products":{"schema":"ryeos.build_products.v1",
                "output_roots":[{"name":"core_tree","path":path,"storage":"content","bounds":bounds}],
                "products":[{"name":product,"source":{"kind":"workspace_output","root":"core_tree"},
                    "path":format!("{path}/tree"),"shape":"tree","storage":"content","required":true,"bounds":bounds}]},
            "product_relationships":{"schema":"ryeos.product_relationships.v1","relationships":relationships}});
        let declarations =
            ryeos_state::external_content::products::ProductDeclarations::from_value(
                value["build_products"].clone(),
            )?;
        let relationships: ryeos_state::external_content::products::composition::ProductRelationships = serde_json::from_value(value["product_relationships"].clone())?;
        let body = format!("{}\n", lillux::canonical_json(&value)?);
        ryeos_state::external_content::products::admission::AdmittedProductRecipeBinding {
            schema:
                ryeos_state::external_content::products::admission::PRODUCT_RECIPE_BINDING_SCHEMA
                    .into(),
            binding_name: "product_recipe".into(),
            recipe_ref: self.canonical_ref().into(),
            recipe_raw_content_digest: lillux::sha256_hex(body.as_bytes()),
            purpose: ryeos_state::external_content::products::ProductRecipePurpose::BundleReleaseV1,
            declarations_hash: declarations.content_hash()?,
            declarations,
            relationships,
        }
        .runtime_fact_value()?;
        Ok(body)
    }
    pub fn validate_response(
        &self,
        value: &Value,
        publisher: &str,
        ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<()> {
        let signed = value["signed_config"]
            .as_str()
            .context("Core seed recipe omitted signed Config")?;
        let (line, body) = signed
            .split_once('\n')
            .context("Core seed recipe has no signature envelope")?;
        let header = lillux::signature::parse_signature_line(line, "#", None)
            .context("invalid Core seed signature envelope")?;
        anyhow::ensure!(
            value["schema"] == "ryeos.core_seed_recipe_authorization.v1"
                && value["canonical_ref"] == self.canonical_ref()
                && value["publisher_fingerprint"] == publisher
                && body == self.config_body(ownership)?
                && value["body_hash"] == lillux::sha256_hex(body.as_bytes())
                && value["signed_blob_hash"] == lillux::sha256_hex(signed.as_bytes())
                && header.signer_fingerprint == publisher
                && header.content_hash == lillux::sha256_hex(body.as_bytes()),
            "Core seed recipe response differs from exact authorized template"
        );
        Ok(())
    }
}

fn require_hash(value: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "Core seed coordinate must be lowercase SHA-256"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ownership(features: &[&str]) -> ryeos_bundle_publication_contract::BundlePayloadOwnership {
        ryeos_bundle_publication_contract::BundlePayloadOwnership::from_current_value(&json!({
            "schema":"ryeos.bundle_payload_ownership.v2","kind":"bundle_payload_ownership",
            "host_packages":[],"no_default_features_packages":["ryeos-core-tools"],
            "feature_implications":{},"data_only_bundles":[],"host_only_bundles":[],
            "bundles":[{"bundle_name":"core","bundle_sets":["core"],"host_features":[],
                "payloads":[{"binary":"ryeos-core-tools","cargo_package":"ryeos-core-tools",
                    "build_class":"release","cargo_features":features}]}]
        }))
        .unwrap()
    }

    fn build_with(features: &[&str]) -> CoreSeedBuildRequest {
        CoreSeedBuildRequest {
            catalog_namespace: "official".into(),
            bundle_publication_policy_section_digest: "a".repeat(64),
            trust_epoch: 1,
            release_input: json!({"schema":"ryeos.bundle_release_input_plan.v2","project_path":"/source","bundle_name":"core",
                "authored_manifest":{"name":"core","version":"1.0.0","provides_kinds":[],"requires_kinds":[]},
                "source_snapshot_hash":"b".repeat(64),"predecessor_generation_hash":null,
                "target":{"kind":"triple","triple":"x86_64-unknown-linux-gnu"},"build_profile":"release",
                "payload_ownership_item_ref":"config:bundle-release/payload-ownership",
                "payload_ownership_content_hash":ownership(&["granted"]).content_hash().unwrap(),
                "payloads":[{"bundle":"core","binary":"ryeos-core-tools","cargo_package":"ryeos-core-tools","build_class":"release","bundle_sets":["core"],"required_features":features}],
                "cargo_packages":["ryeos-core-tools"],"cargo_feature_selections":[{"cargo_package":"ryeos-core-tools","features":features}],"build_classes":["release"],"requires_binary_build":true,
                "clean_output_required":true,"ambient_target_reuse_allowed":false}),
            child_product_selections: vec![],
        }
    }

    fn build() -> CoreSeedBuildRequest {
        build_with(&["granted"])
    }

    #[test]
    fn core_seed_is_explicit_and_does_not_require_an_image_or_receipt() {
        let request = build();
        let owner = ownership(&["granted"]);
        request.validate_with_ownership(&owner).unwrap();
        assert!(
            super::super::admitted_build::AdmittedReleaseInput::from_value(&request.release_input)
                .is_err()
        );
        let body: Value = serde_json::from_str(
            &CoreSeedRecipeRequest::Build(request.clone())
                .config_body(&owner)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            body["product_relationships"]["relationships"][0]["producer"]["canonical_ref"],
            BUILD_GRAPH
        );
        assert_eq!(
            body["product_relationships"]["relationships"][0]["producer"]["parameters"],
            CoreSeedRecipeRequest::Build(request.clone()).parameters()
        );
        let mut cyclic = serde_json::to_value(request).unwrap();
        cyclic["substrate_image_digest"] = json!(format!("sha256:{}", "d".repeat(64)));
        assert!(serde_json::from_value::<CoreSeedBuildRequest>(cyclic).is_err());
    }

    #[test]
    fn core_seed_refuses_features_the_ownership_does_not_grant() {
        let owner = ownership(&["granted"]);
        // Structurally valid, but "forged" is not granted to the payload.
        let forged = build_with(&["forged"]);
        assert!(forged.validate_wire().is_ok());
        assert!(forged.validate_with_ownership(&owner).is_err());
        let recipe = CoreSeedRecipeRequest::Build(forged);
        assert!(recipe.validate_with_ownership(&owner).is_err());
        assert!(recipe.config_body(&owner).is_err());
        assert!(
            recipe
                .require_policy("official", &"a".repeat(64), 1, &owner)
                .is_err()
        );
        // The same request is admitted by an ownership that grants it.
        let wider = ownership(&["forged"]);
        let mut granted = build_with(&["forged"]);
        granted.release_input["payload_ownership_content_hash"] =
            json!(wider.content_hash().unwrap());
        assert!(granted.validate_with_ownership(&wider).is_ok());
        // Dropping a granted feature is also refused.
        assert!(build_with(&[]).validate_with_ownership(&owner).is_err());
    }

    #[test]
    fn core_seed_refuses_successor_and_noncore_inputs() {
        let owner = ownership(&["granted"]);
        let mut successor = build();
        successor.release_input["predecessor_generation_hash"] = json!("d".repeat(64));
        assert!(successor.validate_with_ownership(&owner).is_err());
        let mut other = build();
        other.release_input["bundle_name"] = json!("web");
        other.release_input["authored_manifest"]["name"] = json!("web");
        assert!(other.validate_with_ownership(&owner).is_err());
    }

    #[test]
    fn core_capture_preserves_policy_and_separate_unqualified_input() {
        let signed = "# fixed fixture\n{}\n".to_owned();
        let recipe = CoreSeedRecipeRequest::Capture(CoreSeedCaptureRecipeRequest {
            build: build(),
            materialization_result_hash: "d".repeat(64),
            signed_tree_manifest_hash: "e".repeat(64),
            manifest_item_hash: lillux::sha256_hex(signed.as_bytes()),
            signed_manifest: signed,
        });
        let body: Value =
            serde_json::from_str(&recipe.config_body(&ownership(&["granted"])).unwrap()).unwrap();
        let relation = &body["product_relationships"]["relationships"][0];
        assert_eq!(relation["producer"]["canonical_ref"], CAPTURE_GRAPH);
        assert_eq!(
            relation["qualification"],
            json!({"policy_ref":CORE_SEED_QUALIFICATION_POLICY,"required_claims":[CORE_SEED_QUALIFICATION_CLAIM]})
        );
        assert_eq!(relation["producer"]["parameters"], recipe.parameters());
        let qualifier_input = &body["product_relationships"]["relationships"][1];
        assert_eq!(
            qualifier_input["name"],
            "signed_core_seed_to_qualifier_input"
        );
        assert_eq!(qualifier_input["consumer"], relation["consumer"]);
        assert_eq!(
            qualifier_input["qualification"],
            json!({"policy_ref":null,"required_claims":[]})
        );
    }
}
