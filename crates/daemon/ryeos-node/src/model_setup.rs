use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::crypto::DecodePrivateKey;
use zeroize::Zeroizing;

const MANAGED_MARKER: &str = "# ryeos:onboarding-managed-model-route:v1";
const MAX_MODEL_ROUTE_BYTES: u64 = 64 * 1024;
const MAX_OPERATOR_KEY_BYTES: u64 = 32 * 1024;

/// The tier every managed route must carry: the model the person picked.
pub const DEFAULT_MODEL_TIER: &str = "general";
const MAX_MANAGED_TIERS: usize = 64;

/// One routing tier the managed route sends to the chosen provider.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ManagedTierRoute {
    pub tier: String,
    pub model_name: String,
    pub context_window: u64,
}

#[derive(Debug, Clone)]
pub struct PersistModelRouteOptions {
    pub app_root: PathBuf,
    pub provider_id: String,
    /// Every tier the managed route writes, `general` among them, each once.
    pub routes: Vec<ManagedTierRoute>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PersistModelRouteReport {
    pub path: PathBuf,
    pub provider_id: String,
    pub routes: Vec<ManagedTierRoute>,
    pub replaced_managed_route: bool,
}

pub fn persist_default_model_route(
    options: &PersistModelRouteOptions,
) -> Result<PersistModelRouteReport> {
    validate_identifier("provider_id", &options.provider_id, 128)?;
    validate_routes(&options.routes)?;
    let path = managed_route_path(&options.app_root);
    let signing_key = operator_signing_key(&options.app_root)?;
    let signer_fingerprint = lillux::crypto::fingerprint(&signing_key.verifying_key());
    let parent_path = path.parent().expect("model route has a parent");
    let parent = lillux::PinnedDirectory::open_or_create(parent_path)
        .with_context(|| format!("open model routing directory {}", parent_path.display()))?;
    let name = std::ffi::OsStr::new("model_routing.yaml");
    let _lock = lillux::ExclusiveFileLock::acquire_in(&parent, name)
        .with_context(|| format!("lock model routing {}", path.display()))?;
    let mut existing = parent.open_regular(name, false)?;
    let replaced_managed_route = match existing.as_mut() {
        Some(file) => {
            if file.metadata()?.len() > MAX_MODEL_ROUTE_BYTES {
                bail!("model routing exceeds {MAX_MODEL_ROUTE_BYTES} bytes");
            }
            let mut bytes = Vec::new();
            (&mut *file)
                .take(MAX_MODEL_ROUTE_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_MODEL_ROUTE_BYTES {
                bail!("model routing exceeds {MAX_MODEL_ROUTE_BYTES} bytes");
            }
            let source = String::from_utf8(bytes)?;
            verify_managed_route(&source, &signing_key.verifying_key(), &signer_fingerprint)
                .with_context(|| {
                    format!(
                        "refusing to replace unverified or operator-authored model routing at {}",
                        path.display()
                    )
                })?;
            true
        }
        None => false,
    };
    let body = managed_route_body(&options.provider_id, &options.routes);
    let signed = lillux::signature::sign_content(&body, &signing_key, "#", None);
    parent
        .atomic_write_if_same(
            name,
            existing.as_ref(),
            signed.as_bytes(),
            0o600,
            crate::NODE_TEMP_PURPOSE,
        )
        .with_context(|| format!("write model routing {}", path.display()))?;
    Ok(PersistModelRouteReport {
        path,
        provider_id: options.provider_id.clone(),
        routes: options.routes.clone(),
        replaced_managed_route,
    })
}

fn managed_route_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("config")
        .join("ryeos-runtime")
        .join("model_routing.yaml")
}

fn operator_signing_key(app_root: &Path) -> Result<lillux::crypto::SigningKey> {
    let key_path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).operator_signing_key_path();
    let key_metadata = fs::symlink_metadata(&key_path)
        .with_context(|| format!("inspect operator key {}", key_path.display()))?;
    if key_metadata.file_type().is_symlink() || !key_metadata.is_file() {
        bail!("refusing unsafe operator key path {}", key_path.display());
    }
    let pem = Zeroizing::new(String::from_utf8(
        lillux::read_regular_file_bounded_no_follow(&key_path, MAX_OPERATOR_KEY_BYTES)
            .with_context(|| format!("read operator key {}", key_path.display()))?,
    )?);
    lillux::crypto::SigningKey::from_pkcs8_pem(pem.as_str())
        .with_context(|| format!("parse operator key {}", key_path.display()))
}

/// The tiers the node's setup-managed route sets, in its order; empty when
/// the node has no route file. A route file that is not a managed route
/// signed by this node's operator is an error: setup would refuse to replace
/// it.
pub fn managed_route_tiers(app_root: &Path) -> Result<Vec<String>> {
    let path = managed_route_path(app_root);
    let Some(bytes) =
        lillux::read_optional_regular_file_bounded_no_follow(&path, MAX_MODEL_ROUTE_BYTES)
            .with_context(|| format!("read model routing {}", path.display()))?
    else {
        return Ok(Vec::new());
    };
    let source = String::from_utf8(bytes)?;
    let signing_key = operator_signing_key(app_root)?;
    let verifying_key = signing_key.verifying_key();
    verify_managed_route(
        &source,
        &verifying_key,
        &lillux::crypto::fingerprint(&verifying_key),
    )
    .with_context(|| {
        format!(
            "model routing at {} is not a setup-managed route this node's operator signed",
            path.display()
        )
    })?;
    let body = source.split_once('\n').map(|(_, body)| body).unwrap_or("");
    let parsed: serde_json::Value = serde_yaml::from_str(body)
        .with_context(|| format!("parse model routing {}", path.display()))?;
    Ok(parsed
        .get("tiers")
        .and_then(serde_json::Value::as_object)
        .map(|tiers| tiers.keys().cloned().collect())
        .unwrap_or_default())
}

fn validate_routes(routes: &[ManagedTierRoute]) -> Result<()> {
    if routes.len() > MAX_MANAGED_TIERS {
        bail!("a managed model route carries at most {MAX_MANAGED_TIERS} tiers");
    }
    let mut seen = std::collections::BTreeSet::new();
    for route in routes {
        validate_identifier("tier", &route.tier, 64)?;
        validate_model_name(&route.model_name)?;
        if route.context_window == 0 {
            bail!(
                "tier {} context_window must be greater than zero",
                route.tier
            );
        }
        if !seen.insert(route.tier.as_str()) {
            bail!("tier {} is named twice in one managed route", route.tier);
        }
    }
    if !seen.contains(DEFAULT_MODEL_TIER) {
        bail!("a managed model route must carry the {DEFAULT_MODEL_TIER} tier");
    }
    Ok(())
}

fn managed_route_body(provider_id: &str, routes: &[ManagedTierRoute]) -> String {
    let mut body = format!("{MANAGED_MARKER}\ncategory: ryeos-runtime\ntiers:\n");
    for route in routes {
        body.push_str(&format!(
            "  {}:\n    provider: {}\n    model: {}\n    context_window: {}\n",
            route.tier,
            yaml_scalar(provider_id),
            yaml_scalar(&route.model_name),
            route.context_window
        ));
    }
    body
}

fn verify_managed_route(
    source: &str,
    verifying_key: &lillux::crypto::VerifyingKey,
    expected_fingerprint: &str,
) -> Result<()> {
    let mut lines = source.lines();
    let signature_line = lines.next().unwrap_or_default();
    let header = lillux::signature::parse_signature_line(signature_line, "#", None)
        .ok_or_else(|| anyhow::anyhow!("managed route has no valid signature header"))?;
    let body = source
        .strip_prefix(signature_line)
        .and_then(|rest| rest.strip_prefix('\n'))
        .unwrap_or_default();
    if !body.lines().any(|line| line.trim() == MANAGED_MARKER) {
        bail!("managed route marker is absent");
    }
    if !lillux::signature::is_valid_signature_for(
        &header.content_hash,
        &header.signature_b64,
        &header.signer_fingerprint,
        body,
        verifying_key,
        expected_fingerprint,
    ) {
        bail!("managed route signature is invalid");
    }
    Ok(())
}

fn validate_identifier(label: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > max
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("{label} contains invalid characters or exceeds {max} bytes");
    }
    Ok(())
}

fn validate_model_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || value
            .chars()
            .any(|character| character.is_control() || matches!(character, '\'' | '"' | '\\'))
    {
        bail!("model_name is empty, unsafe, or exceeds 256 bytes");
    }
    Ok(())
}

fn yaml_scalar(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lillux::crypto::EncodePrivateKey;

    fn app_root() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().expect("temporary app root");
        let root = temp.path().to_path_buf();
        let key_path = root.join(".ryeos/node/operator/signing/private_key.pem");
        fs::create_dir_all(key_path.parent().expect("key parent")).expect("key directory");
        let key = lillux::crypto::SigningKey::generate(&mut rand::rngs::OsRng);
        let pem = key.to_pkcs8_pem(Default::default()).expect("encode key");
        lillux::atomic_write_private(&key_path, pem.as_bytes()).expect("write key");
        (temp, root)
    }

    fn route(tier: &str, model_name: &str, context_window: u64) -> ManagedTierRoute {
        ManagedTierRoute {
            tier: tier.to_string(),
            model_name: model_name.to_string(),
            context_window,
        }
    }

    fn general(model_name: &str, context_window: u64) -> ManagedTierRoute {
        route(DEFAULT_MODEL_TIER, model_name, context_window)
    }

    #[test]
    fn setup_writes_the_tiers_the_provider_names() {
        let (_temp, root) = app_root();
        let report = persist_default_model_route(&PersistModelRouteOptions {
            app_root: root,
            provider_id: "verified-provider".to_string(),
            routes: vec![
                general("model/chosen", 200_000),
                route("high", "model/high", 200_000),
                route("max", "model/max", 100_000),
            ],
        })
        .expect("managed route");
        assert_eq!(report.routes.len(), 3);
        let source = fs::read_to_string(&report.path).expect("route source");
        let body = source
            .split_once('\n')
            .map(|(_, body)| body)
            .expect("signed body");
        let parsed: serde_yaml::Value = serde_yaml::from_str(body).expect("route yaml");
        let tiers = parsed["tiers"].as_mapping().expect("tiers");
        assert_eq!(tiers.len(), 3);
        for (tier, model, window) in [
            ("general", "model/chosen", 200_000),
            ("high", "model/high", 200_000),
            ("max", "model/max", 100_000),
        ] {
            let entry = &parsed["tiers"][tier];
            assert_eq!(
                entry["provider"].as_str(),
                Some("verified-provider"),
                "{tier}"
            );
            assert_eq!(entry["model"].as_str(), Some(model), "{tier}");
            assert_eq!(entry["context_window"].as_u64(), Some(window), "{tier}");
        }
        verify_managed_route(
            &source,
            &signing_key(&report.path).verifying_key(),
            &lillux::crypto::fingerprint(&signing_key(&report.path).verifying_key()),
        )
        .expect("signed managed route");
    }

    #[test]
    fn managed_route_tiers_reads_the_tiers_the_managed_route_sets() {
        let (_temp, root) = app_root();
        assert!(managed_route_tiers(&root).expect("no route").is_empty());
        persist_default_model_route(&PersistModelRouteOptions {
            app_root: root.clone(),
            provider_id: "verified-provider".to_string(),
            routes: vec![
                general("model/one", 1_000),
                route("high", "model/two", 1_000),
            ],
        })
        .expect("managed route");
        let mut tiers = managed_route_tiers(&root).expect("managed route tiers");
        tiers.sort();
        assert_eq!(tiers, vec!["general".to_string(), "high".to_string()]);
        fs::write(
            root.join(".ryeos/config/ryeos-runtime/model_routing.yaml"),
            "category: ryeos-runtime\ntiers: {}\n",
        )
        .expect("operator route");
        assert!(managed_route_tiers(&root).is_err());
    }

    #[test]
    fn a_route_without_general_or_with_a_tier_twice_is_refused() {
        let (_temp, root) = app_root();
        for (routes, expected) in [
            (
                vec![route("high", "model", 1)],
                "must carry the general tier",
            ),
            (
                vec![general("model", 1), route("general", "other", 1)],
                "named twice",
            ),
            (vec![general("model", 0)], "greater than zero"),
            (vec![general("model", 1), route("bad tier", "m", 1)], "tier"),
        ] {
            let error = persist_default_model_route(&PersistModelRouteOptions {
                app_root: root.clone(),
                provider_id: "verified-provider".to_string(),
                routes,
            })
            .expect_err("invalid route set");
            assert!(error.to_string().contains(expected), "{error}");
        }
        assert!(
            !root
                .join(".ryeos/config/ryeos-runtime/model_routing.yaml")
                .exists()
        );
    }

    fn signing_key(route_path: &std::path::Path) -> lillux::crypto::SigningKey {
        // The route sits at <root>/.ryeos/config/ryeos-runtime/model_routing.yaml.
        let root = route_path
            .ancestors()
            .nth(4)
            .expect("app root above the route");
        let pem = fs::read_to_string(root.join(".ryeos/node/operator/signing/private_key.pem"))
            .expect("operator key");
        lillux::crypto::SigningKey::from_pkcs8_pem(&pem).expect("parse key")
    }

    #[test]
    fn managed_route_is_signed_and_can_be_reselected() {
        let (_temp, root) = app_root();
        let first = persist_default_model_route(&PersistModelRouteOptions {
            app_root: root.clone(),
            provider_id: "verified-provider".to_string(),
            routes: vec![general("model/one", 128_000)],
        })
        .expect("first route");
        assert!(!first.replaced_managed_route);
        let source = fs::read_to_string(&first.path).expect("route source");
        assert!(source.contains(MANAGED_MARKER));
        assert!(source.contains("# ryeos:signed:"));

        let second = persist_default_model_route(&PersistModelRouteOptions {
            app_root: root,
            provider_id: "verified-provider".to_string(),
            routes: vec![general("model/two", 200_000)],
        })
        .expect("second route");
        assert!(second.replaced_managed_route);
    }

    #[test]
    fn operator_authored_route_is_never_overwritten() {
        let (_temp, root) = app_root();
        let path = root.join(".ryeos/config/ryeos-runtime/model_routing.yaml");
        fs::create_dir_all(path.parent().expect("route parent")).expect("route directory");
        fs::write(&path, "tiers: {}\n").expect("operator route");
        let error = persist_default_model_route(&PersistModelRouteOptions {
            app_root: root,
            provider_id: "verified-provider".to_string(),
            routes: vec![general("model", 128_000)],
        })
        .expect_err("operator route must be preserved");
        assert!(
            error
                .to_string()
                .contains("refusing to replace unverified or operator-authored")
        );
        assert_eq!(
            fs::read_to_string(path).expect("preserved route"),
            "tiers: {}\n"
        );
    }

    #[test]
    fn forged_managed_marker_does_not_authorize_replacement() {
        let (_temp, root) = app_root();
        let path = root.join(".ryeos/config/ryeos-runtime/model_routing.yaml");
        fs::create_dir_all(path.parent().expect("route parent")).expect("route directory");
        fs::write(&path, format!("{MANAGED_MARKER}\ntiers: {{}}\n")).expect("forged route");
        let error = persist_default_model_route(&PersistModelRouteOptions {
            app_root: root,
            provider_id: "verified-provider".to_string(),
            routes: vec![general("model", 128_000)],
        })
        .expect_err("unsigned marker must not be trusted");
        assert!(
            error
                .to_string()
                .contains("unverified or operator-authored")
        );
    }
}
