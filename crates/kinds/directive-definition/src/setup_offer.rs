//! Setup offers: signed records that let setup offer a model whose provider
//! records live in a bundle the node does not hold yet.
//!
//! An offer names everything setup would fetch to run the model: the bundle
//! by name, exact version and publisher, and every archive its activation
//! downloads, by URL, byte count and digest, together with the one redirect
//! host those downloads may pass through. Setup shows all of it before any
//! byte moves, and after the pull the pulled bundle's own activation config
//! must say exactly the same, or nothing more happens.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::{FiniteSpendSupport, ProviderConfig};

/// The config category every setup offer lives under.
pub const SETUP_OFFER_CONFIG_PREFIX: &str = "ryeos-runtime/setup-offers";
/// The one offer schema this build reads.
pub const SETUP_OFFER_SCHEMA: &str = "ryeos.setup_offer.v1";

const MAX_ARCHIVES: usize = 16;
const MAX_REDIRECT_HOSTS: usize = 8;
const MAX_HOST_CLASSES: usize = 16;

/// A signed setup offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupOffer {
    #[serde(default)]
    pub category: Option<String>,
    pub schema: String,
    /// What setup shows for the option.
    pub display_name: String,
    pub bundle: OfferedBundle,
    pub provider: OfferedProvider,
    /// The host classes whose nodes may run the offered model. On a node
    /// bound to any other class the option is absent, with the reason.
    pub host_classes: Vec<String>,
    pub activation: OfferedActivation,
    /// What the node's publication lane must lift for the offered bundle:
    /// the node-loaded kinds its items belong to and the manifest facets it
    /// declares. Setup checks the node's signed lane policy against this
    /// before any fetch, and never widens that policy itself.
    pub lane_lifts: OfferedLaneLifts,
    /// An offer a test harness plants: its archives may be served from a
    /// loopback address with a port. A production build refuses it at load.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test_support: bool,
}

/// The bundle that carries the offered model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedBundle {
    pub name: String,
    /// The exact version setup pulls; no other version is taken.
    pub version: String,
    /// The fingerprint of the key that signs the bundle, 64 lowercase hex.
    /// Shown as data; setup never pins it.
    pub publisher_fingerprint: String,
}

/// The provider record, model and context window the managed route names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedProvider {
    pub id: String,
    pub model: String,
    pub context_window: u64,
    /// The provider record signs the route explicitly free: a finite spend
    /// limit is admitted and a run settles at zero.
    pub signed_free: bool,
}

/// What activating the offered model downloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedActivation {
    /// The activation config the pulled bundle carries, `config:<id>`.
    pub config_ref: String,
    /// Every archive the activation downloads, in the config's order.
    pub archives: Vec<OfferedArchive>,
    /// The hosts a download may be redirected to. A redirect elsewhere is
    /// refused, and each archive's digest decides what is kept.
    pub redirect_hosts: Vec<String>,
}

/// The publication-lane lifts the offered bundle needs, each list sorted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedLaneLifts {
    pub kinds: Vec<String>,
    pub facets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedArchive {
    pub id: String,
    pub url: String,
    /// The most compressed bytes the download may hold.
    pub bytes: u64,
    pub sha256: String,
}

impl SetupOffer {
    /// Parse and validate an offer from its composed config value.
    pub fn from_value(offer_id: &str, value: Value) -> Result<Self, String> {
        let offer: Self = serde_json::from_value(value)
            .map_err(|error| format!("setup offer '{offer_id}' has invalid schema: {error}"))?;
        offer
            .validate()
            .map_err(|error| format!("setup offer '{offer_id}': {error}"))?;
        Ok(offer)
    }

    pub fn validate(&self) -> Result<(), String> {
        #[cfg(not(feature = "test-support"))]
        if self.test_support {
            return Err("is a test-support offer, which a production build refuses".to_string());
        }
        if self.schema != SETUP_OFFER_SCHEMA {
            return Err(format!(
                "schema is `{}`; this build reads only `{SETUP_OFFER_SCHEMA}`",
                self.schema
            ));
        }
        bounded_text("display_name", &self.display_name, 128)?;
        identifier("bundle.name", &self.bundle.name)?;
        bounded_text("bundle.version", &self.bundle.version, 64)?;
        if self.bundle.version.chars().any(char::is_whitespace) {
            return Err("bundle.version must not contain whitespace".to_string());
        }
        if !is_sha256_hex(&self.bundle.publisher_fingerprint) {
            return Err("bundle.publisher_fingerprint must be 64 lowercase hex digits".to_string());
        }
        identifier("provider.id", &self.provider.id)?;
        bounded_text("provider.model", &self.provider.model, 256)?;
        if self.provider.context_window == 0 {
            return Err("provider.context_window must be greater than zero".to_string());
        }
        if self.host_classes.is_empty() || self.host_classes.len() > MAX_HOST_CLASSES {
            return Err(format!(
                "host_classes must name 1 to {MAX_HOST_CLASSES} host classes"
            ));
        }
        let mut classes = BTreeSet::new();
        for class in &self.host_classes {
            if !is_host_class_name(class) {
                return Err(format!("host class `{class}` is not a canonical name"));
            }
            if !classes.insert(class.as_str()) {
                return Err(format!("host class `{class}` is named twice"));
            }
        }
        let Some(config_id) = self.activation.config_ref.strip_prefix("config:") else {
            return Err("activation.config_ref must be a `config:` ref".to_string());
        };
        bounded_text("activation.config_ref", config_id, 256)?;
        if self.activation.archives.is_empty() || self.activation.archives.len() > MAX_ARCHIVES {
            return Err(format!(
                "activation.archives must name 1 to {MAX_ARCHIVES} archives"
            ));
        }
        let mut ids = BTreeSet::new();
        for archive in &self.activation.archives {
            identifier("activation.archives[].id", &archive.id)?;
            if !ids.insert(archive.id.as_str()) {
                return Err(format!("archive `{}` is named twice", archive.id));
            }
            self.archive_url_host(&archive.url)
                .map_err(|error| format!("archive `{}`: {error}", archive.id))?;
            if archive.bytes == 0 {
                return Err(format!(
                    "archive `{}` bytes must be greater than zero",
                    archive.id
                ));
            }
            if !is_sha256_hex(&archive.sha256) {
                return Err(format!(
                    "archive `{}` sha256 must be 64 lowercase hex digits",
                    archive.id
                ));
            }
        }
        if self.activation.redirect_hosts.len() > MAX_REDIRECT_HOSTS {
            return Err(format!(
                "activation.redirect_hosts names at most {MAX_REDIRECT_HOSTS} hosts"
            ));
        }
        for host in &self.activation.redirect_hosts {
            if !is_bare_host(host) {
                return Err(format!(
                    "redirect host `{host}` is not a bare lowercase host name"
                ));
            }
        }
        for (field, names) in [
            ("lane_lifts.kinds", &self.lane_lifts.kinds),
            ("lane_lifts.facets", &self.lane_lifts.facets),
        ] {
            if names.len() > 64
                || !names.windows(2).all(|pair| pair[0] < pair[1])
                || !names.iter().all(|name| {
                    (1..=128).contains(&name.len())
                        && name.bytes().all(|byte| {
                            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                        })
                })
            {
                return Err(format!(
                    "{field} must list at most 64 plain lowercase names, sorted and unique"
                ));
            }
        }
        self.total_archive_bytes()?;
        Ok(())
    }

    /// The sum of every archive's byte bound: what the downloads may take.
    pub fn total_archive_bytes(&self) -> Result<u64, String> {
        self.activation
            .archives
            .iter()
            .try_fold(0u64, |total, archive| total.checked_add(archive.bytes))
            .ok_or_else(|| "the archives' byte bounds overflow".to_string())
    }

    /// Every host a download may reach: each archive URL's host, then each
    /// redirect host, without repeats.
    pub fn fetch_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        let archive_hosts = self
            .activation
            .archives
            .iter()
            .filter_map(|archive| self.archive_url_host(&archive.url).ok());
        for host in archive_hosts.chain(self.activation.redirect_hosts.iter().cloned()) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts
    }

    /// The host of one of this offer's archive URLs. A test-support offer in a
    /// test-support build may name a loopback address with a port; every
    /// other rule of [`archive_host`] holds.
    pub fn archive_url_host(&self, url: &str) -> Result<String, String> {
        parse_archive_host(url, self.test_support)
    }

    /// Whether a node bound to `host_class` may run the offered model.
    pub fn admits_host_class(&self, host_class: &str) -> bool {
        self.host_classes.iter().any(|class| class == host_class)
    }

    /// The activation config's id, without the `config:` prefix.
    pub fn activation_config_id(&self) -> &str {
        self.activation
            .config_ref
            .strip_prefix("config:")
            .unwrap_or(&self.activation.config_ref)
    }

    /// Check an activation config against the offer: it must name exactly the
    /// offered archives, each with the same URL, byte bound and digest, and
    /// nothing else. A difference is a fetch the person did not see.
    pub fn check_activation(&self, activation: &Value) -> Result<(), String> {
        let sources = activation
            .get("sources")
            .and_then(Value::as_array)
            .ok_or_else(|| "the activation config names no `sources` list".to_string())?;
        if sources.len() != self.activation.archives.len() {
            return Err(format!(
                "the activation config names {} archives; the offer named {}",
                sources.len(),
                self.activation.archives.len()
            ));
        }
        for (source, archive) in sources.iter().zip(&self.activation.archives) {
            let field = |name: &str| source.get(name);
            let id = field("id").and_then(Value::as_str).unwrap_or_default();
            if id != archive.id {
                return Err(format!(
                    "the activation config names archive `{id}` where the offer named `{}`",
                    archive.id
                ));
            }
            if field("url").and_then(Value::as_str) != Some(archive.url.as_str()) {
                return Err(format!(
                    "archive `{id}` is fetched from a URL the offer did not name"
                ));
            }
            if field("sha256").and_then(Value::as_str) != Some(archive.sha256.as_str()) {
                return Err(format!(
                    "archive `{id}` carries a digest the offer did not name"
                ));
            }
            if field("maximum_compressed_bytes").and_then(Value::as_u64) != Some(archive.bytes) {
                return Err(format!(
                    "archive `{id}` may hold a byte count the offer did not name"
                ));
            }
        }
        Ok(())
    }

    /// Check the offered provider record: it must declare the offered model
    /// with the offered context window, and sign it free exactly when the
    /// offer says so.
    pub fn check_provider(&self, provider: &ProviderConfig) -> Result<(), String> {
        let projection = provider
            .setup_projection(&self.provider.id)
            .map_err(|error| format!("{error:#}"))?;
        let model = projection
            .models
            .iter()
            .find(|model| model.name == self.provider.model)
            .ok_or_else(|| {
                format!(
                    "provider `{}` does not declare model `{}` for setup",
                    self.provider.id, self.provider.model
                )
            })?;
        if model.context_window != Some(self.provider.context_window) {
            return Err(format!(
                "provider `{}` declares model `{}` with context window {:?}; the offer says {}",
                self.provider.id,
                self.provider.model,
                model.context_window,
                self.provider.context_window
            ));
        }
        let signed_free = model.spend == FiniteSpendSupport::ExplicitlyFree;
        if signed_free != self.provider.signed_free {
            return Err(format!(
                "provider `{}` is {}signed free; the offer says signed_free: {}",
                self.provider.id,
                if signed_free { "" } else { "not " },
                self.provider.signed_free
            ));
        }
        Ok(())
    }
}

/// The host of an archive URL: canonical HTTPS, no userinfo, port, query or
/// fragment, a lowercase host.
pub fn archive_host(url: &str) -> Result<String, String> {
    parse_archive_host(url, false)
}

fn parse_archive_host(url: &str, test_support_offer: bool) -> Result<String, String> {
    let parsed = Url::parse(url).map_err(|error| format!("url does not parse: {error}"))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.port().is_some() && !(test_support_offer && is_loopback_address(&parsed)))
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("url must be canonical HTTPS without userinfo, port, query or fragment".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "url names no host".to_string())?;
    if !is_bare_host(host) {
        return Err(format!(
            "url host `{host}` is not a bare lowercase host name"
        ));
    }
    Ok(host.to_string())
}

/// Whether a URL names a loopback address (127.0.0.0/8 or ::1). Only a
/// test-support build asks.
#[cfg(feature = "test-support")]
fn is_loopback_address(parsed: &Url) -> bool {
    match parsed.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

/// A production build names no loopback exception.
#[cfg(not(feature = "test-support"))]
fn is_loopback_address(_parsed: &Url) -> bool {
    false
}

fn bounded_text(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(format!(
            "{field} must be 1-{max} bytes without control characters"
        ));
    }
    Ok(())
}

fn identifier(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
    {
        return Err(format!(
            "{field} must be 1-128 lowercase letters, digits, `-`, `_` or `.`"
        ));
    }
    Ok(())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_host_class_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        && !name.ends_with('_')
        && !name.contains("__")
}

fn is_bare_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strip the signature line a signed YAML file starts with and parse the
    /// rest as a JSON value.
    fn signed_yaml(source: &str) -> Value {
        serde_yaml::from_str::<Value>(source).expect("yaml")
    }

    const OFFERS: [(&str, &str); 2] = [
        (
            "qwen3-0.6b-cpu-2048",
            include_str!(
                "../../../../bundles/directive/.ryeos/config/ryeos-runtime/setup-offers/qwen3-0.6b-cpu-2048.yaml"
            ),
        ),
        (
            "qwen3-0.6b-cpu-4096",
            include_str!(
                "../../../../bundles/directive/.ryeos/config/ryeos-runtime/setup-offers/qwen3-0.6b-cpu-4096.yaml"
            ),
        ),
    ];

    /// The offered bundle's in-tree records, by offer id: its manifest, the
    /// provider record, the activation config.
    fn offered_bundle_records(offer_id: &str) -> (&'static str, &'static str, &'static str) {
        const MANIFEST: &str =
            include_str!("../../../../bundles/local-inference/.ryeos/manifest.yaml");
        match offer_id {
            "qwen3-0.6b-cpu-2048" => (
                MANIFEST,
                include_str!(
                    "../../../../bundles/local-inference/.ryeos/config/ryeos-runtime/model-providers/qwen3-0.6b-cpu-2048.yaml"
                ),
                include_str!(
                    "../../../../bundles/local-inference/.ryeos/config/ryeos-runtime/qwen3-0.6b-cpu-2048-activation.yaml"
                ),
            ),
            "qwen3-0.6b-cpu-4096" => (
                MANIFEST,
                include_str!(
                    "../../../../bundles/local-inference/.ryeos/config/ryeos-runtime/model-providers/qwen3-0.6b-cpu-4096.yaml"
                ),
                include_str!(
                    "../../../../bundles/local-inference/.ryeos/config/ryeos-runtime/qwen3-0.6b-cpu-4096-activation.yaml"
                ),
            ),
            other => panic!("add the offered bundle's records for offer `{other}`"),
        }
    }

    /// The fingerprint a signed file's first line names as its signer.
    fn signer_of(source: &str) -> &str {
        source
            .lines()
            .next()
            .and_then(|line| line.rsplit(':').next())
            .expect("signature line")
    }

    const STANDARD_PROFILE: &str =
        include_str!("../../../../bundles/.ryeos/node/init/profiles/standard.yaml");
    const OFFERED_PROFILE: &str =
        include_str!("../../../../bundles/.ryeos/node/init/profiles/local-inference.yaml");

    #[test]
    fn every_shipped_offer_equals_the_offered_bundle_records() {
        // The shipped offers are exactly the ones checked here.
        let shipped: BTreeSet<String> = std::fs::read_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/directive/.ryeos/config/ryeos-runtime/setup-offers"
        ))
        .expect("offer directory")
        .map(|entry| {
            entry
                .expect("entry")
                .path()
                .file_stem()
                .and_then(|stem| stem.to_str())
                .expect("stem")
                .to_string()
        })
        .collect();
        let checked: BTreeSet<String> = OFFERS.iter().map(|(id, _)| id.to_string()).collect();
        assert_eq!(shipped, checked, "every shipped offer is checked");

        let admitted_hosts: Vec<String> =
            serde_json::from_value(
                signed_yaml(STANDARD_PROFILE)["policies"]["external_content"]["managed_activation"]
                    ["limits"]["allowed_https_hosts"]
                    .clone(),
            )
            .expect("standard profile admits activation hosts");
        let offered_classes: BTreeSet<String> =
            signed_yaml(OFFERED_PROFILE)["policies"]["isolation"]["policy"]["host_classes"]
                .as_object()
                .expect("offered bundle profile host classes")
                .keys()
                .cloned()
                .collect();

        for (offer_id, source) in OFFERS {
            let offer = SetupOffer::from_value(offer_id, signed_yaml(source))
                .unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(
                offer.category.as_deref(),
                Some(SETUP_OFFER_CONFIG_PREFIX),
                "{offer_id}"
            );
            let (manifest, provider_source, activation_source) = offered_bundle_records(offer_id);
            let manifest = signed_yaml(manifest);
            assert_eq!(manifest["name"], offer.bundle.name.as_str(), "{offer_id}");
            assert_eq!(
                manifest["version"],
                offer.bundle.version.as_str(),
                "{offer_id}"
            );
            for signed in [provider_source, activation_source] {
                assert_eq!(
                    signer_of(signed),
                    offer.bundle.publisher_fingerprint,
                    "{offer_id}: the offered records are signed by the offered publisher"
                );
            }

            let provider: ProviderConfig =
                serde_json::from_value(signed_yaml(provider_source)).expect("provider record");
            provider
                .validate(&format!(" for '{}'", offer.provider.id))
                .unwrap_or_else(|error| panic!("{error:#}"));
            offer
                .check_provider(&provider)
                .unwrap_or_else(|error| panic!("{offer_id}: {error}"));
            let projection = provider.setup_projection(&offer.provider.id).unwrap();
            assert_eq!(projection.display_name, offer.display_name, "{offer_id}");

            let activation = signed_yaml(activation_source);
            offer
                .check_activation(&activation)
                .unwrap_or_else(|error| panic!("{offer_id}: {error}"));
            assert_eq!(
                format!("config:ryeos-runtime/{offer_id}-activation"),
                offer.activation.config_ref
            );
            assert_eq!(
                activation["consumer_ref"].as_str(),
                Some(format!("worker:local-inference/{offer_id}").as_str()),
                "{offer_id}"
            );

            for host in offer.fetch_hosts() {
                assert!(
                    admitted_hosts.contains(&host),
                    "{offer_id}: host `{host}` is admitted by the standard node policy"
                );
            }
            let classes: BTreeSet<String> = offer.host_classes.iter().cloned().collect();
            assert_eq!(
                classes, offered_classes,
                "{offer_id}: the offer admits the host classes the offered bundle's profile does"
            );
        }
    }

    fn fixture() -> SetupOffer {
        SetupOffer::from_value("fixture", signed_yaml(OFFERS[0].1)).expect("offer")
    }

    #[test]
    fn an_activation_that_differs_from_the_offer_is_refused() {
        let offer = fixture();
        let activation = signed_yaml(offered_bundle_records(OFFERS[0].0).2);
        offer.check_activation(&activation).expect("matches");

        let mut moved = activation.clone();
        moved["sources"][0]["url"] = Value::from("https://example.invalid/other.tar.gz");
        assert!(offer.check_activation(&moved).unwrap_err().contains("URL"));

        let mut redigested = activation.clone();
        redigested["sources"][1]["sha256"] = Value::from("0".repeat(64));
        assert!(
            offer
                .check_activation(&redigested)
                .unwrap_err()
                .contains("digest")
        );

        let mut grown = activation.clone();
        grown["sources"][3]["maximum_compressed_bytes"] = Value::from(1u64 << 40);
        assert!(offer.check_activation(&grown).unwrap_err().contains("byte"));

        let mut extra = activation;
        let added = extra["sources"][0].clone();
        extra["sources"].as_array_mut().unwrap().push(added);
        assert!(
            offer
                .check_activation(&extra)
                .unwrap_err()
                .contains("archives")
        );
    }

    fn test_support_offer() -> Value {
        let mut value = signed_yaml(OFFERS[0].1);
        value["test_support"] = Value::Bool(true);
        value["activation"]["archives"][0]["url"] =
            Value::from("https://127.0.0.1:8443/runtime.tar.gz");
        value
    }

    #[cfg(not(feature = "test-support"))]
    #[test]
    fn a_production_build_refuses_a_test_support_offer_at_load() {
        let error = SetupOffer::from_value("fixture", test_support_offer()).unwrap_err();
        assert!(error.contains("test-support offer"), "{error}");
        // Without the flag, a loopback port is refused like any port.
        let mut value = test_support_offer();
        value["test_support"] = Value::Bool(false);
        assert!(
            SetupOffer::from_value("fixture", value)
                .unwrap_err()
                .contains("port")
        );
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_test_support_offer_may_name_only_a_loopback_address_with_a_port() {
        SetupOffer::from_value("fixture", test_support_offer()).expect("loopback offer");
        for refused in [
            "http://127.0.0.1:8443/runtime.tar.gz",
            "https://releases.example.test:8443/runtime.tar.gz",
            "https://10.0.0.1:8443/runtime.tar.gz",
            "https://localhost:8443/runtime.tar.gz",
        ] {
            let mut value = test_support_offer();
            value["activation"]["archives"][0]["url"] = Value::from(refused);
            assert!(
                SetupOffer::from_value("fixture", value).is_err(),
                "{refused}"
            );
        }
        // An offer that is not a test-support offer gets no loopback port.
        let mut value = test_support_offer();
        value["test_support"] = Value::Bool(false);
        assert!(SetupOffer::from_value("fixture", value).is_err());
    }

    #[test]
    fn an_invalid_offer_is_refused_at_load() {
        let base = signed_yaml(OFFERS[0].1);
        for (path, value, expected) in [
            (
                vec!["schema"],
                Value::from("ryeos.setup_offer.v0"),
                "schema",
            ),
            (
                vec!["bundle", "publisher_fingerprint"],
                Value::from("fp:abc"),
                "publisher_fingerprint",
            ),
            (
                vec!["provider", "context_window"],
                Value::from(0),
                "context_window",
            ),
            (
                vec!["host_classes"],
                Value::from(Vec::<String>::new()),
                "host_classes",
            ),
            (
                vec!["activation", "redirect_hosts"],
                Value::from(vec!["Example.COM"]),
                "redirect host",
            ),
            (
                vec!["activation", "config_ref"],
                Value::from("worker:x"),
                "config_ref",
            ),
        ] {
            let mut value_doc = base.clone();
            let mut slot = &mut value_doc;
            for key in &path {
                slot = &mut slot[*key];
            }
            *slot = value;
            let error = SetupOffer::from_value("fixture", value_doc).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        let mut insecure = base;
        insecure["activation"]["archives"][0]["url"] = Value::from("http://github.com/a.tar.gz");
        assert!(
            SetupOffer::from_value("fixture", insecure)
                .unwrap_err()
                .contains("HTTPS")
        );
    }
}
