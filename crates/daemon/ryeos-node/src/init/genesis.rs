//! The node's genesis: who holds the first grants, under which role items.
//!
//! A first initialization writes one record, signed by the node key, naming
//! the node's own identity and key with the role its key holds, and each
//! identity that ran first run with its key, the role it holds and the
//! custody it stated for that key. Init then writes one grant per entry,
//! naming the role. A holder's grant also names each offline operation as a
//! direct capability: offline operations are judged before the node's
//! bundles are read, so a role cannot give them. Genesis is the only place a first
//! grant comes from; every later grant is issued by an act. The record never
//! changes: an initialization that would write a different one is refused.

use std::path::Path;

use anyhow::{Context, Result, bail};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use ryeos_engine::trust::{TrustStore, compute_fingerprint};
use ryeos_node_runtime::condition::{Condition, CustodyProof, KeyCustody};
use ryeos_node_runtime::identity::{
    AuthorizedBy, GrantCapability, GrantContent, GrantExpiry, GrantTerms, Issuance, WildcardPolicy,
};
pub use ryeos_node_runtime::node_genesis::{
    GenesisHolder, GenesisNode, NODE_GENESIS_SCHEMA, NodeGenesis, read_node_genesis,
};
use ryeos_node_runtime::node_genesis::{
    NodeGenesisDocument, canonical_body, encode_signature, node_genesis_path,
};
use ryeos_node_runtime::node_policy::generation::GenesisRoles;
use ryeos_node_runtime::role::Role;
use ryeos_state::principal_id::PrincipalId;

/// The label every genesis grant carries; display text only.
const GENESIS_GRANT_LABEL: &str = "genesis";

/// Write `genesis`, signed by `node_key`. A record already present that
/// equals it is left as it is; one that differs is refused, and nothing is
/// written.
pub fn write_node_genesis(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    genesis: &NodeGenesis,
) -> Result<()> {
    genesis.validate()?;
    if let Some(recorded) = read_node_genesis(app_root, &node_key.public_key())? {
        if &recorded == genesis {
            return Ok(());
        }
        bail!(
            "genesis_mismatch: this node's genesis at {} names other holders or roles than \
             this initialization would; a genesis never changes",
            node_genesis_path(app_root).display()
        );
    }
    let signature = encode_signature(&node_key.sign(canonical_body(genesis)?.as_bytes()));
    let bytes = serde_json::to_vec_pretty(&NodeGenesisDocument {
        body: genesis.clone(),
        signature,
    })?;
    let path = node_genesis_path(app_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    lillux::atomic_write(&path, &bytes)
        .map_err(|error| anyhow::anyhow!("write genesis {}: {error}", path.display()))
}

/// The custody rule a first holder's grant carries: the custody condition
/// the holder's role item names, read from the installed item, so a change
/// to the role's rule changes what new genesis grants say. It is a rule, not
/// the holder's own custody, so a grant passed on from it can be met by a
/// receiver held elsewhere than the holder; the holder's own custody is
/// stated on the grant's issuance. A role that names no custody condition
/// gives none; one whose entries name different custody conditions is
/// refused, since the grant could state only one of them.
pub fn first_holder_custody_rule(role: &Role) -> Result<Option<Condition>> {
    let mut rule: Option<&Condition> = None;
    for condition in role
        .capabilities
        .iter()
        .flat_map(|capability| &capability.conditions)
        .filter(|condition| matches!(condition, Condition::Custody { .. }))
    {
        match rule {
            Some(seen) if seen != condition => bail!(
                "profile_genesis_role_custody_ambiguous: role `{}` names more than one custody \
                 condition; a first holder's grant states one",
                role.name
            ),
            _ => rule = Some(condition),
        }
    }
    Ok(rule.cloned())
}

/// Read the role item `name` as an installed bundle provides it.
pub fn read_installed_role(app_root: &Path, name: &str) -> Result<Role> {
    let path = installed_role_path(app_root, name)?.with_context(|| {
        format!("profile_genesis_role_unknown: no installed bundle provides role `{name}`")
    })?;
    let text = lillux::read_regular_file_bounded_no_follow(&path, ROLE_ITEM_MAX_BYTES)
        .with_context(|| format!("read role item {}", path.display()))?;
    let body: serde_yaml::Value = serde_yaml::from_slice(&text)
        .with_context(|| format!("role item {} is not YAML", path.display()))?;
    Role::parse(name, &body)
        .map_err(|error| anyhow::anyhow!("profile_genesis_role_invalid: role `{name}`: {error}"))
}

const ROLE_ITEM_MAX_BYTES: u64 = 1024 * 1024;

/// The scope a first holder holds to unlock the node's own keys at start.
pub const KEY_UNLOCK_SCOPE: &str = "ryeos.offline.node.keys.unlock";

/// The services whose item declares `exact_grant`: a wildcard entry never
/// meets them, so a first holder holds each by an exact entry that counts only
/// when the request shows the `local_socket` fact.
pub const EXACT_LOCAL_SERVICE_CAPABILITIES: [&str; 10] = [
    "ryeos.execute.service.external-content/stranded",
    "ryeos.execute.service.external-content/import-filesystem",
    "ryeos.execute.service.external-content/capture-product",
    "ryeos.execute.service.bundle/verify",
    "ryeos.execute.service.external-content/rebind",
    "ryeos.execute.service.external-content/unregister",
    "ryeos.execute.service.external-content/scrub",
    "ryeos.execute.service.external-content/release",
    "ryeos.execute.service.external-content/bindings",
    "ryeos.execute.service.external-execution/status",
];

/// The scope that admits a node-space role edited by hand on a stopped node,
/// judged at the next start. Kept like the policy apply's scope: it counts
/// only for an edit on this node's own machine.
pub const ROLE_CHANGE_SCOPE: &str = "ryeos.offline.node.role-change";

/// The offline operations as direct capabilities of a first holder's grant,
/// from the operation table: each exact scope at scope any. One that only a
/// request from this node's own machine may ask for is kept by its holder and
/// counts only when the request shows the `local_socket` fact; every other
/// may be passed on and has no condition.
pub fn first_holder_offline_capabilities() -> Vec<GrantCapability> {
    crate::offline_operation::table::operations()
        .iter()
        .map(|spec| {
            let capability = GrantCapability::any(spec.scope());
            if spec.local_socket_only {
                capability
                    .kept()
                    .when(ryeos_node_runtime::condition::Condition::LocalSocket {})
            } else {
                capability
            }
        })
        .chain(EXACT_LOCAL_SERVICE_CAPABILITIES.iter().map(|name| {
            GrantCapability::any(*name)
                .kept()
                .when(ryeos_node_runtime::condition::Condition::LocalSocket {})
        }))
        .chain(std::iter::once(
            GrantCapability::any(ROLE_CHANGE_SCOPE)
                .kept()
                .when(ryeos_node_runtime::condition::Condition::LocalSocket {}),
        ))
        .chain(std::iter::once(
            // Unlocking the node's own keys at start. Nothing reads it until a
            // row adds encrypted node keys; the entry is the grant it asks for.
            GrantCapability::any(KEY_UNLOCK_SCOPE)
                .kept()
                .when(ryeos_node_runtime::condition::Condition::LocalSocket {}),
        ))
        .collect()
}

/// A first holder's grant content: `role`, the offline operations, and
/// `rule`, the role's custody rule. The holder's own custody is stated on the
/// grant's issuance, not here.
pub fn first_holder_content(
    identity: &PrincipalId,
    role: &str,
    rule: Option<&Condition>,
) -> GrantContent {
    GrantContent {
        identity: identity.clone(),
        label: GENESIS_GRANT_LABEL.to_owned(),
        roles: vec![role.to_owned()],
        capabilities: first_holder_offline_capabilities(),
        conditions: rule.into_iter().cloned().collect(),
    }
}

/// Write one genesis grant for `key`, giving `content`, issued by the node
/// and never lapsing. A first holder's grant states the holder's `custody`
/// on its issuance; the node's own grant states none. `request` names the
/// signer's key and the digest of the signed request that asked for it,
/// when one did; otherwise the key's own holder asked by running first run.
#[allow(clippy::too_many_arguments)]
pub fn write_genesis_grant(
    authorized_keys_dir: &Path,
    key: &PublicKey,
    content: &GrantContent,
    custody: Option<KeyCustody>,
    node_identity: &PrincipalId,
    node_key: &Ed25519SigningKey,
    now: &str,
    request: Option<(&str, &str)>,
) -> Result<()> {
    let fingerprint = ryeos_engine::trust::compute_fingerprint(key);
    let key_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key.raw_bytes());
    let issued = match custody {
        Some(custody) => Issuance::genesis(node_identity.clone()).with_receiver_custody(custody),
        None => Issuance::genesis(node_identity.clone()),
    };
    ryeos_node_runtime::identity::write_authorized_key_toml(
        authorized_keys_dir,
        &fingerprint,
        &key_b64,
        content,
        now,
        // At first run there is no signed request: the holder of the first
        // grant asks for it by running first run, and the node admits it. A
        // reset of the node's authorization names the request that asked.
        &GrantTerms {
            expires_at: GrantExpiry::None,
            authorized_by: match request {
                Some((signer, digest)) => {
                    AuthorizedBy::principal_request(signer, Some(digest.to_owned()))
                }
                None => AuthorizedBy::principal_request(&fingerprint, None),
            },
            issued,
        },
        node_key,
        // Genesis grants are the node's first grants and never lapse; the
        // writer admits no expiry only under this policy. Their direct
        // capabilities are exact offline scopes, so no wildcard is written
        // through it.
        WildcardPolicy::AllowBootstrap,
    )
    .with_context(|| format!("write the genesis grant for key {fingerprint}"))?;
    Ok(())
}

/// Write the grants `genesis` names: one for each holder's key, carrying
/// `holder_rule` (the holder role's custody rule) and stating the custody the
/// holder stated, and one for the node's own key. `holder_keys` gives each
/// holder's public key, in the record's order. A grant for a key in `logged`
/// (keys whose genesis entries the authority log already holds) that is
/// already on disk is kept as written, so a resumed first run leaves the
/// digests those entries name true.
pub fn write_genesis_grants(
    authorized_keys_dir: &Path,
    genesis: &NodeGenesis,
    holder_keys: &[PublicKey],
    holder_rule: Option<&Condition>,
    node_key: &Ed25519SigningKey,
    logged: &[String],
) -> Result<()> {
    genesis.validate()?;
    if holder_keys.len() != genesis.holders.len() {
        bail!("genesis_invalid: a public key is needed for every holder");
    }
    std::fs::create_dir_all(authorized_keys_dir)
        .with_context(|| format!("create {}", authorized_keys_dir.display()))?;
    let now = lillux::time::iso8601_now();
    let kept = |key: &PublicKey| {
        let hex = ryeos_engine::trust::compute_fingerprint(key);
        logged.contains(&format!("fp:{hex}"))
            && authorized_keys_dir.join(format!("{hex}.toml")).is_file()
    };
    for (holder, key) in genesis.holders.iter().zip(holder_keys) {
        let fingerprint = format!("fp:{}", ryeos_engine::trust::compute_fingerprint(key));
        if fingerprint != holder.key {
            bail!(
                "genesis_invalid: the key given for holder {} is {fingerprint}",
                holder.key
            );
        }
        if kept(key) {
            continue;
        }
        write_genesis_grant(
            authorized_keys_dir,
            key,
            &first_holder_content(&holder.identity, &holder.role, holder_rule),
            Some(holder.custody),
            &genesis.node.identity,
            node_key,
            &now,
            None,
        )?;
    }
    if kept(&node_key.public_key()) {
        return Ok(());
    }
    write_genesis_grant(
        authorized_keys_dir,
        &node_key.public_key(),
        &GrantContent {
            identity: genesis.node.identity.clone(),
            label: GENESIS_GRANT_LABEL.to_owned(),
            roles: vec![genesis.node.role.clone()],
            capabilities: Vec::new(),
            conditions: Vec::new(),
        },
        None,
        &genesis.node.identity,
        node_key,
        &now,
        None,
    )
}

/// What a first initialization's genesis is made from.
pub(super) struct FirstGenesis<'a> {
    pub app_root: &'a Path,
    /// The selected profile's genesis roles; a profile that names none is
    /// refused.
    pub roles: Option<&'a GenesisRoles>,
    /// The node's trust as initialization leaves it, which names both keys'
    /// identities.
    pub trust: &'a TrustStore,
    pub node_key: &'a Ed25519SigningKey,
    /// The key of the identity that ran first run.
    pub holder_key: &'a PublicKey,
    /// Where that identity said its key is held.
    pub holder_custody: KeyCustody,
    /// More identities to name as holders (`ryeos init --holder`).
    pub extra_holders: &'a [GenesisHolderKey],
    /// The node's state lock, under which the authority log is written.
    pub state_lock: &'a ryeos_node_runtime::state_lock::StateLock,
    /// The profile's authority log envelope window, in seconds.
    /// The retention the profile's authority log section declares; its
    /// envelope window is the one each head signs.
    pub log_retention: ryeos_node_runtime::authority_log::trim::Retention,
}

/// Write the node's genesis and the grants it names. Runs on a first
/// initialization, after the bundles are installed and the keys are
/// recorded: the roles the profile names must be role items installed by
/// then, and the custody stated for the holder's key must agree with what
/// the node finds and with what a pinned record states.
pub(super) fn write_first_genesis(first: FirstGenesis<'_>) -> Result<()> {
    let roles = first.roles.context(
        "profile_genesis_role_missing: the selected node profile names no genesis_roles; a \
         first initialization needs the role its first holder's grant names and the role the \
         node's own grant names",
    )?;
    for (whose, role) in [("first_holder", &roles.first_holder), ("node", &roles.node)] {
        ryeos_node_runtime::grant_body::validate_roles(std::slice::from_ref(role)).map_err(
            |error| anyhow::anyhow!("profile_genesis_role_unknown: genesis_roles.{whose}: {error}"),
        )?;
        if installed_role_path(first.app_root, role)?.is_none() {
            bail!(
                "profile_genesis_role_unknown: genesis_roles.{whose} names role `{role}`, which \
                 no installed bundle provides"
            );
        }
    }
    let holder_rule =
        first_holder_custody_rule(&read_installed_role(first.app_root, &roles.first_holder)?)?;
    let node_fp = compute_fingerprint(&first.node_key.public_key());
    let mut holders = vec![(first.holder_key.clone(), first.holder_custody)];
    holders.extend(
        first
            .extra_holders
            .iter()
            .map(|holder| (holder.key.clone(), holder.custody)),
    );
    let mut seen = vec![node_fp.clone()];
    let mut entries = Vec::with_capacity(holders.len());
    for (key, custody) in &holders {
        let holder_fp = compute_fingerprint(key);
        if seen.contains(&holder_fp) {
            bail!(
                "genesis_holder_duplicate: the key fp:{holder_fp} is named twice, or is the node's \
                 own key; each holder is one identity's key"
            );
        }
        seen.push(holder_fp.clone());
        require_custody_agrees(first.app_root, &node_fp, first.trust, &holder_fp, *custody)?;
        // A key with no pinned record is its own identity, the one a record
        // it later roots would incept.
        entries.push(GenesisHolder {
            identity: identity_of_key(first.trust, &holder_fp)?,
            key: format!("fp:{holder_fp}"),
            role: roles.first_holder.clone(),
            custody: *custody,
        });
    }
    let genesis = NodeGenesis {
        schema: NODE_GENESIS_SCHEMA.to_owned(),
        node: GenesisNode {
            identity: identity_of_key(first.trust, &node_fp)?,
            key: format!("fp:{node_fp}"),
            role: roles.node.clone(),
        },
        holders: entries,
    };
    write_node_genesis(first.app_root, first.node_key, &genesis)?;
    let authorized_keys_dir = first
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys");
    let logged = logged_genesis_keys(
        first.app_root,
        first.state_lock,
        first.node_key,
        &first.log_retention,
    )?;
    write_genesis_grants(
        &authorized_keys_dir,
        &genesis,
        &holders
            .iter()
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>(),
        holder_rule.as_ref(),
        first.node_key,
        &logged,
    )?;
    write_genesis_log(
        first.app_root,
        first.state_lock,
        first.node_key,
        &first.log_retention,
        &genesis,
        &authorized_keys_dir,
    )
}

/// The keys whose genesis grant entries the authority log already holds: a
/// first run that crashed after logging them resumes with their grants kept.
fn logged_genesis_keys(
    app_root: &Path,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    node_key: &Ed25519SigningKey,
    retention: &ryeos_node_runtime::authority_log::trim::Retention,
) -> Result<Vec<String>> {
    let entries = ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root,
        held: state_lock,
        node_key,
        retention: Some(retention),
        now: unix_now()?,
    }
    .entries()?;
    Ok(entries
        .iter()
        .filter(|entry| entry.envelope.kind == GENESIS_GRANT_KIND)
        .filter_map(|entry| entry.body.as_ref()?.act.get("key")?.as_str())
        .map(str::to_owned)
        .collect())
}

fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("the clock is before 1970")?
        .as_secs())
}

/// The authority log's first entries: one grant issue per genesis grant,
/// the node's own first, each performed by the node, its `after` the digest
/// of the grant file it issued. A resumed first run appends the entries a
/// crash left out; a log whose entries are not a prefix of these, or whose
/// entries name a digest that is not the grant file's on disk, is refused.
pub(super) fn write_genesis_log(
    app_root: &Path,
    state_lock: &ryeos_node_runtime::state_lock::StateLock,
    node_key: &Ed25519SigningKey,
    retention: &ryeos_node_runtime::authority_log::trim::Retention,
    genesis: &NodeGenesis,
    authorized_keys_dir: &Path,
) -> Result<()> {
    use ryeos_node_runtime::authority_log::Body;
    let now = unix_now()?;
    let mut expected = Vec::with_capacity(genesis.holders.len() + 1);
    for (identity, key, role) in std::iter::once((
        &genesis.node.identity,
        &genesis.node.key,
        &genesis.node.role,
    ))
    .chain(
        genesis
            .holders
            .iter()
            .map(|holder| (&holder.identity, &holder.key, &holder.role)),
    ) {
        let file =
            authorized_keys_dir.join(format!("{}.toml", key.strip_prefix("fp:").unwrap_or(key)));
        let bytes = std::fs::read(&file)
            .with_context(|| format!("read the genesis grant {}", file.display()))?;
        expected.push(Body {
            actor: genesis.node.identity.clone(),
            subject: Some(identity.clone()),
            act: serde_json::json!({"issue": "genesis", "key": key, "role": role}),
            before: None,
            after: Some(lillux::cas::sha256_hex(&bytes)),
        });
    }
    ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root,
        held: state_lock,
        node_key,
        retention: Some(retention),
        now,
    }
    .genesis(expected)
    .map_err(|refusal| anyhow::anyhow!("{refusal}"))?;
    Ok(())
}

/// The retention a profile's authority log section declares.
pub(super) fn profile_log_retention(
    policies: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<ryeos_node_runtime::authority_log::trim::Retention> {
    use ryeos_node_runtime::node_policy::sections::authority_log::{
        AuthorityLogPolicy, SECTION_NAME,
    };
    let body = policies.get(SECTION_NAME).with_context(|| {
        format!("node_policy_section_missing: the profile declares no `{SECTION_NAME}` section")
    })?;
    Ok(AuthorityLogPolicy::from_value(body)?.retention())
}

/// Log the grants already on disk for a fixture node, with the exact function
/// `ryeos init` logs its genesis grants with. The fixture writes the grant
/// files, a test calls this before the node's completion is sealed, and the
/// log then holds one genesis entry per grant, the node's own first.
#[cfg(feature = "test-support")]
pub fn log_fixture_genesis(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    node: (&PrincipalId, &str),
    holders: &[(&PrincipalId, &str)],
    retention: &ryeos_node_runtime::authority_log::trim::Retention,
) -> Result<()> {
    let genesis = NodeGenesis {
        schema: NODE_GENESIS_SCHEMA.to_owned(),
        node: GenesisNode {
            identity: node.0.clone(),
            key: format!("fp:{}", node.1),
            role: "node".to_owned(),
        },
        holders: holders
            .iter()
            .map(|holder| GenesisHolder {
                identity: holder.0.clone(),
                key: format!("fp:{}", holder.1),
                role: "first-holder".to_owned(),
                custody: KeyCustody::NodeVolumeFile,
            })
            .collect(),
    };
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(app_root),
    )?;
    write_genesis_log(
        app_root,
        &lock,
        node_key,
        retention,
        &genesis,
        &app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/auth/authorized_keys"),
    )
}

/// The kind of a genesis grant's log entry.
pub use ryeos_node_runtime::act_applier::GENESIS_GRANT_KIND;

/// One more holder named at first init: a public key read from a file
/// outside the app root, and the custody stated for it.
pub struct GenesisHolderKey {
    pub key: PublicKey,
    pub custody: KeyCustody,
}

impl std::fmt::Debug for GenesisHolderKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GenesisHolderKey")
            .field("fingerprint", &compute_fingerprint(&self.key))
            .field("custody", &self.custody)
            .finish()
    }
}

/// The largest public key file read.
const MAX_HOLDER_KEY_BYTES: u64 = 16 * 1024;

impl GenesisHolderKey {
    /// Read `<public key file>=<custody>`. The file is an absolute path
    /// outside `app_root` to an Ed25519 public key in the SPKI PEM form
    /// `ryeos key` writes; anything else is refused.
    pub fn read(spec: &str, app_root: &Path) -> Result<Self> {
        let (path, word) = spec.rsplit_once('=').context(
            "genesis_holder_custody_missing: --holder takes `<public key file>=<custody>`",
        )?;
        let custody = parse_key_custody(word)?;
        if custody == KeyCustody::NodeVolumeFile {
            bail!(
                "genesis_custody_conflicts_with_node: a --holder key is held off the node; \
                 node_volume_file is only found by the node"
            );
        }
        let path = Path::new(path);
        if !path.is_absolute() {
            bail!("genesis_holder_key_path_invalid: --holder must name an absolute path");
        }
        let real = std::fs::canonicalize(path).with_context(|| {
            format!(
                "genesis_holder_key_path_invalid: resolve {}",
                path.display()
            )
        })?;
        if let Ok(root) = std::fs::canonicalize(app_root)
            && real.starts_with(&root)
        {
            bail!(
                "genesis_holder_key_path_invalid: the holder key {} is inside the app root {}",
                path.display(),
                root.display()
            );
        }
        let bytes = lillux::read_regular_file_bounded_no_follow(path, MAX_HOLDER_KEY_BYTES)
            .map_err(|error| {
                anyhow::anyhow!(
                    "genesis_holder_key_path_invalid: read {}: {error}",
                    path.display()
                )
            })?;
        Ok(Self {
            key: parse_holder_public_key(&bytes)?,
            custody,
        })
    }
}

/// An Ed25519 public key in SPKI PEM, refused unless it decodes exactly and
/// is not a weak (small-order) key.
fn parse_holder_public_key(bytes: &[u8]) -> Result<PublicKey> {
    let pem = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("genesis_holder_key_invalid: the key file is not text"))?;
    let key = PublicKey::from_public_key_pem(pem).map_err(|error| {
        anyhow::anyhow!("genesis_holder_key_invalid: not an Ed25519 SPKI public key PEM: {error}")
    })?;
    Ok(key)
}

/// Refuse a stated custody that differs from what the node finds for the
/// key, or from what the key's pinned record states. A key file on the
/// node's volume is stated only where the node finds it.
fn require_custody_agrees(
    app_root: &Path,
    node_fp: &str,
    trust: &TrustStore,
    holder_fp: &str,
    stated: KeyCustody,
) -> Result<()> {
    let found =
        match ryeos_node_runtime::condition::key_custody(app_root, node_fp, trust, holder_fp, None)
        {
            Some((found, CustodyProof::FoundByNode)) => Some(found),
            _ => None,
        };
    match found {
        Some(found) if found != stated => bail!(
            "genesis_custody_conflicts_with_node: the holder key fp:{holder_fp} is stated as {} \
             but the node finds it as {}",
            custody_word(stated),
            custody_word(found)
        ),
        None if stated == KeyCustody::NodeVolumeFile => bail!(
            "genesis_custody_conflicts_with_node: the holder key fp:{holder_fp} is stated as \
             node_volume_file but the node finds no key file of it on its volume"
        ),
        _ => {}
    }
    if let Some(record) = trust.stated_custody(holder_fp)
        && record != stated
    {
        bail!(
            "genesis_custody_conflicts_with_record: the holder key fp:{holder_fp} is stated as {} \
             and its pinned record states {}",
            custody_word(stated),
            custody_word(record)
        );
    }
    Ok(())
}

fn custody_word(custody: KeyCustody) -> String {
    serde_json::to_value(custody)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{custody:?}"))
}

/// The custody a command line names, by its data word (`file`,
/// `hardware_store`, ...). `unknown` is no custody and is refused.
pub fn parse_key_custody(word: &str) -> Result<KeyCustody> {
    let custody: KeyCustody = serde_json::from_value(serde_json::Value::String(word.to_owned()))
        .map_err(|_| {
            anyhow::anyhow!("genesis_holder_custody_missing: `{word}` is not a custody")
        })?;
    if custody == KeyCustody::Unknown {
        bail!("genesis_holder_custody_missing: `{word}` states no custody");
    }
    Ok(custody)
}

/// The roles a first run needs installed before genesis can be written: the
/// roles the first grants name and the roles the node's caller-role policy
/// names.
pub(super) fn roles_needed_before_genesis(
    roles: &GenesisRoles,
    policies: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<Vec<String>> {
    use ryeos_node_runtime::node_policy::sections::caller_roles;
    let mut needed = vec![roles.first_holder.clone(), roles.node.clone()];
    if let Some(body) = policies.get(caller_roles::SECTION_NAME) {
        let policy = caller_roles::read(body)?;
        needed.extend(
            policy
                .named_roles()
                .into_iter()
                .map(|(_, role)| role.to_owned()),
        );
    }
    Ok(needed)
}

/// Every role the profile's `caller_roles` section names is a role item an
/// installed bundle provides: a generation naming one the node lacks never
/// goes live, here at init as at the daemon's start. Runs on every
/// initialization that writes the profile's generation, after the bundles are
/// installed.
pub(super) fn require_caller_roles_installed(
    app_root: &Path,
    policies: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<()> {
    use ryeos_node_runtime::node_policy::sections::caller_roles;
    let body = policies.get(caller_roles::SECTION_NAME).with_context(|| {
        format!(
            "{}: the selected node profile has no caller_roles section",
            caller_roles::FIELD_MISSING
        )
    })?;
    require_caller_roles_body_installed(app_root, body)
}

/// [`require_caller_roles_installed`] for one `caller_roles` body: also run
/// before a policy apply publishes the section, so a body naming a role the
/// node lacks is refused with nothing written and the node keeps starting on
/// the policy it has.
pub(crate) fn require_caller_roles_body_installed(
    app_root: &Path,
    body: &serde_json::Value,
) -> Result<()> {
    use ryeos_node_runtime::node_policy::sections::caller_roles;
    let policy = caller_roles::read(body)?;
    for (field, role) in policy.named_roles() {
        let Some(path) = installed_role_path(app_root, role)? else {
            bail!(
                "{}: node caller_roles policy `{field}` names role `{role}`, which no installed \
                 bundle provides",
                ryeos_node_runtime::role_gate::CALLER_ROLE_UNKNOWN
            );
        };
        if field == "unknown_key.open" {
            // A role a key gets by asking must bound those grants; the
            // signature was judged when the bundle was installed.
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("read role item {}", path.display()))?;
            let body: serde_yaml::Value = serde_yaml::from_str(
                &text
                    .lines()
                    .filter(|line| !line.starts_with("# ryeos:signed:"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .with_context(|| format!("parse role item {}", path.display()))?;
            let parsed = ryeos_node_runtime::role::Role::parse(role, &body)
                .map_err(|error| anyhow::anyhow!("{}: {error}", error.code()))?;
            ryeos_node_runtime::role_gate::open_grant_bound(&parsed)?;
        }
    }
    Ok(())
}

fn installed_role_path(app_root: &Path, role: &str) -> Result<Option<std::path::PathBuf>> {
    let bundles = app_root.join(ryeos_engine::AI_DIR).join("bundles");
    for bundle in super::installed_bundle_names(app_root)? {
        let path = bundles
            .join(&bundle)
            .join(ryeos_engine::AI_DIR)
            .join("node/roles")
            .join(format!("{role}.yaml"));
        if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn identity_of_key(trust: &TrustStore, fingerprint: &str) -> Result<PrincipalId> {
    ryeos_node_runtime::identity::identity_of_key(trust, fingerprint)
        .with_context(|| format!("the identity of key fp:{fingerprint}"))
}

#[cfg(test)]
#[path = "genesis_tests.rs"]
mod tests;
