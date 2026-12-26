use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;
use lillux::crypto::{KeyAlgorithm, PublicKey};

use crate::grant_body::GrantContent;
use crate::identity::*;

use super::*;

/// Write a node-signed authorized-key TOML entry.
///
/// Used by bootstrap (local operator) and the authorize-key handler
/// (remote delegation). There is exactly one TOML emitter.
///
/// The TOML is signed with the node's signing key. Only the node can
/// create valid authorized keys — remote callers can only request that
/// the node create one.
///
/// ## Wildcard policy
///
/// `wildcard` controls whether wildcard scopes are accepted in `scopes`. See
/// [`WildcardPolicy`] for when each variant is appropriate.
// One argument per authorized_key TOML field; a dozen call sites
// (tests included) enumerate them positionally.
pub fn write_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
    wildcard: WildcardPolicy,
) -> Result<std::path::PathBuf> {
    write_authorized_key_toml_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        node_signing_key,
        wildcard,
        AuthorizedKeySubject::LocalClient,
    )
}

/// Create a delegated local-client grant without replacing any incumbent.
///
/// Online delegation must not be able to alter the semantic class, site
/// constraint, scopes, or label of an already-authorized fingerprint. Class
/// conversion remains an explicit stopped-daemon operation through
/// `reconcile_authorized_key_toml_scopes`.
pub fn create_authorized_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
) -> Result<std::path::PathBuf> {
    create_authorized_key_toml_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        node_signing_key,
        AuthorizedKeySubject::LocalClient,
    )
}

/// The signed bytes of a new grant of any class, for a writer that creates
/// it (none may stand in its place): what [`create_authorized_key_toml_for_subject`]
/// publishes, and what a live act hands the act applier to write with its
/// log entry. A remote subject's origin site must be canonical.
pub fn render_new_authorized_key_toml(
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
    subject: AuthorizedKeySubject<'_>,
) -> Result<String> {
    if let AuthorizedKeySubject::RemoteNode { origin_site_id }
    | AuthorizedKeySubject::RemotePrincipal { origin_site_id } = subject
    {
        validate_canonical_site_id(origin_site_id)
            .context("remote grant origin_site_id is not canonical")?;
    }
    render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        node_signing_key,
        WildcardPolicy::Reject,
        subject,
    )
}

/// Write a node-signed grant for a remote ryeos node. Unlike a normal client
/// grant, this binds the admitted signing key to the node's authenticated site
/// identity. The binding is consumed by remote execution admission; it never
/// comes from an execute request body or header.
pub fn write_authorized_remote_node_key_toml(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    origin_site_id: &str,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
) -> Result<std::path::PathBuf> {
    create_authorized_key_toml_for_subject(
        auth_dir,
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        node_signing_key,
        AuthorizedKeySubject::RemoteNode { origin_site_id },
    )
}

/// Create a node-signed grant of any class without replacing an incumbent.
/// A remote subject's origin site must be canonical. Admission redeems a
/// token through this writer, so the class and origin come from the token.
pub fn create_authorized_key_toml_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
    subject: AuthorizedKeySubject<'_>,
) -> Result<std::path::PathBuf> {
    let signed = render_new_authorized_key_toml(
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        node_signing_key,
        subject,
    )?;
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    directory.ensure_path_binding()?;
    publish_authorized_key_bytes(&directory, fingerprint, signed.as_bytes(), Some(None))?;
    Ok(auth_dir.join(format!("{fingerprint}.toml")))
}

pub(crate) fn write_authorized_key_toml_for_subject(
    auth_dir: &Path,
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
    wildcard: WildcardPolicy,
    subject: AuthorizedKeySubject<'_>,
) -> Result<std::path::PathBuf> {
    let signed = render_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        node_signing_key,
        wildcard,
        subject,
    )?;
    let directory = lillux::PinnedDirectory::open_or_create(auth_dir)?;
    let _lock = directory.lock_exclusive()?;
    publish_authorized_key_bytes(&directory, fingerprint, signed.as_bytes(), None)?;
    Ok(auth_dir.join(format!("{fingerprint}.toml")))
}

pub(crate) fn render_authorized_key_toml_for_subject(
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
    wildcard: WildcardPolicy,
    subject: AuthorizedKeySubject<'_>,
) -> Result<String> {
    if terms.expires_at == GrantExpiry::None
        && !(matches!(subject, AuthorizedKeySubject::LocalClient)
            && wildcard == WildcardPolicy::AllowBootstrap)
    {
        bail!("only the configured operator's grant may be written without an expiry");
    }
    render_ending_authorized_key_toml_for_subject(
        fingerprint,
        public_key_b64,
        content,
        created_at,
        terms,
        None,
        node_signing_key,
        wildcard,
        subject,
    )
}

/// The grant file as signed text, carrying its recorded end when it has one.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_ending_authorized_key_toml_for_subject(
    fingerprint: &str,
    public_key_b64: &str,
    content: &GrantContent,
    created_at: &str,
    terms: &GrantTerms,
    ends_at: Option<u64>,
    node_signing_key: &lillux::crypto::Ed25519SigningKey,
    wildcard: WildcardPolicy,
    subject: AuthorizedKeySubject<'_>,
) -> Result<String> {
    let names = content.capability_names();
    // Reject wildcard delegation unless the policy permits it.
    if wildcard == WildcardPolicy::Reject && names.iter().any(|s| s.contains('*')) {
        bail!(
            "wildcard scopes rejected. \
             Wildcard delegation is only permitted during operator bootstrap. \
             Specify explicit scopes instead."
        );
    }
    content
        .validate()
        .map_err(|error| anyhow::anyhow!("authorized-key grant is not canonical: {error}"))?;
    terms
        .issued
        .validate()
        .map_err(|error| anyhow::anyhow!("authorized-key grant is not canonical: {error}"))?;
    if !crate::grant_body::passes_on_no_role(&terms.issued, content) {
        return Err(AuthorizedKeyError::RoleNotPassable {
            fingerprint: fingerprint.to_owned(),
        }
        .into());
    }
    reject_offline_scope_wildcards(&names)?;
    if let Err(error) = lillux::crypto::Fingerprint::parse(fingerprint) {
        bail!("authorized-key fingerprint must be a lowercase SHA-256 digest: {error}");
    }
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64)
        .context("decode authorized-key public key")?;
    let public_key = lillux::crypto::admit_key(
        PublicKey::from_raw(KeyAlgorithm::Ed25519, &key_bytes)
            .context("decode authorized-key Ed25519 public key")?,
        lillux::crypto::role::AUTHORIZED_KEY,
    )?;
    let computed_fingerprint = public_key.fingerprint().to_hex();
    if computed_fingerprint != fingerprint {
        bail!(
            "authorized-key fingerprint does not match its public key: declared {fingerprint}, computed {computed_fingerprint}"
        );
    }
    if created_at.trim().is_empty() {
        bail!("authorized-key audit fields must not be empty");
    }
    terms.authorized_by.validate()?;

    let (principal_class, origin_site_id) = match subject {
        AuthorizedKeySubject::LocalClient => ("local_client", None),
        AuthorizedKeySubject::RemoteNode { origin_site_id } => {
            ("remote_node", Some(origin_site_id))
        }
        AuthorizedKeySubject::RemotePrincipal { origin_site_id } => {
            ("remote_principal", Some(origin_site_id))
        }
    };
    let body = toml::to_string(&AuthorizedKeyGrantBody {
        schema_version: AUTHORIZED_KEY_SCHEMA_VERSION,
        principal_class,
        origin_site_id,
        fingerprint,
        public_key: format!("ed25519:{public_key_b64}"),
        identity: &content.identity,
        label: &content.label,
        roles: &content.roles,
        conditions: &content.conditions,
        created_at,
        expires_at: terms.expires_at.to_grant_text(),
        ends_at: ends_at.map(lillux::time::iso8601_from_unix_secs),
        capabilities: &content.capabilities,
        issued: &terms.issued,
        authorized_by: &terms.authorized_by,
    })
    .context("serialize authorized-key grant")?;

    Ok(lillux::signature::sign_content(
        &body,
        node_signing_key,
        "#",
        None,
    ))
}

/// Sign a TOML record body with the node key: the body under one leading
/// `#` signature line, the envelope node-signed grant files use.
pub fn sign_node_toml(body: &str, node_identity: &NodeIdentity) -> String {
    lillux::signature::sign_content(body, node_identity.signing_key(), "#", None)
}

/// Verify a TOML record signed by [`sign_node_toml`] and return its body. An
/// unsigned record, one signed by any other key, and one whose body was
/// altered are all refused.
pub fn verify_node_signed_toml(raw: &str, node_identity: &NodeIdentity) -> Result<String> {
    verify_node_signed_toml_with_key(
        raw,
        node_identity.fingerprint(),
        node_identity.verifying_key(),
    )
}

/// [`verify_node_signed_toml`] for a reader that holds only the node's public
/// key and fingerprint, such as a backup verified away from its node.
pub fn verify_node_signed_toml_with_key(
    raw: &str,
    node_fingerprint: &str,
    node_key: &PublicKey,
) -> Result<String> {
    let (body, header) =
        lillux::signature::strip_canonical_signature_with_envelope(raw, "#", None, false)?;
    let header = header.ok_or_else(|| anyhow::anyhow!("unsigned record"))?;
    if header.signer_fingerprint != node_fingerprint {
        bail!("wrong signer");
    }
    if lillux::sha256_hex(body.as_bytes()) != header.content_hash {
        bail!("tampered record");
    }
    lillux::signature::envelope::verify_field(
        node_key,
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        &header.content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
    )
    .map_err(|refusal| anyhow::anyhow!("signature verification failed: {}", refusal.code()))?;
    Ok(body.to_string())
}

pub(crate) fn publish_authorized_key_bytes(
    directory: &lillux::PinnedDirectory,
    fingerprint: &str,
    signed: &[u8],
    expected_file_hash: Option<Option<&str>>,
) -> Result<()> {
    let name = format!("{fingerprint}.toml");
    let expected = directory.open_pinned_regular(std::ffi::OsStr::new(&name), false)?;
    let expected_state = expected
        .as_ref()
        .map(|file| {
            let observation = file.observation()?;
            let bytes = file.read_stable_bounded(&observation, 1024 * 1024)?;
            Ok::<_, anyhow::Error>((observation, bytes))
        })
        .transpose()?;
    match (expected_file_hash, expected_state.as_ref()) {
        (Some(None), Some(_)) => return Err(AuthorizedKeyCreateError::AlreadyExists.into()),
        (Some(Some(_)), None) => bail!("authorized-key grant disappeared during reconciliation"),
        (Some(Some(expected_hash)), Some((_, bytes)))
            if lillux::sha256_hex(bytes) != expected_hash =>
        {
            bail!("authorized-key grant changed during reconciliation")
        }
        _ => {}
    }
    let validation = expected_state.as_ref().map(|(observation, bytes)| {
        let observation = observation.clone();
        let bytes = bytes.clone();
        move |current: &lillux::PinnedRegularFile| {
            let current_observation = current.observation()?;
            if !current_observation.matches_quarantined_incumbent(&observation) {
                bail!("authorized-key grant metadata changed before publication");
            }
            if current.read_stable_bounded(&current_observation, 1024 * 1024)? != bytes {
                bail!("authorized-key grant bytes changed before publication");
            }
            Ok(())
        }
    });
    directory.ensure_path_binding()?;
    let result = match validation {
        Some(validate) => directory.replace_pinned_bytes_if_matches_atomic(
            std::ffi::OsStr::new(&name),
            expected.as_ref(),
            validate,
            signed,
            0o600,
        ),
        None => directory.replace_pinned_bytes_if_matches_atomic(
            std::ffi::OsStr::new(&name),
            None,
            |_| Ok(()),
            signed,
            0o600,
        ),
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.namespace_committed() => {
            tracing::warn!(%error, "authorized-key grant committed; retrying its durability barrier");
            directory.sync().map_err(|sync_error| {
                anyhow::anyhow!(
                    "authorized-key grant was committed, but durability remains uncertain after retrying the directory barrier; do not repeat the mutation blindly: {error}; {sync_error:#}"
                )
            })
        }
        Err(error) => Err(anyhow::anyhow!(error)),
    }
}
