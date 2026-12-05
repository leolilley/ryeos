//! The admission token files a node retains, as far as request and launch
//! authority read them: their format version, where they live, and the
//! membership class a claimed token kept.

use std::path::{Path, PathBuf};

/// Format version of an admission token record. A record of any other
/// version is refused, never read.
pub const ADMISSION_TOKEN_FORMAT_VERSION: u32 = 3;

/// Directory of the node's admission token records under `app_root`.
pub fn admission_tokens_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("tokens")
}

/// What request authentication reads from a claimed token file: its format,
/// its hash and the membership class it kept.
#[derive(serde::Deserialize)]
struct RetainedTokenRecord {
    version: u32,
    token_hash: String,
    #[serde(default)]
    membership_class: Option<String>,
}

/// The membership class retained on the claimed admission token that a
/// grant's `granted_by` (`admission:<first 12 hex of the token hash>`) names.
/// Exactly one claimed token file must carry that hash prefix, signed by this
/// node, in the current token format, with its stored hash matching its file name and a class.
/// Anything else is refused with the reason, so a missing, altered, ambiguous
/// or classless record never yields a class.
pub fn retained_membership_class(
    app_root: &Path,
    granted_by: &str,
    node_identity: &crate::identity::NodeIdentity,
) -> Result<String, String> {
    let prefix = granted_by
        .strip_prefix("admission:")
        .filter(|prefix| !prefix.is_empty() && prefix.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| format!("grant issuer `{granted_by}` does not name an admission token"))?;
    let entries = std::fs::read_dir(admission_tokens_dir(app_root))
        .map_err(|_| format!("no claimed admission token `{prefix}` is retained"))?;
    let mut named = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| format!("read the retained admission tokens: {error}"))?
            .path();
        let is_named = path
            .extension()
            .is_some_and(|extension| extension == "claimed")
            && path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem.starts_with(prefix));
        if is_named {
            named.push(path);
        }
    }
    let [path] = named.as_slice() else {
        return Err(if named.is_empty() {
            format!("no claimed admission token `{prefix}` is retained")
        } else {
            format!("more than one claimed admission token carries the hash prefix `{prefix}`")
        });
    };
    let raw = std::fs::read_to_string(path)
        .map_err(|error| format!("read the claimed admission token `{prefix}`: {error}"))?;
    let body = crate::identity::verify_node_signed_toml(&raw, node_identity).map_err(|error| {
        format!("the claimed admission token `{prefix}` is not signed by this node: {error}")
    })?;
    let record: RetainedTokenRecord = toml::from_str(&body).map_err(|error| {
        format!("the claimed admission token `{prefix}` is unreadable: {error}")
    })?;
    if record.version != ADMISSION_TOKEN_FORMAT_VERSION {
        return Err(format!(
            "the claimed admission token `{prefix}` is format version {}, which predates membership classes",
            record.version
        ));
    }
    if path.file_stem().and_then(|stem| stem.to_str()) != Some(record.token_hash.as_str()) {
        return Err(format!(
            "the claimed admission token `{prefix}` does not match its file name"
        ));
    }
    match record.membership_class {
        Some(class) if !class.is_empty() => Ok(class),
        _ => Err(format!(
            "the claimed admission token `{prefix}` records no membership class"
        )),
    }
}

// ── The durable record of who was admitted ───────────────────────────────

/// Directory of the node's admitted-member records under `app_root`. One
/// node-signed record per key an admission token ever admitted, named by the
/// key's fingerprint. It outlives the key's grant: revoking, removing or
/// losing the grant never erases that the key was admitted, or into which
/// membership class.
pub fn admission_members_dir(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("admission")
        .join("members")
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmittedMemberRecord {
    fingerprint: String,
    membership_class: String,
    /// `pid:v1:` text of the principal the key belonged to when it was
    /// admitted. The class stays with the principal: a key that is later
    /// retired from that principal's record still leaves the principal a
    /// member.
    principal: String,
}

/// Record that the key `fingerprint` (bare hex), owned by `principal`
/// (`pid:v1:` text), was admitted into membership class `class`. Written when
/// a token is redeemed, before the grant.
pub fn record_admitted_member(
    app_root: &Path,
    node_identity: &crate::identity::NodeIdentity,
    fingerprint: &str,
    class: &str,
    principal: &str,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    anyhow::ensure!(
        !principal.is_empty(),
        "an admitted member is recorded with its principal"
    );
    let dir = admission_members_dir(app_root);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("create the admitted-member directory {}", dir.display()))?;
    let body = toml::to_string(&AdmittedMemberRecord {
        fingerprint: fingerprint.to_owned(),
        membership_class: class.to_owned(),
        principal: principal.to_owned(),
    })
    .context("serialize the admitted-member record")?;
    let signed = crate::identity::sign_node_toml(&body, node_identity);
    lillux::atomic_write_private(&dir.join(format!("{fingerprint}.toml")), signed.as_bytes())
        .map_err(|error| anyhow::anyhow!("write the admitted-member record: {error}"))
}

/// Every key an admission token ever admitted, with its membership class and
/// the principal it belonged to at admission, in fingerprint order. A missing directory is no admissions. Any record that is
/// unreadable, unsigned, edited or misnamed refuses the whole read: an
/// admission that cannot be judged is never read as "not a member".
pub fn admitted_members(
    app_root: &Path,
    node_identity: &crate::identity::NodeIdentity,
) -> Result<Vec<(String, String, String)>, String> {
    let dir = admission_members_dir(app_root);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("read the admitted-member records: {error}")),
    };
    let mut members = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| format!("read the admitted-member records: {error}"))?
            .path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let stem = name
            .strip_suffix(".toml")
            .ok_or_else(|| format!("`{name}` is not an admitted-member record"))?;
        let raw = std::fs::read_to_string(&path)
            .map_err(|error| format!("read the admitted-member record `{name}`: {error}"))?;
        let body = crate::identity::verify_node_signed_toml(&raw, node_identity)
            .map_err(|error| format!("admitted-member record `{name}` is not sound: {error}"))?;
        let record: AdmittedMemberRecord = toml::from_str(&body)
            .map_err(|error| format!("admitted-member record `{name}` is unreadable: {error}"))?;
        if record.fingerprint != stem
            || record.membership_class.is_empty()
            || record.principal.is_empty()
        {
            return Err(format!("admitted-member record `{name}` is malformed"));
        }
        members.push((
            record.fingerprint,
            record.membership_class,
            record.principal,
        ));
    }
    members.sort();
    Ok(members)
}
