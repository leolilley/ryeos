//! Node-owned resource limits for authenticated UI browser sessions.
//!
//! The UI session store enforces this compiled policy when it admits retained
//! binding attachments, and the seat history stream takes its frame bounds and
//! the seat thread kind from it. Session lifetime, idle timeout, launch-token
//! lifetime and the capability ceiling of every browser session are signed
//! data here as well. The policy has no daemon fallback:
//! registration makes the section a required member of every complete
//! node-policy generation.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "ui_browser_sessions";

/// Most events one replay frame may carry: the cold-replay decoders of the web
/// and terminal clients refuse a longer frame.
pub const MAX_REPLAY_FRAME_EVENTS_CEILING: u32 = 64;

/// Most record bytes one replay frame may carry: half of the smallest client
/// frame buffer (the browser's 16 MiB), which leaves room for the JSON and SSE
/// envelope and string escaping around the records.
pub const MAX_REPLAY_FRAME_BYTES_CEILING: u64 = 8 * 1024 * 1024;

/// Longest browser session lifetime the policy may declare.
pub const SESSION_TTL_SECS_CEILING: u64 = 24 * 60 * 60;

/// Longest launch-token lifetime the policy may declare.
pub const LAUNCH_TOKEN_TTL_SECS_CEILING: u64 = 300;

/// The only schema this section accepts.
pub const CURRENT_SCHEMA: u32 = 8;

/// Longest time a browser may keep the answer to a pre-request: the most any
/// browser honours (Chromium caps it at two hours).
pub const PREFLIGHT_MAX_AGE_SECS_CEILING: u64 = 7200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiBrowserSessionPolicy {
    pub schema: u32,
    /// Absolute lifetime of one browser session, from activation.
    pub session_ttl_secs: u64,
    /// A session with no request for this long is expired.
    pub session_idle_secs: u64,
    /// Lifetime of the single-use launch token a mint returns.
    pub launch_token_ttl_secs: u64,
    /// Capability patterns: the most any browser session on this node may
    /// ever hold. A session's grant is the minter's scopes intersected with
    /// this set.
    pub session_scopes: Vec<String>,
    pub max_session_bootstrap_bytes: u64,
    pub max_live_binding_attachments_per_session: u32,
    pub max_presentations_per_session: u32,
    pub max_surface_instances_per_presentation: u32,
    /// Most picture hashes one session's grant set may hold: pictures a
    /// service run for the session handed it, beyond those its bindings name.
    pub max_art_grants: u32,
    pub shared_presentation: SharedPresentationPolicyLimits,
    pub seat: SeatPolicy,
    /// The origin (`scheme://host[:port]`, no path) a browser reaches this
    /// node at, when that differs from the address the daemon binds: a node
    /// served through a TLS-terminating front. Absent means browsers reach
    /// the bind address over plain http. This is the only input to the launch
    /// URL's origin and to the session cookie's `Secure` attribute; no
    /// request header is trusted for either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_origin: Option<String>,
    /// The origins (`scheme://host[:port]`, no path, no wildcard) allowed to
    /// frame the pages the node serves for the UI. Required: an empty list
    /// is the statement that no site may frame them. There is no daemon
    /// default.
    pub frame_ancestors: Vec<String>,
    /// The other sites' page origins (`scheme://host[:port]`, no path, no
    /// wildcard, no `null`) whose pages a browser may let read this node's
    /// answers and send its signed requests. Required: an empty list is the
    /// statement that no other site's page may. A courtesy to browsers, not a
    /// boundary: it grants no one authority. There is no daemon default.
    pub page_origins: Vec<String>,
    /// Seconds a browser may keep the answer to a pre-request. Required; no
    /// daemon default.
    pub preflight_max_age_secs: u64,
}

/// The seat thread kind a browser session binds, and the bounds of one
/// provisional replay frame of seat history. The kind names a fenced chain
/// kind; the frame bounds must sit below the smallest client decoder limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatPolicy {
    pub kind: String,
    pub max_replay_frame_events: u32,
    pub max_replay_frame_bytes: u64,
}

/// Admission bounds for the signed shared declaration; not renderer defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedPresentationPolicyLimits {
    pub max_declaration_bytes: u64,
    pub max_dialogs: u32,
    pub max_initial_surfaces: u32,
    pub max_label_bytes: u32,
    pub max_mount_id_bytes: u32,
}

impl UiBrowserSessionPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != CURRENT_SCHEMA {
            return Err(crate::node_policy::generation::SectionSchemaStale {
                section: SECTION_NAME.to_owned(),
                stored: self.schema,
                required: CURRENT_SCHEMA,
            }
            .into());
        }
        for (name, value, ceiling) in [
            (
                "session_ttl_secs",
                self.session_ttl_secs,
                SESSION_TTL_SECS_CEILING,
            ),
            (
                "launch_token_ttl_secs",
                self.launch_token_ttl_secs,
                LAUNCH_TOKEN_TTL_SECS_CEILING,
            ),
        ] {
            if value == 0 {
                bail!("UI browser-session {name} must be non-zero");
            }
            if value > ceiling {
                bail!("UI browser-session {name} exceeds the ceiling of {ceiling} seconds");
            }
        }
        if self.session_idle_secs == 0 {
            bail!("UI browser-session session_idle_secs must be non-zero");
        }
        if self.session_idle_secs > self.session_ttl_secs {
            bail!("UI browser-session session_idle_secs must not exceed session_ttl_secs");
        }
        if self.session_scopes.is_empty() {
            bail!(
                "UI browser-session session_scopes must list at least one capability pattern; \
                 an empty ceiling would leave every browser session with no authority"
            );
        }
        for scope in &self.session_scopes {
            ryeos_runtime::authorizer::validate_scope_pattern(scope).map_err(|reason| {
                anyhow::anyhow!("UI browser-session session_scopes entry is invalid: {reason}")
            })?;
        }
        if self.max_live_binding_attachments_per_session == 0 {
            bail!("UI browser-session max_live_binding_attachments_per_session must be non-zero");
        }
        for (name, value) in [
            (
                "max_session_bootstrap_bytes",
                self.max_session_bootstrap_bytes,
            ),
            (
                "max_presentations_per_session",
                u64::from(self.max_presentations_per_session),
            ),
            (
                "max_surface_instances_per_presentation",
                u64::from(self.max_surface_instances_per_presentation),
            ),
            ("max_art_grants", u64::from(self.max_art_grants)),
            (
                "shared_presentation.max_declaration_bytes",
                self.shared_presentation.max_declaration_bytes,
            ),
            (
                "shared_presentation.max_dialogs",
                u64::from(self.shared_presentation.max_dialogs),
            ),
            (
                "shared_presentation.max_label_bytes",
                u64::from(self.shared_presentation.max_label_bytes),
            ),
            (
                "shared_presentation.max_mount_id_bytes",
                u64::from(self.shared_presentation.max_mount_id_bytes),
            ),
        ] {
            if value == 0 {
                bail!("UI browser-session {name} must be non-zero");
            }
        }
        if self.seat.kind.trim().is_empty() || self.seat.kind.trim() != self.seat.kind {
            bail!("UI browser-session seat.kind must be a non-empty trimmed kind name");
        }
        for (name, value) in [
            (
                "seat.max_replay_frame_events",
                u64::from(self.seat.max_replay_frame_events),
            ),
            (
                "seat.max_replay_frame_bytes",
                self.seat.max_replay_frame_bytes,
            ),
        ] {
            if value == 0 {
                bail!("UI browser-session {name} must be non-zero");
            }
        }
        if self.seat.max_replay_frame_events > MAX_REPLAY_FRAME_EVENTS_CEILING {
            bail!(
                "UI browser-session seat.max_replay_frame_events exceeds the client decoder limit of {MAX_REPLAY_FRAME_EVENTS_CEILING}"
            );
        }
        if self.seat.max_replay_frame_bytes > MAX_REPLAY_FRAME_BYTES_CEILING {
            bail!(
                "UI browser-session seat.max_replay_frame_bytes exceeds the client frame budget of {MAX_REPLAY_FRAME_BYTES_CEILING}"
            );
        }
        if let Some(origin) = &self.public_origin {
            validate_public_origin(origin)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for origin in &self.frame_ancestors {
            validate_frame_ancestor(origin)?;
            if !seen.insert(origin.as_str()) {
                bail!("UI browser-session frame_ancestors lists `{origin}` twice");
            }
        }
        let mut seen_pages = std::collections::BTreeSet::new();
        for origin in &self.page_origins {
            super::ui_page_origin::validate_page_origin(origin)?;
            if !seen_pages.insert(origin.as_str()) {
                bail!("UI browser-session page_origins lists `{origin}` twice");
            }
        }
        if self.preflight_max_age_secs > PREFLIGHT_MAX_AGE_SECS_CEILING {
            bail!(
                "UI browser-session preflight_max_age_secs exceeds the ceiling of {PREFLIGHT_MAX_AGE_SECS_CEILING} seconds"
            );
        }
        if self.shared_presentation.max_initial_surfaces
            > self.max_surface_instances_per_presentation
        {
            bail!("UI browser-session initial Surfaces exceed the presentation Surface limit");
        }
        Ok(())
    }

    /// `base` with this policy's `frame-ancestors` directive appended: `'none'`
    /// for an empty list, else the listed origins.
    pub fn content_security_policy(&self, base: &str) -> String {
        if self.frame_ancestors.is_empty() {
            format!("{base}; frame-ancestors 'none'")
        } else {
            format!("{base}; frame-ancestors {}", self.frame_ancestors.join(" "))
        }
    }

    /// The `X-Frame-Options` value for browsers that ignore `frame-ancestors`:
    /// `DENY` for an empty list. A header cannot name several origins, so a
    /// non-empty list sends none and leaves the decision to the directive.
    pub fn x_frame_options(&self) -> Option<&'static str> {
        self.frame_ancestors.is_empty().then_some("DENY")
    }

    /// The absolute URL of a node-relative launch path: on the configured
    /// public origin when there is one, else on the daemon's bind address.
    pub fn launch_url(&self, bind: impl std::fmt::Display, launch_path: &str) -> String {
        format!("{}{launch_path}", self.own_origin(bind))
    }

    /// Whether the session cookie carries `Secure`: exactly when the
    /// configured public origin is https. Without a public origin the node is
    /// reached over plain http (loopback or the native launcher), where a
    /// `Secure` cookie would never be sent back.
    pub fn session_cookie_secure(&self) -> bool {
        self.public_origin
            .as_deref()
            .is_some_and(|origin| origin.starts_with("https://"))
    }

    /// Refuse a seat kind that no installed kind profile declares fenced. The
    /// policy alone cannot know the installed profiles, so the composition
    /// that holds both checks them together before minting a seat.
    pub fn require_fenced_seat_kind(
        &self,
        fenced: &ryeos_state::FencedChainKinds,
    ) -> anyhow::Result<()> {
        if !fenced.contains(&self.seat.kind) {
            bail!(
                "UI browser-session seat.kind `{}` names no kind profile with a retirement fence",
                self.seat.kind
            );
        }
        Ok(())
    }

    /// Refuse a seat kind that no installed kind profile declares
    /// `exact_id_only`, so a seat is never listed beside the threads it
    /// presents. As with the fence, the composition that holds the installed
    /// profiles checks them together before minting a seat.
    pub fn require_exact_id_only_seat_kind(&self, exact_id_only: &[String]) -> anyhow::Result<()> {
        if !exact_id_only.contains(&self.seat.kind) {
            bail!(
                "UI browser-session seat.kind `{}` names no kind profile whose listing is exact_id_only",
                self.seat.kind
            );
        }
        Ok(())
    }
}

fn validate_public_origin(origin: &str) -> anyhow::Result<()> {
    let Some(authority) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        bail!("UI browser-session public_origin must start with http:// or https://");
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', ' '])
        || authority.starts_with(':')
    {
        bail!(
            "UI browser-session public_origin must be scheme://host[:port] with no path, query, \
             fragment or userinfo"
        );
    }
    Ok(())
}

fn validate_frame_ancestor(origin: &str) -> anyhow::Result<()> {
    validate_public_origin(origin).map_err(|error| {
        anyhow::anyhow!(
            "{}",
            format!("{error}").replace("public_origin", "frame_ancestors entry")
        )
    })?;
    // The origin is written into a header directive: whatever would end it or
    // start another, or widen it, is refused.
    if origin.contains([';', ',', '\'', '"', '*', '\\']) || origin.chars().any(char::is_control) {
        bail!(
            "UI browser-session frame_ancestors entry `{origin}` must be a bare origin with no wildcard or directive characters"
        );
    }
    Ok(())
}

impl TypedNodePolicy for UiBrowserSessionPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct UiBrowserSessionPolicySection;

impl NodePolicySection for UiBrowserSessionPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        // The schema is read before the typed body: a body at an earlier
        // schema lacks fields the current one requires, and must be refused as
        // stale, not as a missing field.
        if let Some(stored) = body
            .get("schema")
            .and_then(Value::as_u64)
            .and_then(|schema| u32::try_from(schema).ok())
            .filter(|schema| *schema != CURRENT_SCHEMA)
        {
            return Err(crate::node_policy::generation::SectionSchemaStale {
                section: SECTION_NAME.to_owned(),
                stored,
                required: CURRENT_SCHEMA,
            }
            .into());
        }
        let record: UiBrowserSessionPolicy =
            serde_json::from_value(body.clone()).context("parse UI browser-session node policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<UiBrowserSessionPolicy> {
    serde_json::from_value::<UiBrowserSessionPolicy>(body.clone())
        .ok()
        .filter(|policy| policy.schema == CURRENT_SCHEMA)
}

/// Whether `body` reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section that lets a browser session do nothing: no
/// capability, no lifetime and no attachment or presentation allowance. It is
/// the base a section absent from a node is judged against, not a body a node
/// can run with.
pub fn grants_nothing() -> Value {
    serde_json::json!({
        "schema": CURRENT_SCHEMA,
        "session_ttl_secs": 0,
        "session_idle_secs": 0,
        "launch_token_ttl_secs": 0,
        "session_scopes": [],
        "max_session_bootstrap_bytes": 0,
        "max_live_binding_attachments_per_session": 0,
        "max_presentations_per_session": 0,
        "max_surface_instances_per_presentation": 0,
        "max_art_grants": 0,
        "shared_presentation": {
            "max_declaration_bytes": 0,
            "max_dialogs": 0,
            "max_initial_surfaces": 0,
            "max_label_bytes": 0,
            "max_mount_id_bytes": 0
        },
        "seat": {
            "kind": "",
            "max_replay_frame_events": 0,
            "max_replay_frame_bytes": 0
        },
        "frame_ancestors": [],
        "page_origins": [],
        "preflight_max_age_secs": 0
    })
}

/// Whether `candidate` lets a browser session do more than `base`: any
/// lifetime (session, idle, launch token) raised, a session scope `base` lacks,
/// or any `max_*` limit raised, including the shared-presentation and
/// seat-replay bounds. A body that does not read as the current schema of this
/// section is judged wider; [`parses`] tells that case apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    // Every field of the policy and of each nested struct is named, so a
    // field added later is a compile error here until it is given a rule or
    // stated to grant nothing.
    let UiBrowserSessionPolicy {
        // Checked on reading; grants nothing.
        schema: _,
        session_ttl_secs: base_session_ttl,
        session_idle_secs: base_session_idle,
        launch_token_ttl_secs: base_launch_token_ttl,
        session_scopes: base_scopes,
        max_session_bootstrap_bytes: base_bootstrap_bytes,
        max_live_binding_attachments_per_session: base_attachments,
        max_presentations_per_session: base_presentations,
        max_surface_instances_per_presentation: base_surface_instances,
        max_art_grants: base_art_grants,
        shared_presentation: base_shared,
        seat: base_seat,
        // The origin launch URLs carry launch tokens to and the cookie's
        // `Secure` attribute follow it, so any change to it is wider:
        // added, removed, a different origin or a weaker scheme.
        public_origin: base_public_origin,
        // Every origin listed may put the UI in a frame and draw over it, so
        // an origin `base` lacks is wider; dropping one narrows.
        frame_ancestors: base_frame_ancestors,
        // Every origin listed lets that site's page read this node's answers
        // to signed requests, so an origin `base` lacks is wider.
        page_origins: base_page_origins,
        // How long a browser keeps a pre-request answer; grants nothing.
        preflight_max_age_secs: _,
    } = &base;
    let UiBrowserSessionPolicy {
        schema: _,
        session_ttl_secs,
        session_idle_secs,
        launch_token_ttl_secs,
        session_scopes,
        max_session_bootstrap_bytes,
        max_live_binding_attachments_per_session,
        max_presentations_per_session,
        max_surface_instances_per_presentation,
        max_art_grants,
        shared_presentation,
        seat,
        public_origin,
        frame_ancestors,
        page_origins,
        preflight_max_age_secs: _,
    } = &candidate;
    let SharedPresentationPolicyLimits {
        max_declaration_bytes: base_declaration_bytes,
        max_dialogs: base_dialogs,
        max_initial_surfaces: base_initial_surfaces,
        max_label_bytes: base_label_bytes,
        max_mount_id_bytes: base_mount_id_bytes,
    } = base_shared;
    let SharedPresentationPolicyLimits {
        max_declaration_bytes,
        max_dialogs,
        max_initial_surfaces,
        max_label_bytes,
        max_mount_id_bytes,
    } = shared_presentation;
    let SeatPolicy {
        // The fenced chain kind a seat binds names which thread kind holds
        // the seat's history; it is not an allowance.
        kind: _,
        max_replay_frame_events: base_replay_events,
        max_replay_frame_bytes: base_replay_bytes,
    } = base_seat;
    let SeatPolicy {
        kind: _,
        max_replay_frame_events,
        max_replay_frame_bytes,
    } = seat;
    [
        (*base_session_ttl, *session_ttl_secs),
        (*base_session_idle, *session_idle_secs),
        (*base_launch_token_ttl, *launch_token_ttl_secs),
        (*base_bootstrap_bytes, *max_session_bootstrap_bytes),
        (
            u64::from(*base_attachments),
            u64::from(*max_live_binding_attachments_per_session),
        ),
        (
            u64::from(*base_presentations),
            u64::from(*max_presentations_per_session),
        ),
        (
            u64::from(*base_surface_instances),
            u64::from(*max_surface_instances_per_presentation),
        ),
        (u64::from(*base_art_grants), u64::from(*max_art_grants)),
        (*base_declaration_bytes, *max_declaration_bytes),
        (u64::from(*base_dialogs), u64::from(*max_dialogs)),
        (
            u64::from(*base_initial_surfaces),
            u64::from(*max_initial_surfaces),
        ),
        (u64::from(*base_label_bytes), u64::from(*max_label_bytes)),
        (
            u64::from(*base_mount_id_bytes),
            u64::from(*max_mount_id_bytes),
        ),
        (
            u64::from(*base_replay_events),
            u64::from(*max_replay_frame_events),
        ),
        (*base_replay_bytes, *max_replay_frame_bytes),
    ]
    .into_iter()
    .any(|(base, candidate)| candidate > base)
        || session_scopes
            .iter()
            .any(|scope| !base_scopes.contains(scope))
        || public_origin != base_public_origin
        || frame_ancestors
            .iter()
            .any(|origin| !base_frame_ancestors.contains(origin))
        || page_origins
            .iter()
            .any(|origin| !base_page_origins.contains(origin))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> NodePolicyContext {
        NodePolicyContext {
            section: SECTION_NAME.to_owned(),
            source_file: "/node/policies/ui_browser_sessions.yaml".into(),
            signer_fingerprint: "ab".repeat(32),
        }
    }

    #[test]
    fn parses_exact_current_limits() {
        let parsed = UiBrowserSessionPolicySection
            .parse(&context(), &current_body())
            .unwrap();
        let policy = parsed
            .as_any()
            .downcast_ref::<UiBrowserSessionPolicy>()
            .unwrap();
        assert_eq!(policy.max_live_binding_attachments_per_session, 16);
        assert_eq!(policy.max_session_bootstrap_bytes, 4194304);
        assert_eq!(policy.max_art_grants, 256);
        assert_eq!(policy.shared_presentation.max_declaration_bytes, 65536);
        assert_eq!(policy.seat.kind, "seat_session");
        assert_eq!(policy.seat.max_replay_frame_events, 64);
        assert_eq!(policy.seat.max_replay_frame_bytes, 4194304);
    }

    fn policy_with_origin(origin: Option<&str>) -> anyhow::Result<UiBrowserSessionPolicy> {
        let mut body = current_body();
        if let Some(origin) = origin {
            body["public_origin"] = serde_json::json!(origin);
        }
        let parsed = UiBrowserSessionPolicySection.parse(&context(), &body)?;
        Ok(parsed
            .as_any()
            .downcast_ref::<UiBrowserSessionPolicy>()
            .unwrap()
            .clone())
    }

    #[test]
    fn launch_url_uses_public_origin_or_falls_back_to_bind() {
        let bound = policy_with_origin(None).unwrap();
        assert_eq!(
            bound.launch_url("127.0.0.1:8080", "/ui/launch/t"),
            "http://127.0.0.1:8080/ui/launch/t"
        );
        let public = policy_with_origin(Some("https://node.example.org")).unwrap();
        assert_eq!(
            public.launch_url("127.0.0.1:8080", "/ui/launch/t"),
            "https://node.example.org/ui/launch/t"
        );
    }

    #[test]
    fn cookie_is_secure_only_for_an_https_public_origin() {
        assert!(!policy_with_origin(None).unwrap().session_cookie_secure());
        assert!(
            !policy_with_origin(Some("http://localhost:8080"))
                .unwrap()
                .session_cookie_secure()
        );
        assert!(
            policy_with_origin(Some("https://node.example.org"))
                .unwrap()
                .session_cookie_secure()
        );
    }

    #[test]
    fn public_origin_must_be_a_bare_origin() {
        for bad in [
            "node.example.org",
            "ftp://node.example.org",
            "https://",
            "https://node.example.org/",
            "https://node.example.org/ui",
            "https://user@node.example.org",
            "https://node.example.org?x=1",
        ] {
            assert!(policy_with_origin(Some(bad)).is_err(), "{bad}");
        }
    }

    fn parse_with_frame_ancestors(list: Value) -> anyhow::Result<UiBrowserSessionPolicy> {
        let mut body = current_body();
        body["frame_ancestors"] = list;
        let parsed = UiBrowserSessionPolicySection.parse(&context(), &body)?;
        Ok(parsed
            .as_any()
            .downcast_ref::<UiBrowserSessionPolicy>()
            .unwrap()
            .clone())
    }

    #[test]
    fn an_empty_frame_ancestor_list_forbids_every_frame() {
        let policy = parse_with_frame_ancestors(serde_json::json!([])).unwrap();
        assert_eq!(
            policy.content_security_policy("default-src 'self'"),
            "default-src 'self'; frame-ancestors 'none'"
        );
        assert_eq!(policy.x_frame_options(), Some("DENY"));
    }

    #[test]
    fn listed_frame_ancestors_are_named_and_send_no_frame_options() {
        let policy = parse_with_frame_ancestors(serde_json::json!([
            "https://app.example.org",
            "http://localhost:3000"
        ]))
        .unwrap();
        assert_eq!(
            policy.content_security_policy("default-src 'self'"),
            "default-src 'self'; frame-ancestors https://app.example.org http://localhost:3000"
        );
        assert_eq!(policy.x_frame_options(), None);
    }

    #[test]
    fn a_frame_ancestor_must_be_a_bare_origin() {
        for bad in [
            serde_json::json!(["*"]),
            serde_json::json!(["'self'"]),
            serde_json::json!(["https://*.example.org"]),
            serde_json::json!(["https://app.example.org/path"]),
            serde_json::json!(["app.example.org"]),
            serde_json::json!(["https://app.example.org;script-src *"]),
            serde_json::json!(["https://a.example.org,https://b.example.org"]),
            serde_json::json!(["https://app.example.org", "https://app.example.org"]),
        ] {
            assert!(parse_with_frame_ancestors(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_body_without_frame_ancestors_is_refused_naming_the_field() {
        let mut body = current_body();
        body.as_object_mut().unwrap().remove("frame_ancestors");
        let error = UiBrowserSessionPolicySection
            .parse(&context(), &body)
            .err()
            .unwrap();
        assert!(
            format!("{error:#}").contains("frame_ancestors"),
            "{error:#}"
        );
        let mut stale = current_body();
        stale["schema"] = serde_json::json!(6);
        stale.as_object_mut().unwrap().remove("frame_ancestors");
        assert!(
            UiBrowserSessionPolicySection
                .parse(&context(), &stale)
                .is_err()
        );
    }

    #[test]
    fn an_added_frame_ancestor_widens_and_a_dropped_one_narrows() {
        let none = current_body();
        let mut one = current_body();
        one["frame_ancestors"] = serde_json::json!(["https://app.example.org"]);
        assert!(widens(&none, &one));
        assert!(!widens(&one, &none));
        assert!(!widens(&one, &one));
    }

    fn current_body() -> Value {
        serde_json::json!({
            "schema": 8,
            "session_ttl_secs": 28800,
            "session_idle_secs": 3600,
            "launch_token_ttl_secs": 60,
            "session_scopes": ["ryeos.execute.service.ui/*"],
            "max_session_bootstrap_bytes": 4194304,
            "max_live_binding_attachments_per_session": 16,
            "max_presentations_per_session": 16,
            "max_surface_instances_per_presentation": 16,
            "max_art_grants": 256,
            "shared_presentation": {
                "max_declaration_bytes": 65536,
                "max_dialogs": 16,
                "max_initial_surfaces": 16,
                "max_label_bytes": 128,
                "max_mount_id_bytes": 64
            },
            "seat": {
                "kind": "seat_session",
                "max_replay_frame_events": 64,
                "max_replay_frame_bytes": 4194304
            },
            "frame_ancestors": [],
            "page_origins": [],
            "preflight_max_age_secs": 600
        })
    }

    #[test]
    fn rejects_absent_zero_stale_and_unknown_limits() {
        let original = current_body();
        let mut bad = Vec::new();
        for name in [
            "schema",
            "session_ttl_secs",
            "session_idle_secs",
            "launch_token_ttl_secs",
            "session_scopes",
            "max_session_bootstrap_bytes",
            "max_live_binding_attachments_per_session",
            "max_presentations_per_session",
            "max_surface_instances_per_presentation",
            "max_art_grants",
            "shared_presentation",
            "seat",
            "frame_ancestors",
            "page_origins",
            "preflight_max_age_secs",
        ] {
            let mut missing = original.clone();
            missing.as_object_mut().unwrap().remove(name);
            bad.push(missing);
        }
        for name in [
            "max_session_bootstrap_bytes",
            "max_live_binding_attachments_per_session",
            "max_presentations_per_session",
            "max_surface_instances_per_presentation",
            "max_art_grants",
        ] {
            let mut zero = original.clone();
            zero[name] = serde_json::json!(0);
            bad.push(zero);
        }
        for name in [
            "max_declaration_bytes",
            "max_dialogs",
            "max_label_bytes",
            "max_mount_id_bytes",
            "max_initial_surfaces",
        ] {
            let mut missing = original.clone();
            missing["shared_presentation"]
                .as_object_mut()
                .unwrap()
                .remove(name);
            bad.push(missing);
            if name != "max_initial_surfaces" {
                let mut zero = original.clone();
                zero["shared_presentation"][name] = serde_json::json!(0);
                bad.push(zero);
            }
        }
        for name in ["max_replay_frame_events", "max_replay_frame_bytes"] {
            let mut zero = original.clone();
            zero["seat"][name] = serde_json::json!(0);
            bad.push(zero);
        }
        for name in ["kind", "max_replay_frame_events", "max_replay_frame_bytes"] {
            let mut missing = original.clone();
            missing["seat"].as_object_mut().unwrap().remove(name);
            bad.push(missing);
        }
        for kind in ["", " seat_session", "seat_session "] {
            let mut blank = original.clone();
            blank["seat"]["kind"] = serde_json::json!(kind);
            bad.push(blank);
        }
        let mut seat_unknown = original.clone();
        seat_unknown["seat"]["fallback"] = serde_json::json!(1);
        bad.push(seat_unknown);
        for predecessor in [1, 2, 3, 4, 5, 6] {
            let mut stale = original.clone();
            stale["schema"] = serde_json::json!(predecessor);
            bad.push(stale);
        }
        let mut unknown = original.clone();
        unknown["fallback"] = serde_json::json!(1);
        bad.push(unknown);
        let mut nested_unknown = original.clone();
        nested_unknown["shared_presentation"]["fallback"] = serde_json::json!(1);
        bad.push(nested_unknown);
        let mut excess = original;
        excess["shared_presentation"]["max_initial_surfaces"] = serde_json::json!(17);
        bad.push(excess);
        for body in bad {
            assert!(
                UiBrowserSessionPolicySection
                    .parse(&context(), &body)
                    .is_err()
            );
        }
    }

    #[test]
    fn session_policy_requires_ttls() {
        for name in [
            "session_ttl_secs",
            "session_idle_secs",
            "launch_token_ttl_secs",
            "session_scopes",
        ] {
            let mut body = current_body();
            body.as_object_mut().unwrap().remove(name);
            assert!(
                UiBrowserSessionPolicySection
                    .parse(&context(), &body)
                    .is_err(),
                "{name} has no code default"
            );
        }
        for name in [
            "session_ttl_secs",
            "session_idle_secs",
            "launch_token_ttl_secs",
        ] {
            let mut zero = current_body();
            zero[name] = serde_json::json!(0);
            assert!(
                UiBrowserSessionPolicySection
                    .parse(&context(), &zero)
                    .is_err()
            );
        }
    }

    #[test]
    fn session_ttl_ceiling_enforced() {
        let mut body = current_body();
        body["session_ttl_secs"] = serde_json::json!(SESSION_TTL_SECS_CEILING);
        assert!(
            UiBrowserSessionPolicySection
                .parse(&context(), &body)
                .is_ok()
        );
        body["session_ttl_secs"] = serde_json::json!(SESSION_TTL_SECS_CEILING + 1);
        let error = UiBrowserSessionPolicySection
            .parse(&context(), &body)
            .err()
            .unwrap();
        assert!(
            format!("{error:#}").contains("session_ttl_secs"),
            "{error:#}"
        );
        let mut body = current_body();
        body["launch_token_ttl_secs"] = serde_json::json!(LAUNCH_TOKEN_TTL_SECS_CEILING + 1);
        assert!(
            UiBrowserSessionPolicySection
                .parse(&context(), &body)
                .is_err()
        );
        let mut body = current_body();
        body["session_idle_secs"] = serde_json::json!(28801);
        assert!(
            UiBrowserSessionPolicySection
                .parse(&context(), &body)
                .is_err(),
            "idle timeout longer than the session lifetime is meaningless"
        );
    }

    #[test]
    fn session_scopes_must_be_non_empty_canonical_patterns() {
        for scopes in [
            serde_json::json!([]),
            serde_json::json!(["ui.read"]),
            serde_json::json!([""]),
        ] {
            let mut body = current_body();
            body["session_scopes"] = scopes;
            assert!(
                UiBrowserSessionPolicySection
                    .parse(&context(), &body)
                    .is_err()
            );
        }
    }

    #[test]
    fn schema_five_is_refused_with_the_cure() {
        // A real schema-5 body has no `max_art_grants`.
        let mut body = current_body();
        body["schema"] = serde_json::json!(5);
        body.as_object_mut().unwrap().remove("max_art_grants");
        let error = UiBrowserSessionPolicySection
            .parse(&context(), &body)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("schema 8"), "{error:#}");
        let stale = error
            .downcast_ref::<crate::node_policy::generation::SectionSchemaStale>()
            .expect("the refusal is typed");
        assert_eq!(
            (stale.section.as_str(), stale.stored, stale.required),
            (SECTION_NAME, 5, 8)
        );
    }

    #[test]
    fn schema_seven_is_refused_naming_schema_eight() {
        // A real schema-7 body has neither of the two fields this schema adds.
        let mut body = current_body();
        body["schema"] = serde_json::json!(7);
        let object = body.as_object_mut().unwrap();
        object.remove("page_origins");
        object.remove("preflight_max_age_secs");
        let error = UiBrowserSessionPolicySection
            .parse(&context(), &body)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("schema 8"), "{error:#}");
        let stale = error
            .downcast_ref::<crate::node_policy::generation::SectionSchemaStale>()
            .expect("the refusal is typed");
        assert_eq!(
            (stale.section.as_str(), stale.stored, stale.required),
            (SECTION_NAME, 7, 8)
        );
    }

    #[test]
    fn replay_frame_bounds_above_the_client_ceilings_are_refused() {
        for (name, over) in [
            (
                "max_replay_frame_events",
                serde_json::json!(MAX_REPLAY_FRAME_EVENTS_CEILING + 1),
            ),
            (
                "max_replay_frame_bytes",
                serde_json::json!(MAX_REPLAY_FRAME_BYTES_CEILING + 1),
            ),
        ] {
            let mut body = current_body();
            body["seat"][name] = over;
            let error = UiBrowserSessionPolicySection
                .parse(&context(), &body)
                .err()
                .unwrap();
            assert!(format!("{error:#}").contains(name), "{error:#}");
            let mut at_ceiling = current_body();
            at_ceiling["seat"][name] = match name {
                "max_replay_frame_events" => serde_json::json!(MAX_REPLAY_FRAME_EVENTS_CEILING),
                _ => serde_json::json!(MAX_REPLAY_FRAME_BYTES_CEILING),
            };
            assert!(
                UiBrowserSessionPolicySection
                    .parse(&context(), &at_ceiling)
                    .is_ok()
            );
        }
    }

    #[test]
    fn the_seat_kind_must_name_a_fenced_kind_profile() {
        let parsed = UiBrowserSessionPolicySection
            .parse(&context(), &current_body())
            .unwrap();
        let policy = parsed
            .as_any()
            .downcast_ref::<UiBrowserSessionPolicy>()
            .unwrap();
        let fenced = ryeos_state::FencedChainKinds::new(["seat_session".to_owned()]).unwrap();
        policy.require_fenced_seat_kind(&fenced).unwrap();
        for other in [
            ryeos_state::FencedChainKinds::default(),
            ryeos_state::FencedChainKinds::new(["directive".to_owned()]).unwrap(),
        ] {
            let error = policy.require_fenced_seat_kind(&other).unwrap_err();
            assert!(
                format!("{error:#}").contains("retirement fence"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn the_seat_kind_must_name_an_exact_id_only_kind_profile() {
        let parsed = UiBrowserSessionPolicySection
            .parse(&context(), &current_body())
            .unwrap();
        let policy = parsed
            .as_any()
            .downcast_ref::<UiBrowserSessionPolicy>()
            .unwrap();
        policy
            .require_exact_id_only_seat_kind(&["seat_session".to_owned()])
            .unwrap();
        for other in [Vec::new(), vec!["directive".to_owned()]] {
            let error = policy.require_exact_id_only_seat_kind(&other).unwrap_err();
            assert!(format!("{error:#}").contains("exact_id_only"), "{error:#}");
        }
    }

    #[test]
    fn zero_initial_surfaces_is_valid() {
        let mut body = current_body();
        body["shared_presentation"]["max_initial_surfaces"] = serde_json::json!(0);
        assert!(
            UiBrowserSessionPolicySection
                .parse(&context(), &body)
                .is_ok()
        );
    }

    fn changed(mutate: impl Fn(&mut Value)) -> Value {
        let mut candidate = current_body();
        mutate(&mut candidate);
        candidate
    }

    #[test]
    fn a_raised_lifetime_scope_or_limit_is_wider() {
        let base = current_body();
        for (what, candidate) in [
            (
                "session ttl",
                changed(|b| b["session_ttl_secs"] = 28801.into()),
            ),
            ("idle", changed(|b| b["session_idle_secs"] = 3601.into())),
            (
                "launch token",
                changed(|b| b["launch_token_ttl_secs"] = 61.into()),
            ),
            (
                "scope added",
                changed(|b| {
                    b["session_scopes"] =
                        serde_json::json!(["ryeos.execute.service.ui/*", "ryeos.fetch.item.*"])
                }),
            ),
            (
                "scope replaced",
                changed(|b| b["session_scopes"] = serde_json::json!(["ryeos.fetch.item.*"])),
            ),
            (
                "bootstrap bytes",
                changed(|b| b["max_session_bootstrap_bytes"] = 4194305.into()),
            ),
            (
                "attachments",
                changed(|b| b["max_live_binding_attachments_per_session"] = 17.into()),
            ),
            (
                "presentations",
                changed(|b| b["max_presentations_per_session"] = 17.into()),
            ),
            (
                "surface instances",
                changed(|b| b["max_surface_instances_per_presentation"] = 17.into()),
            ),
            ("art grants", changed(|b| b["max_art_grants"] = 257.into())),
            (
                "declaration bytes",
                changed(|b| b["shared_presentation"]["max_declaration_bytes"] = 65537.into()),
            ),
            (
                "dialogs",
                changed(|b| b["shared_presentation"]["max_dialogs"] = 17.into()),
            ),
            (
                "replay events",
                changed(|b| b["seat"]["max_replay_frame_events"] = 65.into()),
            ),
            (
                "replay bytes",
                changed(|b| b["seat"]["max_replay_frame_bytes"] = 4194305.into()),
            ),
        ] {
            assert!(super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn a_public_origin_set_where_there_was_none_is_wider() {
        let base = current_body();
        let candidate = changed(|b| b["public_origin"] = "https://node.example".into());
        assert!(widens(&base, &candidate));
        assert!(
            widens(&candidate, &base),
            "removing the origin is wider too"
        );
    }

    #[test]
    fn a_different_public_origin_is_wider() {
        let base = changed(|b| b["public_origin"] = "https://node.example".into());
        let candidate = changed(|b| b["public_origin"] = "https://other.example".into());
        assert!(widens(&base, &candidate));
    }

    #[test]
    fn a_public_origin_moved_from_https_to_http_is_wider() {
        let base = changed(|b| b["public_origin"] = "https://node.example".into());
        let candidate = changed(|b| b["public_origin"] = "http://node.example".into());
        assert!(widens(&base, &candidate));
        assert!(
            !widens(&base, &base.clone()),
            "the same origin is not wider"
        );
    }

    #[test]
    fn a_lowered_or_removed_session_grant_is_not_wider() {
        let base = current_body();
        for (what, candidate) in [
            (
                "ttl lowered",
                changed(|b| b["session_ttl_secs"] = 100.into()),
            ),
            ("limit lowered", changed(|b| b["max_art_grants"] = 1.into())),
            (
                "scope removed",
                changed(|b| b["session_scopes"] = serde_json::json!([])),
            ),
            (
                "seat kind is not a grant",
                changed(|b| b["seat"]["kind"] = "other_seat".into()),
            ),
        ] {
            assert!(!super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn a_same_ui_browser_sessions_body_is_not_wider() {
        assert!(!super::widens(&current_body(), &current_body()));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn an_unparsable_ui_browser_sessions_body_is_not_judged() {
        for unparsable in [
            serde_json::json!({"schema": 6}),
            changed(|b| b["schema"] = 5.into()),
            changed(|b| {
                b.as_object_mut().unwrap().remove("seat");
            }),
        ] {
            assert!(!super::parses(&unparsable));
            assert!(super::widens(&super::grants_nothing(), &unparsable));
        }
        assert!(super::parses(&current_body()));
        assert!(super::parses(&super::grants_nothing()));
    }

    #[test]
    fn a_new_ui_browser_sessions_section_is_judged_against_an_empty_base() {
        assert!(super::widens(&super::grants_nothing(), &current_body()));
    }
}
