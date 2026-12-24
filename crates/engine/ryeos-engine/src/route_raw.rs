use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRouteSpec {
    pub id: String,
    pub path: String,
    pub methods: HashSet<String>,
    pub auth: String,
    #[serde(default)]
    pub auth_config: Option<Value>,
    #[serde(default)]
    pub limits: RawLimits,
    pub response: RawResponseSpec,
    #[serde(default)]
    pub execute: Option<RawExecute>,
    #[serde(default)]
    pub request: RawRequest,
    /// Authority the route lends the principal of a launch it starts when no
    /// human caller stands behind the request (`auth: none` or `auth: hmac`).
    /// A request, not a grant: the route bundle's signed manifest bounds it.
    #[serde(default)]
    pub authority: Option<RawRouteAuthority>,
    #[serde(default)]
    pub source_file: std::path::PathBuf,
    /// The route's bundle key signs that anyone may call it, held to the
    /// limits the node's `public_routes` policy names for its id. A public
    /// route the policy does not name is not served. Absent reads false.
    #[serde(default)]
    pub public: bool,
    /// Capabilities the caller must hold before the route answers. A route
    /// that reaches no service (a static route) has no item to name them, so
    /// it names them here, conventionally `ryeos.serve.route.<id>`; a keyless
    /// caller holds them only through the node's no-key role.
    #[serde(default)]
    pub required_caps: Vec<String>,
}

/// The authority a signed route asks for its principal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawRouteAuthority {
    /// Capabilities the principal holds for the launches the route starts.
    /// They must cover every capability the launched item declares, and each
    /// must be backed by the bundle manifest's `runtime_authority`
    /// (`route_capabilities`, or `operator_vault` for the operator-vault
    /// capability).
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawLimits {
    #[serde(default = "default_body_max")]
    pub body_bytes_max: u64,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_concurrent_max")]
    pub concurrent_max: u32,
}

fn default_body_max() -> u64 {
    1_048_576
}
fn default_timeout() -> u64 {
    30_000
}
fn default_concurrent_max() -> u32 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawResponseSpec {
    pub mode: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub source_config: Value,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub body_b64: Option<String>,
    /// The response is a page of the UI and carries the frame policy of the
    /// signed `ui_browser_sessions` node policy. Only the static and
    /// browser-launch modes accept it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub frame_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawExecute {
    pub item_ref: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRequest {
    #[serde(default)]
    pub body: RawRequestBody,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RawRequestBody {
    #[default]
    None,
    Raw,
    Text,
    Json,
    /// JSON input admitted by the bounded `objects/put` raw-entry profile.
    /// This variant must only be selected by its exact authenticated service
    /// route and is never an alias for ordinary JSON parsing.
    ObjectsPutV1,
}

impl Default for RawRequest {
    fn default() -> Self {
        Self {
            body: RawRequestBody::None,
        }
    }
}

impl Default for RawLimits {
    fn default() -> Self {
        Self {
            body_bytes_max: default_body_max(),
            timeout_ms: default_timeout(),
            concurrent_max: default_concurrent_max(),
        }
    }
}
