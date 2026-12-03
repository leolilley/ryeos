//! Admission compiler for the closed structured-session protocol family.
//!
//! A profile is authority-bearing executable policy.  This compiler runs
//! while the worker source closure is being admitted, before any process is
//! launched. It accepts only the current closed vocabulary and exact local schema
//! blobs captured in the same signed source closure.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;

use ryeos_state::objects::{
    AdmittedStructuredSessionProfile, ConfigurationAbsence, MAX_SESSION_CONFIGURATION_FILE_BYTES,
    MAX_STRUCTURED_SESSION_PROFILE_BYTES, SessionConfigurationFile,
    SessionRuntimeConfigurationFile, validate_session_auxiliary_configs,
    validate_session_runtime_configs,
};

/// The closed vocabulary of effect classes a worker route can declare and a
/// dedicated-session start can cap, sorted. It names what the implementation
/// can account for (reads, session mutation, credential access, external
/// effects), not a product or a kind of caller. Which classes a given worker
/// may use is signed data (its worker-execution item and profile).
pub const EFFECT_CLASSES: &[&str] = &[
    "credential_delete",
    "credential_read",
    "credential_write",
    "external_effect",
    "pure_read",
    "session_mutation",
];

const MAX_SCHEMA_BYTES: usize = 8 * 1024 * 1024;
const MAX_SCHEMA_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// v11 seals the finite absence inventory checked before workload bootstrap.
/// v12 removes the approval `cancel` response template.
pub use ryeos_state::objects::{
    STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION, StructuredSessionProfileSchemaRefusal,
};

/// The closed workload transport vocabulary. The admission compiler and the
/// bridge must accept exactly this set; adding a transport is a schema
/// version decision, never a per-profile discovery.
pub const STRUCTURED_SESSION_TRANSPORTS: [&str; 2] = ["stdio_jsonrpc", "http_sse"];

/// Where a template reads the turn id the bridge minted for the running turn.
/// Every turn edge takes its id from here, never from the worker's wire.
pub const BRIDGE_TURN_ID_POINTER: &str = "/bridge/turn_id";

/// Where a template reads the worker's own id for the running turn, once the
/// worker has reported one.
pub const BRIDGE_UPSTREAM_TURN_ID_POINTER: &str = "/bridge/upstream_turn_id";

/// Where a template reads the bridge's turn state: `idle`, `starting` (minted,
/// start edge not yet observed) or `running`; a turn-starting route whose turn
/// ended before its response arrived reads `ended` beside that turn's id.
pub const BRIDGE_TURN_POINTER: &str = "/bridge/turn";

/// Longest pause a server-request rule may declare for an approval nobody
/// decided in time. A node's approval ceiling can only lower it.
pub const MAX_PAUSE_LIFETIME_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Most transport fields one rule may exclude from its re-request match.
pub const MAX_MATCH_EXCLUDE_POINTERS: usize = 16;

/// What a server-request rule does when its approval expires undecided.
/// `expire_reply` sends the rule's `expire` reply and the approval ends.
/// `pause` sends the same reply, so the worker never waits, and keeps the
/// approval durably paused for a later decision.
pub const ON_EXPIRY_ACTIONS: [&str; 2] = ["expire_reply", "pause"];

/// The value a paused approval's re-request match digest is taken over: the
/// whole request message with each excluded transport field removed. The
/// list excludes, never includes, so a field it forgets narrows the match. A
/// pointer names an object member; one that names nothing removes nothing.
pub fn request_match_value(message: &Value, exclude_pointers: &[String]) -> Value {
    let mut value = message.clone();
    for pointer in exclude_pointers {
        let Some((parent, last)) = pointer.rsplit_once('/') else {
            continue;
        };
        let token = last.replace("~1", "/").replace("~0", "~");
        if let Some(Value::Object(members)) = value.pointer_mut(parent) {
            members.remove(&token);
        }
    }
    value
}

/// Where a RyeOS input template reads: the root the bridge builds alone from
/// RyeOS's own facts, which no worker message or caller payload reaches.
pub const RYEOS_INPUT_ROOT: &str = "/ryeos/";

/// A turn-starting route may declare `ryeos_input`: a bounded JSON pointer
/// into its upstream request params (ending in `/-` to append to an array)
/// and a template that reads nothing outside `/ryeos/`.
fn validate_ryeos_input(input: &Value, turn_start: bool) -> Result<()> {
    if !turn_start {
        bail!("structured-session RyeOS input belongs only to a turn-starting route");
    }
    let input = input
        .as_object()
        .ok_or_else(|| anyhow!("structured-session RyeOS input must be an object"))?;
    require_keys(input, &["pointer", "template"], &[])?;
    let pointer = value_string(input, "pointer")?;
    validate_pointer(pointer)?;
    if pointer.is_empty() || pointer.len() > 512 || pointer.split('/').skip(1).any(str::is_empty) {
        bail!("structured-session RyeOS input pointer is not a bounded JSON pointer");
    }
    let template = input.get("template");
    validate_template(template, 0, &mut 0)?;
    if !template_reads_only(template.unwrap_or(&Value::Null), RYEOS_INPUT_ROOT) {
        bail!("structured-session RyeOS input template reads outside `/ryeos/`");
    }
    Ok(())
}

/// Whether every pointer a template value reads lies under `prefix`.
fn template_reads_only(template: &Value, prefix: &str) -> bool {
    match template {
        Value::Object(members) => {
            if members.get("op").and_then(Value::as_str) == Some("literal") {
                return true;
            }
            members.iter().all(|(key, value)| match key.as_str() {
                "pointer" => value
                    .as_str()
                    .is_some_and(|pointer| pointer.starts_with(prefix)),
                "fields" => value.as_object().is_none_or(|fields| {
                    fields
                        .values()
                        .all(|field| template_reads_only(field, prefix))
                }),
                "values" => value.as_array().is_none_or(|values| {
                    values
                        .iter()
                        .all(|value| template_reads_only(value, prefix))
                }),
                _ => true,
            })
        }
        _ => true,
    }
}

/// The pause lifetime an admitted server-request rule declares, when its
/// expiry action is `pause`.
pub fn rule_pause_lifetime_seconds(rule: &Value) -> Option<u64> {
    (rule.get("on_expiry").and_then(Value::as_str) == Some("pause"))
        .then(|| rule.get("pause_lifetime_seconds").and_then(Value::as_u64))
        .flatten()
}

/// The longest pause lifetime any server-request rule of an admitted profile
/// declares, or `None` when no rule pauses.
pub fn longest_pause_lifetime_seconds(contract: &Value) -> Option<u64> {
    contract
        .get("server_requests")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(rule_pause_lifetime_seconds)
        .max()
}

/// Refuse an exclude pointer that could widen a match past transport fields:
/// it must be the message `/id` or name a member under `/params/`, and may
/// never remove the method or the whole body.
fn validate_match_exclude_pointer(pointer: &str) -> Result<()> {
    validate_pointer(pointer)?;
    let under_params = pointer
        .strip_prefix("/params/")
        .is_some_and(|rest| !rest.is_empty() && !rest.split('/').any(str::is_empty));
    if pointer.len() > 512 || !(pointer == "/id" || under_params) {
        bail!(
            "structured-session match exclude pointer `{pointer}` must be `/id` or name a member \
             under `/params/`"
        );
    }
    Ok(())
}

/// The request members that decide what an accept of this rule grants, as
/// pointers into the request message: what its grant pointers name in the
/// parameters, every member its reply templates read, and its permission delta
/// and required review fields. A match must cover all of them.
fn grant_deciding_fields(rule: &serde_json::Map<String, Value>) -> Vec<String> {
    fn strings<'a>(rule: &'a serde_json::Map<String, Value>, key: &str) -> Vec<&'a str> {
        rule.get(key)
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    }
    fn template_reads<'a>(template: &'a Value, reads: &mut Vec<&'a str>) {
        match template {
            Value::Object(fields) => {
                // A literal's value is data, never a read.
                if fields.get("op").and_then(Value::as_str) == Some("literal") {
                    return;
                }
                reads.extend(fields.get("pointer").and_then(Value::as_str));
                for value in fields.values() {
                    template_reads(value, reads);
                }
            }
            Value::Array(values) => {
                for value in values {
                    template_reads(value, reads);
                }
            }
            _ => {}
        }
    }
    let mut message_reads = strings(rule, "permission_delta_fields");
    message_reads.extend(strings(rule, "required_review_fields"));
    for response in rule
        .get("responses")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|responses| responses.values())
    {
        if let Some(reply) = response.get("reply") {
            template_reads(reply, &mut message_reads);
        }
    }
    let mut fields: Vec<String> = message_reads
        .into_iter()
        .filter_map(|pointer| pointer.strip_prefix("/message"))
        .map(str::to_owned)
        .collect();
    for grant in strings(rule, "grant_pointers") {
        fields.push(grant.to_owned());
        fields.push(format!("/params{grant}"));
    }
    fields
}

/// Whether one JSON pointer names the other, a member under it, or an ancestor
/// of it.
fn pointers_overlap(left: &str, right: &str) -> bool {
    let under = |inner: &str, outer: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    left == right || under(left, right) || under(right, left)
}

/// Validate a rule's expiry action. With `pause` the rule declares a bounded
/// `pause_lifetime_seconds` and may list the transport fields its re-request
/// match excludes; a deny-only rule cannot pause, since nothing could ever
/// accept it. Without `pause`, neither field is admitted.
fn validate_expiry_action(rule: &serde_json::Map<String, Value>) -> Result<()> {
    let action = match rule.get("on_expiry") {
        None => "expire_reply",
        Some(value) => value
            .as_str()
            .filter(|action| ON_EXPIRY_ACTIONS.contains(action))
            .ok_or_else(|| {
                anyhow!(
                    "structured-session server-request on_expiry must be `expire_reply` or `pause`"
                )
            })?,
    };
    if action != "pause" {
        if rule.contains_key("pause_lifetime_seconds")
            || rule.contains_key("match_exclude_pointers")
        {
            bail!(
                "structured-session pause_lifetime_seconds and match_exclude_pointers need \
                 on_expiry `pause`"
            );
        }
        return Ok(());
    }
    if rule.get("deny_only").and_then(Value::as_bool) != Some(false) {
        bail!("a deny-only structured-session server request cannot pause");
    }
    let lifetime = rule
        .get("pause_lifetime_seconds")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            anyhow!("structured-session on_expiry `pause` needs pause_lifetime_seconds")
        })?;
    if lifetime == 0 || lifetime > MAX_PAUSE_LIFETIME_SECONDS {
        bail!(
            "structured-session pause_lifetime_seconds must be between 1 and \
             {MAX_PAUSE_LIFETIME_SECONDS}"
        );
    }
    if rule.contains_key("match_exclude_pointers") {
        let pointers = bounded_array(
            rule,
            "match_exclude_pointers",
            0,
            MAX_MATCH_EXCLUDE_POINTERS,
        )?;
        let mut seen = BTreeSet::new();
        for pointer in pointers {
            let pointer = pointer.as_str().ok_or_else(|| {
                anyhow!("structured-session match exclude pointers must be strings")
            })?;
            validate_match_exclude_pointer(pointer)?;
            if let Some(field) = grant_deciding_fields(rule)
                .iter()
                .find(|field| pointers_overlap(pointer, field))
            {
                bail!(
                    "structured-session match exclude pointer `{pointer}` overlaps `{field}`, \
                     which decides what an accept grants"
                );
            }
            if !seen.insert(pointer) {
                bail!("structured-session match exclude pointer `{pointer}` is duplicated");
            }
        }
    }
    Ok(())
}

/// Provider-neutral ingress mapping compiled as part of the signed protocol
/// profile. It names wire fields, never a Tool implementation or live grant.
/// Keep this type shared with the bridge; do not add a second runtime parser
/// that accepts deeper or different authority than source admission.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuredSessionInvocationMapping {
    pub registration_route: String,
    pub registration_field: String,
    pub registration: Value,
    pub method: String,
    pub request_schema: String,
    pub response_schema: String,
    pub session_pointer: String,
    pub operation_pointer: String,
    pub call_pointer: String,
    pub required_values: BTreeMap<String, Value>,
    pub request: Value,
    pub response: Value,
}

pub fn compile(
    profile_bytes: &[u8],
    source_files: &BTreeMap<String, Vec<u8>>,
) -> Result<AdmittedStructuredSessionProfile> {
    if profile_bytes.is_empty() || profile_bytes.len() > MAX_STRUCTURED_SESSION_PROFILE_BYTES {
        bail!("structured-session profile is empty or exceeds its byte ceiling");
    }
    let profile: Value = serde_json::from_slice(profile_bytes)
        .context("decode structured-session profile during admission")?;
    let object = profile
        .as_object()
        .ok_or_else(|| anyhow!("structured-session profile must be an object"))?;
    let mut required = [
        "schema_version",
        "configuration_authority",
        "workload_realization_id",
        "workload_executable",
        "workload_args",
        "workload_home_env",
        "required_process_environment",
        "workload_client",
        "baseline_config",
        "baseline_destination",
        "auxiliary_configs",
        "runtime_configs",
        "configuration_absence",
        "external_candidate",
        "portable_state",
        "credential_subject",
        "initialization",
        "recovery",
        "route_sets",
        "routes",
        "notifications",
        "ignored_notifications",
        "server_requests",
    ]
    .to_vec();
    let schema_version = object.get("schema_version").and_then(Value::as_u64);
    if schema_version != Some(u64::from(STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION)) {
        return Err(anyhow::Error::new(StructuredSessionProfileSchemaRefusal {
            found: schema_version,
        }));
    }
    required.push("transport");
    let http_transport = match object.get("transport").and_then(Value::as_str) {
        Some(transport @ "http_sse") => {
            if !STRUCTURED_SESSION_TRANSPORTS.contains(&transport) {
                bail!("structured-session transport is not admitted");
            }
            true
        }
        Some("stdio_jsonrpc") => false,
        _ => bail!("structured-session transport is not admitted"),
    };
    required.push("http_sse");
    let mut http_credentials: Vec<&str> = Vec::new();
    match (http_transport, object.get("http_sse")) {
        (true, Some(credentials)) => {
            let credentials = credentials.as_object().ok_or_else(|| {
                anyhow!("structured-session HTTP credential environment block is invalid")
            })?;
            require_keys(
                credentials,
                &[
                    "username_env",
                    "password_env",
                    "listener_stdout_prefix",
                    "readiness_path",
                    "readiness_schema",
                    "event_path",
                    "event_type_pointer",
                    "event_properties_pointer",
                    "ignored_notification_projection",
                ],
                &["seed_path_env"],
            )?;
            for key in ["username_env", "password_env"] {
                let name = value_string(credentials, key)?;
                crate::protocol_vocabulary::validate_env_name(name)
                    .map_err(|error| anyhow!(error))?;
                if http_credentials.contains(&name) {
                    bail!("structured-session HTTP credential environments are duplicated");
                }
                http_credentials.push(name);
            }
            if let Some(seed) = credentials
                .get("seed_path_env")
                .filter(|value| !value.is_null())
            {
                let name = seed.as_str().ok_or_else(|| {
                    anyhow!("structured-session seed path environment must be text")
                })?;
                crate::protocol_vocabulary::validate_env_name(name)
                    .map_err(|error| anyhow!(error))?;
                if http_credentials.contains(&name) {
                    bail!("structured-session HTTP environment names are duplicated");
                }
                http_credentials.push(name);
            }
            let prefix = value_string(credentials, "listener_stdout_prefix")?;
            if prefix.is_empty()
                || prefix.len() > 512
                || prefix.chars().any(char::is_control)
                || !prefix.contains("http://127.0.0.1:")
            {
                bail!("structured-session HTTP listener prefix is not an exact loopback contract");
            }
            for key in ["readiness_path", "event_path"] {
                validate_http_path(value_string(credentials, key)?, &[], false)?;
            }
            validate_relative_path(value_string(credentials, "readiness_schema")?)?;
            for key in ["event_type_pointer", "event_properties_pointer"] {
                validate_pointer(value_string(credentials, key)?)?;
            }
            match value_string(credentials, "ignored_notification_projection")? {
                "envelope" | "properties" => {}
                _ => {
                    bail!("structured-session HTTP ignored-notification projection is not admitted")
                }
            }
        }
        (true, None) => {
            bail!("structured-session HTTP transport lacks its credential environment block")
        }
        (false, Some(Value::Null)) => {}
        (false, Some(_)) => {
            bail!("structured-session HTTP credential block requires the HTTP transport");
        }
        (false, None) => {
            bail!("structured-session HTTP credential block must be present and nullable");
        }
    }
    if let Some(requires) = object.get("requires") {
        required.push("requires");
        let remote = object
            .get("external_candidate")
            .is_some_and(|candidate| !candidate.is_null());
        validate_placement_requirements(requires, remote)?;
    }
    if object.len() != required.len() || required.iter().any(|key| !object.contains_key(*key)) {
        bail!("structured-session profile has an unknown or missing top-level field");
    }
    let home_env = value_string(object, "workload_home_env")?;
    let mut admitted_environment: Vec<&str> = vec![home_env, "LANG", "LC_ALL", "HOME", "PATH"];
    for name in bounded_array(object, "required_process_environment", 0, 64)? {
        let name = name
            .as_str()
            .ok_or_else(|| anyhow!("required process environment name is not text"))?;
        admitted_environment.push(name);
    }
    for name in &http_credentials {
        if admitted_environment.contains(name) {
            bail!(
                "structured-session HTTP credential environment collides with admitted environment"
            );
        }
    }
    if http_transport
        && !object
            .get("initialization")
            .and_then(Value::as_array)
            .is_some_and(|steps| steps.is_empty())
    {
        bail!("structured-session HTTP transport admits no initialization handshake");
    }
    if object
        .get("configuration_authority")
        .and_then(Value::as_str)
        != Some("immutable_argv")
    {
        bail!("structured-session configuration authority is not immutable argv");
    }
    validate_identifier(value_string(object, "workload_realization_id")?)?;
    validate_workload_executable_member(value_string(object, "workload_executable")?)?;
    validate_file_name(value_string(object, "baseline_config")?)?;
    validate_file_name(value_string(object, "baseline_destination")?)?;
    crate::protocol_vocabulary::validate_env_name(value_string(object, "workload_home_env")?)
        .map_err(|error| anyhow!(error))?;
    let mut previous_environment = None;
    for name in bounded_array(object, "required_process_environment", 0, 64)? {
        let name = name
            .as_str()
            .ok_or_else(|| anyhow!("required process environment name is not text"))?;
        crate::protocol_vocabulary::validate_env_name(name).map_err(|error| anyhow!(error))?;
        if previous_environment.is_some_and(|previous| previous >= name) {
            bail!("required process environment names must be sorted and unique");
        }
        previous_environment = Some(name);
    }
    match object.get("workload_client") {
        Some(Value::Null) => {}
        Some(Value::Object(workload_client)) => {
            require_keys(
                workload_client,
                &["cli_endpoint_env", "structured_session"],
                &[],
            )?;
            if !workload_client["cli_endpoint_env"].is_null()
                && workload_client["cli_endpoint_env"].as_str()
                    != Some(crate::protocol_vocabulary::WORKLOAD_CLIENT_ENDPOINT_ENV)
            {
                bail!("structured-session CLI endpoint environment is not current");
            }
            if workload_client.values().all(Value::is_null) {
                bail!("structured-session workload client declares no ingress");
            }
        }
        _ => bail!("structured-session workload_client must be present and nullable"),
    }
    if !object["external_candidate"].is_null() && !object["workload_client"].is_null() {
        bail!(
            "external candidate profile must declare workload_client null; delegated workload authority is not admitted"
        );
    }
    if let Some(portable_state) = object
        .get("portable_state")
        .filter(|value| !value.is_null())
    {
        let contract: ryeos_state::objects::PortableSessionStateContract =
            serde_json::from_value(portable_state.clone())
                .context("decode structured-session portable-state contract")?;
        contract.validate()?;
    }
    if let Some(credential_subject) = object
        .get("credential_subject")
        .filter(|value| !value.is_null())
    {
        let contract: ryeos_state::objects::CredentialSubjectProjectionContract =
            serde_json::from_value(credential_subject.clone())
                .context("decode structured-session credential-subject contract")?;
        contract.validate()?;
    }
    let workload_args = bounded_array(object, "workload_args", 0, 64)?;
    for argument in workload_args {
        let argument = argument
            .as_str()
            .ok_or_else(|| anyhow!("structured-session workload argument must be a string"))?;
        if argument.len() > 4096 || argument.chars().any(char::is_control) {
            bail!("structured-session workload argument is not bounded portable text");
        }
    }

    let routes = bounded_array(object, "routes", 1, 128)?;
    let mut route_ids = BTreeSet::new();
    let mut upstream_methods = BTreeSet::new();
    let mut schema_ids = BTreeSet::new();
    if http_transport {
        let http = object["http_sse"]
            .as_object()
            .expect("HTTP contract was validated above");
        schema_ids.insert(value_string(http, "readiness_schema")?.to_owned());
    }
    for route in routes {
        let route = route
            .as_object()
            .ok_or_else(|| anyhow!("structured-session route must be an object"))?;
        require_keys(
            route,
            &[
                "id",
                "method",
                "effect_class",
                "request_schema",
                "response_schema",
                "fixed_params",
                "workspace_fields",
                "forbidden_non_null_fields",
                "response_predicates",
                "observations",
                "result_retention",
                "ceremony",
            ],
            &[
                "audience",
                "session_binding",
                "forbidden_fields",
                "post_success_routes",
                "progress_notifications",
                "http_method",
                "http_path",
                "http_body_schema",
                "http_path_parameters",
                "turn_start",
                "current_turn",
                "ryeos_input",
            ],
        )?;
        let id = value_string(route, "id")?;
        let turn_start = match route.get("turn_start") {
            None => false,
            Some(Value::Bool(flag)) => *flag,
            Some(_) => bail!("structured-session route turn_start must be a boolean"),
        };
        if let Some(input) = route.get("ryeos_input") {
            validate_ryeos_input(input, turn_start)?;
        }
        let method = value_string(route, "method")?;
        validate_identifier(id)?;
        validate_identifier(method)?;
        if !route_ids.insert(id.to_owned()) || !upstream_methods.insert(method.to_owned()) {
            bail!("structured-session route id or method is duplicated");
        }
        let binding_action = route
            .get("session_binding")
            .and_then(Value::as_object)
            .and_then(|binding| binding.get("action"))
            .and_then(Value::as_str);
        if !EFFECT_CLASSES.contains(&value_string(route, "effect_class")?) {
            bail!("structured-session route has an unknown effect class");
        }
        if let Some(audience) = route.get("audience") {
            let audience = audience.as_str().ok_or_else(|| {
                anyhow!("structured-session route audience must be a string when present")
            })?;
            if !matches!(audience, "public" | "runtime") {
                bail!("structured-session route has an unknown command audience");
            }
        }
        let mut controlled_fields = BTreeSet::new();
        let mut binding_request_field: Option<&str> = None;
        if let Some(binding) = route.get("session_binding") {
            let binding = binding
                .as_object()
                .ok_or_else(|| anyhow!("structured-session session binding must be an object"))?;
            require_keys(
                binding,
                &["action", "request_field", "response_pointer"],
                &[],
            )?;
            let action = value_string(binding, "action")?;
            if !matches!(action, "bind_new" | "bind_expected" | "require") {
                bail!("structured-session route has an unknown session-binding action");
            }
            let request_field = binding
                .get("request_field")
                .filter(|value| !value.is_null())
                .map(|value| {
                    value.as_str().ok_or_else(|| {
                        anyhow!("structured-session binding request_field must be a string or null")
                    })
                })
                .transpose()?;
            let response_pointer = binding
                .get("response_pointer")
                .filter(|value| !value.is_null())
                .map(|value| {
                    value.as_str().ok_or_else(|| {
                        anyhow!(
                            "structured-session binding response_pointer must be a string or null"
                        )
                    })
                })
                .transpose()?;
            match action {
                "bind_new" if request_field.is_none() && response_pointer.is_some() => {}
                "bind_expected" if request_field.is_some() && response_pointer.is_some() => {}
                "require" if request_field.is_some() && response_pointer.is_none() => {}
                _ => bail!("structured-session binding fields contradict its action"),
            }
            if let Some(field) = request_field {
                validate_field_name(field)?;
                binding_request_field = Some(field);
            }
            if let Some(pointer) = response_pointer {
                validate_pointer(pointer)?;
            }
        }
        let fixed_params = route
            .get("fixed_params")
            .and_then(Value::as_object)
            .filter(|values| values.len() <= 32)
            .ok_or_else(|| anyhow!("structured-session fixed parameters are invalid"))?;
        for (field, value) in fixed_params {
            validate_field_name(field)?;
            validate_bounded_value(value, 0, &mut 0)?;
            controlled_fields.insert(field.as_str());
        }
        validate_string_array(route, "workspace_fields", 8, false)?;
        validate_string_array(route, "forbidden_non_null_fields", 32, false)?;
        if route.contains_key("forbidden_fields") {
            validate_string_array(route, "forbidden_fields", 32, false)?;
        }
        if route.contains_key("post_success_routes") {
            validate_string_array(route, "post_success_routes", 8, false)?;
        }
        if route.contains_key("progress_notifications") {
            validate_string_array(route, "progress_notifications", 1, false)?;
            for method in route["progress_notifications"].as_array().unwrap() {
                if route["session_binding"]["action"] != "require" {
                    bail!("command progress requires an already-bound upstream session");
                }
                if !turn_start {
                    bail!("command progress is admitted only on a turn-starting route");
                }
                let mut selected = object
                    .get("notifications")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter(|notification| notification["method"] == *method);
                let notification = selected
                    .next()
                    .ok_or_else(|| anyhow!("command progress names an undeclared notification"))?;
                if selected.next().is_some() {
                    bail!("command progress notification must map to exactly one rule");
                }
                if notification["durable"] != true
                    || !notification["upstream_session_pointer"].is_string()
                    || notification["observations"]
                        .as_array()
                        .is_none_or(|values| values.len() != 1)
                {
                    bail!("command progress must select one durable lifecycle observation");
                }
                validate_progress_observation(&notification["observations"][0])?;
                if route["observations"]
                    .as_array()
                    .is_none_or(|values| values.len() != 1)
                {
                    bail!("progress route must corroborate one final lifecycle start");
                }
                validate_progress_observation(&route["observations"][0])?;
            }
        }
        for field in [
            "workspace_fields",
            "forbidden_non_null_fields",
            "forbidden_fields",
        ] {
            for value in route
                .get(field)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !controlled_fields.insert(value) {
                    bail!("structured-session route field policies overlap");
                }
            }
        }
        if let Some(current) = route.get("current_turn") {
            // A field naming the current turn: RyeOS names the minted id, and
            // the bridge sends the worker the bridge value `send` points at.
            let current = current.as_object().ok_or_else(|| {
                anyhow!("structured-session current-turn field must be an object")
            })?;
            require_keys(current, &["request_field", "send"], &[])?;
            let field = value_string(current, "request_field")?;
            validate_field_name(field)?;
            if ![BRIDGE_TURN_ID_POINTER, BRIDGE_UPSTREAM_TURN_ID_POINTER]
                .contains(&value_string(current, "send")?)
            {
                bail!("structured-session current-turn field sends no bridge turn id");
            }
            if !controlled_fields.insert(field) {
                bail!("structured-session route field policies overlap");
            }
        }
        if binding_request_field.is_some_and(|field| controlled_fields.contains(field)) {
            bail!("structured-session binding field overlaps another route field policy");
        }
        validate_route_transport_addressing(route, http_transport, binding_action)?;
        validate_predicates(route.get("response_predicates"), 32)?;
        validate_observations(route.get("observations"), 16)?;
        validate_turn_edges(route.get("observations"), turn_start)?;
        if !matches!(
            value_string(route, "result_retention")?,
            "ephemeral" | "durable"
        ) {
            bail!("structured-session route has an unknown result-retention policy");
        }
        if let Some(ceremony) = route.get("ceremony").filter(|value| !value.is_null())
            && !matches!(ceremony.as_str(), Some("start" | "clear"))
        {
            bail!("structured-session route has an unknown ceremony action");
        }
        schema_ids.insert(value_string(route, "request_schema")?.to_owned());
        schema_ids.insert(value_string(route, "response_schema")?.to_owned());
        if http_transport {
            schema_ids.insert(value_string(route, "http_body_schema")?.to_owned());
        }
    }

    let route_sets = object
        .get("route_sets")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("structured-session route sets must be an object"))?;
    if route_sets.is_empty() || route_sets.len() > 16 {
        bail!("structured-session route-set count is outside its bound");
    }
    for (name, routes) in route_sets {
        validate_identifier(name)?;
        let routes = routes
            .as_array()
            .filter(|routes| !routes.is_empty() && routes.len() <= 128)
            .ok_or_else(|| anyhow!("structured-session route set is empty or too large"))?;
        let mut previous: Option<&str> = None;
        for route in routes {
            let route = route
                .as_str()
                .ok_or_else(|| anyhow!("structured-session route-set entry must be a string"))?;
            if !route_ids.contains(route) || previous.is_some_and(|prior| prior >= route) {
                bail!("structured-session route set is not a sorted admitted subset");
            }
            previous = Some(route);
        }
    }
    for route in routes {
        let route = route
            .as_object()
            .expect("route objects were validated above");
        let route_id = value_string(route, "id")?;
        let post_routes = route
            .get("post_success_routes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|value| {
                value.as_str().ok_or_else(|| {
                    anyhow!("structured-session post-success route must be a string")
                })
            })
            .collect::<Result<Vec<_>>>()?;
        for post_route_id in &post_routes {
            if *post_route_id == route_id {
                bail!("structured-session post-success route graph contains a self-cycle");
            }
            let post_route = routes
                .iter()
                .filter_map(Value::as_object)
                .find(|candidate| {
                    candidate.get("id").and_then(Value::as_str) == Some(*post_route_id)
                })
                .ok_or_else(|| anyhow!("structured-session post-success route is absent"))?;
            let post_binding = post_route.get("session_binding").and_then(Value::as_object);
            if post_route.get("audience").and_then(Value::as_str) != Some("runtime")
                || post_binding
                    .and_then(|binding| binding.get("action"))
                    .and_then(Value::as_str)
                    != Some("require")
                || post_route
                    .get("post_success_routes")
                    .and_then(Value::as_array)
                    .is_some_and(|routes| !routes.is_empty())
                || post_route
                    .get("observations")
                    .and_then(Value::as_array)
                    .is_none_or(|observations| !observations.is_empty())
                || post_route
                    .get("ceremony")
                    .is_some_and(|value| !value.is_null())
                || post_route.get("result_retention").and_then(Value::as_str) != Some("ephemeral")
            {
                bail!(
                    "structured-session post-success route is not an inert runtime-only binding operation"
                );
            }
        }
        for selected in route_sets.values().filter_map(Value::as_array) {
            if selected
                .iter()
                .any(|candidate| candidate.as_str() == Some(route_id))
                && post_routes.iter().any(|post_route| {
                    !selected
                        .iter()
                        .any(|candidate| candidate.as_str() == Some(*post_route))
                })
            {
                bail!("structured-session post-success route escapes its source route set");
            }
        }
    }

    if let Some(recovery) = object.get("recovery").filter(|value| !value.is_null()) {
        let recovery = recovery.as_object().ok_or_else(|| {
            anyhow!("structured-session recovery contract must be an object or null")
        })?;
        require_keys(
            recovery,
            &["resume_route", "inspect_route", "route_sets"],
            &[],
        )?;
        let resume_route = value_string(recovery, "resume_route")?;
        let inspect_route = value_string(recovery, "inspect_route")?;
        validate_identifier(resume_route)?;
        validate_identifier(inspect_route)?;
        if resume_route == inspect_route {
            bail!("structured-session recovery routes must be distinct");
        }
        let recovery_route_sets = recovery
            .get("route_sets")
            .and_then(Value::as_array)
            .filter(|sets| !sets.is_empty() && sets.len() <= 16)
            .ok_or_else(|| anyhow!("structured-session recovery route sets are invalid"))?;
        let mut previous: Option<&str> = None;
        for route_set in recovery_route_sets {
            let route_set = route_set.as_str().ok_or_else(|| {
                anyhow!("structured-session recovery route-set entry must be a string")
            })?;
            let selected = route_sets
                .get(route_set)
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("structured-session recovery names an unknown route set"))?;
            if previous.is_some_and(|prior| prior >= route_set)
                || !selected
                    .iter()
                    .any(|route| route.as_str() == Some(resume_route))
                || !selected
                    .iter()
                    .any(|route| route.as_str() == Some(inspect_route))
            {
                bail!("structured-session recovery route sets are not a sorted admitted subset");
            }
            previous = Some(route_set);
        }
        for (route_id, binding_action) in
            [(resume_route, "bind_expected"), (inspect_route, "require")]
        {
            let route = routes
                .iter()
                .filter_map(Value::as_object)
                .find(|route| route.get("id").and_then(Value::as_str) == Some(route_id))
                .ok_or_else(|| anyhow!("structured-session recovery route is absent"))?;
            if route.get("audience").and_then(Value::as_str) != Some("runtime")
                || route
                    .get("session_binding")
                    .and_then(Value::as_object)
                    .and_then(|binding| binding.get("action"))
                    .and_then(Value::as_str)
                    != Some(binding_action)
            {
                bail!(
                    "structured-session recovery route `{route_id}` has the wrong audience or binding"
                );
            }
        }
    }

    for step in bounded_array(object, "initialization", usize::from(!http_transport), 8)? {
        let step = step
            .as_object()
            .ok_or_else(|| anyhow!("structured-session initialization step must be an object"))?;
        require_keys(
            step,
            &[
                "method",
                "effect_class",
                "params",
                "response_schema",
                "notification",
            ],
            &["expected_server_version"],
        )?;
        validate_identifier(value_string(step, "method")?)?;
        if let Some(pin) = step.get("expected_server_version") {
            let pin = pin.as_str().unwrap_or_default();
            if pin.is_empty()
                || pin.len() > 64
                || pin
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || c == '/')
            {
                bail!("structured-session initialization server version pin is invalid");
            }
            if step.get("response_schema").is_none_or(Value::is_null) {
                bail!("structured-session initialization version pin needs a response step");
            }
        }
        if value_string(step, "effect_class")? != "pure_read" {
            bail!("structured-session initialization exceeds its fixed pure-read budget");
        }
        let response_schema = step.get("response_schema").filter(|value| !value.is_null());
        let notification = step.get("notification").filter(|value| !value.is_null());
        if response_schema.is_some() == notification.is_some() {
            bail!(
                "structured-session initialization must select exactly one response or notification"
            );
        }
        if let Some(schema) = response_schema.and_then(Value::as_str) {
            schema_ids.insert(schema.to_owned());
        } else if response_schema.is_some() {
            bail!("structured-session initialization response schema is invalid");
        }
        validate_bounded_value(
            step.get("params").ok_or_else(|| {
                anyhow!("structured-session initialization parameters are absent")
            })?,
            0,
            &mut 0,
        )?;
        if let Some(notification) = notification {
            validate_identifier(notification.as_str().ok_or_else(|| {
                anyhow!("structured-session initialization notification is invalid")
            })?)?;
        }
    }
    let mut notification_methods = BTreeSet::new();
    let mut durable_event_types = BTreeSet::new();
    let mut result_notifications = 0usize;
    for item in bounded_array(object, "notifications", 0, 256)? {
        let item = item
            .as_object()
            .ok_or_else(|| anyhow!("structured-session notification must be an object"))?;
        require_keys(
            item,
            &[
                "method",
                "schema",
                "event_type",
                "durable",
                "payload",
                "observations",
                "ceremony_clear",
                "result",
                "result_cost",
                "result_status",
            ],
            &["upstream_session_pointer", "when", "ends_unstarted_turn"],
        )?;
        let method = value_string(item, "method")?;
        validate_identifier(method)?;
        notification_methods.insert(method.to_owned());
        if item.contains_key("when") {
            validate_message_discriminator(item.get("when"))?;
        }
        if item
            .get("ends_unstarted_turn")
            .is_some_and(|flag| !flag.is_boolean())
        {
            bail!("structured-session ends_unstarted_turn must be a boolean");
        }
        validate_identifier(value_string(item, "event_type")?)?;
        if item.get("durable").and_then(Value::as_bool) == Some(true) {
            durable_event_types.insert(value_string(item, "event_type")?.to_owned());
        }
        if item.get("durable").and_then(Value::as_bool).is_none()
            || item
                .get("ceremony_clear")
                .and_then(Value::as_bool)
                .is_none()
            || item.get("result").and_then(Value::as_bool).is_none()
        {
            bail!("structured-session notification flags are invalid");
        }
        if item["result"] == true {
            result_notifications += 1;
            if result_notifications > 1 {
                bail!("structured-session profile marks more than one result notification");
            }
            validate_result_notification(item)?;
        }
        validate_result_cost(item)?;
        validate_result_status(item)?;
        validate_template(item.get("payload"), 0, &mut 0)?;
        if let Some(pointer) = item.get("upstream_session_pointer") {
            validate_pointer(
                pointer
                    .as_str()
                    .ok_or_else(|| anyhow!("notification session pointer must be a string"))?,
            )?;
        }
        validate_observations(item.get("observations"), 16)?;
        validate_turn_edges(item.get("observations"), true)?;
        schema_ids.insert(value_string(item, "schema")?.to_owned());
    }
    let ignored = object
        .get("ignored_notifications")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("structured-session ignored notifications must be an array"))?;
    if ignored.len() > 256
        || object
            .get("notifications")
            .and_then(Value::as_array)
            .is_some_and(|notifications| notifications.len() + ignored.len() > 256)
    {
        bail!("structured-session notification count exceeds its aggregate bound");
    }
    let mut ignored_methods = BTreeSet::new();
    for entry in ignored {
        let entry = entry
            .as_object()
            .ok_or_else(|| anyhow!("structured-session ignored notification must be an object"))?;
        require_keys(entry, &["method", "schema"], &["when"])?;
        let method = value_string(entry, "method")?;
        validate_identifier(method)?;
        if entry.contains_key("when") {
            validate_message_discriminator(entry.get("when"))?;
        }
        schema_ids.insert(value_string(entry, "schema")?.to_owned());
        ignored_methods.insert(method.to_owned());
    }
    // Rules and ignored entries for one method together: at most one of them
    // can hold for any message.
    validate_notification_disjointness(
        &bounded_array(object, "notifications", 0, 256)?
            .iter()
            .chain(ignored)
            .collect::<Vec<_>>(),
    )?;
    let mut server_request_methods = BTreeSet::new();
    if let Some(invocation) = object["workload_client"]
        .get("structured_session")
        .filter(|value| !value.is_null())
    {
        let mapping: StructuredSessionInvocationMapping =
            serde_json::from_value(invocation.clone())
                .context("compile structured-session invocation mapping")?;
        validate_identifier(&mapping.method)?;
        validate_identifier(&mapping.registration_route)?;
        validate_field_name(&mapping.registration_field)?;
        if notification_methods.contains(&mapping.method)
            || ignored_methods.contains(&mapping.method)
        {
            bail!("structured-session invocation method collides with a notification");
        }
        server_request_methods.insert(mapping.method.clone());
        let route = routes
            .iter()
            .find(|route| route["id"].as_str() == Some(mapping.registration_route.as_str()))
            .ok_or_else(|| anyhow!("invocation registration route is not admitted"))?;
        if route["session_binding"]["action"].as_str() != Some("bind_new")
            || !route["forbidden_fields"].as_array().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|field| field.as_str() == Some(mapping.registration_field.as_str()))
            })
            || route["fixed_params"]
                .get(&mapping.registration_field)
                .is_some()
            || route["workspace_fields"].as_array().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|field| field.as_str() == Some(mapping.registration_field.as_str()))
            })
        {
            bail!("invocation registration must exclusively own a caller-forbidden bind-new field");
        }
        let pointers = [
            &mapping.session_pointer,
            &mapping.operation_pointer,
            &mapping.call_pointer,
        ];
        let mut distinct = BTreeSet::new();
        for pointer in pointers {
            validate_pointer(pointer)?;
            // The operation an invocation belongs to is the running turn, so
            // it may name the bridge's minted turn id instead of a wire field.
            let admitted = pointer.starts_with("/message/params/")
                || (std::ptr::eq(pointer, &mapping.operation_pointer)
                    && pointer == BRIDGE_TURN_ID_POINTER);
            if !admitted || !distinct.insert(pointer) {
                bail!("invocation correlations must be distinct request parameter pointers");
            }
        }
        if mapping.required_values.is_empty() || mapping.required_values.len() > 16 {
            bail!("invocation mapping requires bounded wire identity predicates");
        }
        for (pointer, value) in &mapping.required_values {
            validate_pointer(pointer)?;
            validate_bounded_value(value, 0, &mut 0)?;
        }
        for template in [&mapping.registration, &mapping.request, &mapping.response] {
            validate_template(Some(template), 0, &mut 0)?;
        }
        schema_ids.insert(mapping.request_schema);
        schema_ids.insert(mapping.response_schema);
    }
    for item in bounded_array(object, "server_requests", 0, 32)? {
        let item = item
            .as_object()
            .ok_or_else(|| anyhow!("structured-session server request must be an object"))?;
        require_keys(
            item,
            &[
                "method",
                "schema",
                "operation_class",
                "correlation",
                "responses",
                "deny_only",
                "permission_delta_fields",
                "display",
            ],
            &[
                "required_review_fields",
                "reply_http_path",
                "grant_pointers",
                "review_content",
                "on_expiry",
                "pause_lifetime_seconds",
                "match_exclude_pointers",
            ],
        )?;
        validate_expiry_action(item)?;
        if let Some(review) = item.get("review_content") {
            validate_review_content(review, &durable_event_types)?;
        }
        match (http_transport, item.get("reply_http_path")) {
            (true, Some(reply)) => validate_http_path(
                reply.as_str().ok_or_else(|| {
                    anyhow!("structured-session reply HTTP path must be a string")
                })?,
                &["request_id", "session_id"],
                false,
            )?,
            (true, None) => {
                bail!("structured-session HTTP server request lacks its reply path")
            }
            (false, Some(_)) => {
                bail!("structured-session reply HTTP path requires the HTTP transport")
            }
            (false, None) => {}
        }
        let method = value_string(item, "method")?;
        validate_identifier(method)?;
        if !server_request_methods.insert(method.to_owned())
            || notification_methods.contains(method)
            || ignored_methods.contains(method)
        {
            bail!("structured-session server-request method is duplicated");
        }
        validate_identifier(value_string(item, "operation_class")?)?;
        let correlation = item
            .get("correlation")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("structured-session server-request correlation is invalid"))?;
        require_keys(
            correlation,
            &["upstream_session_pointer", "operation_pointer"],
            &[],
        )?;
        validate_pointer(value_string(correlation, "upstream_session_pointer")?)?;
        validate_pointer(value_string(correlation, "operation_pointer")?)?;
        if item.get("deny_only").and_then(Value::as_bool).is_none() {
            bail!("structured-session server-request deny-only flag is invalid");
        }
        validate_string_array(item, "permission_delta_fields", 32, true)?;
        if item.contains_key("required_review_fields") {
            validate_string_array(item, "required_review_fields", 32, true)?;
        }
        validate_template(item.get("display"), 0, &mut 0)?;
        let responses = item
            .get("responses")
            .and_then(Value::as_object)
            .ok_or_else(|| anyhow!("structured-session server-request responses are invalid"))?;
        const RESPONSE_KEYS: [&str; 3] = ["accept", "decline", "expire"];
        if responses.len() != RESPONSE_KEYS.len()
            || RESPONSE_KEYS
                .iter()
                .any(|key| !responses.contains_key(*key))
        {
            bail!("structured-session server-request responses are incomplete");
        }
        let grant_pointers = match item.get("grant_pointers") {
            None => Vec::new(),
            Some(_) => {
                let pointers = bounded_array(item, "grant_pointers", 0, 16)?
                    .iter()
                    .map(|pointer| {
                        pointer
                            .as_str()
                            .filter(|pointer| pointer.starts_with('/') && pointer.len() <= 512)
                            .ok_or_else(|| {
                                anyhow!("structured-session grant pointers must be bounded JSON pointers")
                            })
                    })
                    .collect::<Result<Vec<_>>>()?;
                for pointer in &pointers {
                    validate_pointer(pointer)?;
                }
                pointers
            }
        };
        let mut reaches_turn = false;
        for response in responses.values() {
            // Each reply carries the worker's own name for the option and how
            // far the option reaches: this one request, or the current turn.
            let response = response.as_object().ok_or_else(|| {
                anyhow!("structured-session server-request response must be an object")
            })?;
            require_keys(
                response,
                &["reply", "worker_option_label", "worker_option_scope"],
                &[],
            )?;
            validate_template(response.get("reply"), 0, &mut 0)?;
            let label = value_string(response, "worker_option_label")?;
            if label.is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
                bail!(
                    "structured-session worker option label must be non-empty, bounded and free \
                     of control characters"
                );
            }
            match value_string(response, "worker_option_scope")? {
                "once" => {}
                "turn" => reaches_turn = true,
                _ => bail!("structured-session worker option scope must be `once` or `turn`"),
            }
        }
        if reaches_turn {
            validate_turn_scope(item, responses, &grant_pointers)?;
        }
        schema_ids.insert(value_string(item, "schema")?.to_owned());
    }
    if schema_ids.is_empty() || schema_ids.len() > 512 {
        bail!("structured-session schema set is empty or too large");
    }

    let mut schema_hashes = BTreeMap::new();
    let mut total = 0usize;
    for identity in schema_ids {
        validate_relative_path(&identity)?;
        let bytes = source_files.get(&identity).ok_or_else(|| {
            anyhow!("structured-session schema `{identity}` is absent from the captured source")
        })?;
        if bytes.is_empty() || bytes.len() > MAX_SCHEMA_BYTES {
            bail!("structured-session schema `{identity}` exceeds its byte bound");
        }
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| anyhow!("structured-session schema byte count overflow"))?;
        if total > MAX_SCHEMA_TOTAL_BYTES {
            bail!("structured-session schemas exceed their aggregate byte ceiling");
        }
        let schema: Value = serde_json::from_slice(bytes)
            .with_context(|| format!("decode structured-session schema `{identity}`"))?;
        reject_nonlocal_refs(&schema, 0)?;
        jsonschema::validator_for(&schema)
            .map_err(|error| anyhow!("compile structured-session schema `{identity}`: {error}"))?;
        schema_hashes.insert(identity, lillux::sha256_hex(bytes));
    }
    if let Some(mapping) = object["workload_client"]
        .get("structured_session")
        .filter(|value| !value.is_null())
    {
        let mapping: StructuredSessionInvocationMapping = serde_json::from_value(mapping.clone())?;
        validate_invocation_projection(&mapping, routes, source_files)?;
    }
    for notification in object["notifications"].as_array().unwrap() {
        if let Some(pointer) = notification.get("upstream_session_pointer") {
            let schema: Value =
                serde_json::from_slice(&source_files[notification["schema"].as_str().unwrap()])?;
            let field = invocation_parameter_schema(&schema, pointer.as_str().unwrap())?;
            if resolve_invocation_schema(&schema, field)?["type"] != "string" {
                bail!("notification session correlation must select a required string schema");
            }
        }
    }
    let baseline_source = value_string(object, "baseline_config")?.to_owned();
    let baseline_destination = value_string(object, "baseline_destination")?.to_owned();
    let auxiliary_configs: Vec<SessionConfigurationFile> =
        serde_json::from_value(object["auxiliary_configs"].clone())
            .context("decode signed auxiliary configuration inventory")?;
    validate_session_auxiliary_configs(&baseline_destination, &auxiliary_configs)?;
    let runtime_configs: Vec<SessionRuntimeConfigurationFile> =
        serde_json::from_value(object["runtime_configs"].clone())
            .context("decode signed runtime configuration inventory")?;
    validate_session_runtime_configs(&runtime_configs)?;
    let configuration_absence: ConfigurationAbsence =
        serde_json::from_value(object["configuration_absence"].clone())
            .context("decode signed configuration absence inventory")?;
    configuration_absence.validate_runtime_configs(&runtime_configs)?;
    for config in &runtime_configs {
        let bytes = source_files
            .get(&config.source)
            .ok_or_else(|| anyhow!("runtime configuration is absent from captured source"))?;
        if bytes.is_empty() || bytes.len() > MAX_SESSION_CONFIGURATION_FILE_BYTES {
            bail!("runtime configuration exceeds its byte bound");
        }
    }
    for config in &auxiliary_configs {
        let bytes = source_files.get(&config.source).ok_or_else(|| {
            anyhow!("structured-session auxiliary configuration is absent from captured source")
        })?;
        if bytes.is_empty() || bytes.len() > MAX_SESSION_CONFIGURATION_FILE_BYTES {
            bail!("structured-session auxiliary configuration exceeds its byte bound");
        }
    }
    let baseline = source_files
        .get(&baseline_source)
        .ok_or_else(|| anyhow!("structured-session baseline is absent from the captured source"))?;
    if baseline.is_empty() || baseline.len() > MAX_SESSION_CONFIGURATION_FILE_BYTES {
        bail!("structured-session baseline exceeds its byte bound");
    }
    let admitted = AdmittedStructuredSessionProfile {
        profile_hash: ryeos_state::objects::canonical_value_digest(&profile)?,
        contract: profile,
        schema_hashes,
        baseline_source,
        baseline_destination,
        auxiliary_configs,
        runtime_configs,
        configuration_absence,
    };
    admitted.validate()?;
    Ok(admitted)
}

/// This ingress intentionally accepts a closed structural projection, not
/// the entire event-template language. Dynamic caller values still need wire
/// validation; missing paths or incompatible authored mapping shapes must
/// fail here, before launching an upstream process.
fn validate_invocation_projection(
    mapping: &StructuredSessionInvocationMapping,
    routes: &[Value],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let schema = |name: &str| -> Result<Value> {
        serde_json::from_slice(
            files
                .get(name)
                .ok_or_else(|| anyhow!("invocation schema is absent"))?,
        )
        .map_err(Into::into)
    };
    let request = schema(&mapping.request_schema)?;
    for pointer in [
        &mapping.session_pointer,
        &mapping.operation_pointer,
        &mapping.call_pointer,
    ] {
        if pointer == BRIDGE_TURN_ID_POINTER {
            continue;
        }
        let field = invocation_parameter_schema(&request, pointer)?;
        if field.get("type").and_then(Value::as_str) != Some("string") {
            bail!("invocation correlation must select a required string schema");
        }
    }
    for (pointer, expected) in &mapping.required_values {
        let field = invocation_parameter_schema_optional(&request, pointer, expected.is_null())?;
        validate_projected_value(&request, field, expected)?;
    }
    if mapping.request.get("op").and_then(Value::as_str) != Some("pointer")
        || mapping
            .request
            .get("optional")
            .is_some_and(|value| value != &Value::Bool(false))
    {
        bail!("invocation input must select one required request parameter");
    }
    let input = invocation_parameter_schema(
        &request,
        mapping
            .request
            .get("pointer")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("invocation input pointer is absent"))?,
    )?;
    // Vendor arguments may be deliberately untyped JSON. A statically typed
    // scalar/array cannot possibly decode as our execute-request object.
    let input = resolve_invocation_schema(&request, input)?;
    if input == &Value::Bool(false)
        || input.get("type").is_some_and(|kind| {
            kind != "object"
                && !kind
                    .as_array()
                    .is_some_and(|types| types.iter().any(|kind| kind == "object"))
        })
    {
        bail!("invocation input schema cannot describe an execute-request object");
    }
    let route = routes
        .iter()
        .find(|route| route["id"].as_str() == Some(&mapping.registration_route))
        .ok_or_else(|| anyhow!("registration route disappeared"))?;
    let registration_schema = schema(
        route["request_schema"]
            .as_str()
            .ok_or_else(|| anyhow!("registration route has no schema"))?,
    )?;
    let field = registration_schema
        .get("properties")
        .and_then(|properties| properties.get(&mapping.registration_field))
        .ok_or_else(|| anyhow!("registration field is absent from its signed route schema"))?;
    let registration = invocation_template_shape(&mapping.registration, true, false)?;
    validate_projected_value(&registration_schema, field, &registration)
        .context("registration projection")?;
    validate_dynamic_projection(
        &registration_schema,
        field,
        &mapping.registration,
        &registration,
        0,
    )?;
    let response_schema = schema(&mapping.response_schema)?;
    for success in [false, true] {
        let response = invocation_template_shape(&mapping.response, false, success)?;
        validate_projected_value(&response_schema, &response_schema, &response)
            .context("response projection")?;
        validate_dynamic_projection(
            &response_schema,
            &response_schema,
            &mapping.response,
            &response,
            0,
        )?;
    }
    Ok(())
}

fn invocation_parameter_schema<'a>(schema: &'a Value, pointer: &str) -> Result<&'a Value> {
    invocation_parameter_schema_optional(schema, pointer, false)
}

fn invocation_parameter_schema_optional<'a>(
    schema: &'a Value,
    pointer: &str,
    allow_absent: bool,
) -> Result<&'a Value> {
    let path = pointer
        .strip_prefix("/message/params/")
        .ok_or_else(|| anyhow!("invocation pointer is outside request parameters"))?;
    let mut selected = schema;
    for part in path.split('/') {
        for _ in 0..32 {
            let Some(reference) = selected.get("$ref").and_then(Value::as_str) else {
                break;
            };
            selected = schema
                .pointer(
                    reference
                        .strip_prefix('#')
                        .ok_or_else(|| anyhow!("nonlocal invocation schema"))?,
                )
                .ok_or_else(|| anyhow!("invocation schema reference is absent"))?;
        }
        let name = part.replace("~1", "/").replace("~0", "~");
        if !allow_absent
            && !selected
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|required| required.iter().any(|value| value.as_str() == Some(&name)))
        {
            bail!("invocation pointer must select a required schema field");
        }
        selected = selected
            .get("properties")
            .and_then(|fields| fields.get(&name))
            .ok_or_else(|| anyhow!("invocation pointer names an absent schema field"))?;
    }
    Ok(selected)
}

fn resolve_invocation_schema<'a>(root: &'a Value, mut selected: &'a Value) -> Result<&'a Value> {
    for _ in 0..32 {
        let Some(reference) = selected.get("$ref").and_then(Value::as_str) else {
            return Ok(selected);
        };
        selected = root
            .pointer(
                reference
                    .strip_prefix('#')
                    .ok_or_else(|| anyhow!("nonlocal invocation schema"))?,
            )
            .ok_or_else(|| anyhow!("invocation schema reference is absent"))?;
    }
    bail!("invocation schema reference depth exceeded")
}

fn validate_progress_observation(observation: &Value) -> Result<()> {
    let fields = observation
        .pointer("/value/fields")
        .and_then(Value::as_object)
        .filter(|fields| fields.len() == 4)
        .ok_or_else(|| anyhow!("progress must project one closed lifecycle start"))?;
    if observation["when"]
        .as_array()
        .is_none_or(|predicates| !predicates.is_empty())
        || observation["value"]["op"] != "object"
    {
        bail!("progress lifecycle start must be unconditional");
    }
    for (name, value) in [
        ("kind", "state"),
        ("expected", "idle"),
        ("next", "turn_running"),
    ] {
        if fields.get(name) != Some(&serde_json::json!({"op":"literal","value":value})) {
            bail!("progress lifecycle edge is not the supported start transition");
        }
    }
    let turn = fields
        .get("turn_id")
        .ok_or_else(|| anyhow!("progress has no turn correlation"))?;
    if turn["op"] != "pointer"
        || turn["optional"].as_bool() == Some(true)
        || turn["pointer"] != BRIDGE_TURN_ID_POINTER
        || turn["max_string_bytes"]
            .as_u64()
            .is_none_or(|limit| limit == 0 || limit > 256)
    {
        bail!("progress must take its bounded, required turn id from the bridge");
    }
    Ok(())
}

fn validate_projected_value(root: &Value, selected: &Value, value: &Value) -> Result<()> {
    let schema = serde_json::json!({"definitions":root.get("definitions").cloned().unwrap_or(serde_json::json!({})),
        "$defs":root.get("$defs").cloned().unwrap_or(serde_json::json!({})),"allOf":[selected]});
    let validator = jsonschema::validator_for(&schema)
        .map_err(|error| anyhow!("compile invocation projection: {error}"))?;
    if !validator.is_valid(value) {
        bail!("authored invocation projection contradicts its signed schema");
    }
    Ok(())
}

fn invocation_template_shape(template: &Value, registration: bool, success: bool) -> Result<Value> {
    match template["op"].as_str() {
        Some("literal") => Ok(template["value"].clone()),
        Some("object") => template["fields"]
            .as_object()
            .ok_or_else(|| anyhow!("invalid invocation object"))?
            .iter()
            .map(|(name, child)| {
                Ok((
                    name.clone(),
                    invocation_template_shape(child, registration, success)?,
                ))
            })
            .collect::<Result<serde_json::Map<_, _>>>()
            .map(Value::Object),
        Some("array") => template["values"]
            .as_array()
            .ok_or_else(|| anyhow!("invalid invocation array"))?
            .iter()
            .map(|child| invocation_template_shape(child, registration, success))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        Some("json_string")
            if template["pointer"].as_str()
                == Some(if registration {
                    "/workload/executions"
                } else {
                    "/outcome/result"
                }) =>
        {
            if !registration
                && template["max_bytes"]
                    .as_u64()
                    .is_none_or(|limit| limit < 256)
            {
                bail!("invocation result budget cannot carry its bounded failure outcome");
            }
            Ok(Value::String("[]".to_owned()))
        }
        Some("pointer")
            if !registration && template["pointer"].as_str() == Some("/outcome/success") =>
        {
            Ok(Value::Bool(success))
        }
        _ => {
            bail!("invocation mapping exceeds the closed registration/result projection vocabulary")
        }
    }
}

/// A sample validates fixed fields, not arbitrary future result strings.
/// Prove the dynamic leaves against a deliberately closed structural subset
/// of JSON Schema. Unsupported cross-field constraints fail admission rather
/// than becoming a runtime surprise after a child has already executed.
fn validate_dynamic_projection(
    root: &Value,
    schema: &Value,
    template: &Value,
    witness: &Value,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        bail!("dynamic invocation projection exceeds depth bound");
    }
    if template["op"] == "literal" || template["op"] == "pointer" {
        return Ok(());
    }
    let schema = resolve_invocation_schema(root, schema)?;
    if schema == &Value::Bool(true) || schema.as_object().is_some_and(|object| object.is_empty()) {
        return Ok(());
    }
    for union in ["anyOf", "oneOf"] {
        if let Some(branches) = schema.get(union).and_then(Value::as_array) {
            // Union siblings could constrain the dynamic value independently.
            if schema
                .as_object()
                .unwrap()
                .keys()
                .any(|key| ![union, "title", "description"].contains(&key.as_str()))
            {
                bail!("dynamic projection union has unsupported sibling constraints");
            }
            let matching = branches
                .iter()
                .enumerate()
                .filter(|(_, branch)| validate_projected_value(root, branch, witness).is_ok())
                .collect::<Vec<_>>();
            if matching.len() != 1 {
                bail!("dynamic invocation projection lacks one structural union branch");
            }
            let (selected_index, selected) = matching[0];
            if union == "oneOf" {
                for (index, branch) in branches.iter().enumerate() {
                    if index != selected_index
                        && !static_projection_refutes(root, branch, template)?
                    {
                        bail!("dynamic invocation union branches are not statically disjoint");
                    }
                }
            }
            return validate_dynamic_projection(root, selected, template, witness, depth + 1);
        }
    }
    let object = schema
        .as_object()
        .ok_or_else(|| anyhow!("dynamic invocation schema is not structural"))?;
    let allowed: &[&str] = match template["op"].as_str() {
        Some("json_string") => &[
            "type",
            "title",
            "description",
            "default",
            "$comment",
            "maxLength",
        ],
        Some("object") => &[
            "type",
            "title",
            "description",
            "default",
            "$schema",
            "definitions",
            "$defs",
            "properties",
            "required",
            "additionalProperties",
            "minProperties",
            "maxProperties",
        ],
        Some("array") => &[
            "type",
            "title",
            "description",
            "default",
            "items",
            "minItems",
            "maxItems",
        ],
        _ => bail!("unsupported dynamic invocation template"),
    };
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        bail!(
            "dynamic invocation schema contains unsupported value constraints: {:?}",
            object
                .keys()
                .filter(|key| !allowed.contains(&key.as_str()))
                .collect::<Vec<_>>()
        );
    }
    match template["op"].as_str() {
        Some("json_string") => {
            if template["pointer"] == "/outcome/result"
                && template["max_bytes"]
                    .as_u64()
                    .is_none_or(|limit| limit < 256)
            {
                bail!("invocation result budget cannot carry its bounded failure outcome");
            }
            if schema
                .get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|limit| limit < template["max_bytes"].as_u64().unwrap_or(u64::MAX))
            {
                bail!("dynamic invocation string exceeds target schema capacity");
            }
        }
        Some("object") => {
            for (name, child) in template["fields"].as_object().unwrap() {
                let selected = schema
                    .get("properties")
                    .and_then(|fields| fields.get(name))
                    .or_else(|| schema.get("additionalProperties"))
                    .unwrap_or(&Value::Bool(true));
                validate_dynamic_projection(root, selected, child, &witness[name], depth + 1)?;
            }
        }
        Some("array") => {
            let selected = schema.get("items").unwrap_or(&Value::Bool(true));
            for (index, child) in template["values"].as_array().unwrap().iter().enumerate() {
                validate_dynamic_projection(root, selected, child, &witness[index], depth + 1)?;
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn static_projection_refutes(root: &Value, schema: &Value, template: &Value) -> Result<bool> {
    let schema = resolve_invocation_schema(root, schema)?;
    if template["op"] == "literal" {
        return Ok(validate_projected_value(root, schema, &template["value"]).is_err());
    }
    let structural_type = match template["op"].as_str() {
        Some("object") => "object",
        Some("array") => "array",
        _ => return Ok(false),
    };
    if schema
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind != structural_type)
    {
        return Ok(true);
    }
    if let Some(fields) = template.get("fields").and_then(Value::as_object) {
        for (name, child) in fields {
            if child["op"] == "literal"
                && let Some(selected) = schema
                    .get("properties")
                    .and_then(|properties| properties.get(name))
                && validate_projected_value(root, selected, &child["value"]).is_err()
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn value_string<'a>(object: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("structured-session `{key}` must be a string"))
}

/// The most entries one placement requirement list may hold.
pub const MAX_PLACEMENT_REQUIREMENT_ENTRIES: usize = 64;
/// The most credential kinds one profile may declare.
pub const MAX_CREDENTIAL_KINDS: usize = 16;

type Requirement = lillux::process_control::CapabilityRequirement;

/// The placement requirements a structured-session profile declares as data.
///
/// `workload_class` is the id a refusal names. `controller` lists the
/// guarantees the node running the workload's app server must prove in its
/// capability report. `credential_kinds` names every credential kind the
/// workload supports, each with the guarantees the node must prove for that
/// kind: admission evaluates only the list of the kind the launch's
/// credential binding names, and refuses a binding that names no kind or an
/// undeclared one, so one kind never stands in for another. `lease` and
/// `guest` list what a remote lease provider and its activated guest must
/// attest, so only a profile with an external candidate may name them.
/// They are parsed and validated here and judged at placement, not at
/// session admission: the lease list goes to the lease adapter's admission
/// before any provider contact, which refuses when the provider cannot
/// attest it; the guest list is carried in the admitted lease request and is
/// judged against the guest's own report once the guest channel delivers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementRequirements {
    pub workload_class: String,
    pub controller: Vec<Requirement>,
    pub credential_kinds: BTreeMap<String, Vec<Requirement>>,
    pub lease: Vec<Requirement>,
    pub guest: Vec<Requirement>,
}

/// The placement requirements of an admission-compiled profile contract,
/// or `None` when the profile declares none.
pub fn placement_requirements(contract: &Value) -> Result<Option<PlacementRequirements>> {
    let Some(requires) = contract.get("requires") else {
        return Ok(None);
    };
    let remote = contract
        .get("external_candidate")
        .is_some_and(|candidate| !candidate.is_null());
    parse_placement_requirements(requires, remote).map(Some)
}

/// The placement of the program an external-candidate profile admits: the
/// profile's workload class and lease and guest requirement floors, with the
/// readiness budget its Worker declares. A profile with an external candidate
/// must declare `requires`; there is no default.
pub fn external_program_placement(
    contract: &Value,
    ready_timeout_ms: u64,
) -> Result<ryeos_state::external_execution::admission::ExternalProgramPlacement> {
    let requirements = placement_requirements(contract)?
        .ok_or_else(|| anyhow!("external candidate profile declares no `requires`"))?;
    let placement = ryeos_state::external_execution::admission::ExternalProgramPlacement {
        workload_class: requirements.workload_class,
        lease: requirements.lease,
        guest: requirements.guest,
        ready_timeout_ms,
    };
    placement.validate()?;
    Ok(placement)
}

fn validate_placement_requirements(requires: &Value, remote: bool) -> Result<()> {
    parse_placement_requirements(requires, remote).map(|_| ())
}

fn parse_placement_requirements(requires: &Value, remote: bool) -> Result<PlacementRequirements> {
    let object = requires
        .as_object()
        .ok_or_else(|| anyhow!("structured-session `requires` must be a mapping"))?;
    require_keys(
        object,
        &["workload_class", "controller", "credential_kinds"],
        &["lease", "guest"],
    )?;
    let workload_class = value_string(object, "workload_class")?;
    validate_identifier(workload_class)?;
    if !remote && (object.contains_key("lease") || object.contains_key("guest")) {
        bail!(
            "structured-session `requires.lease` and `requires.guest` need an external candidate"
        );
    }
    let list = |key: &str| -> Result<Vec<Requirement>> {
        match object.get(key) {
            Some(value) => requirement_list(&format!("requires.{key}"), value),
            None => Ok(Vec::new()),
        }
    };
    let kinds = object
        .get("credential_kinds")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            anyhow!("structured-session `requires.credential_kinds` must be a mapping")
        })?;
    if kinds.is_empty() || kinds.len() > MAX_CREDENTIAL_KINDS {
        bail!(
            "structured-session `requires.credential_kinds` must declare between 1 and \
             {MAX_CREDENTIAL_KINDS} credential kinds"
        );
    }
    let mut credential_kinds = BTreeMap::new();
    for (kind, value) in kinds {
        validate_identifier(kind)?;
        let entries = requirement_list(&format!("requires.credential_kinds.{kind}"), value)?;
        if entries.is_empty() {
            bail!(
                "structured-session `requires.credential_kinds.{kind}` must name what the node \
                 proves for that kind"
            );
        }
        credential_kinds.insert(kind.clone(), entries);
    }
    Ok(PlacementRequirements {
        workload_class: workload_class.to_owned(),
        controller: list("controller")?,
        credential_kinds,
        lease: list("lease")?,
        guest: list("guest")?,
    })
}

/// One bounded list of capability floor entries, each well formed and the
/// list sorted and unique by label.
fn requirement_list(path: &str, value: &Value) -> Result<Vec<Requirement>> {
    let entries: Vec<Requirement> = serde_json::from_value(value.clone())
        .with_context(|| format!("structured-session `{path}` is not a list of entries"))?;
    if entries.len() > MAX_PLACEMENT_REQUIREMENT_ENTRIES {
        bail!("structured-session `{path}` count is outside its bound");
    }
    if let Some(reason) = entries.iter().find_map(|entry| entry.spec_refusal()) {
        bail!("structured-session `{path}`: {reason}");
    }
    let labels: Vec<String> = entries.iter().map(|entry| entry.label()).collect();
    if let Some(reason) =
        lillux::process_control::ascending_refusal(labels.iter().map(String::as_str))
    {
        bail!("structured-session `{path}` entries must be sorted and unique by label: {reason}");
    }
    Ok(entries)
}

/// Whether a reply value grants nothing at one place: absent, null, an empty
/// string, array or object, or an object whose every member grants nothing.
fn grants_nothing(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.is_empty(),
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(members)) => members.values().all(|member| grants_nothing(Some(member))),
        Some(Value::Bool(_) | Value::Number(_)) => false,
    }
}

/// A rule's `review_content` names where the content a person reviews before
/// accepting its request is delivered: the newest durable event of
/// `event_type` whose payload names, at `event_item_pointer`, the item the
/// request names at `item_pointer`; the content is at `content_pointer` in
/// that payload. The event type must be one a durable notification of the
/// same profile emits.
fn validate_review_content(review: &Value, durable_event_types: &BTreeSet<String>) -> Result<()> {
    let review = review
        .as_object()
        .ok_or_else(|| anyhow!("structured-session review content must be an object"))?;
    require_keys(
        review,
        &[
            "event_type",
            "item_pointer",
            "event_item_pointer",
            "content_pointer",
        ],
        &[],
    )?;
    let event_type = value_string(review, "event_type")?;
    validate_identifier(event_type)?;
    if !durable_event_types.contains(event_type) {
        bail!(
            "structured-session review content names event type `{event_type}`, which no \
             durable notification of the profile emits"
        );
    }
    for key in ["item_pointer", "event_item_pointer", "content_pointer"] {
        validate_pointer(value_string(review, key)?)?;
    }
    Ok(())
}

/// A rule may declare an option that reaches the turn only when no reply of it
/// can grant anything: the rule is deny-only, declares where grants live, and
/// each of its replies is a literal that is empty at every grant pointer.
fn validate_turn_scope(
    rule: &serde_json::Map<String, Value>,
    responses: &serde_json::Map<String, Value>,
    grant_pointers: &[&str],
) -> Result<()> {
    if rule.get("deny_only").and_then(Value::as_bool) != Some(true) {
        bail!("a worker option may reach the turn only on a deny-only rule");
    }
    if grant_pointers.is_empty() {
        bail!("a worker option may reach the turn only on a rule that declares its grant pointers");
    }
    for response in responses.values() {
        let reply = &response["reply"];
        if reply.get("op").and_then(Value::as_str) != Some("literal") {
            bail!("a worker option may reach the turn only where every reply is a literal");
        }
        let value = reply.get("value").unwrap_or(&Value::Null);
        if grant_pointers
            .iter()
            .any(|pointer| !grants_nothing(value.pointer(pointer)))
        {
            bail!(
                "a worker option may reach the turn only where no reply grants anything at the \
                 rule's grant pointers"
            );
        }
    }
    Ok(())
}

fn require_keys(
    object: &serde_json::Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<()> {
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        bail!("structured-session mapping has an unknown or missing field");
    }
    Ok(())
}

fn bounded_array<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
    minimum: usize,
    maximum: usize,
) -> Result<&'a Vec<Value>> {
    object
        .get(key)
        .and_then(Value::as_array)
        .filter(|values| values.len() >= minimum && values.len() <= maximum)
        .ok_or_else(|| anyhow!("structured-session `{key}` count is outside its bound"))
}

fn validate_field_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(char::is_control)
        || value.contains('/')
    {
        bail!("structured-session field name is not bounded portable text");
    }
    Ok(())
}

fn validate_pointer(value: &str) -> Result<()> {
    if value.len() > 1024
        || (!value.is_empty() && !value.starts_with('/'))
        || value.chars().any(char::is_control)
    {
        bail!("structured-session JSON pointer is invalid");
    }
    Ok(())
}

/// Route HTTP addressing exists only under the HTTP transport, where it is
/// mandatory. A stdio profile must not carry HTTP addressing, and an HTTP
/// profile without complete addressing is not dispatchable.
fn validate_route_transport_addressing(
    route: &serde_json::Map<String, Value>,
    http_transport: bool,
    binding_action: Option<&str>,
) -> Result<()> {
    match (
        http_transport,
        route.get("http_method"),
        route.get("http_path"),
        route.get("http_body_schema"),
        route.get("http_path_parameters"),
    ) {
        (true, Some(method), Some(path), Some(body_schema), Some(parameters)) => {
            let method = method
                .as_str()
                .ok_or_else(|| anyhow!("structured-session route HTTP method must be a string"))?;
            if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                bail!("structured-session route HTTP method is not admitted");
            }
            let path = path
                .as_str()
                .ok_or_else(|| anyhow!("structured-session route HTTP path must be a string"))?;
            // Syntax is checked here; exact placeholder ownership is checked
            // against `http_path_parameters` immediately below.
            validate_http_path(path, &["session_id"], true)?;
            validate_relative_path(
                body_schema.as_str().ok_or_else(|| {
                    anyhow!("structured-session HTTP body schema must be a string")
                })?,
            )?;
            let parameters = parameters.as_object().ok_or_else(|| {
                anyhow!("structured-session HTTP path parameters must be an object")
            })?;
            if parameters.len() > 16 {
                bail!("structured-session HTTP path parameter count exceeds its bound");
            }
            let placeholders = http_path_placeholders(path)?;
            if placeholders.len() != parameters.len()
                || placeholders
                    .iter()
                    .any(|name| !parameters.contains_key(name))
            {
                bail!(
                    "structured-session HTTP path parameters do not exactly cover its placeholders"
                );
            }
            for (name, projection) in parameters {
                validate_field_name(name)?;
                let projection = projection.as_object().ok_or_else(|| {
                    anyhow!("structured-session HTTP path projection must be an object")
                })?;
                require_keys(projection, &["source"], &["field"])?;
                match value_string(projection, "source")? {
                    "bound_session" => {
                        if name != "session_id"
                            || projection
                                .get("field")
                                .is_some_and(|value| !value.is_null())
                            || !matches!(binding_action, Some("require") | Some("bind_expected"))
                        {
                            bail!("structured-session bound-session path projection is invalid");
                        }
                    }
                    "input" => {
                        let field = value_string(projection, "field")?;
                        validate_field_name(field)?;
                        for policy in ["forbidden_fields", "forbidden_non_null_fields"] {
                            if route
                                .get(policy)
                                .and_then(Value::as_array)
                                .is_some_and(|values| values.iter().any(|value| value == field))
                            {
                                bail!(
                                    "structured-session HTTP input path field `{field}` is not suppliable by its route"
                                );
                            }
                        }
                    }
                    _ => bail!("structured-session HTTP path projection source is not admitted"),
                }
            }
        }
        (true, _, _, _, _) => {
            bail!("structured-session HTTP route lacks its complete request projection")
        }
        (false, None, None, None, None) => {}
        (false, _, _, _, _) => {
            bail!("structured-session route HTTP addressing requires the HTTP transport");
        }
    }
    Ok(())
}

/// An HTTP path template is bounded, absolute, carries no query or fragment,
/// and its only parameterization is the named closed placeholder set. Route
/// paths may additionally name payload fields, which must be suppliable
/// through the route's own admitted parameter vocabulary.
fn validate_http_path(value: &str, placeholders: &[&str], allow_fields: bool) -> Result<()> {
    if value.len() > 512
        || !value.starts_with('/')
        || value.chars().any(char::is_control)
        || value.contains('?')
        || value.contains('#')
        || value.contains("//")
    {
        bail!("structured-session HTTP path template is invalid");
    }
    let mut remainder = value;
    while let Some(start) = remainder.find('{') {
        let end = remainder[start..]
            .find('}')
            .ok_or_else(|| anyhow!("structured-session HTTP path placeholder is unterminated"))?;
        let name = &remainder[start + 1..start + end];
        let admitted_field = allow_fields && validate_field_name(name).is_ok();
        if !placeholders.contains(&name) && !admitted_field {
            bail!("structured-session HTTP path placeholder is not admitted");
        }
        remainder = &remainder[start + end + 1..];
        if remainder.starts_with('{') {
            bail!("structured-session HTTP path placeholders are not separated");
        }
    }
    if remainder.contains('}') {
        bail!("structured-session HTTP path has a stray closing placeholder");
    }
    for segment in value.split('/') {
        if segment.contains('{')
            && !segment
                .trim_start_matches('{')
                .trim_end_matches('}')
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        {
            bail!("structured-session HTTP path placeholder segment is not canonical");
        }
    }
    Ok(())
}

fn http_path_placeholders(value: &str) -> Result<BTreeSet<String>> {
    let mut placeholders = BTreeSet::new();
    let mut remainder = value;
    while let Some(start) = remainder.find('{') {
        let end = remainder[start..]
            .find('}')
            .ok_or_else(|| anyhow!("structured-session HTTP path placeholder is unterminated"))?;
        let name = &remainder[start + 1..start + end];
        validate_field_name(name)?;
        if !placeholders.insert(name.to_owned()) {
            bail!("structured-session HTTP path placeholder is duplicated");
        }
        remainder = &remainder[start + end + 1..];
    }
    Ok(placeholders)
}

fn validate_string_array(
    object: &serde_json::Map<String, Value>,
    key: &str,
    maximum: usize,
    pointers: bool,
) -> Result<()> {
    let values = object
        .get(key)
        .and_then(Value::as_array)
        .filter(|values| values.len() <= maximum)
        .ok_or_else(|| anyhow!("structured-session `{key}` is not a bounded array"))?;
    let mut seen = BTreeSet::new();
    for value in values {
        let value = value
            .as_str()
            .ok_or_else(|| anyhow!("structured-session `{key}` entry must be a string"))?;
        if pointers {
            validate_pointer(value)?;
        } else {
            validate_identifier(value)?;
        }
        if !seen.insert(value) {
            bail!("structured-session `{key}` contains a duplicate");
        }
    }
    Ok(())
}

fn validate_bounded_value(value: &Value, depth: usize, nodes: &mut usize) -> Result<()> {
    if depth > 32 {
        bail!("structured-session authored value exceeds its nesting bound");
    }
    *nodes = nodes
        .checked_add(1)
        .ok_or_else(|| anyhow!("structured-session authored value node count overflow"))?;
    if *nodes > 4096 {
        bail!("structured-session authored value exceeds its node bound");
    }
    match value {
        Value::String(value) if value.len() > 64 * 1024 => {
            bail!("structured-session authored string exceeds its byte bound")
        }
        Value::Array(values) => {
            if values.len() > 1024 {
                bail!("structured-session authored array exceeds its element bound");
            }
            for value in values {
                validate_bounded_value(value, depth + 1, nodes)?;
            }
        }
        Value::Object(values) => {
            if values.len() > 1024 {
                bail!("structured-session authored object exceeds its field bound");
            }
            for (key, value) in values {
                validate_field_name(key)?;
                validate_bounded_value(value, depth + 1, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A pointer a template or predicate reads. Under `/bridge` only the bridge's
/// own fields exist.
fn validate_template_pointer(value: &str) -> Result<()> {
    validate_pointer(value)?;
    if (value == "/bridge" || value.starts_with("/bridge/"))
        && value != BRIDGE_TURN_ID_POINTER
        && value != BRIDGE_TURN_POINTER
        && value != BRIDGE_UPSTREAM_TURN_ID_POINTER
    {
        bail!("structured-session template reads a bridge field that does not exist");
    }
    Ok(())
}

/// Every turn edge reads its turn id from the turn the bridge minted, never
/// from the worker's wire: a start edge's `turn_id` and an end edge's
/// `completed_turn_id` are required pointers at the bridge's turn id. A start
/// edge is admitted only where `start_admitted` holds: on any notification,
/// and on a route only when that route starts the turn.
fn validate_turn_edges(observations: Option<&Value>, start_admitted: bool) -> Result<()> {
    for observation in observations.and_then(Value::as_array).into_iter().flatten() {
        let Some(fields) = observation
            .pointer("/value/fields")
            .and_then(Value::as_object)
        else {
            continue;
        };
        let literal = |name: &str| {
            fields
                .get(name)
                .filter(|template| template["op"] == "literal")
                .and_then(|template| template["value"].as_str())
        };
        if literal("kind") != Some("state") {
            continue;
        }
        let reads_bridge_turn_id = |name: &str| {
            fields.get(name).is_some_and(|template| {
                template["op"] == "pointer"
                    && template["pointer"] == BRIDGE_TURN_ID_POINTER
                    && template
                        .get("optional")
                        .is_none_or(|optional| optional == &Value::Bool(false))
            })
        };
        match (literal("expected"), literal("next")) {
            (Some("idle"), Some("turn_running")) => {
                if !reads_bridge_turn_id("turn_id") {
                    bail!("a turn start edge must take its turn id from the bridge");
                }
                if !start_admitted {
                    bail!("a route's turn start edge is admitted only on a turn-starting route");
                }
            }
            (Some("turn_running"), Some("idle")) if !reads_bridge_turn_id("completed_turn_id") => {
                bail!("a turn end edge must take its completed turn id from the bridge");
            }
            _ => {}
        }
    }
    Ok(())
}

/// For one method, every pair of notification rules must share a pointer
/// whose required values differ as canonical JSON, so at most one rule can
/// hold for any message. A rule without a discriminator beside another rule
/// for its method therefore fails.
fn validate_notification_disjointness(notifications: &[&Value]) -> Result<()> {
    let discriminator = |rule: &Value| -> Result<Vec<(String, String)>> {
        rule.get("when")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|predicate| -> Result<(String, String)> {
                Ok((
                    value_string(
                        predicate
                            .as_object()
                            .ok_or_else(|| anyhow!("structured-session predicate is invalid"))?,
                        "pointer",
                    )?
                    .to_owned(),
                    lillux::canonical_json(&predicate["equals"])?,
                ))
            })
            .collect()
    };
    for (index, rule) in notifications.iter().enumerate() {
        let left = discriminator(rule)?;
        for other in &notifications[index + 1..] {
            if rule["method"] != other["method"] {
                continue;
            }
            let right = discriminator(other)?;
            let disjoint = left.iter().any(|(pointer, value)| {
                right.iter().any(|(other_pointer, other_value)| {
                    pointer == other_pointer && value != other_value
                })
            });
            if !disjoint {
                bail!(
                    "structured-session notification rules for one method can both hold; every \
                     pair must require different values at one shared pointer"
                );
            }
        }
    }
    Ok(())
}

/// A notification discriminator: bounded predicates over the worker's message.
fn validate_message_discriminator(value: Option<&Value>) -> Result<()> {
    validate_predicates(value, 16)?;
    if value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|predicate| {
            !predicate["pointer"]
                .as_str()
                .is_some_and(|pointer| pointer.starts_with("/message/"))
        })
    {
        bail!("structured-session notification discriminator must read the message");
    }
    Ok(())
}

fn validate_predicates(value: Option<&Value>, maximum: usize) -> Result<()> {
    let predicates = value
        .and_then(Value::as_array)
        .filter(|values| values.len() <= maximum)
        .ok_or_else(|| anyhow!("structured-session predicates are not a bounded array"))?;
    for predicate in predicates {
        let predicate = predicate
            .as_object()
            .ok_or_else(|| anyhow!("structured-session predicate must be an object"))?;
        require_keys(predicate, &["pointer", "equals"], &[])?;
        validate_template_pointer(value_string(predicate, "pointer")?)?;
        validate_bounded_value(
            predicate
                .get("equals")
                .ok_or_else(|| anyhow!("structured-session predicate value is absent"))?,
            0,
            &mut 0,
        )?;
    }
    Ok(())
}

/// A result notification is the execution's result: it must be retained
/// (durable), its evaluated payload is the result so every pointer in it must
/// be byte-bounded, and it must carry the `turn_running -> idle` observation
/// so the result is bound to the turn it completes.
fn validate_result_notification(item: &serde_json::Map<String, Value>) -> Result<()> {
    if item["durable"] != true {
        bail!("structured-session result notification must be durable");
    }
    if !template_pointers_are_bounded(&item["payload"]) {
        bail!("structured-session result notification payload has an unbounded pointer");
    }
    let carries_completion =
        item["observations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|observation| {
                let literal = |field: &str, expected: &str| {
                    observation
                        .pointer(&format!("/value/fields/{field}"))
                        .is_some_and(|value| {
                            *value == serde_json::json!({"op":"literal","value":expected})
                        })
                };
                literal("kind", "state")
                    && literal("expected", "turn_running")
                    && literal("next", "idle")
            });
    if !carries_completion {
        bail!(
            "structured-session result notification must carry the turn_running to idle observation"
        );
    }
    Ok(())
}

/// `result_cost` is required on every notification and nullable. It declares
/// where the result payload reports its usage: three JSON pointers (each
/// nullable) applied to the notification's evaluated durable payload. Only the
/// result-marked notification may declare it.
fn validate_result_cost(item: &serde_json::Map<String, Value>) -> Result<()> {
    let declared = &item["result_cost"];
    if declared.is_null() {
        return Ok(());
    }
    if item["result"] != true {
        bail!("structured-session result_cost is only valid on the result notification");
    }
    let declared = declared
        .as_object()
        .ok_or_else(|| anyhow!("structured-session result_cost must be an object or null"))?;
    require_keys(
        declared,
        &["input_tokens", "output_tokens", "cost_micro_usd"],
        &[],
    )?;
    for pointer in declared.values() {
        if pointer.is_null() {
            continue;
        }
        validate_pointer(
            pointer
                .as_str()
                .ok_or_else(|| anyhow!("structured-session result_cost pointer is invalid"))?,
        )?;
    }
    Ok(())
}

/// `result_status` is required on every notification and nullable. It declares
/// which value of the result payload reports the turn's outcome: a JSON
/// pointer into the evaluated durable payload and the values that mean the
/// workload failed (non-empty strings, sorted, distinct, at most 16). Only the
/// result-marked notification may declare it.
fn validate_result_status(item: &serde_json::Map<String, Value>) -> Result<()> {
    let declared = &item["result_status"];
    if declared.is_null() {
        return Ok(());
    }
    if item["result"] != true {
        bail!("structured-session result_status is only valid on the result notification");
    }
    let declared = declared
        .as_object()
        .ok_or_else(|| anyhow!("structured-session result_status must be an object or null"))?;
    require_keys(declared, &["pointer", "failure_values"], &[])?;
    validate_pointer(
        declared["pointer"]
            .as_str()
            .ok_or_else(|| anyhow!("structured-session result_status pointer is invalid"))?,
    )?;
    let values = declared["failure_values"]
        .as_array()
        .filter(|values| !values.is_empty() && values.len() <= 16)
        .ok_or_else(|| {
            anyhow!("structured-session result_status failure_values must hold 1 to 16 entries")
        })?;
    let mut previous: Option<&str> = None;
    for value in values {
        let value = value
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                anyhow!("structured-session result_status failure value must be a non-empty string")
            })?;
        if previous.is_some_and(|previous| previous >= value) {
            bail!("structured-session result_status failure_values must be sorted and distinct");
        }
        previous = Some(value);
    }
    Ok(())
}

fn template_pointers_are_bounded(template: &Value) -> bool {
    match template.get("op").and_then(Value::as_str) {
        Some("pointer") => template.get("max_string_bytes").is_some(),
        Some("object") => template
            .get("fields")
            .and_then(Value::as_object)
            .is_some_and(|fields| fields.values().all(template_pointers_are_bounded)),
        Some("array") => template
            .get("values")
            .and_then(Value::as_array)
            .is_some_and(|values| values.iter().all(template_pointers_are_bounded)),
        _ => true,
    }
}

fn validate_observations(value: Option<&Value>, maximum: usize) -> Result<()> {
    let observations = value
        .and_then(Value::as_array)
        .filter(|values| values.len() <= maximum)
        .ok_or_else(|| anyhow!("structured-session observations are not a bounded array"))?;
    for observation in observations {
        let observation = observation
            .as_object()
            .ok_or_else(|| anyhow!("structured-session observation must be an object"))?;
        require_keys(observation, &["when", "value"], &[])?;
        validate_predicates(observation.get("when"), 16)?;
        validate_template(observation.get("value"), 0, &mut 0)?;
        validate_observation_kind(observation.get("value"))?;
    }
    Ok(())
}

/// The observation kinds the dedicated-session runtime records. An
/// observation is an object template whose `kind` is one of these literals,
/// so a misnamed kind is refused when the profile is validated rather than
/// when a session first reports it.
const WORKER_OBSERVATION_KINDS: &[&str] = &[
    "approval_expired",
    "credential_enrollment_cancelled",
    "credential_enrollment_observed",
    "credential_enrollment_started",
    "remote_thread",
    "remote_thread_recovered",
    "remote_thread_recovery_status",
    "state",
];

fn validate_observation_kind(template: Option<&Value>) -> Result<()> {
    let kind = template
        .filter(|template| template.get("op").and_then(Value::as_str) == Some("object"))
        .and_then(|template| template.pointer("/fields/kind"))
        .filter(|kind| kind.get("op").and_then(Value::as_str) == Some("literal"))
        .and_then(|kind| kind.get("value"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!("structured-session observation must be an object with a literal kind")
        })?;
    if !WORKER_OBSERVATION_KINDS.contains(&kind) {
        bail!("structured-session observation kind `{kind}` is not a worker observation kind");
    }
    Ok(())
}

fn validate_template(value: Option<&Value>, depth: usize, nodes: &mut usize) -> Result<()> {
    if depth > 32 {
        bail!("structured-session value template exceeds its nesting bound");
    }
    *nodes = nodes
        .checked_add(1)
        .ok_or_else(|| anyhow!("structured-session template node count overflow"))?;
    if *nodes > 2048 {
        bail!("structured-session value template exceeds its node bound");
    }
    let object = value
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("structured-session value template must be an object"))?;
    match value_string(object, "op")? {
        "literal" => {
            require_keys(object, &["op", "value"], &[])?;
            validate_bounded_value(
                object
                    .get("value")
                    .ok_or_else(|| anyhow!("structured-session literal value is absent"))?,
                0,
                &mut 0,
            )?;
        }
        "pointer" => {
            require_keys(
                object,
                &["op", "pointer"],
                &["optional", "max_string_bytes"],
            )?;
            validate_template_pointer(value_string(object, "pointer")?)?;
            if object
                .get("optional")
                .is_some_and(|value| !value.is_boolean())
            {
                bail!("structured-session pointer optional flag is invalid");
            }
            if let Some(limit) = object.get("max_string_bytes") {
                let limit = limit
                    .as_u64()
                    .filter(|limit| *limit > 0 && *limit <= 1024 * 1024)
                    .ok_or_else(|| anyhow!("structured-session pointer byte bound is invalid"))?;
                let _ = limit;
            }
        }
        "object" => {
            require_keys(object, &["op", "fields"], &[])?;
            let fields = object
                .get("fields")
                .and_then(Value::as_object)
                .filter(|fields| fields.len() <= 256)
                .ok_or_else(|| anyhow!("structured-session template fields are invalid"))?;
            for (field, value) in fields {
                validate_field_name(field)?;
                validate_template(Some(value), depth + 1, nodes)?;
            }
        }
        "array" => {
            require_keys(object, &["op", "values"], &[])?;
            let values = object
                .get("values")
                .and_then(Value::as_array)
                .filter(|values| values.len() <= 256)
                .ok_or_else(|| anyhow!("structured-session template array is invalid"))?;
            for value in values {
                validate_template(Some(value), depth + 1, nodes)?;
            }
        }
        "digest" => {
            require_keys(object, &["op", "pointer"], &[])?;
            validate_template_pointer(value_string(object, "pointer")?)?;
        }
        "bounded" => {
            require_keys(object, &["op", "pointer", "max_bytes"], &[])?;
            validate_template_pointer(value_string(object, "pointer")?)?;
            if object["max_bytes"]
                .as_u64()
                .is_none_or(|limit| limit == 0 || limit > 1024 * 1024)
            {
                bail!("structured-session bounded value byte bound is invalid");
            }
        }
        "json_string" => {
            require_keys(object, &["op", "pointer", "max_bytes"], &[])?;
            validate_template_pointer(value_string(object, "pointer")?)?;
            if object["max_bytes"]
                .as_u64()
                .is_none_or(|limit| limit == 0 || limit > 1024 * 1024)
            {
                bail!("structured-session JSON string byte bound is invalid");
            }
        }
        _ => bail!("structured-session value template operation is not admitted"),
    }
    Ok(())
}

fn validate_identifier(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        bail!("structured-session identifier is not bounded and portable");
    }
    Ok(())
}

fn validate_file_name(value: &str) -> Result<()> {
    let path = Path::new(value);
    if path.components().count() != 1
        || !matches!(path.components().next(), Some(Component::Normal(_)))
    {
        bail!("structured-session file identity must be one relative name");
    }
    Ok(())
}

fn validate_workload_executable_member(value: &str) -> Result<()> {
    if value.len() > 4096 {
        bail!("structured-session workload executable exceeds its path bound");
    }
    ryeos_state::objects::validate_canonical_project_relative_path(value)
        .context("structured-session workload executable is not a canonical relative member")
}

fn validate_relative_path(value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.len() > 4096
        || path.is_absolute()
        || path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        bail!("structured-session schema identity is not a safe local path");
    }
    Ok(())
}

fn reject_nonlocal_refs(value: &Value, depth: usize) -> Result<()> {
    if depth > 128 {
        bail!("structured-session schema exceeds its nesting bound");
    }
    match value {
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str)
                && !reference.starts_with("#/")
            {
                bail!("structured-session schema contains a non-local reference");
            }
            for nested in object.values() {
                reject_nonlocal_refs(nested, depth + 1)?;
            }
        }
        Value::Array(values) => {
            for nested in values {
                reject_nonlocal_refs(nested, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_effect_class_vocabulary_is_sorted_and_unique() {
        assert!(
            super::EFFECT_CLASSES
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }

    use super::*;
    use serde_json::json;

    fn fixture_profile(route_id: &str, method: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema_version":STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION,
            "transport":"stdio_jsonrpc",
            "http_sse":null,
            "workload_realization_id":"fixture-runtime",
            "workload_executable":"fixture-worker",
            "required_process_environment":[],
            "workload_args":[],
            "workload_home_env":"FIXTURE_HOME",
            "workload_client":null,
            "baseline_config":"baseline.conf",
            "baseline_destination":"runtime.conf",
            "auxiliary_configs":[],
            "runtime_configs":[],
            "configuration_absence":{"absolute_paths":[],"startup_ancestor_paths":[],"route_ancestor_paths":[]},
            "external_candidate":null,
            "portable_state":null,
            "credential_subject":null,
            "configuration_authority":"immutable_argv",
            "initialization":[{
                "method":"initialize",
                "effect_class":"pure_read",
                "params":{},
                "response_schema":"schema/response.json",
                "notification":null
            }],
            "recovery":null,
            "route_sets":{"default":[route_id]},
            "routes":[{
                "id":route_id,
                "method":method,
                "effect_class":"pure_read",
                "request_schema":"schema/request.json",
                "response_schema":"schema/response.json",
                "fixed_params":{},
                "workspace_fields":[],
                "forbidden_non_null_fields":[],
                "response_predicates":[],
                "observations":[],
                "result_retention":"ephemeral",
                "ceremony":null
            }],
            "notifications":[],
            "ignored_notifications":[],
            "server_requests":[]
        }))
        .unwrap()
    }

    fn schemas() -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([
            ("baseline.conf".to_owned(), b"fixture=true\n".to_vec()),
            (
                "schema/request.json".to_owned(),
                serde_json::to_vec(&json!({"type":"object","additionalProperties":false})).unwrap(),
            ),
            (
                "schema/response.json".to_owned(),
                serde_json::to_vec(&json!({})).unwrap(),
            ),
        ])
    }

    fn configure_http_profile(profile: &mut Value) {
        profile["transport"] = json!("http_sse");
        profile["http_sse"] = json!({
            "username_env":"FIXTURE_HTTP_USER",
            "password_env":"FIXTURE_HTTP_PASSWORD",
            "listener_stdout_prefix":"fixture listening on http://127.0.0.1:",
            "readiness_path":"/health",
            "readiness_schema":"schema/response.json",
            "event_path":"/event",
            "event_type_pointer":"/type",
            "event_properties_pointer":"/properties",
            "ignored_notification_projection":"properties"
        });
        profile["initialization"] = json!([]);
        profile["routes"][0]["http_method"] = json!("POST");
        profile["routes"][0]["http_path"] = json!("/session");
        profile["routes"][0]["http_body_schema"] = json!("schema/request.json");
        profile["routes"][0]["http_path_parameters"] = json!({});
    }

    #[test]
    fn configuration_absence_is_required_and_retained_without_reinterpretation() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        profile["configuration_absence"] = json!({"absolute_paths":["/etc/fixture/policy"],"startup_ancestor_paths":["runtime.conf"],"route_ancestor_paths":["runtime.conf"]});
        let admitted = compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).unwrap();
        // The same leaf as the HOME baseline is legal: cwd and HOME differ.
        admitted.validate().unwrap();
        let mut changed = admitted.clone();
        changed.configuration_absence.absolute_paths[0] = "/etc/fixture/other".into();
        assert!(changed.validate().is_err());
        let mut missing = serde_json::to_value(&admitted).unwrap();
        missing
            .as_object_mut()
            .unwrap()
            .remove("configuration_absence");
        assert!(serde_json::from_value::<AdmittedStructuredSessionProfile>(missing).is_err());
        let mut predecessor = admitted.clone();
        predecessor.contract["schema_version"] = json!(10);
        predecessor.profile_hash =
            ryeos_state::objects::canonical_value_digest(&predecessor.contract).unwrap();
        assert!(predecessor.validate().is_err());
        let mut old_contract = admitted.clone();
        old_contract
            .contract
            .as_object_mut()
            .unwrap()
            .remove("configuration_absence");
        old_contract.profile_hash =
            ryeos_state::objects::canonical_value_digest(&old_contract.contract).unwrap();
        assert!(old_contract.validate().is_err());
        profile
            .as_object_mut()
            .unwrap()
            .remove("configuration_absence");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());
        profile["schema_version"] = json!(10);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());
    }

    #[test]
    fn configuration_absence_refuses_positive_runtime_file_overlap() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        profile["runtime_configs"] =
            json!([{"source":"policy", "destination":"/etc/fixture/policy"}]);
        let mut files = schemas();
        files.insert("policy".into(), b"enabled=false".to_vec());
        for absent in [
            "/etc/fixture",
            "/etc/fixture/policy",
            "/etc/fixture/policy/child",
        ] {
            profile["configuration_absence"] = json!({"absolute_paths":[absent],"startup_ancestor_paths":[],"route_ancestor_paths":[]});
            assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
        }
    }

    #[test]
    fn runtime_configuration_requires_exact_source_and_retained_inventory() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        let mut files = schemas();
        profile["runtime_configs"] = json!([{
            "source":"policy/requirements.toml", "destination":"/etc/qualification/requirements.toml"
        }]);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
        files.insert(
            "policy/requirements.toml".into(),
            b"permitted=[]\n".to_vec(),
        );
        let admitted = compile(&serde_json::to_vec(&profile).unwrap(), &files).unwrap();
        admitted.validate().unwrap();
        assert_eq!(admitted.runtime_configs.len(), 1);
        let mut changed = admitted.clone();
        changed.runtime_configs[0].destination = "/etc/qualification/changed".into();
        assert!(changed.validate().is_err());
        for length in [0, MAX_SESSION_CONFIGURATION_FILE_BYTES + 1] {
            files.insert("policy/requirements.toml".into(), vec![b'x'; length]);
            assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
        }
        files.insert(
            "policy/requirements.toml".into(),
            b"permitted=[]\n".to_vec(),
        );
        profile["runtime_configs"][0]["destination"] = json!("/tmp/replaceable/policy");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
        profile.as_object_mut().unwrap().remove("runtime_configs");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
    }

    #[test]
    fn auxiliary_configuration_requires_exact_bounded_source_and_current_shape() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        let mut files = schemas();
        profile["auxiliary_configs"] = json!([
            {"source":"environment.conf", "destination":"environment.conf"}
        ]);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
        files.insert("environment.conf".into(), b"local=false\n".to_vec());
        let admitted = compile(&serde_json::to_vec(&profile).unwrap(), &files).unwrap();
        assert_eq!(admitted.auxiliary_configs.len(), 1);
        admitted.validate().unwrap();
        let mut divergent = admitted.clone();
        divergent.auxiliary_configs[0].destination = "different.conf".into();
        assert!(divergent.validate().is_err());

        for invalid in [
            Value::Null,
            json!({}),
            json!([{"source":"environment.conf","destination":"runtime.conf"}]),
            json!([{"source":"../environment.conf","destination":"environment.conf"}]),
            json!([{"source":"environment.conf","destination":"sub/environment.conf"}]),
            json!([{"source":"environment.conf","destination":"environment.conf","optional":true}]),
            json!([
                {"source":"environment.conf","destination":"z.conf"},
                {"source":"environment.conf","destination":"a.conf"}
            ]),
            json!([
                {"source":"environment.conf","destination":"environment.conf"},
                {"source":"environment.conf","destination":"environment.conf"}
            ]),
        ] {
            let mut invalid_profile = profile.clone();
            invalid_profile["auxiliary_configs"] = invalid;
            assert!(compile(&serde_json::to_vec(&invalid_profile).unwrap(), &files).is_err());
        }
        let mut missing = profile.clone();
        missing.as_object_mut().unwrap().remove("auxiliary_configs");
        assert!(compile(&serde_json::to_vec(&missing).unwrap(), &files).is_err());
        for length in [0, MAX_SESSION_CONFIGURATION_FILE_BYTES + 1] {
            files.insert("environment.conf".into(), vec![b'x'; length]);
            assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
        }
        files.insert(
            "environment.conf".into(),
            vec![b'x'; MAX_SESSION_CONFIGURATION_FILE_BYTES],
        );
        compile(&serde_json::to_vec(&profile).unwrap(), &files).unwrap();
        files.insert(
            "baseline.conf".into(),
            vec![b'x'; MAX_SESSION_CONFIGURATION_FILE_BYTES + 1],
        );
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &files).is_err());
    }

    #[test]
    fn authored_profiles_compile_from_the_exact_local_source_set() {
        let root = crate::test_support::workspace_root()
            .join("bundles/codex/.ryeos/workers/codex/lib/hosted");
        fn collect(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    collect(root, &path, files);
                } else {
                    assert!(entry.file_type().unwrap().is_file());
                    files.insert(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                        std::fs::read(path).unwrap(),
                    );
                }
            }
        }
        let mut files = BTreeMap::new();
        collect(&root, &root, &mut files);
        for name in [
            "authoring.profile.json",
            "structured-session.profile.json",
            "external-authoring.profile.json",
        ] {
            compile(&files[name], &files).unwrap();
        }
        // The remote authoring profile declares its placement requirements
        // as data, with one requirement list per credential kind it supports.
        let remote: Value =
            serde_json::from_slice(&files["external-authoring.profile.json"]).unwrap();
        assert_eq!(
            remote["requires"]["workload_class"],
            "codex.authoring.remote"
        );
        let admitted = compile(&files["external-authoring.profile.json"], &files).unwrap();
        let requirements = placement_requirements(&admitted.contract).unwrap().unwrap();
        assert_eq!(
            requirements.credential_kinds.keys().collect::<Vec<_>>(),
            ["credential_profile"]
        );
        assert_eq!(
            requirements.credential_kinds["credential_profile"][0].label(),
            "credential:private_home"
        );
        let too_many: Vec<String> = (0..=MAX_PLACEMENT_REQUIREMENT_ENTRIES)
            .map(|index| format!("n{index:03}"))
            .collect();
        for (pointer, value, refusal) in [
            (
                "/requires/controller",
                json!(["time", "accounting"]),
                "sorted and unique by label: `accounting` must come before `time`",
            ),
            ("/requires/controller", json!(too_many), "outside its bound"),
            ("/requires/credential_kinds", json!({}), "between 1 and"),
            (
                "/requires/credential_kinds",
                json!({"credential_profile": []}),
                "must name what",
            ),
            (
                "/requires/credential_kinds",
                json!({"credential profile": ["time"]}),
                "identifier",
            ),
            (
                "/requires/credential_kinds",
                json!({"credential_profile": [{"any_of": []}]}),
                "neither name nor any_of",
            ),
            (
                "/requires/guest",
                json!([{"name": "guest.exec_route_closed", "accept": ["peer_attested"]}]),
                "peer_attested",
            ),
            (
                "/requires/workload_class",
                json!("codex authoring"),
                "identifier",
            ),
        ] {
            let mut invalid = remote.clone();
            *invalid.pointer_mut(pointer).unwrap() = value;
            let error = compile(&serde_json::to_vec(&invalid).unwrap(), &files).unwrap_err();
            assert!(
                format!("{error:#}").contains(refusal),
                "{pointer}: {error:#}"
            );
        }
        for extra in ["extra", "credential"] {
            let mut unknown = remote.clone();
            unknown["requires"][extra] = json!([]);
            assert!(
                compile(&serde_json::to_vec(&unknown).unwrap(), &files).is_err(),
                "{extra}"
            );
        }
        let mut local: Value = serde_json::from_slice(&files["authoring.profile.json"]).unwrap();
        local["requires"] = remote["requires"].clone();
        let error = compile(&serde_json::to_vec(&local).unwrap(), &files).unwrap_err();
        assert!(
            format!("{error:#}").contains("need an external candidate"),
            "{error:#}"
        );
        // Early lifecycle authority must be correlated before the daemon ACK
        // can permit a child; final-response corroboration is too late.
        let profile: Value = serde_json::from_slice(&files["authoring.profile.json"]).unwrap();
        for pointer in [
            Value::Null,
            json!("/message/params/absent"),
            json!("/message/params/turn"),
        ] {
            let mut invalid = profile.clone();
            let notification = invalid["notifications"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|rule| rule["method"] == "turn/started")
                .unwrap();
            notification["upstream_session_pointer"] = pointer;
            assert!(compile(&serde_json::to_vec(&invalid).unwrap(), &files).is_err());
        }
    }

    #[test]
    fn opencode_http_profile_compiles_from_the_exact_local_source_set() {
        let root = crate::test_support::workspace_root()
            .join("bundles/opencode/.ryeos/workers/opencode/lib/hosted");
        fn collect(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    collect(root, &path, files);
                } else {
                    assert!(entry.file_type().unwrap().is_file());
                    files.insert(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                        std::fs::read(path).unwrap(),
                    );
                }
            }
        }
        let mut files = BTreeMap::new();
        collect(&root, &root, &mut files);
        let profile = compile(&files["structured-session.profile.json"], &files)
            .expect("the authored opencode profile must compile from its local source set");
        assert_eq!(
            profile.contract.get("transport").and_then(Value::as_str),
            Some("http_sse")
        );
    }

    /// Every file under one bundle's `lib/hosted` source directory, keyed by
    /// its path relative to that directory, exactly as admission captures it.
    fn bundle_source_set(relative: &str) -> BTreeMap<String, Vec<u8>> {
        fn collect(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    collect(root, &path, files);
                } else {
                    assert!(entry.file_type().unwrap().is_file());
                    files.insert(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                        std::fs::read(path).unwrap(),
                    );
                }
            }
        }
        let root = crate::test_support::workspace_root().join(relative);
        let mut files = BTreeMap::new();
        collect(&root, &root, &mut files);
        files
    }

    #[test]
    fn claude_code_stdio_profile_compiles_from_the_exact_local_source_set() {
        let files = bundle_source_set("bundles/claude-code/.ryeos/workers/claude-code/lib/hosted");
        let admitted = compile(&files["structured-session.profile.json"], &files)
            .expect("the authored claude-code profile must compile from its local source set");
        let contract = &admitted.contract;
        assert_eq!(
            contract.get("transport").and_then(Value::as_str),
            Some("stdio_jsonrpc")
        );
        assert_eq!(admitted.baseline_destination, "settings.json");
        assert!(contract["credential_subject"].is_null());
        assert!(contract["portable_state"].is_null());
        // Every route set carries the recovery pair (the continuation set
        // carries nothing else that starts a session), and the bounded turn's
        // lifecycle is observed from the route and from its notifications.
        assert_eq!(
            contract["recovery"]["route_sets"],
            json!(["continue", "read_only", "session"])
        );
        assert!(
            !contract["route_sets"]["continue"]
                .as_array()
                .unwrap()
                .iter()
                .any(|route| route.as_str().unwrap().starts_with("session.start"))
        );
        let completed = contract["notifications"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["method"] == "turn/completed")
            .unwrap();
        assert_eq!(completed["durable"], true);
        assert_eq!(completed["result"], true);
        assert_eq!(
            completed["observations"][0]["value"]["fields"]["completed_turn_id"]["pointer"],
            BRIDGE_TURN_ID_POINTER
        );
        let turn_start = contract["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|route| route["id"] == "turn.start")
            .unwrap();
        assert_eq!(turn_start["turn_start"], true);
    }

    fn claude_code_profile_with(mutate: impl FnOnce(&mut Value)) -> Result<()> {
        let mut files =
            bundle_source_set("bundles/claude-code/.ryeos/workers/claude-code/lib/hosted");
        let mut profile: Value =
            serde_json::from_slice(&files["structured-session.profile.json"]).unwrap();
        mutate(&mut profile);
        let bytes = serde_json::to_vec(&profile).unwrap();
        files.insert("structured-session.profile.json".to_owned(), bytes.clone());
        compile(&bytes, &files).map(drop)
    }

    #[test]
    fn result_marker_is_a_required_boolean_on_every_notification() {
        claude_code_profile_with(|_| {}).unwrap();
        for bad in [json!(null), json!("true"), json!(1)] {
            let error = claude_code_profile_with(|profile| {
                profile["notifications"][1]["result"] = bad.clone();
            })
            .unwrap_err();
            assert!(error.to_string().contains("notification flags are invalid"));
        }
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][1]
                .as_object_mut()
                .unwrap()
                .remove("result");
        })
        .unwrap_err();
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn result_cost_is_required_nullable_and_only_on_the_result_notification() {
        claude_code_profile_with(|_| {}).unwrap();
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][0]
                .as_object_mut()
                .unwrap()
                .remove("result_cost");
        })
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][1]["result_cost"] = json!({
                "input_tokens": "/a", "output_tokens": null, "cost_micro_usd": null
            });
        })
        .unwrap_err();
        assert!(error.to_string().contains("only valid on the result"));
        for bad in [
            json!("/a"),
            json!({"input_tokens": "/a"}),
            json!({"input_tokens": "a", "output_tokens": null, "cost_micro_usd": null}),
            json!({"input_tokens": 1, "output_tokens": null, "cost_micro_usd": null}),
            json!({"input_tokens": null, "output_tokens": null, "cost_micro_usd": null,
                   "extra": null}),
        ] {
            claude_code_profile_with(|profile| {
                let index = profile["notifications"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|n| n["result"] == true)
                    .unwrap();
                profile["notifications"][index]["result_cost"] = bad.clone();
            })
            .unwrap_err();
        }
        claude_code_profile_with(|profile| {
            let index = profile["notifications"]
                .as_array()
                .unwrap()
                .iter()
                .position(|n| n["result"] == true)
                .unwrap();
            profile["notifications"][index]["result_cost"] = json!(null);
        })
        .unwrap();
    }

    #[test]
    fn result_status_is_required_nullable_and_validated() {
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][0]
                .as_object_mut()
                .unwrap()
                .remove("result_status");
        })
        .unwrap_err();
        assert!(!error.to_string().is_empty());
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][1]["result_status"] =
                json!({"pointer": "/status", "failure_values": ["failed"]});
        })
        .unwrap_err();
        assert!(error.to_string().contains("only valid on the result"));
        let seventeen: Vec<Value> = (0..17).map(|i| json!(format!("v{i:02}"))).collect();
        for bad in [
            json!("/status"),
            json!({"pointer": "/status"}),
            json!({"pointer": "status", "failure_values": ["failed"]}),
            json!({"pointer": "/status", "failure_values": []}),
            json!({"pointer": "/status", "failure_values": [""]}),
            json!({"pointer": "/status", "failure_values": [1]}),
            json!({"pointer": "/status", "failure_values": ["b", "a"]}),
            json!({"pointer": "/status", "failure_values": ["a", "a"]}),
            json!({"pointer": "/status", "failure_values": seventeen}),
            json!({"pointer": "/status", "failure_values": ["a"], "extra": 1}),
        ] {
            claude_code_profile_with(|profile| {
                let index = profile["notifications"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|n| n["result"] == true)
                    .unwrap();
                profile["notifications"][index]["result_status"] = bad.clone();
            })
            .unwrap_err();
        }
        claude_code_profile_with(|profile| {
            let index = profile["notifications"]
                .as_array()
                .unwrap()
                .iter()
                .position(|n| n["result"] == true)
                .unwrap();
            profile["notifications"][index]["result_status"] =
                json!({"pointer": "/status", "failure_values": ["crashed", "failed"]});
        })
        .unwrap();
    }

    #[test]
    fn at_most_one_notification_carries_the_result_marker() {
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][1]["result"] = json!(true);
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("more than one result notification")
        );
        // No result notification at all is a valid profile.
        claude_code_profile_with(|profile| {
            profile["notifications"][0]["result"] = json!(false);
            profile["notifications"][0]["result_cost"] = json!(null);
            profile["notifications"][0]["result_status"] = json!(null);
        })
        .unwrap();
    }

    #[test]
    fn the_result_notification_carries_the_turn_completion_observation() {
        // The turn-start notification carries the idle to turn_running edge,
        // not the completion edge.
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][0]["result"] = json!(false);
            profile["notifications"][0]["result_cost"] = json!(null);
            profile["notifications"][0]["result_status"] = json!(null);
            profile["notifications"][1]["result"] = json!(true);
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("turn_running to idle observation")
        );
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][0]["observations"] = json!([]);
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("turn_running to idle observation")
        );
    }

    #[test]
    fn an_observation_kind_outside_the_worker_set_is_refused() {
        let error = claude_code_profile_with(|profile| {
            profile["routes"][0]["observations"][0]["value"]["fields"]["kind"]["value"] =
                json!("remote_session");
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("`remote_session` is not a worker observation kind"),
            "{error:#}"
        );
        let error = claude_code_profile_with(|profile| {
            profile["routes"][0]["observations"][0]["value"]["fields"]["kind"] =
                json!({"op": "pointer", "pointer": "/response/result/kind", "max_string_bytes": 64});
        })
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("an object with a literal kind"),
            "{error:#}"
        );
    }

    #[test]
    fn the_result_notification_is_durable_and_its_pointers_are_bounded() {
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][0]["durable"] = json!(false);
        })
        .unwrap_err();
        assert!(error.to_string().contains("must be durable"));
        let error = claude_code_profile_with(|profile| {
            profile["notifications"][0]["payload"]["fields"]["result"]
                .as_object_mut()
                .unwrap()
                .remove("max_string_bytes");
        })
        .unwrap_err();
        assert!(error.to_string().contains("unbounded pointer"));
    }

    #[test]
    fn invocation_mapping_refuses_missing_paths_and_incompatible_shapes_at_admission() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "session/start")).unwrap();
        profile["routes"][0]["session_binding"] =
            json!({"action":"bind_new","request_field":null,"response_pointer":"/result/id"});
        profile["routes"][0]["forbidden_fields"] = json!(["tools"]);
        let mapping = json!({
            "registration_route":"session.start","registration_field":"tools",
            "registration":{"op":"array","values":[{"op":"object","fields":{
                "description":{"op":"json_string","pointer":"/workload/executions","max_bytes":49152}
            }}]},
            "method":"operation/execute","request_schema":"schema/invoke.json","response_schema":"schema/invoked.json",
            "session_pointer":"/message/params/session","operation_pointer":"/message/params/turn","call_pointer":"/message/params/call",
            "required_values":{"/message/params/name":"execute"},
            "request":{"op":"pointer","pointer":"/message/params/arguments"},
            "response":{"op":"object","fields":{"success":{"op":"pointer","pointer":"/outcome/success"}}}
        });
        profile["workload_client"] = json!({"cli_endpoint_env":null,"structured_session":mapping});
        let mut files = schemas();
        files.insert("schema/request.json".to_owned(), serde_json::to_vec(&json!({"type":"object","properties":{
            "tools":{"type":"array","items":{"type":"object","required":["description"],"properties":{"description":{"type":"string"}}}}
        }})).unwrap());
        files.insert("schema/invoke.json".to_owned(), serde_json::to_vec(&json!({"type":"object",
            "required":["session","turn","call","name","arguments"],"properties":{
                "session":{"type":"string"},"turn":{"type":"string"},"call":{"type":"string"},"name":{"type":"string"},"arguments":true
            }})).unwrap());
        files.insert(
            "schema/invoked.json".to_owned(),
            serde_json::to_vec(&json!({"type":"object","required":["success"],
            "properties":{"success":{"type":"boolean"}},"additionalProperties":false}))
            .unwrap(),
        );
        compile(&serde_json::to_vec(&profile).unwrap(), &files).unwrap();
        // The operation an invocation belongs to may be the bridge's minted
        // turn; no other correlation may read the bridge.
        let mut bridged = profile.clone();
        bridged["workload_client"]["structured_session"]["operation_pointer"] =
            json!(BRIDGE_TURN_ID_POINTER);
        compile(&serde_json::to_vec(&bridged).unwrap(), &files).unwrap();
        bridged["workload_client"]["structured_session"]["call_pointer"] =
            json!(BRIDGE_TURN_ID_POINTER);
        assert!(compile(&serde_json::to_vec(&bridged).unwrap(), &files).is_err());
        for (pointer, value) in [
            (
                "/workload_client/structured_session/request/pointer",
                json!("/message/params/absent"),
            ),
            (
                "/workload_client/structured_session/request/pointer",
                json!("/message/params/turn"),
            ),
            (
                "/workload_client/structured_session/session_pointer",
                json!("/message/params/absent"),
            ),
            (
                "/workload_client/structured_session/response/fields/success/pointer",
                json!("/outcome/unknown"),
            ),
            (
                "/workload_client/structured_session/registration",
                json!({"op":"literal","value":{}}),
            ),
            ("/routes/0/forbidden_fields", json!([])),
        ] {
            let mut invalid = profile.clone();
            *invalid.pointer_mut(pointer).unwrap() = value;
            assert!(
                compile(&serde_json::to_vec(&invalid).unwrap(), &files).is_err(),
                "{pointer}"
            );
        }
        for constraint in [json!({"const":"[]"}), json!({"maxLength":2})] {
            let mut invalid_files = files.clone();
            let mut request: Value =
                serde_json::from_slice(&invalid_files["schema/request.json"]).unwrap();
            request["properties"]["tools"]["items"]["properties"]["description"]
                .as_object_mut()
                .unwrap()
                .extend(constraint.as_object().unwrap().clone());
            invalid_files.insert(
                "schema/request.json".to_owned(),
                serde_json::to_vec(&request).unwrap(),
            );
            assert!(compile(&serde_json::to_vec(&profile).unwrap(), &invalid_files).is_err());
        }
    }

    #[test]
    fn two_unrelated_profiles_compile_without_provider_code() {
        let first = compile(
            &fixture_profile("document.inspect", "document/read"),
            &schemas(),
        )
        .unwrap();
        let second = compile(&fixture_profile("job.status", "job/status"), &schemas()).unwrap();
        assert_ne!(first.profile_hash, second.profile_hash);
        assert_eq!(first.schema_hashes, second.schema_hashes);
        assert_eq!(
            first.contract.get("schema_version").and_then(Value::as_u64),
            Some(u64::from(STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION))
        );
    }

    #[test]
    fn workload_executable_accepts_only_canonical_relative_members() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        profile["workload_executable"] = json!("bin/fixture-worker");
        compile(&serde_json::to_vec(&profile).unwrap(), &schemas())
            .expect("a nested canonical tree member must be admitted");

        for invalid in [
            "",
            "/bin/fixture-worker",
            "../fixture-worker",
            "bin/../fixture-worker",
            "bin//fixture-worker",
            "bin/./fixture-worker",
            "bin\\fixture-worker",
            "bin/fixture-worker/",
            "bin/\u{0}fixture-worker",
        ] {
            profile["workload_executable"] = json!(invalid);
            assert!(
                compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err(),
                "non-canonical workload executable was admitted: {invalid:?}"
            );
        }
    }

    #[test]
    fn remote_schema_reference_fails_at_admission() {
        let mut files = schemas();
        files.insert(
            "schema/request.json".to_owned(),
            serde_json::to_vec(&json!({"$ref":"https://invalid.example/schema"})).unwrap(),
        );
        assert!(compile(&fixture_profile("job.status", "job/status"), &files).is_err());
    }

    #[test]
    fn malformed_mapping_fails_before_worker_launch() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("document.inspect", "document/read")).unwrap();
        profile["routes"][0]["observations"] = json!([{
            "when": [],
            "value": {"op":"execute_arbitrary_code","source":"oops"}
        }]);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        profile["routes"][0]["observations"] = json!([]);
        profile["routes"][0]["response_predicates"] =
            json!([{"pointer":"not-a-json-pointer","equals":true}]);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("document.inspect", "document/read")).unwrap();
        profile["routes"][0]["session_binding"] = json!({
            "action":"require",
            "request_field":null,
            "response_pointer":null
        });
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("document.inspect", "document/read")).unwrap();
        profile["routes"][0]["fixed_params"] = json!({"workspace":"fixed"});
        profile["routes"][0]["workspace_fields"] = json!(["workspace"]);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("document.inspect", "document/read")).unwrap();
        profile["initialization"][0]["notification"] = json!("initialized");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());
    }

    #[test]
    fn post_success_route_is_frozen_as_inert_runtime_policy() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "thread/start")).unwrap();
        let mut persist = profile["routes"][0].clone();
        persist["id"] = json!("session.persist");
        persist["method"] = json!("thread/name/set");
        persist["audience"] = json!("runtime");
        persist["session_binding"] = json!({
            "action":"require",
            "request_field":"threadId",
            "response_pointer":null
        });
        profile["routes"][0]["post_success_routes"] = json!(["session.persist"]);
        profile["routes"].as_array_mut().unwrap().push(persist);
        profile["route_sets"]["default"] = json!(["session.persist", "session.start"]);

        compile(&serde_json::to_vec(&profile).unwrap(), &schemas())
            .expect("an inert runtime-only post-success route must be admitted");

        profile["routes"][1]["audience"] = json!("public");
        let error = compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("post-success route is not an inert runtime-only binding operation")
        );
    }

    #[test]
    fn aggregate_notification_bound_fails_during_admission() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        profile["notifications"] = Value::Array(
            (0..129)
                .map(|index| {
                    json!({
                        "method":format!("event/{index}"),
                        "schema":"schema/response.json",
                        "event_type":format!("event.{index}"),
                        "durable":false,
                        "payload":{"op":"literal","value":null},
                        "observations":[],
                        "ceremony_clear":false,
                        "result":false,
                        "result_cost":null,
                        "result_status":null
                    })
                })
                .collect(),
        );
        profile["ignored_notifications"] = Value::Array(
            (0..128)
                .map(|index| {
                    json!({"method":format!("ignored/{index}"),"schema":"schema/response.json"})
                })
                .collect(),
        );

        let error = compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("notification count exceeds its aggregate bound")
        );
    }

    #[test]
    fn external_candidate_requirement_is_explicit_closed_and_identity_bearing() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        let local = compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).unwrap();
        assert!(local.external_candidate_requirement().unwrap().is_none());
        profile
            .as_object_mut()
            .unwrap()
            .remove("external_candidate");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());
        profile["external_candidate"] = json!({"schema":7,
        "runtime_authority":"captured_product",
        "protocol":ryeos_state::external_execution::admission::PROTOCOL,
        "connector_protocol":ryeos_state::external_execution::admission::CONNECTOR_PROTOCOL,
        "execution_route":"connector_only",
        "required_lifecycle_capabilities":[],
        "provider_declaration_id":"codex-hosted",
        "provider_configuration_destination":"environments.toml",
        "runtime_product_declaration_id":"candidate_runtime",
        "runtime_recipe":{
            "schema":2,
            "runtime_mount_destination":"/runtime",
            "executable_relative_path":"bin/codex",
            "argv0":"codex",
            "arguments":["exec-server","--listen","stdio"],
            "cwd":"/workspace",
            "environment":{"LANG":"C.UTF-8"},
            "max_stdout_bytes":1048576,
            "max_stderr_bytes":1048576,
            "proc_filesystem":"pid_namespace_nested",
            "contain_process_group":false,
            "nested_sandbox":true
        }});
        let external = compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).unwrap();
        assert!(external.external_candidate_requirement().unwrap().is_some());
        assert_ne!(local.profile_hash, external.profile_hash);
        let mut large_profile = profile.clone();
        large_profile["external_candidate"]["runtime_recipe"]["arguments"] =
            json!(["a".repeat(48 * 1024), "b".repeat(42 * 1024)]);
        let large_bytes = serde_json::to_vec(&large_profile).unwrap();
        assert!(large_bytes.len() > 64 * 1024);
        let large = compile(&large_bytes, &schemas()).unwrap();
        assert!(large.contract.to_string().len() > 64 * 1024);
        let mut oversized_raw = large_bytes;
        oversized_raw.resize(MAX_STRUCTURED_SESSION_PROFILE_BYTES + 1, b' ');
        assert!(
            compile(&oversized_raw, &schemas())
                .unwrap_err()
                .to_string()
                .contains("byte ceiling")
        );
        let mut reconciled = profile.clone();
        reconciled["external_candidate"]["required_lifecycle_capabilities"] =
            json!(["exact_allocation_reconciliation"]);
        let reconciled = compile(&serde_json::to_vec(&reconciled).unwrap(), &schemas()).unwrap();
        assert_ne!(external.profile_hash, reconciled.profile_hash);
        assert_ne!(
            external.external_candidate_requirement().unwrap(),
            reconciled.external_candidate_requirement().unwrap()
        );
        let mut portable = profile.clone();
        portable["portable_state"] = json!({
            "schema":1,
            "restore_contract":"ryeos.worker_session.restore.v1",
            "max_depth":8,
            "max_entries":8,
            "max_file_bytes":1024,
            "max_total_bytes":2048,
            "selectors":[
                {"pattern":"environments.toml","class":"forbidden_or_unknown","max_matches":1},
                {"pattern":"sessions/{session_id}.json","class":"portable_session_state","max_matches":1}
            ]
        });
        compile(&serde_json::to_vec(&portable).unwrap(), &schemas()).unwrap();
        portable["portable_state"]["selectors"] = json!([
            {"pattern":"sessions/{session_id}.json","class":"portable_session_state","max_matches":1}
        ]);
        assert!(compile(&serde_json::to_vec(&portable).unwrap(), &schemas()).is_err());
        let mut delegated = profile.clone();
        delegated["workload_client"] = json!({
            "cli_endpoint_env":crate::protocol_vocabulary::WORKLOAD_CLIENT_ENDPOINT_ENV,
            "structured_session":null
        });
        assert!(compile(&serde_json::to_vec(&delegated).unwrap(), &schemas()).is_err());
        let valid = profile.clone();
        for field in [
            "schema",
            "protocol",
            "connector_protocol",
            "execution_route",
            "required_lifecycle_capabilities",
            "provider_declaration_id",
            "provider_configuration_destination",
            "runtime_product_declaration_id",
            "runtime_recipe",
        ] {
            let mut invalid = valid.clone();
            invalid["external_candidate"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(compile(&serde_json::to_vec(&invalid).unwrap(), &schemas()).is_err());
        }
        let mut invalid = valid.clone();
        invalid["external_candidate"]["schema"] = json!(5);
        assert!(compile(&serde_json::to_vec(&invalid).unwrap(), &schemas()).is_err());
        let mut invalid = valid.clone();
        invalid["external_candidate"]["required_lifecycle_capabilities"] =
            json!(["unknown_lifecycle_capability"]);
        assert!(compile(&serde_json::to_vec(&invalid).unwrap(), &schemas()).is_err());
        let mut invalid = valid.clone();
        invalid["external_candidate"]["runtime_recipe"]["executable_relative_path"] =
            json!("../bin/codex");
        assert!(compile(&serde_json::to_vec(&invalid).unwrap(), &schemas()).is_err());
        let mut invalid = valid.clone();
        invalid["external_candidate"]["execution_route"] = json!("local_or_connector");
        assert!(compile(&serde_json::to_vec(&invalid).unwrap(), &schemas()).is_err());
        profile["external_candidate"]["url"] = json!("https://arbitrary.invalid");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());
    }

    #[test]
    fn transport_is_required_and_closed() {
        let profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        compile(&serde_json::to_vec(&profile).unwrap(), &schemas())
            .expect("the current dialect must declare the stdio transport");

        let mut missing = profile.clone();
        missing.as_object_mut().unwrap().remove("transport");
        assert!(compile(&serde_json::to_vec(&missing).unwrap(), &schemas()).is_err());

        let mut retired = profile.clone();
        retired["schema_version"] = json!(STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION - 1);
        let refusal = compile(&serde_json::to_vec(&retired).unwrap(), &schemas()).unwrap_err();
        assert_eq!(
            refusal.downcast_ref::<StructuredSessionProfileSchemaRefusal>(),
            Some(&StructuredSessionProfileSchemaRefusal {
                found: Some(u64::from(STRUCTURED_SESSION_PROFILE_SCHEMA_VERSION - 1)),
            })
        );
        assert!(refusal.to_string().contains("Cure: migrate the profile"));
        let mut unversioned = profile.clone();
        unversioned
            .as_object_mut()
            .unwrap()
            .remove("schema_version");
        assert_eq!(
            compile(&serde_json::to_vec(&unversioned).unwrap(), &schemas())
                .unwrap_err()
                .downcast_ref::<StructuredSessionProfileSchemaRefusal>(),
            Some(&StructuredSessionProfileSchemaRefusal { found: None })
        );

        for invalid in ["", "stdio", "auto", "HTTP_SSE", "unix_socket"] {
            let mut closed = profile.clone();
            closed["transport"] = json!(invalid);
            assert!(
                compile(&serde_json::to_vec(&closed).unwrap(), &schemas()).is_err(),
                "un admitted transport was accepted: {invalid:?}"
            );
        }
    }

    #[test]
    fn http_addressing_is_gated_by_the_declared_transport() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "session/start")).unwrap();
        profile["routes"][0]["http_method"] = json!("POST");
        profile["routes"][0]["http_path"] = json!("/session");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        let mut http = profile.clone();
        configure_http_profile(&mut http);
        compile(&serde_json::to_vec(&http).unwrap(), &schemas())
            .expect("complete HTTP addressing must be admitted");

        let mut missing_credentials = http.clone();
        missing_credentials["http_sse"] = Value::Null;
        assert!(
            compile(
                &serde_json::to_vec(&missing_credentials).unwrap(),
                &schemas()
            )
            .is_err()
        );

        let mut stdio_credentials = http.clone();
        stdio_credentials["transport"] = json!("stdio_jsonrpc");
        assert!(compile(&serde_json::to_vec(&stdio_credentials).unwrap(), &schemas()).is_err());

        let mut colliding = http.clone();
        colliding["http_sse"]["password_env"] = json!("FIXTURE_HOME");
        assert!(compile(&serde_json::to_vec(&colliding).unwrap(), &schemas()).is_err());

        let mut handshake = http.clone();
        handshake["initialization"] = json!([{
            "method":"initialize","effect_class":"pure_read","params":{},
            "response_schema":"schema/response.json","notification":null
        }]);
        assert!(compile(&serde_json::to_vec(&handshake).unwrap(), &schemas()).is_err());

        let mut missing_path = http.clone();
        missing_path["routes"][0]
            .as_object_mut()
            .unwrap()
            .remove("http_path");
        assert!(compile(&serde_json::to_vec(&missing_path).unwrap(), &schemas()).is_err());

        let mut bad_method = http.clone();
        bad_method["routes"][0]["http_method"] = json!("TRACE");
        assert!(compile(&serde_json::to_vec(&bad_method).unwrap(), &schemas()).is_err());

        for bad_path in [
            "session",
            "/session?query=1",
            "/session#fragment",
            "/session/{turn}",
            "/session/{session_id}{session_id}",
            "/session/}",
            "/session//message",
        ] {
            let mut invalid = http.clone();
            invalid["routes"][0]["http_path"] = json!(bad_path);
            assert!(
                compile(&serde_json::to_vec(&invalid).unwrap(), &schemas()).is_err(),
                "invalid HTTP path was admitted: {bad_path}"
            );
        }

        let mut bound = http.clone();
        bound["routes"][0]["http_path"] = json!("/session/{session_id}/message");
        assert!(compile(&serde_json::to_vec(&bound).unwrap(), &schemas()).is_err());

        bound["routes"][0]["session_binding"] =
            json!({"action":"require","request_field":"sessionID","response_pointer":null});
        bound["routes"][0]["http_path_parameters"] =
            json!({"session_id":{"source":"bound_session"}});
        compile(&serde_json::to_vec(&bound).unwrap(), &schemas())
            .expect("a bound session placeholder must be admitted");

        let mut fielded = http.clone();
        fielded["routes"][0]["http_path"] = json!("/auth/{provider}");
        fielded["routes"][0]["http_path_parameters"] =
            json!({"provider":{"source":"input","field":"provider"}});
        compile(&serde_json::to_vec(&fielded).unwrap(), &schemas())
            .expect("a payload field must be substitutable into its route path");

        let mut forbidden = fielded.clone();
        forbidden["routes"][0]["forbidden_fields"] = json!(["provider"]);
        assert!(compile(&serde_json::to_vec(&forbidden).unwrap(), &schemas()).is_err());
    }

    #[test]
    fn http_server_requests_require_an_admitted_reply_path() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "session/start")).unwrap();
        configure_http_profile(&mut profile);
        profile["server_requests"] = json!([{
            "method":"permission.asked",
            "schema":"schema/request.json",
            "operation_class":"command_execution",
            "correlation":{
                "upstream_session_pointer":"/message/params/sessionID",
                "operation_pointer":"/message/params/permissionID"
            },
            "responses":{
                "accept":{
                    "reply":{"op":"literal","value":{"response":"once"}},
                    "worker_option_label":"once",
                    "worker_option_scope":"once"
                },
                "decline":{
                    "reply":{"op":"literal","value":{"response":"deny"}},
                    "worker_option_label":"deny",
                    "worker_option_scope":"once"
                },
                "expire":{
                    "reply":{"op":"literal","value":{"response":"deny"}},
                    "worker_option_label":"deny",
                    "worker_option_scope":"once"
                }
            },
            "deny_only":true,
            "permission_delta_fields":[],
            "display":{"op":"object","fields":{}}
        }]);
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        profile["server_requests"][0]["reply_http_path"] =
            json!("/session/{permission}/permissions");
        assert!(compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).is_err());

        profile["server_requests"][0]["reply_http_path"] = json!("/permissions/{request_id}");
        compile(&serde_json::to_vec(&profile).unwrap(), &schemas())
            .expect("a complete HTTP server request must be admitted");

        profile["server_requests"][0]["reply_http_path"] =
            json!("/session/{session_id}/permissions/{request_id}");
        compile(&serde_json::to_vec(&profile).unwrap(), &schemas())
            .expect("a session-scoped reply path must be admitted");

        let mut stdio = profile.clone();
        stdio["transport"] = json!("stdio_jsonrpc");
        assert!(compile(&serde_json::to_vec(&stdio).unwrap(), &schemas()).is_err());

        for (field, value) in [
            ("worker_option_scope", json!("always")),
            ("worker_option_scope", json!("session")),
            ("worker_option_label", json!("")),
            ("worker_option_label", json!("x".repeat(129))),
        ] {
            let mut refused = profile.clone();
            refused["server_requests"][0]["responses"]["accept"][field] = value;
            assert!(compile(&serde_json::to_vec(&refused).unwrap(), &schemas()).is_err());
        }
    }

    /// A rule's expiry action defaults to `expire_reply`. `pause` needs an
    /// acceptable rule and a bounded pause lifetime, and may exclude only the
    /// message id or members under `/params/` from its re-request match;
    /// without `pause` neither field is admitted.
    #[test]
    fn a_pausing_rule_declares_a_bounded_lifetime_and_only_transport_exclusions() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "session/start")).unwrap();
        configure_http_profile(&mut profile);
        let response = |decision: &str| {
            json!({
                "reply":{"op":"literal","value":{"decision":decision}},
                "worker_option_label":decision,
                "worker_option_scope":"once"
            })
        };
        profile["server_requests"] = json!([{
            "method":"permission.asked",
            "schema":"schema/request.json",
            "operation_class":"command_execution",
            "correlation":{
                "upstream_session_pointer":"/message/params/sessionID",
                "operation_pointer":"/message/params/permissionID"
            },
            "responses":{
                "accept":response("accept"),
                "decline":response("decline"),
                "expire":response("decline")
            },
            "deny_only":false,
            "permission_delta_fields":[],
            "reply_http_path":"/permissions/{request_id}",
            "display":{"op":"object","fields":{}}
        }]);
        let compiles = |profile: &Value| compile(&serde_json::to_vec(profile).unwrap(), &schemas());
        compiles(&profile).expect("a rule without on_expiry expires with its reply");
        let mut explicit = profile.clone();
        explicit["server_requests"][0]["on_expiry"] = json!("expire_reply");
        compiles(&explicit).unwrap();

        let mut pausing = profile.clone();
        pausing["server_requests"][0]["on_expiry"] = json!("pause");
        pausing["server_requests"][0]["pause_lifetime_seconds"] = json!(86400);
        pausing["server_requests"][0]["match_exclude_pointers"] =
            json!(["/id", "/params/itemId", "/params/startedAtMs"]);
        let admitted = compiles(&pausing).unwrap();
        assert_eq!(
            longest_pause_lifetime_seconds(&admitted.contract),
            Some(86400)
        );
        assert_eq!(longest_pause_lifetime_seconds(&profile), None);

        let refused = |edit: &dyn Fn(&mut Value)| {
            let mut refused = pausing.clone();
            edit(&mut refused["server_requests"][0]);
            compiles(&refused).is_err()
        };
        assert!(refused(&|rule| rule["on_expiry"] = json!("decline")));
        assert!(refused(&|rule| {
            rule.as_object_mut()
                .unwrap()
                .remove("pause_lifetime_seconds");
        }));
        assert!(refused(&|rule| rule["pause_lifetime_seconds"] = json!(0)));
        assert!(refused(&|rule| {
            rule["pause_lifetime_seconds"] = json!(MAX_PAUSE_LIFETIME_SECONDS + 1)
        }));
        assert!(refused(&|rule| rule["deny_only"] = json!(true)));
        for pointer in [
            "/method",
            "/params",
            "/params/",
            "",
            "/jsonrpc",
            "params/itemId",
        ] {
            assert!(
                refused(&|rule| rule["match_exclude_pointers"] = json!([pointer])),
                "{pointer}"
            );
        }
        assert!(refused(
            &|rule| rule["match_exclude_pointers"] = json!(["/id", "/id"])
        ));
        assert!(refused(&|rule| {
            rule["match_exclude_pointers"] = json!(
                (0..=MAX_MATCH_EXCLUDE_POINTERS)
                    .map(|index| format!("/params/field{index}"))
                    .collect::<Vec<_>>()
            )
        }));
        // No exclusion may be, contain or sit under anything that decides
        // what the accept grants.
        for (field, value, exclusion) in [
            (
                "permission_delta_fields",
                json!(["/message/params/permissions"]),
                "/params/permissions",
            ),
            (
                "permission_delta_fields",
                json!(["/message/params/permissions"]),
                "/params/permissions/network",
            ),
            (
                "permission_delta_fields",
                json!(["/message/params/permissions/network"]),
                "/params/permissions",
            ),
            (
                "required_review_fields",
                json!(["/message/params/command"]),
                "/params/command",
            ),
            (
                "grant_pointers",
                json!(["/permissions"]),
                "/params/permissions",
            ),
        ] {
            let mut control = pausing.clone();
            control["server_requests"][0][field] = value;
            compiles(&control).unwrap();
            control["server_requests"][0]["match_exclude_pointers"] = json!([exclusion]);
            let error = compiles(&control)
                .map(|_| ())
                .expect_err(exclusion)
                .to_string();
            assert!(error.contains("decides what an accept grants"), "{error}");
        }
        let mut reading = pausing.clone();
        reading["server_requests"][0]["responses"]["accept"]["reply"] =
            json!({"op":"pointer","pointer":"/message/params/command","max_string_bytes":64});
        compiles(&reading).unwrap();
        reading["server_requests"][0]["match_exclude_pointers"] = json!(["/params/command"]);
        assert!(compiles(&reading).is_err());
        // A neighbouring member that only shares a prefix is not an overlap.
        let mut sibling = pausing.clone();
        sibling["server_requests"][0]["permission_delta_fields"] =
            json!(["/message/params/permissions"]);
        sibling["server_requests"][0]["match_exclude_pointers"] = json!(["/params/permissionsAt"]);
        compiles(&sibling).unwrap();
        // Without `pause` neither pause field is admitted.
        for field in ["pause_lifetime_seconds", "match_exclude_pointers"] {
            let mut stray = profile.clone();
            stray["server_requests"][0][field] = pausing["server_requests"][0][field].clone();
            assert!(compiles(&stray).is_err(), "{field}");
        }
    }

    /// A RyeOS input belongs to a turn-starting route, and its template reads
    /// only the bridge-built `/ryeos/` root, however deeply it nests.
    #[test]
    fn a_ryeos_input_reads_only_the_bridge_built_root() {
        let reads = |template: Value| {
            validate_ryeos_input(&json!({"pointer":"/input/-","template":template}), true)
        };
        reads(json!({"op":"object","fields":{
            "type":{"op":"literal","value":"text"},
            "text":{"op":"json_string","pointer":"/ryeos/decision","max_bytes":4096}
        }}))
        .unwrap();
        for refused in [
            json!({"op":"pointer","pointer":"/message/params/command"}),
            json!({"op":"object","fields":{"text":{"op":"pointer","pointer":"/bridge/turn_id"}}}),
            json!({"op":"array","values":[{"op":"json_string","pointer":"/ryeosx","max_bytes":8}]}),
        ] {
            assert!(reads(refused.clone()).is_err(), "{refused}");
        }
        let template = json!({"op":"pointer","pointer":"/ryeos/decision"});
        assert!(
            validate_ryeos_input(&json!({"pointer":"/input/-","template":template}), false)
                .is_err()
        );
        for pointer in ["", "input", "/input//x", "/"] {
            assert!(
                validate_ryeos_input(&json!({"pointer":pointer,"template":template}), true)
                    .is_err(),
                "{pointer}"
            );
        }
    }

    /// The match value removes exactly the excluded members and nothing else.
    #[test]
    fn the_match_value_removes_only_the_excluded_members() {
        let message = json!({
            "id":7,
            "method":"approve",
            "params":{"itemId":"i","command":"ls","a/b":1,"nested":{"x":1,"y":2}}
        });
        let value = request_match_value(
            &message,
            &[
                "/id".to_owned(),
                "/params/itemId".to_owned(),
                "/params/a~1b".to_owned(),
                "/params/nested/x".to_owned(),
                "/params/absent".to_owned(),
            ],
        );
        assert_eq!(
            value,
            json!({"method":"approve","params":{"command":"ls","nested":{"y":2}}})
        );
    }

    /// A server-request rule may name where its reviewable content is
    /// delivered only as a durable event type of its own profile, through
    /// JSON pointers, with no other field.
    #[test]
    fn review_content_is_admitted_only_for_a_durable_event_of_the_profile() {
        let durable = BTreeSet::from(["item.patch_updated".to_owned()]);
        let review = json!({
            "event_type":"item.patch_updated",
            "item_pointer":"/message/params/itemId",
            "event_item_pointer":"/item_id",
            "content_pointer":"/changes",
        });
        validate_review_content(&review, &durable).unwrap();
        assert!(validate_review_content(&review, &BTreeSet::new()).is_err());
        for (key, value) in [
            ("content_pointer", json!("changes")),
            ("item_pointer", json!(7)),
            ("extra", json!(true)),
        ] {
            let mut refused = review.clone();
            refused[key] = value;
            assert!(
                validate_review_content(&refused, &durable).is_err(),
                "{key} was admitted"
            );
        }
        let mut missing = review.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("event_item_pointer");
        assert!(validate_review_content(&missing, &durable).is_err());

        // The compiler applies it: a rule reviewing an event type no
        // notification of the profile emits is refused.
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "session/start")).unwrap();
        configure_http_profile(&mut profile);
        let response = |decision: &str| {
            json!({
                "reply":{"op":"literal","value":{"decision":decision}},
                "worker_option_label":decision,
                "worker_option_scope":"once"
            })
        };
        profile["server_requests"] = json!([{
            "method":"permission.asked",
            "schema":"schema/request.json",
            "operation_class":"file_change",
            "correlation":{
                "upstream_session_pointer":"/message/params/sessionID",
                "operation_pointer":"/message/params/permissionID"
            },
            "responses":{
                "accept":response("accept"),
                "decline":response("decline"),
                "expire":response("decline")
            },
            "deny_only":false,
            "permission_delta_fields":["/message/params/grant"],
            "review_content":review,
            "reply_http_path":"/permissions/{request_id}",
            "display":{"op":"object","fields":{}}
        }]);
        let error = compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).unwrap_err();
        assert!(format!("{error:#}").contains("review content"), "{error:#}");
    }

    /// A bounded value template names a pointer and a positive byte bound.
    #[test]
    fn a_bounded_template_needs_a_pointer_and_a_bound() {
        let mut nodes = 0;
        validate_template(
            Some(&json!({"op":"bounded","pointer":"/message/params/changes","max_bytes":262144})),
            0,
            &mut nodes,
        )
        .unwrap();
        for refused in [
            json!({"op":"bounded","pointer":"/message/params/changes"}),
            json!({"op":"bounded","pointer":"/message/params/changes","max_bytes":0}),
            json!({"op":"bounded","pointer":"/message/params/changes","max_bytes":2_000_000}),
            json!({"op":"bounded","pointer":"changes","max_bytes":16}),
        ] {
            let mut nodes = 0;
            assert!(
                validate_template(Some(&refused), 0, &mut nodes).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn turn_scope_is_admitted_only_where_no_reply_can_grant() {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("session.start", "session/start")).unwrap();
        configure_http_profile(&mut profile);
        let reply = json!({"op":"literal","value":{
            "permissions":{"fileSystem":null,"network":null},"scope":"turn"
        }});
        let response = json!({
            "reply":reply,
            "worker_option_label":"turn",
            "worker_option_scope":"turn"
        });
        profile["server_requests"] = json!([{
            "method":"permission.asked",
            "schema":"schema/request.json",
            "operation_class":"permissions",
            "correlation":{
                "upstream_session_pointer":"/message/params/sessionID",
                "operation_pointer":"/message/params/permissionID"
            },
            "responses":{"accept":response,"decline":response,"expire":response},
            "deny_only":true,
            "grant_pointers":["/permissions"],
            "permission_delta_fields":[],
            "reply_http_path":"/permissions/{request_id}",
            "display":{"op":"object","fields":{}}
        }]);
        compile(&serde_json::to_vec(&profile).unwrap(), &schemas())
            .expect("a turn option whose replies grant nothing is admitted");

        let refused = |edit: &dyn Fn(&mut Value)| {
            let mut refused = profile.clone();
            edit(&mut refused["server_requests"][0]);
            let error = compile(&serde_json::to_vec(&refused).unwrap(), &schemas()).unwrap_err();
            format!("{error:#}")
        };
        assert!(refused(&|rule| rule["deny_only"] = json!(false)).contains("deny-only"));
        assert!(
            refused(&|rule| {
                rule.as_object_mut().unwrap().remove("grant_pointers");
            })
            .contains("grant pointers")
        );
        assert!(
            refused(&|rule| rule["responses"]["decline"]["reply"] =
                json!({"op":"pointer","pointer":"/message/params"}))
            .contains("literal")
        );
        assert!(
            refused(
                &|rule| rule["responses"]["accept"]["reply"]["value"]["permissions"]["network"] =
                    json!({"enabled":true})
            )
            .contains("grants anything")
        );
        assert!(
            refused(&|rule| rule["grant_pointers"] = json!(["permissions"]))
                .contains("JSON pointers")
        );
    }

    #[test]
    fn a_turn_edge_reads_the_bridge_minted_turn_id_and_starts_only_on_a_turn_start_route() {
        claude_code_profile_with(|_| {}).unwrap();
        let notification = |profile: &Value, method: &str| -> usize {
            profile["notifications"]
                .as_array()
                .unwrap()
                .iter()
                .position(|rule| rule["method"] == method)
                .unwrap()
        };
        let route = |profile: &Value| -> usize {
            profile["routes"]
                .as_array()
                .unwrap()
                .iter()
                .position(|route| route["id"] == "turn.start")
                .unwrap()
        };
        let refusal = |mutate: &dyn Fn(&mut Value)| {
            format!("{:#}", claude_code_profile_with(mutate).unwrap_err())
        };
        // An end edge that reads the worker's own id is refused.
        assert!(
            refusal(&|profile| {
                let index = notification(profile, "turn/completed");
                profile["notifications"][index]["observations"][0]["value"]["fields"]
                    ["completed_turn_id"]["pointer"] = json!("/message/params/completed_turn_id");
            })
            .contains("completed turn id from the bridge")
        );
        // So is a start edge carrying a constant id.
        assert!(
            refusal(&|profile| {
                let index = notification(profile, "turn/started");
                profile["notifications"][index]["observations"][0]["value"]["fields"]["turn_id"] =
                    json!({"op":"literal","value":"fixed-turn"});
            })
            .contains("turn id from the bridge")
        );
        // A route may carry a start edge only when it starts the turn.
        assert!(
            refusal(&|profile| {
                let index = route(profile);
                profile["routes"][index]["turn_start"] = json!(false);
            })
            .contains("turn-starting route")
        );
        assert!(
            refusal(&|profile| {
                let index = route(profile);
                profile["routes"][index]["turn_start"] = json!("yes");
            })
            .contains("turn_start must be a boolean")
        );
        // A field naming the current turn sends a bridge turn id, and no
        // other route policy may own that field.
        let interrupt = |profile: &Value| -> usize {
            profile["routes"]
                .as_array()
                .unwrap()
                .iter()
                .position(|route| route["id"] == "turn.interrupt")
                .unwrap()
        };
        assert!(
            refusal(&|profile| {
                let index = interrupt(profile);
                profile["routes"][index]["current_turn"]["send"] = json!("/message/params/turn_id");
            })
            .contains("sends no bridge turn id")
        );
        assert!(
            refusal(&|profile| {
                let index = interrupt(profile);
                profile["routes"][index]["forbidden_fields"] = json!(["turn_id"]);
            })
            .contains("field policies overlap")
        );
        assert!(
            refusal(&|profile| {
                let index = notification(profile, "turn/completed");
                profile["notifications"][index]["ends_unstarted_turn"] = json!("yes");
            })
            .contains("ends_unstarted_turn must be a boolean")
        );
        // Under `/bridge` only the bridge's own fields exist.
        assert!(
            refusal(&|profile| {
                let index = notification(profile, "turn/started");
                profile["notifications"][index]["payload"]["fields"]["turn_id"]["pointer"] =
                    json!("/bridge/upstream");
            })
            .contains("bridge field that does not exist")
        );
    }

    fn discriminated_profile(rules: Vec<Value>) -> Result<()> {
        discriminated_profile_ignoring(rules, Vec::new())
    }

    fn discriminated_profile_ignoring(rules: Vec<Value>, ignored: Vec<Value>) -> Result<()> {
        let mut profile: Value =
            serde_json::from_slice(&fixture_profile("job.status", "job/status")).unwrap();
        profile["ignored_notifications"] = Value::Array(
            ignored
                .into_iter()
                .map(|when| {
                    let mut entry =
                        json!({"method":"session/update","schema":"schema/response.json"});
                    if !when.is_null() {
                        entry["when"] = when;
                    }
                    entry
                })
                .collect(),
        );
        profile["notifications"] = Value::Array(
            rules
                .into_iter()
                .enumerate()
                .map(|(index, when)| {
                    let mut rule = json!({
                        "method":"session/update",
                        "schema":"schema/response.json",
                        "event_type":format!("session.update_{index}"),
                        "durable":true,
                        "payload":{"op":"literal","value":null},
                        "observations":[],
                        "ceremony_clear":false,
                        "result":false,
                        "result_cost":null,
                        "result_status":null
                    });
                    if !when.is_null() {
                        rule["when"] = when;
                    }
                    rule
                })
                .collect(),
        );
        compile(&serde_json::to_vec(&profile).unwrap(), &schemas()).map(drop)
    }

    #[test]
    fn notification_rules_for_one_method_must_be_provably_disjoint() {
        let kind = |value: Value| json!([{"pointer":"/message/params/update/kind","equals":value}]);
        // Distinct values at one shared pointer: at most one rule can hold.
        discriminated_profile(vec![kind(json!("chunk")), kind(json!("plan"))]).unwrap();
        // Values compare as canonical JSON, so a string and a number differ.
        discriminated_profile(vec![kind(json!("1")), kind(json!(1))]).unwrap();
        // One rule alone needs no discriminator.
        discriminated_profile(vec![Value::Null]).unwrap();
        for rules in [
            // No discriminator on either.
            vec![Value::Null, Value::Null],
            // A rule without a discriminator beside another rule.
            vec![kind(json!("chunk")), Value::Null],
            // Equal values can both hold.
            vec![kind(json!("chunk")), kind(json!("chunk"))],
            // Different pointers can both hold.
            vec![
                kind(json!("chunk")),
                json!([{"pointer":"/message/params/other","equals":"plan"}]),
            ],
        ] {
            let error = discriminated_profile(rules.clone()).unwrap_err();
            assert!(
                format!("{error:#}").contains("can both hold"),
                "{rules:?}: {error:#}"
            );
        }
        // Ignored entries share the proof with the rules for their method.
        discriminated_profile_ignoring(vec![kind(json!("chunk"))], vec![kind(json!("ping"))])
            .unwrap();
        discriminated_profile_ignoring(Vec::new(), vec![Value::Null]).unwrap();
        for ignored in [kind(json!("chunk")), Value::Null] {
            let error =
                discriminated_profile_ignoring(vec![kind(json!("chunk"))], vec![ignored.clone()])
                    .unwrap_err();
            assert!(
                format!("{error:#}").contains("can both hold"),
                "{ignored:?}: {error:#}"
            );
        }
        let error = discriminated_profile_ignoring(
            Vec::new(),
            vec![json!([{"pointer":"/bridge/turn","equals":"idle"}])],
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("must read the message"));
        // A discriminator reads the worker's message, nothing else.
        let error =
            discriminated_profile(vec![json!([{"pointer":"/bridge/turn","equals":"idle"}])])
                .unwrap_err();
        assert!(format!("{error:#}").contains("must read the message"));
    }
}
