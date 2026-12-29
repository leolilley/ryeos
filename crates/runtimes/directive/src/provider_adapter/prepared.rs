//! Immutable prepared provider request (§9.2): prepare once, digest once,
//! send the exact bytes.
//!
//! Reservation and issue bind to this object's digest; transport consumes
//! its exact method, endpoint, frozen credential, headers, and body bytes
//! without rebuilding or re-resolving anything. This closes the gap where a
//! body hashed before reservation could differ from the body constructed at
//! send time. The credential VALUE stays outside every digest — only its
//! declared header name participates.

#[cfg(feature = "latency-profiling")]
use crate::directive::ProviderMessageExt as _;
use anyhow::{Result, anyhow, bail};
#[cfg(feature = "latency-profiling")]
use std::time::Instant;

use super::streaming::{
    self, StreamingCallInput, apply_declared_output_limit, apply_declared_reasoning,
    apply_required_tool_call, build_request_body, declared_output_limit_from_body, inject_sampling,
};

/// Credential frozen at prepare time. The env read happens during prepare —
/// a rotation between prepare and send can never substitute a different
/// credential under an already-digested request.
pub struct PreparedCredential {
    pub header_name: String,
    pub prefix: String,
    /// Secret value; excluded from every digest and never logged.
    pub value: String,
}

/// One immutable provider request: everything transport needs, nothing it
/// may recompute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreparedProviderTransport {
    RemoteHttp {
        method: reqwest::Method,
        url: String,
    },
    AdmittedLocalWorker {
        execute: String,
    },
}

pub struct PreparedProviderRequest {
    pub transport: PreparedProviderTransport,
    /// Non-secret header names bound into `request_digest` (the auth header
    /// NAME is included, its value excluded), sorted.
    pub header_names: Vec<String>,
    /// Behavior-bearing public headers for provider effect identity. Values
    /// are committed by digest; credential-bearing headers remain a separate
    /// name-only set so secret values can never enter durable evidence.
    pub public_header_coordinates: Vec<ryeos_provider_contract::PublicHeaderCoordinate>,
    pub credential_header_names: Vec<String>,
    /// Exact serialized body bytes; transport sends these bytes verbatim.
    pub body_bytes: Vec<u8>,
    pub body_sha256: String,
    /// Effective provider-native output-token limit read back from the
    /// rendered body via the signed output-limit schema path.
    pub requested_output_tokens: Option<u64>,
    /// Exact effective runtime ceiling, independent of whether the provider
    /// protocol renders that ceiling into a native request field.
    pub requested_output_ceiling: u64,
    /// Credential frozen at prepare time (env read happens HERE, not at send).
    pub credential: Option<PreparedCredential>,
    /// Static non-auth headers sent with the request.
    pub headers: Vec<(String, String)>,
    /// sha256 hex over canonical JSON of
    /// the secret-free prepared request projection. The admitted transport is
    /// committed separately by the daemon-derived provider coordinate.
    pub request_digest: String,
    /// Content-free request-shape telemetry captured while rendering the exact
    /// bytes above. Safe to log: lengths, counts, and a tool-schema digest only.
    pub request_metrics: PreparedRequestMetrics,
}

#[cfg(feature = "latency-profiling")]
#[derive(Clone, Debug, Default)]
pub struct PreparedRequestMetrics {
    pub prepare_duration_us: u64,
    pub body_bytes: u64,
    pub estimated_body_tokens: u64,
    pub source_message_count: u32,
    pub system_message_bytes: u64,
    pub user_message_bytes: u64,
    pub assistant_message_bytes: u64,
    pub tool_message_bytes: u64,
    pub reasoning_replay_bytes: u64,
    pub converted_messages_bytes: u64,
    pub extracted_system_prompt_bytes: u64,
    pub provider_tool_schema_bytes: u64,
    pub provider_tool_count: u32,
    pub provider_tool_schema_sha256: String,
}

#[cfg(not(feature = "latency-profiling"))]
#[derive(Clone, Debug, Default)]
pub struct PreparedRequestMetrics;

/// Build the exact provider request for one attempt. Mirrors what the
/// streaming transport used to assemble inline, but freezes every input —
/// endpoint, rendered body, effective output limit, credential — before any
/// reservation digest is taken.
pub fn prepare_provider_request(input: &StreamingCallInput<'_>) -> Result<PreparedProviderRequest> {
    #[cfg(feature = "latency-profiling")]
    let prepare_started = Instant::now();
    let provider = input.provider;
    let execution = input.execution;
    let model = input.model;

    let schemas = provider.schemas.as_ref().and_then(|s| s.messages.as_ref());
    let reasoning_schema = provider
        .schemas
        .as_ref()
        .and_then(|schemas| schemas.reasoning.as_ref());
    // A history that owes a replayable value and holds none (a resumed or
    // re-grouped chain) is refused before any request is made.
    if let Some(reasoning) = reasoning_schema
        && let Some(missing) = super::reasoning_replay::owed_missing(input.messages, reasoning)
    {
        bail!("{missing}");
    }
    // Images are checked before conversion: a history that holds one the
    // model's entry cannot send fails the attempt with no provider request.
    let image_render = super::images::ImageRender::prepare(
        provider.image_input.as_ref(),
        input.images,
        input.messages,
    )?;
    let (mut converted_messages, system_prompt) = super::messages::convert_messages(
        input.messages,
        &schemas.cloned(),
        &super::messages::ConvertOptions {
            reasoning: reasoning_schema,
            images: image_render.as_ref(),
        },
    );
    // Marks are written last, over exactly the messages the request sends.
    let cache_mark_outcome = provider
        .cache_marks
        .as_ref()
        .map(|marks| super::cache_marks::apply_cache_marks(&mut converted_messages, marks))
        .unwrap_or_default();
    if provider.cache_marks.is_some() {
        tracing::debug!(
            placed = cache_mark_outcome.placed,
            skipped = cache_mark_outcome.skipped,
            "provider:cache_marks"
        );
    }

    let tool_schema = provider.schemas.as_ref().and_then(|s| s.tools.clone());
    let tools_val = super::tools::serialize_tools(input.tools, &tool_schema);
    #[cfg(feature = "latency-profiling")]
    let (
        converted_messages_bytes,
        provider_tool_schema_bytes,
        provider_tool_schema_sha256,
        system_message_bytes,
        user_message_bytes,
        assistant_message_bytes,
        tool_message_bytes,
        reasoning_replay_bytes,
    ) = {
        let converted_messages_bytes = serialized_len(&converted_messages);
        let provider_tool_schema_bytes = serialized_len(&tools_val);
        let provider_tool_schema_sha256 = serde_json::to_vec(&tools_val)
            .map(|bytes| streaming::sha256_hex(&bytes))
            .unwrap_or_else(|_| "<serialization-failed>".to_string());
        let mut system_message_bytes = 0_u64;
        let mut user_message_bytes = 0_u64;
        let mut assistant_message_bytes = 0_u64;
        let mut tool_message_bytes = 0_u64;
        let mut reasoning_replay_bytes = 0_u64;
        for message in input.messages {
            let bytes = serialized_len(message);
            match message.role() {
                "system" => system_message_bytes = system_message_bytes.saturating_add(bytes),
                "user" => user_message_bytes = user_message_bytes.saturating_add(bytes),
                "assistant" => {
                    assistant_message_bytes = assistant_message_bytes.saturating_add(bytes)
                }
                "tool" => tool_message_bytes = tool_message_bytes.saturating_add(bytes),
                _ => {}
            }
        }
        if let Some(reasoning) = reasoning_schema {
            reasoning_replay_bytes =
                super::reasoning_replay::replayed_bytes(&converted_messages, reasoning);
        }
        (
            converted_messages_bytes,
            provider_tool_schema_bytes,
            provider_tool_schema_sha256,
            system_message_bytes,
            user_message_bytes,
            assistant_message_bytes,
            tool_message_bytes,
            reasoning_replay_bytes,
        )
    };

    let transport = match &provider.transport {
        ryeos_directive_definition::ProviderTransportConfig::RemoteHttp { .. } => {
            let url = provider.effective_request_url(model).ok_or_else(|| {
                anyhow::anyhow!("remote HTTP provider transport has no request URL")
            })?;
            PreparedProviderTransport::RemoteHttp {
                method: reqwest::Method::POST,
                url,
            }
        }
        ryeos_directive_definition::ProviderTransportConfig::AdmittedLocalWorker {
            execute,
            ..
        } => PreparedProviderTransport::AdmittedLocalWorker {
            execute: execute.clone(),
        },
    };

    let mut body = build_request_body(
        provider,
        model,
        &converted_messages,
        system_prompt.as_deref(),
        &tools_val,
        !input.tools.is_empty(),
        (execution.max_provider_output_tokens_per_turn != 0)
            .then_some(execution.max_provider_output_tokens_per_turn),
    )?;

    apply_required_tool_call(&mut body, provider, input.tools, input.required_tool_call)?;

    // Sampling parameters — gated by provider capabilities so we never send
    // a field the upstream API will reject with a 400.
    inject_sampling(&mut body, provider.capabilities, input.sampling);
    apply_declared_reasoning(
        &mut body,
        provider
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.reasoning.as_ref()),
        input.reasoning,
    )?;
    apply_declared_output_limit(
        &mut body,
        provider
            .schemas
            .as_ref()
            .and_then(|schemas| schemas.output_limit.as_ref()),
        (execution.max_provider_output_tokens_per_turn != 0)
            .then_some(execution.max_provider_output_tokens_per_turn),
    )?;
    let requested_output_tokens = declared_output_limit_from_body(provider, &body)?;

    // These bytes ARE the request. `serde_json::to_vec` here and nowhere
    // else; transport must never re-serialize `body`.
    let body_bytes = serde_json::to_vec(&body)
        .map_err(|e| anyhow!("serialize prepared provider request body: {e}"))?;
    let body_len = u64::try_from(body_bytes.len())
        .map_err(|_| anyhow!("prepared provider request body length exceeds u64"))?;
    if input.provider_request_body_bytes_limit != 0
        && body_len > input.provider_request_body_bytes_limit
    {
        bail!(
            "provider_request_body_limit_exceeded: prepared request body is {body_len} bytes, exceeding the signed per-attempt limit of {} bytes; zero provider requests",
            input.provider_request_body_bytes_limit
        );
    }
    let body_sha256 = streaming::sha256_hex(&body_bytes);

    // Credential-generation model (plan §7.4, deliberate v1 property): the
    // credential VALUE is frozen here, at prepare time — before reserve and
    // issue — from the process environment the daemon injected at spawn.
    // Within one runtime process no resolver exists that could substitute a
    // newer generation after issue, so "transport resolves only the frozen
    // credential generation" holds structurally. Rotation reaches new
    // launches through a changed `credential_authority_generation` in the
    // signed provider config (a new config hash and sealed authority).
    // Residual, accepted: a revocation upstream between issue and send is
    // not locally detectable — the provider rejects the dead key and the
    // issued attempt settles at its reserved maximum, which is the same
    // conservative outcome the plan requires for a detected revocation.
    let credential = match provider.auth.env_var.as_deref() {
        Some(env_var) => {
            let value = std::env::var(env_var).map_err(|_| {
                anyhow!(
                    "provider auth env var {env_var} is not set; refusing to prepare a \
                     provider request with no credentials (typed-fail-loud)"
                )
            })?;
            Some(PreparedCredential {
                header_name: provider
                    .auth
                    .header_name
                    .clone()
                    .unwrap_or_else(|| "Authorization".to_string()),
                prefix: provider
                    .auth
                    .prefix
                    .clone()
                    .unwrap_or_else(|| "Bearer ".to_string()),
                value,
            })
        }
        None => None,
    };

    let mut headers: Vec<(String, String)> = match &transport {
        PreparedProviderTransport::RemoteHttp { .. } => provider
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        PreparedProviderTransport::AdmittedLocalWorker { .. } => Vec::new(),
    };
    if matches!(&transport, PreparedProviderTransport::RemoteHttp { .. }) {
        headers.push(("Accept".to_string(), "text/event-stream".to_string()));
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
    }

    let (public_header_coordinates, credential_header_names) =
        ryeos_provider_contract::header_projection(
            headers.iter().cloned(),
            credential
                .as_ref()
                .map(|credential| credential.header_name.clone()),
        )?;

    let mut header_names: Vec<String> = headers.iter().map(|(name, _)| name.clone()).collect();
    if let Some(credential) = &credential {
        header_names.push(credential.header_name.clone());
    }
    header_names.sort();

    let requested_output_ceiling = execution.max_provider_output_tokens_per_turn;
    let request_digest = ryeos_provider_contract::PreparedRequestProjection::from_coordinates(
        public_header_coordinates.clone(),
        credential_header_names.clone(),
        body_sha256.clone(),
        requested_output_ceiling,
    )?
    .digest()?;
    #[cfg(feature = "latency-profiling")]
    let request_metrics = PreparedRequestMetrics {
        prepare_duration_us: u64::try_from(prepare_started.elapsed().as_micros())
            .unwrap_or(u64::MAX),
        body_bytes: body_bytes.len() as u64,
        // Deliberately labelled as an estimate. Exact provider tokenization is
        // reported later through usage accounting.
        estimated_body_tokens: (body_bytes.len() as u64).saturating_add(3) / 4,
        source_message_count: u32::try_from(input.messages.len()).unwrap_or(u32::MAX),
        system_message_bytes,
        user_message_bytes,
        assistant_message_bytes,
        tool_message_bytes,
        reasoning_replay_bytes,
        converted_messages_bytes,
        extracted_system_prompt_bytes: system_prompt.as_ref().map_or(0, |value| value.len() as u64),
        provider_tool_schema_bytes,
        provider_tool_count: u32::try_from(input.tools.len()).unwrap_or(u32::MAX),
        provider_tool_schema_sha256,
    };
    #[cfg(not(feature = "latency-profiling"))]
    let request_metrics = PreparedRequestMetrics;

    Ok(PreparedProviderRequest {
        transport,
        header_names,
        public_header_coordinates,
        credential_header_names,
        body_bytes,
        body_sha256,
        requested_output_tokens,
        requested_output_ceiling,
        credential,
        headers,
        request_digest,
        request_metrics,
    })
}

#[cfg(feature = "latency-profiling")]
fn serialized_len(value: &impl serde::Serialize) -> u64 {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len() as u64)
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directive::{ExecutionConfig, ProviderMessage, ProviderMessageExt};
    use ryeos_directive_definition::{ProviderConfig, ReasoningConfig, ReasoningMode};
    use ryeos_runtime::callback_client::CallbackClient;
    use ryeos_runtime::envelope::EnvelopeCallback;
    use serde_json::{Value, json};

    fn provider() -> ProviderConfig {
        serde_json::from_value(json!({
            "family": "chat_completions", "capabilities": {"seed": true, "temperature": true}, "reviewed": "unreviewed",
            "transport": {
                "kind": "remote_http",
                "base_url": "https://example.invalid"
            },
            "schemas": {
                "output_limit": {
                    "path": "max_tokens",
                    "semantics": "provider_native_output_tokens"
                },
                "reasoning": {
                    "mode": {
                        "path": "thinking.type",
                        "values": {"enabled": "on", "disabled": "off"}
                    }
                }
            },
            "body_template": {
                "model": "{model}",
                "messages": "{messages}",
                "stream": "{stream}"
            },
            "extra": {"stream_url": "/chat/completions"}
        }))
        .expect("provider fixture")
    }

    fn prepare(reasoning: Option<&ReasoningConfig>) -> PreparedProviderRequest {
        let provider = provider();
        let client = reqwest::Client::new();
        let execution = ExecutionConfig::default();
        let messages = [ProviderMessage::user("hello")];
        let callback_config = EnvelopeCallback {
            socket_path: std::path::PathBuf::from("/nonexistent/ryeos-callback.sock"),
            token: "unused".to_string(),
        };
        let callback =
            CallbackClient::new(&callback_config, "T-reasoning-request-fixture", "unused");
        prepare_provider_request(&StreamingCallInput {
            client: &client,
            provider: &provider,
            provider_id: "fixture",
            matched_profile: None,
            config_hash: "0",
            images: &crate::provider_adapter::images::ImageStore::default(),
            execution: &execution,
            model: "fixture-model",
            messages: &messages,
            tools: &[],
            callback: &callback,
            turn: 1,
            attempt: 1,
            sampling: None,
            reasoning,
            required_tool_call: None,
            provider_request_body_bytes_limit: 0,
            cancel_flag: None,
            interrupt_flag: None,
        })
        .expect("prepare provider request")
    }

    #[test]
    fn reasoning_policy_is_applied_before_request_bytes_and_digest_are_frozen() {
        let provider_default = prepare(None);
        let disabled = prepare(Some(&ReasoningConfig {
            mode: ReasoningMode::Disabled,
            effort: None,
            max_effort: None,
        }));

        let provider_default_body: Value =
            serde_json::from_slice(&provider_default.body_bytes).expect("default request body");
        let disabled_body: Value =
            serde_json::from_slice(&disabled.body_bytes).expect("disabled request body");
        assert!(provider_default_body.get("thinking").is_none());
        assert_eq!(disabled_body["thinking"]["type"], "off");
        assert_ne!(provider_default.body_sha256, disabled.body_sha256);
        assert_ne!(provider_default.request_digest, disabled.request_digest);
    }

    #[test]
    fn prepared_headers_commit_public_values_without_secret_values() {
        let prepared = prepare(None);
        let accept = prepared
            .public_header_coordinates
            .iter()
            .find(|header| header.name == "accept")
            .expect("default Accept header is projected");
        assert_eq!(
            accept.value_digest,
            lillux::sha256_hex(b"text/event-stream")
        );
        assert!(prepared.credential_header_names.is_empty());
    }

    #[test]
    fn signed_request_body_limit_refuses_preparation_before_transport() {
        let client = reqwest::Client::new();
        let provider = provider();
        let execution = ExecutionConfig::default();
        let messages = [ProviderMessage::user("hello")];
        let callback_config = EnvelopeCallback {
            socket_path: std::path::PathBuf::from("/nonexistent/ryeos-callback.sock"),
            token: "unused".to_string(),
        };
        let callback =
            CallbackClient::new(&callback_config, "T-request-body-limit-fixture", "unused");
        let error = match prepare_provider_request(&StreamingCallInput {
            client: &client,
            provider: &provider,
            provider_id: "fixture",
            matched_profile: None,
            config_hash: "0",
            images: &crate::provider_adapter::images::ImageStore::default(),
            execution: &execution,
            model: "fixture-model",
            messages: &messages,
            tools: &[],
            callback: &callback,
            turn: 1,
            attempt: 1,
            sampling: None,
            reasoning: None,
            required_tool_call: None,
            provider_request_body_bytes_limit: 1,
            cancel_flag: None,
            interrupt_flag: None,
        }) {
            Ok(_) => panic!("one-byte signed limit must refuse the prepared request"),
            Err(error) => error,
        };

        let message = format!("{error:#}");
        assert!(message.contains("provider_request_body_limit_exceeded"));
        assert!(message.contains("zero provider requests"));
    }

    fn image_history() -> Vec<ProviderMessage> {
        use ryeos_provider_contract::{ImagePart, Message, Part, Role, ToolResultStatus};
        vec![
            ProviderMessage::user("look"),
            ProviderMessage::assistant(
                None,
                vec![crate::directive::ToolCall {
                    id: Some("call_1".to_string()),
                    name: "shot".to_string(),
                    arguments: json!({}),
                }],
                None,
            ),
            Message::new(
                Role::Tool,
                vec![Part::tool_result(
                    "call_1",
                    vec![
                        Part::text("captured"),
                        Part::Image(ImagePart {
                            media_type: "image/png".to_string(),
                            attachment: "a".repeat(64),
                            byte_length: 6,
                            width: Some(2),
                            height: Some(2),
                        }),
                    ],
                    ToolResultStatus::Ok,
                )],
            ),
        ]
    }

    fn prepare_images(
        provider: &ProviderConfig,
        images: &crate::provider_adapter::images::ImageStore,
    ) -> Result<PreparedProviderRequest> {
        let client = reqwest::Client::new();
        let execution = ExecutionConfig::default();
        let messages = image_history();
        let callback_config = EnvelopeCallback {
            socket_path: std::path::PathBuf::from("/nonexistent/ryeos-callback.sock"),
            token: "unused".to_string(),
        };
        let callback = CallbackClient::new(&callback_config, "T-image-fixture", "unused");
        prepare_provider_request(&StreamingCallInput {
            client: &client,
            provider,
            provider_id: "fixture",
            matched_profile: None,
            config_hash: "0",
            images,
            execution: &execution,
            model: "fixture-model",
            messages: &messages,
            tools: &[],
            callback: &callback,
            turn: 1,
            attempt: 1,
            sampling: None,
            reasoning: None,
            required_tool_call: None,
            provider_request_body_bytes_limit: 0,
            cancel_flag: None,
            interrupt_flag: None,
        })
    }

    fn image_provider() -> ProviderConfig {
        let mut value = serde_json::to_value(provider()).expect("provider value");
        value["image_input"] = json!({
            "accepts": {
                "media_types": ["image/png"],
                "max_bytes_per_image": 1000,
                "max_images_per_request": 4,
                "text_part_template": {"type": "text", "text": "{text}"},
                "image_part_template": {"type": "image_url", "image_url": {"url": "{data_url}"}},
                "tool_result_note": "[{count} image(s) follow]",
                "deferred_label": "Image {index} from {call_id}:",
                "omitted_note": "[omitted]",
                "cost": {"pixels_per_token": 750, "max_tokens": 1600, "unknown_dimensions_tokens": 1600}
            }
        });
        serde_json::from_value(value).expect("image provider")
    }

    #[test]
    fn a_history_with_an_image_for_a_model_that_takes_none_is_refused_before_any_request() {
        let mut store = crate::provider_adapter::images::ImageStore::default();
        store.insert(&"a".repeat(64), "image/png", b"pixels");
        let error = match prepare_images(&provider(), &store) {
            Ok(_) => panic!("an image must not be dropped silently"),
            Err(error) => error,
        };
        let message = format!("{error:#}");
        assert!(message.contains("image_input_unsupported"), "{message}");
        assert!(message.contains("zero provider requests"), "{message}");
    }

    #[test]
    fn the_prepared_body_moves_the_image_into_a_user_message_after_the_tool_results() {
        let mut store = crate::provider_adapter::images::ImageStore::default();
        store.insert(&"a".repeat(64), "image/png", b"pixels");
        let prepared = prepare_images(&image_provider(), &store).expect("prepared");
        let body: Value = serde_json::from_slice(&prepared.body_bytes).expect("body");
        let messages = body["messages"].as_array().expect("messages");
        let roles: Vec<&str> = messages
            .iter()
            .map(|message| message["role"].as_str().expect("role"))
            .collect();
        assert_eq!(roles, ["user", "assistant", "tool", "user"]);
        assert_eq!(messages[2]["content"], "captured\n[1 image(s) follow]");
        assert_eq!(
            messages[3]["content"],
            json!([
                {"type": "text", "text": "Image 1 from call_1:"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,cGl4ZWxz"}}
            ])
        );
        let missing = crate::provider_adapter::images::ImageStore::default();
        let error = match prepare_images(&image_provider(), &missing) {
            Ok(_) => panic!("missing bytes must refuse"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("image_attachment_missing"));
    }
    fn marks() -> Value {
        json!({
            "mark": {"cache_control": {"type": "ephemeral"}},
            "text_part_template": {"type": "text", "text": "{text}"},
            "max_marks": 4,
            "positions": ["system", "newest", "previous_tail"]
        })
    }

    #[test]
    fn marks_land_on_the_lowered_image_message_and_an_entry_without_marks_sends_none() {
        let mut store = crate::provider_adapter::images::ImageStore::default();
        store.insert(&"a".repeat(64), "image/png", b"pixels");
        let plain = prepare_images(&image_provider(), &store).expect("prepared");
        assert!(!String::from_utf8_lossy(&plain.body_bytes).contains("cache_control"));

        let mut value = serde_json::to_value(image_provider()).expect("provider value");
        value["cache_marks"] = marks();
        let provider: ProviderConfig = serde_json::from_value(value).expect("marked provider");
        let prepared = prepare_images(&provider, &store).expect("prepared");
        let body: Value = serde_json::from_slice(&prepared.body_bytes).expect("body");
        let messages = body["messages"].as_array().expect("messages");
        // The mark rides the last part of the synthetic image message, which
        // is the newest wire message; the earlier user message is the
        // previous tail.
        let newest = messages.last().expect("newest")["content"]
            .as_array()
            .expect("parts")
            .last()
            .expect("last part")
            .clone();
        assert_eq!(newest["type"], "image_url");
        assert_eq!(newest["cache_control"], json!({"type": "ephemeral"}));
        assert_eq!(
            messages[0]["content"][0]["cache_control"],
            json!({"type": "ephemeral"})
        );
        assert!(!messages[1].to_string().contains("cache_control"));
    }
}
