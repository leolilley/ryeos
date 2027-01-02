//! A running directive's request for input, as its callback reaches the daemon.
//!
//! [`request_input`] is the body of `runtime.request_input`. It is the one
//! door a tool call opens to [`raise`](crate::input_request::raise): the run
//! must hold the named tool capability in its minted list, the ask's id is
//! derived from the run's chain and the tool call's operation id (both
//! survive the resume that follows an answer, a thread id does not), and a
//! call that finds its ask already answered gets the answer back instead of
//! asking again.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::callback_token::CallbackCapability;
use crate::input_request::{
    InputOption, InputRefusal, InputRequest, InputSource, raise, recorded_answer,
};
use crate::state::AppState;
use ryeos_runtime::authorizer::AuthorizationPolicy;
use ryeos_runtime::callback::ASK_USER_CAPABILITY;

/// The code of a run that may not ask.
pub const ASK_NOT_PERMITTED: &str = "input_request_not_permitted";

/// What a directive's `ask_user` call sends.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestInputParams {
    /// The tool call's operation id: stable across the resume that re-drives
    /// an uncommitted call, so the re-driven call is the same ask.
    pub call_id: String,
    pub prompt: String,
    pub options: Vec<InputOption>,
    /// Which runtime says it asks. The daemon labels the question from the
    /// run's own item and refuses a request that names a different one.
    #[serde(default)]
    pub source: Option<RequestSource>,
}

/// The runtimes that ask through the callback.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequestSource {
    Directive,
    GraphStep,
}

impl From<RequestSource> for InputSource {
    fn from(source: RequestSource) -> Self {
        match source {
            RequestSource::Directive => Self::Directive,
            RequestSource::GraphStep => Self::GraphStep,
        }
    }
}

/// The source a run's own item gives its questions: a directive's or a
/// graph's. Any other run does not ask.
fn source_of_item(item_ref: &str) -> Option<RequestSource> {
    match item_ref.split_once(':')?.0 {
        "directive" => Some(RequestSource::Directive),
        "graph" => Some(RequestSource::GraphStep),
        _ => None,
    }
}

/// The ask id of one tool call on one run's chain.
pub fn ask_id_for(chain_root_id: &str, call_id: &str) -> String {
    lillux::sha256_hex(format!("ryeos.ask_user.v1\0{chain_root_id}\0{call_id}").as_bytes())
}

/// Ask on behalf of the run `cap` was minted for: see the module words.
pub fn request_input(
    state: &AppState,
    cap: &CallbackCapability,
    params: &Value,
) -> Result<Value, InputRefusal> {
    ask(state, &cap.thread_id, &cap.effective_caps, params)
}

/// [`request_input`] for the run `thread_id` holding `effective_caps`.
fn ask(
    state: &AppState,
    thread_id: &str,
    effective_caps: &[String],
    params: &Value,
) -> Result<Value, InputRefusal> {
    let params: RequestInputParams =
        serde_json::from_value(strip_routing(params)).map_err(|error| InputRefusal::Refused {
            code: crate::input_request::REQUEST_INVALID,
            message: format!("the request is malformed: {error}"),
        })?;
    state
        .authorizer
        .check_thread(
            &ryeos_runtime::grant_check::ThreadCaps::from_minted(effective_caps),
            &AuthorizationPolicy::require(ASK_USER_CAPABILITY),
        )
        .map_err(|_| InputRefusal::Refused {
            code: ASK_NOT_PERMITTED,
            message: format!("this run does not hold `{ASK_USER_CAPABILITY}`"),
        })?;
    let thread = state
        .state_store
        .get_thread(thread_id)
        .map_err(|error| InputRefusal::Unavailable(format!("read the thread: {error:#}")))?
        .ok_or_else(|| InputRefusal::Unavailable(format!("thread {thread_id} is not recorded")))?;
    let source = source_of_item(&thread.item_ref).ok_or_else(|| InputRefusal::Refused {
        code: crate::input_request::REQUEST_INVALID,
        message: format!("a run of `{}` does not ask a person", thread.item_ref),
    })?;
    if params.source.is_some_and(|named| named != source) {
        return Err(InputRefusal::Refused {
            code: crate::input_request::REQUEST_INVALID,
            message: "the request names a source other than the run's own".to_owned(),
        });
    }
    let ask_id = ask_id_for(&thread.chain_root_id, &params.call_id);
    if let Some(option_id) = recorded_answer(state, &thread.chain_root_id, &ask_id)? {
        return Ok(json!({"state": "answered", "ask_id": ask_id, "option_id": option_id}));
    }
    raise(
        state,
        &InputRequest {
            thread_id: thread_id.to_owned(),
            ask_id: ask_id.clone(),
            prompt: params.prompt,
            options: params.options,
            source: source.into(),
            call_id: Some(params.call_id),
        },
    )?;
    Ok(json!({"state": "parked", "ask_id": ask_id}))
}

/// The call's own fields: the transport adds a thread id and tokens that are
/// not the directive's to state.
fn strip_routing(params: &Value) -> Value {
    let mut params = params.clone();
    if let Some(map) = params.as_object_mut() {
        for field in ["thread_id", "callback_token", "thread_auth_token"] {
            map.remove(field);
        }
    }
    params
}

#[cfg(test)]
#[path = "input_request_callback_tests.rs"]
mod tests;
