//! A run's request for input from a person, and the answer that resumes it.
//!
//! [`raise`] is the one way a run asks. It judges the request against the
//! node's `input_request` bounds and the secret floor, refuses it typed when
//! nobody holds the capability to answer, writes `thread_input_requested` to
//! the run's chain and then stops the run before its next step through the one
//! stop-and-resume mechanism (`run_stop`), with the reason `awaiting_input`.
//!
//! [`answer`] is the one way it resumes. The answer is not an event of its own:
//! it is the typed cause (`input_answered`) the `run_resumed` carries, so that
//! write is both the durable answer and the point where a replay is recognised.
//! Who may answer is the gate's check of [`ANSWER_CAPABILITY`] on the thread,
//! made before [`answer`] is called; nothing here decides it again.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::launch_authority::LaunchRefusal;
use crate::run_live_authority::judge_running_thread;
use crate::run_stop::{
    AWAITING_INPUT_CODE, append_one, resume_recorded, stop_awaiting_input, write_resumed,
};
use crate::runtime_db::RunAuthorityWait;
use crate::state::AppState;
use ryeos_node_runtime::node_policy::sections::input_request::InputRequestPolicy;

/// The capability a principal holds to answer a thread's request for input.
pub const ANSWER_CAPABILITY: &str = "ryeos.act.thread.answer";

/// Longest ask id or option id, in bytes.
pub const MAX_ID_BYTES: usize = 128;

/// One option a request offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputOption {
    pub option_id: String,
    pub label: String,
}

/// Which part of the system raised the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputSource {
    Directive,
    GraphStep,
    Worker,
}

/// What a run asks.
#[derive(Debug, Clone)]
pub struct InputRequest {
    pub thread_id: String,
    /// The caller's own stable id for the ask: a retried raise names the same
    /// one and is recognised, not written twice.
    pub ask_id: String,
    pub prompt: String,
    pub options: Vec<InputOption>,
    pub source: InputSource,
    /// The tool call that raised the ask, when a tool call did: the record
    /// that lets a resume tie an open call to the stop that left it open.
    pub call_id: Option<String>,
}

/// A raise or an answer refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputRefusal {
    Refused {
        code: &'static str,
        message: String,
    },
    /// The machine could not judge or record: nothing was decided.
    Unavailable(String),
}

impl InputRefusal {
    fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self::Refused {
            code,
            message: message.into(),
        }
    }
}

pub const REQUEST_INVALID: &str = "input_request_invalid";
pub const REQUEST_UNANSWERABLE: &str = "input_request_unanswerable";
pub const THREAD_NOT_RUNNING: &str = "input_request_thread_not_running";
pub const THREAD_STOPPED: &str = "input_request_thread_stopped";
pub const ASK_UNKNOWN: &str = "input_ask_unknown";
pub const ASK_NOT_PENDING: &str = "input_ask_not_pending";
pub const ASK_STALE: &str = "input_ask_stale";
pub const ASK_OPTION_UNKNOWN: &str = "input_ask_option_unknown";
pub const ASK_ALREADY_ANSWERED: &str = "input_ask_already_answered";

/// A raised request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raised {
    pub ask_id: String,
    pub request_digest: String,
    pub option_set_digest: String,
    pub requested_event_chain_seq: i64,
    pub stopped_event_chain_seq: i64,
}

fn digest(value: &Value) -> String {
    lillux::sha256_hex(&serde_json::to_vec(value).unwrap_or_default())
}

fn digests(request: &InputRequest) -> (String, String) {
    let options = json!(request.options);
    let option_set = digest(&options);
    let whole = digest(&json!({
        "ask_id": request.ask_id,
        "prompt": request.prompt,
        "source": request.source,
        "options": options,
    }));
    (whole, option_set)
}

fn plain_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ID_BYTES && !value.chars().any(char::is_control)
}

fn validate(request: &InputRequest, policy: &InputRequestPolicy) -> Result<(), InputRefusal> {
    let invalid = |message: String| Err(InputRefusal::refused(REQUEST_INVALID, message));
    if !plain_id(&request.ask_id) {
        return invalid("the ask id is empty, too long or holds a control character".to_owned());
    }
    let text_ok = |text: &str| {
        !text.trim().is_empty()
            && text.len() <= policy.max_prompt_bytes
            && !text.chars().any(|c| c.is_control() && c != '\n')
    };
    if !text_ok(&request.prompt) {
        return invalid(format!(
            "the prompt is empty, over {} bytes or holds a control character",
            policy.max_prompt_bytes
        ));
    }
    if request.options.is_empty() || request.options.len() > policy.max_options {
        return invalid(format!(
            "a request offers between 1 and {} options",
            policy.max_options
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for option in &request.options {
        if !plain_id(&option.option_id) || !seen.insert(option.option_id.as_str()) {
            return invalid(
                "an option id is empty, too long, repeated or holds a control character".to_owned(),
            );
        }
        if !text_ok(&option.label) {
            return invalid(format!(
                "option `{}` has an empty or over-long label",
                option.option_id
            ));
        }
    }
    Ok(())
}

/// The recorded request with `ask_id` on `thread_id`'s chain, if any.
fn recorded_request(
    state: &AppState,
    chain_root_id: &str,
    thread_id: &str,
    ask_id: &str,
) -> Result<Option<(i64, Value)>, InputRefusal> {
    let wanted = [ryeos_state::event_types::THREAD_INPUT_REQUESTED.to_owned()];
    let page = state
        .state_store
        .replay_events_of_types(
            chain_root_id,
            Some(thread_id),
            None,
            200,
            1 << 20,
            Some(&wanted),
        )
        .map_err(|error| {
            InputRefusal::Unavailable(format!("read the run's requests: {error:#}"))
        })?;
    Ok(page
        .events
        .into_iter()
        .find(|event| event.payload["ask_id"] == ask_id)
        .map(|event| (event.chain_seq, event.payload)))
}

/// Raise `request`: see the module words.
pub fn raise(state: &AppState, request: &InputRequest) -> Result<Raised, InputRefusal> {
    let unavailable =
        |what: &str, error: anyhow::Error| InputRefusal::Unavailable(format!("{what}: {error:#}"));
    let policy = state
        .node_policy
        .require::<InputRequestPolicy>()
        .map_err(|error| unavailable("read the input_request policy", error))?;
    validate(request, policy)?;
    let floor = crate::secret_floor::SecretFloor::for_node(state)
        .map_err(|error| unavailable("read the secret floor", error))?;
    let texts =
        std::iter::once(&request.prompt).chain(request.options.iter().map(|option| &option.label));
    for text in texts {
        if floor.carries_secret(&Value::String(text.clone())) {
            return Err(InputRefusal::refused(
                REQUEST_INVALID,
                "the prompt or an option label holds a value the node keeps secret",
            ));
        }
    }
    let thread = state
        .state_store
        .get_thread(&request.thread_id)
        .map_err(|error| unavailable("read the thread", error))?
        .ok_or_else(|| {
            InputRefusal::Unavailable(format!("thread {} is not recorded", request.thread_id))
        })?;
    if thread.status != "running" {
        return Err(InputRefusal::refused(
            THREAD_NOT_RUNNING,
            format!(
                "thread {} is {}, not running",
                request.thread_id, thread.status
            ),
        ));
    }
    if state
        .state_store
        .thread_stop_origin(&request.thread_id)
        .map_err(|error| unavailable("read the thread's stop", error))?
        .is_some()
    {
        return Err(InputRefusal::refused(
            THREAD_STOPPED,
            format!("thread {} holds a stop", request.thread_id),
        ));
    }
    let (request_digest, option_set_digest) = digests(request);
    let recorded = recorded_request(
        state,
        &thread.chain_root_id,
        &request.thread_id,
        &request.ask_id,
    )?;
    let requested_event_chain_seq = match recorded {
        Some((seq, payload)) => {
            if payload["request_digest"] != request_digest.as_str() {
                return Err(InputRefusal::refused(
                    REQUEST_INVALID,
                    format!("ask `{}` was raised with other content", request.ask_id),
                ));
            }
            seq
        }
        None => {
            // Eligibility is judged at this moment under the grants as they
            // stand: the run's owner must hold the capability to answer.
            match judge_running_thread(
                state,
                &request.thread_id,
                Some(&thread.item_ref),
                &[ANSWER_CAPABILITY.to_owned()],
            ) {
                Ok(()) => {}
                Err(LaunchRefusal::Refused { code, message }) => {
                    return Err(InputRefusal::refused(
                        REQUEST_UNANSWERABLE,
                        format!(
                            "nobody holds `{ANSWER_CAPABILITY}` for this run ({code}: {message})"
                        ),
                    ));
                }
                Err(LaunchRefusal::Unavailable(detail)) => {
                    return Err(InputRefusal::Unavailable(detail));
                }
            }
            append_one(
                state,
                &thread.chain_root_id,
                &request.thread_id,
                ryeos_state::event_types::THREAD_INPUT_REQUESTED,
                {
                    let mut payload = json!({
                        "ask_id": request.ask_id,
                        "source": request.source,
                        "prompt": request.prompt,
                        "options": request.options,
                        "request_digest": request_digest,
                        "option_set_digest": option_set_digest,
                    });
                    if let (Some(call_id), Some(map)) =
                        (request.call_id.as_deref(), payload.as_object_mut())
                    {
                        map.insert("call_id".to_owned(), json!(call_id));
                    }
                    payload
                },
            )
            .map_err(|error| unavailable("record the request", error))?
        }
    };
    let stopped = stop_awaiting_input(
        state,
        &request.thread_id,
        Some(&thread.item_ref),
        &request.ask_id,
    )
    .map_err(|refusal| match refusal {
        LaunchRefusal::Refused { code, message } => {
            InputRefusal::refused(REQUEST_INVALID, format!("{code}: {message}"))
        }
        LaunchRefusal::Unavailable(detail) => InputRefusal::Unavailable(detail),
    })?;
    Ok(Raised {
        ask_id: request.ask_id.clone(),
        request_digest,
        option_set_digest,
        requested_event_chain_seq,
        stopped_event_chain_seq: stopped.stopped_event_chain_seq,
    })
}

/// An answer to one ask.
#[derive(Debug, Clone)]
pub struct Answer<'a> {
    pub thread_id: &'a str,
    pub ask_id: &'a str,
    pub request_digest: &'a str,
    pub option_set_digest: &'a str,
    pub option_id: &'a str,
    /// The authenticated caller, never anything the request states.
    pub answered_by: &'a str,
}

/// What an answer did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// The run is resumed by this answer.
    Resumed,
    /// The same answer was already recorded.
    Replay,
}

fn pending_wait(
    state: &AppState,
    thread_id: &str,
    ask_id: &str,
) -> Result<Option<RunAuthorityWait>, InputRefusal> {
    let waits = state
        .state_store
        .run_authority_waits()
        .map_err(|error| InputRefusal::Unavailable(format!("read the parked runs: {error:#}")))?;
    for wait in waits {
        if wait.stopped_thread_id != thread_id || wait.refused_code != AWAITING_INPUT_CODE {
            continue;
        }
        let wanted = [ryeos_state::event_types::RUN_STOPPED.to_owned()];
        let page = state
            .state_store
            .replay_events_of_types(
                &wait.chain_root_id,
                Some(&wait.stopped_thread_id),
                None,
                200,
                1 << 20,
                Some(&wanted),
            )
            .map_err(|error| {
                InputRefusal::Unavailable(format!("read the run's stops: {error:#}"))
            })?;
        if page.events.iter().any(|event| {
            event.chain_seq == wait.stopped_event_chain_seq && event.payload["ask_id"] == ask_id
        }) {
            return Ok(Some(wait));
        }
    }
    Ok(None)
}

/// The answer already recorded for `ask_id`: the `option_id` its resume carries.
pub(crate) fn recorded_answer(
    state: &AppState,
    chain_root_id: &str,
    ask_id: &str,
) -> Result<Option<String>, InputRefusal> {
    let wanted = [ryeos_state::event_types::RUN_RESUMED.to_owned()];
    let page = state
        .state_store
        .replay_events_of_types(chain_root_id, None, None, 200, 1 << 20, Some(&wanted))
        .map_err(|error| InputRefusal::Unavailable(format!("read the run's resumes: {error:#}")))?;
    Ok(page
        .events
        .iter()
        .find(|event| event.payload["cause"]["ask_id"] == ask_id)
        .and_then(|event| {
            event.payload["cause"]["option_id"]
                .as_str()
                .map(str::to_owned)
        }))
}

/// Held from reading whether an ask is answered to writing its answer, so two
/// answers that arrive together cannot both be recorded: the second finds the
/// first and is a replay or a typed refusal.
static ANSWER_SECTION: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Record `answer` and resume the run: see the module words.
pub fn answer(state: &AppState, answer: &Answer<'_>) -> Result<Answered, InputRefusal> {
    let _one_answer_at_a_time = ANSWER_SECTION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let thread = state
        .state_store
        .get_thread(answer.thread_id)
        .map_err(|error| InputRefusal::Unavailable(format!("read the thread: {error:#}")))?
        .ok_or_else(|| InputRefusal::refused(ASK_UNKNOWN, "no such thread"))?;
    let Some((_, request)) = recorded_request(
        state,
        &thread.chain_root_id,
        answer.thread_id,
        answer.ask_id,
    )?
    else {
        return Err(InputRefusal::refused(
            ASK_UNKNOWN,
            "no such ask on this thread",
        ));
    };
    if request["request_digest"] != answer.request_digest
        || request["option_set_digest"] != answer.option_set_digest
    {
        return Err(InputRefusal::refused(
            ASK_STALE,
            "the answer names another version of the request than the one recorded",
        ));
    }
    let offered = request["options"].as_array().is_some_and(|options| {
        options
            .iter()
            .any(|option| option["option_id"] == answer.option_id)
    });
    if !offered {
        return Err(InputRefusal::refused(
            ASK_OPTION_UNKNOWN,
            format!("`{}` is not an option of this ask", answer.option_id),
        ));
    }
    if let Some(recorded) = recorded_answer(state, &thread.chain_root_id, answer.ask_id)? {
        return if recorded == answer.option_id {
            Ok(Answered::Replay)
        } else {
            Err(InputRefusal::refused(
                ASK_ALREADY_ANSWERED,
                "the ask was answered with another option",
            ))
        };
    }
    let Some(wait) = pending_wait(state, answer.thread_id, answer.ask_id)? else {
        return Err(InputRefusal::refused(
            ASK_NOT_PENDING,
            "the run no longer waits for this ask",
        ));
    };
    if state
        .state_store
        .thread_stop_origin(&wait.thread_id)
        .map_err(|error| InputRefusal::Unavailable(format!("read the run's stop: {error:#}")))?
        .is_some()
    {
        return Err(InputRefusal::refused(
            THREAD_STOPPED,
            "the waiting run holds a stop, and a stop wins over an answer",
        ));
    }
    if resume_recorded(state, &wait)
        .map_err(|error| InputRefusal::Unavailable(format!("read the run's resume: {error:#}")))?
    {
        return Ok(Answered::Replay);
    }
    write_resumed(
        state,
        &wait,
        Some(json!({
            "kind": "input_answered",
            "ask_id": answer.ask_id,
            "option_id": answer.option_id,
            "answered_by": answer.answered_by,
            "request_digest": answer.request_digest,
        })),
    )
    .map_err(|error| InputRefusal::Unavailable(format!("record the answer: {error:#}")))?;
    Ok(Answered::Resumed)
}

#[cfg(test)]
#[path = "input_request_tests.rs"]
mod tests;
