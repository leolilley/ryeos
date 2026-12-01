//! The client half of a streamed run on another site.
//!
//! `/execute/stream` to another site first sends a stream descriptor: the
//! destination thread's own signed event stream, its audience and the relay
//! route on the node. The client signs a request for exactly that stream with
//! its own key and the destination as audience, and hands it to the relay
//! route, which co-signs it and relays the destination's frames. On a drop the
//! client signs a fresh request that starts after the last sequence it
//! delivered, so every sequence reaches the caller once and nothing is
//! re-executed. The run's result arrives on the `/execute/stream` itself.

use serde::Deserialize;
use serde_json::Value;

use crate::error::CliError;
use crate::exec_stream::StreamOutcome;
use crate::transport::http::SseEvent;
use crate::transport::signing::Signer;

/// Event type of the descriptor frame.
pub const DESCRIPTOR_EVENT: &str = "remote_stream_descriptor";
/// Event type of the frame carrying the run's result.
pub const SUMMARY_EVENT: &str = "remote_execute_completed";
/// Event type of the second descriptor: the destination's signed read of
/// the launch's result, sent after the thread's terminal event.
pub const RESULT_DESCRIPTOR_EVENT: &str = "remote_stream_result_descriptor";
/// The relay's answer once it fetched the result read for the node.
const RESULT_FETCHED_EVENT: &str = "remote_stream_result_fetched";
/// The relay's code for a destination stream that ended early.
const DROPPED: &str = "remote_stream_dropped";
/// Fresh opens after drops, in a row, before the client gives up.
const MAX_REOPENS: usize = 8;

/// Where the destination thread's stream is and whom to sign for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamDescriptor {
    pub job_id: String,
    pub target_site_id: String,
    pub audience: String,
    pub thread_id: String,
    pub transport: String,
    pub method: String,
    pub path: String,
    pub follow: String,
    pub after: Option<i64>,
    pub relay_path: String,
}

fn clean_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-' | ':'))
}

/// Admit the descriptor of this client's own run. It must name the site the
/// run asked for, one thread's stream by a clean path that holds that thread
/// as a whole segment, and the node's relay route. Anything else is refused;
/// the client signs nothing for it.
pub fn admit_descriptor(
    data: &str,
    requested_site: Option<&str>,
) -> Result<StreamDescriptor, String> {
    let descriptor: StreamDescriptor = serde_json::from_str(data)
        .map_err(|error| format!("malformed remote stream descriptor: {error}"))?;
    if requested_site != Some(descriptor.target_site_id.as_str()) {
        return Err(format!(
            "the stream descriptor names site '{}', not the site this run asked for",
            descriptor.target_site_id
        ));
    }
    if descriptor.transport != "sse" || descriptor.method != "GET" || descriptor.follow != "thread"
    {
        return Err("the stream descriptor is not one thread's GET event stream".into());
    }
    if !clean_id(&descriptor.thread_id) || !clean_id(&descriptor.audience) {
        return Err("the stream descriptor names an invalid thread or audience".into());
    }
    let path = &descriptor.path;
    let segments: Vec<&str> = path.split('/').collect();
    if !path.starts_with('/')
        || path.contains(['?', '#', '%', '\\'])
        || segments.iter().any(|segment| *segment == "..")
        || segments
            .iter()
            .filter(|segment| **segment == descriptor.thread_id)
            .count()
            != 1
    {
        return Err(format!(
            "the stream descriptor path '{path}' is not the stream of thread '{}'",
            descriptor.thread_id
        ));
    }
    if descriptor.relay_path != "/remote/stream-relay" {
        return Err(format!(
            "the stream descriptor names an unknown relay route '{}'",
            descriptor.relay_path
        ));
    }
    if descriptor.after.is_some_and(|after| after < 0) {
        return Err("the stream descriptor names a negative sequence".into());
    }
    Ok(descriptor)
}

/// Whether `event` ends one thread's stream: a settled thread, or one that
/// continued into a successor.
fn is_thread_terminal(event: &str) -> bool {
    ryeos_state::event_types::thread_terminal_outcome(event).is_some()
        || event == "thread_continued"
}

/// The destination's signed result read of this client's own run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultDescriptor {
    pub job_id: String,
    pub target_site_id: String,
    pub audience: String,
    pub launch_id: String,
    pub thread_id: String,
    pub method: String,
    pub path: String,
    pub relay_path: String,
}

/// Admit the result descriptor of the run `stream` describes: the same job,
/// site, audience, thread and relay route, a `GET`, and a clean path that
/// holds the launch id as one whole segment.
pub fn admit_result_descriptor(
    data: &str,
    stream: &StreamDescriptor,
) -> Result<ResultDescriptor, String> {
    let descriptor: ResultDescriptor = serde_json::from_str(data)
        .map_err(|error| format!("malformed remote result descriptor: {error}"))?;
    if descriptor.job_id != stream.job_id
        || descriptor.target_site_id != stream.target_site_id
        || descriptor.audience != stream.audience
        || descriptor.thread_id != stream.thread_id
        || descriptor.relay_path != stream.relay_path
        || descriptor.method != "GET"
    {
        return Err("the result descriptor does not name this run's launch".into());
    }
    let launch = &descriptor.launch_id;
    let canonical_launch = launch.len() == 34
        && launch.starts_with("L-")
        && launch[2..].bytes().all(|byte| byte.is_ascii_hexdigit());
    let path = &descriptor.path;
    let segments: Vec<&str> = path.split('/').collect();
    if !canonical_launch
        || !path.starts_with('/')
        || path.contains(['?', '#', '%', '\\'])
        || segments.iter().any(|segment| *segment == "..")
        || segments
            .iter()
            .filter(|segment| **segment == launch)
            .count()
            != 1
    {
        return Err(format!(
            "the result descriptor path '{path}' is not the result read of launch '{launch}'"
        ));
    }
    Ok(descriptor)
}

/// Sign the destination's result read for `descriptor` with this client's own
/// key and hand it to the node's relay, which fetches it and verifies the
/// destination's signature before it pulls anything. The run's result then
/// arrives on the run's own stream.
pub async fn fetch_result(
    descriptor: &ResultDescriptor,
    signer: &Signer,
    base_url: &str,
    node_audience: &str,
) -> Result<(), CliError> {
    let inner = signer.sign("GET", &descriptor.path, &[], &descriptor.audience)?;
    let body = serde_json::json!({
        "job_id": descriptor.job_id,
        "target_site_id": descriptor.target_site_id,
        "audience": descriptor.audience,
        "path": descriptor.path,
        "after": null,
        "signed": {
            "key_id": inner.key_id,
            "timestamp": inner.timestamp,
            "nonce": inner.nonce,
            "signature": inner.signature,
        },
    });
    let body_bytes = serde_json::to_vec(&body).expect("infallible: Value serialization");
    let headers = signer.sign("POST", &descriptor.relay_path, &body_bytes, node_audience)?;
    let url = format!("{base_url}{}", descriptor.relay_path);
    let mut outcome: Option<Result<(), String>> = None;
    crate::transport::http::post_json_streaming(&url, &headers, &body_bytes, |ev| {
        if ev.event == RESULT_FETCHED_EVENT {
            outcome = Some(Ok(()));
        } else {
            let data: Value = serde_json::from_str(&ev.data).unwrap_or(Value::Null);
            outcome = Some(Err(format!(
                "{}: {}",
                data.get("code")
                    .and_then(Value::as_str)
                    .unwrap_or(&ev.event),
                data.get("error").and_then(Value::as_str).unwrap_or("")
            )));
        }
        true
    })
    .await?;
    match outcome {
        Some(Ok(())) => Ok(()),
        Some(Err(detail)) => Err(CliError::Local { detail }),
        None => Err(CliError::Local {
            detail: "the relay ended without answering the result read".into(),
        }),
    }
}

/// What a relayed frame is, once unwrapped.
enum Relayed {
    /// One destination frame, as the destination sent it.
    Frame(SseEvent),
    /// The destination stream ended early; open again after the last
    /// delivered sequence.
    Dropped,
    /// The relay or the destination refused, or the frame breaks the
    /// descriptor; stop.
    Refused(String),
}

fn unwrap_relayed(ev: &SseEvent, descriptor: &StreamDescriptor) -> Relayed {
    let data: Value = serde_json::from_str(&ev.data).unwrap_or(Value::Null);
    let Some(frame) = data.get("frame") else {
        // An unwrapped frame is the relay's own.
        let code = data
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or(&ev.event);
        if code == DROPPED {
            return Relayed::Dropped;
        }
        return Relayed::Refused(format!(
            "{code}: {}",
            data.get("error").and_then(Value::as_str).unwrap_or("")
        ));
    };
    if data.get("site_id").and_then(Value::as_str) != Some(descriptor.target_site_id.as_str()) {
        return Relayed::Refused("a relayed frame names another site than the descriptor".into());
    }
    if let Some(thread) = frame.get("thread_id").and_then(Value::as_str)
        && thread != descriptor.thread_id
    {
        return Relayed::Refused(format!(
            "a relayed frame belongs to thread '{thread}', not this run's thread"
        ));
    }
    Relayed::Frame(SseEvent {
        event: ev.event.clone(),
        data: frame.to_string(),
        id: ev.id.clone(),
    })
}

/// Relay the destination thread's stream for `descriptor` through the node at
/// `base_url` (audience `node_audience`), handing each destination frame to
/// `on_event` exactly once, in order. Ends when the thread's terminal event
/// has been delivered, or `on_event` asks to stop.
pub async fn relay(
    descriptor: &StreamDescriptor,
    signer: &Signer,
    base_url: &str,
    node_audience: &str,
    mut on_event: impl FnMut(&SseEvent) -> std::io::Result<StreamOutcome>,
) -> Result<(), CliError> {
    let mut after = descriptor.after;
    let mut reopens = 0;
    loop {
        // Every open is a fresh request, signed for exactly this stream.
        let inner = signer.sign("GET", &descriptor.path, &[], &descriptor.audience)?;
        let body = serde_json::json!({
            "job_id": descriptor.job_id,
            "target_site_id": descriptor.target_site_id,
            "audience": descriptor.audience,
            "path": descriptor.path,
            "after": after,
            "signed": {
                "key_id": inner.key_id,
                "timestamp": inner.timestamp,
                "nonce": inner.nonce,
                "signature": inner.signature,
            },
        });
        let body_bytes = serde_json::to_vec(&body).expect("infallible: Value serialization");
        let headers = signer.sign("POST", &descriptor.relay_path, &body_bytes, node_audience)?;
        let url = format!("{base_url}{}", descriptor.relay_path);

        let mut dropped = false;
        let mut ended = false;
        let mut failure: Option<CliError> = None;
        let mut progressed = false;
        let transport =
            crate::transport::http::post_json_streaming(&url, &headers, &body_bytes, |ev| {
                match unwrap_relayed(ev, descriptor) {
                    Relayed::Dropped => {
                        dropped = true;
                        true
                    }
                    Relayed::Refused(detail) => {
                        failure = Some(CliError::Local { detail });
                        true
                    }
                    Relayed::Frame(frame) => {
                        let sequence = frame.id.as_deref().and_then(|id| id.parse::<i64>().ok());
                        if let (Some(sequence), Some(last)) = (sequence, after)
                            && sequence <= last
                        {
                            return false;
                        }
                        if let Some(sequence) = sequence {
                            after = Some(sequence);
                            progressed = true;
                        }
                        let terminal = is_thread_terminal(&frame.event);
                        match on_event(&frame) {
                            Err(error) => {
                                failure = Some(CliError::Io(error));
                                true
                            }
                            Ok(StreamOutcome::Continue) if !terminal => false,
                            Ok(_) => {
                                ended = true;
                                true
                            }
                        }
                    }
                }
            })
            .await;
        if let Some(failure) = failure {
            return Err(failure);
        }
        if ended {
            return Ok(());
        }
        if let Err(error) = transport
            && !dropped
        {
            return Err(error.into());
        }
        // A drop, or a stream that closed without its terminal event: open
        // again after the last delivered sequence.
        if progressed {
            reopens = 0;
        }
        reopens += 1;
        if reopens > MAX_REOPENS {
            return Err(CliError::Local {
                detail: format!(
                    "the remote stream for job {} kept dropping; the run's result still \
                     arrives with the job",
                    descriptor.job_id
                ),
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(250 * reopens as u64)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor_json(path: &str, site: &str) -> String {
        serde_json::json!({
            "job_id": "remote-execute:1",
            "target_site_id": site,
            "audience": "fp:target",
            "thread_id": "T-abc",
            "transport": "sse",
            "method": "GET",
            "path": path,
            "follow": "thread",
            "after": null,
            "relay_path": "/remote/stream-relay",
        })
        .to_string()
    }

    #[test]
    fn the_descriptor_of_this_runs_thread_is_admitted() {
        let descriptor = admit_descriptor(
            &descriptor_json("/threads/T-abc/events/stream", "site:target"),
            Some("site:target"),
        )
        .unwrap();
        assert_eq!(descriptor.thread_id, "T-abc");
    }

    #[test]
    fn a_descriptor_for_another_thread_or_site_is_refused() {
        for (path, site) in [
            ("/threads/T-other/events/stream", "site:target"),
            ("/threads/T-abc/events/stream?x=1", "site:target"),
            ("/threads/../T-abc/events/stream", "site:target"),
            ("/threads/T-abc/events/stream", "site:other"),
        ] {
            assert!(
                admit_descriptor(&descriptor_json(path, site), Some("site:target")).is_err(),
                "{path} {site}"
            );
        }
    }

    #[test]
    fn a_result_descriptor_must_name_this_runs_launch() {
        let stream = admit_descriptor(
            &descriptor_json("/threads/T-abc/events/stream", "site:target"),
            Some("site:target"),
        )
        .unwrap();
        let launch = "L-0123456789abcdef0123456789abcdef";
        let result = |job: &str, thread: &str, path: &str| {
            serde_json::json!({
                "job_id": job,
                "target_site_id": "site:target",
                "audience": "fp:target",
                "launch_id": launch,
                "thread_id": thread,
                "method": "GET",
                "path": path,
                "relay_path": "/remote/stream-relay",
            })
            .to_string()
        };
        let good = format!("/launches/{launch}/result");
        assert!(
            admit_result_descriptor(&result("remote-execute:1", "T-abc", &good), &stream).is_ok()
        );
        assert!(
            admit_result_descriptor(&result("remote-execute:2", "T-abc", &good), &stream).is_err()
        );
        assert!(
            admit_result_descriptor(&result("remote-execute:1", "T-x", &good), &stream).is_err()
        );
        assert!(
            admit_result_descriptor(
                &result("remote-execute:1", "T-abc", "/launches/L-other/result"),
                &stream
            )
            .is_err()
        );
    }

    #[test]
    fn a_relayed_frame_of_another_thread_is_refused() {
        let descriptor = admit_descriptor(
            &descriptor_json("/threads/T-abc/events/stream", "site:target"),
            Some("site:target"),
        )
        .unwrap();
        let ev = |data: Value| SseEvent {
            event: "cognition_out".into(),
            data: data.to_string(),
            id: Some("3".into()),
        };
        assert!(matches!(
            unwrap_relayed(
                &ev(serde_json::json!({"site_id": "site:target", "frame": {"thread_id": "T-abc"}})),
                &descriptor
            ),
            Relayed::Frame(frame) if frame.data == "{\"thread_id\":\"T-abc\"}"
        ));
        assert!(matches!(
            unwrap_relayed(
                &ev(serde_json::json!({"site_id": "site:target", "frame": {"thread_id": "T-x"}})),
                &descriptor
            ),
            Relayed::Refused(_)
        ));
        assert!(matches!(
            unwrap_relayed(
                &ev(serde_json::json!({"code": DROPPED, "error": "ended"})),
                &descriptor
            ),
            Relayed::Dropped
        ));
    }
}
