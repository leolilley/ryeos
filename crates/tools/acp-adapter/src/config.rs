//! The tool's signed behaviour data, read from the immutable argv the bridge
//! supplies, and the two values the launch hands down in the environment.
//!
//! Every per-tool difference the adapter knows is one of these fields. The
//! adapter never learns which tool it runs: it learns only how that tool
//! cancels, how it replays, which option kinds are never offered upward,
//! whether a missing tool-call kind is filled from the earlier tool call, and
//! which sign-in method kind the tool must advertise.

use std::path::PathBuf;
use std::time::Duration;

/// Environment slot through which the bridge hands down the capture digest
/// of the executed adapter bytes: the digest the bridge measured from the
/// sealed workload realization and proved equal to the admitted capture.
pub const CAPTURE_DIGEST_ENV: &str = "RYEOS_WORKLOAD_CAPTURE_DIGEST";

/// Environment slot naming the tool's executable: a file inside the pinned,
/// activated realization the launch placed in the session's enclosure.
pub const TOOL_EXECUTABLE_ENV: &str = "ACP_TOOL_EXECUTABLE";

const MAX_CANCEL_TIMEOUT_MS: u64 = 600_000;
const MAX_QUIET_WINDOW_MS: u64 = 60_000;
const MAX_TOOL_ARGS: usize = 32;
const MAX_NEVER_OFFERED: usize = 16;

/// What the adapter does when the bridge cancels a running turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelBehaviour {
    /// Send the cancel at once and end the turn at once, without waiting for
    /// the tool's own end.
    Interrupt,
    /// Send the cancel at once and wait for the tool's own end, bounded by
    /// the timeout.
    WaitForPrompt,
    /// Hold the cancel until the tool has shown the prompt is queued (its
    /// first update of the turn, or its prompt response), then send it and
    /// wait for the tool's own end, all bounded by the timeout.
    QueueThenCancel,
}

impl CancelBehaviour {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "interrupt" => Ok(Self::Interrupt),
            "wait_for_prompt" => Ok(Self::WaitForPrompt),
            "queue_then_cancel" => Ok(Self::QueueThenCancel),
            _ => Err(format!("cancel behaviour `{value}` is not admitted")),
        }
    }
}

/// When a resumed session's replay counts as finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayReadiness {
    /// The tool's response to the resume or load request ends the replay.
    SessionResume,
    /// The replay ends when the tool has sent no update for the window, even
    /// if its response never comes.
    QuietIsLoaded { window: Duration },
}

/// The sign-in method kind the tool must advertise in its initialize
/// response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethodKind {
    None,
    Terminal,
    EnvVar,
    /// The tool signs in by itself (ACP spells this kind `agent`).
    ToolHosted,
}

impl AuthMethodKind {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "none" => Ok(Self::None),
            "terminal" => Ok(Self::Terminal),
            "env_var" => Ok(Self::EnvVar),
            "agent" => Ok(Self::ToolHosted),
            _ => Err(format!("sign-in method kind `{value}` is not admitted")),
        }
    }

    pub fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Terminal => Some("terminal"),
            Self::EnvVar => Some("env_var"),
            Self::ToolHosted => Some("agent"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ToolData {
    pub cancel: CancelBehaviour,
    pub cancel_timeout: Duration,
    pub replay: ReplayReadiness,
    /// Permission option kinds removed before a request is relayed upward.
    pub never_offered: Vec<String>,
    /// Fill a permission request's missing tool-call `kind` from the earlier
    /// tool call with the same id.
    pub fill_tool_call_kind: bool,
    pub auth_method_kind: AuthMethodKind,
    /// The sha256 the tool's executable bytes must have.
    pub tool_sha256: String,
    pub tool_args: Vec<String>,
}

impl ToolData {
    /// Parse the immutable argv (without the program name). Every flag is
    /// named once except the repeatable ones; an unknown flag refuses.
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut cancel = None;
        let mut cancel_timeout = None;
        let mut replay = None;
        let mut quiet = None;
        let mut never_offered = Vec::new();
        let mut fill_tool_call_kind = false;
        let mut auth_method_kind = None;
        let mut tool_sha256 = None;
        let mut tool_args = Vec::new();
        let mut args = args.into_iter();
        fn once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
            if slot.replace(value).is_some() {
                return Err(format!("{flag} is given more than once"));
            }
            Ok(())
        }
        while let Some(flag) = args.next() {
            if flag == "--fill-tool-call-kind" {
                if fill_tool_call_kind {
                    return Err("--fill-tool-call-kind is given more than once".to_owned());
                }
                fill_tool_call_kind = true;
                continue;
            }
            let value = args.next().ok_or_else(|| format!("{flag} has no value"))?;
            match flag.as_str() {
                "--cancel" => once(&mut cancel, CancelBehaviour::parse(&value)?, &flag)?,
                "--cancel-timeout-ms" => once(
                    &mut cancel_timeout,
                    bounded_millis(&value, MAX_CANCEL_TIMEOUT_MS, &flag)?,
                    &flag,
                )?,
                "--replay" => once(&mut replay, value, &flag)?,
                "--replay-quiet-ms" => once(
                    &mut quiet,
                    bounded_millis(&value, MAX_QUIET_WINDOW_MS, &flag)?,
                    &flag,
                )?,
                "--never-offer" => {
                    if !is_bounded_word(&value) || never_offered.contains(&value) {
                        return Err(format!("--never-offer `{value}` is invalid or repeated"));
                    }
                    never_offered.push(value);
                    if never_offered.len() > MAX_NEVER_OFFERED {
                        return Err("--never-offer is given too many times".to_owned());
                    }
                }
                "--auth-method-kind" => {
                    once(&mut auth_method_kind, AuthMethodKind::parse(&value)?, &flag)?
                }
                "--tool-sha256" => {
                    if !lillux::valid_hash(&value) {
                        return Err("--tool-sha256 is not a sha256 digest".to_owned());
                    }
                    once(&mut tool_sha256, value, &flag)?
                }
                "--tool-arg" => {
                    if value.len() > 4096 || value.chars().any(char::is_control) {
                        return Err("--tool-arg is not bounded portable text".to_owned());
                    }
                    tool_args.push(value);
                    if tool_args.len() > MAX_TOOL_ARGS {
                        return Err("--tool-arg is given too many times".to_owned());
                    }
                }
                _ => return Err(format!("unknown argument `{flag}`")),
            }
        }
        let replay = match (replay.as_deref(), quiet) {
            (Some("session_resume"), None) => ReplayReadiness::SessionResume,
            (Some("quiet_is_loaded"), Some(window)) => ReplayReadiness::QuietIsLoaded { window },
            (Some("session_resume"), Some(_)) => {
                return Err("--replay-quiet-ms applies only to quiet_is_loaded".to_owned());
            }
            (Some("quiet_is_loaded"), None) => {
                return Err("quiet_is_loaded requires --replay-quiet-ms".to_owned());
            }
            (Some(other), _) => return Err(format!("replay readiness `{other}` is not admitted")),
            (None, _) => return Err("--replay is required".to_owned()),
        };
        Ok(Self {
            cancel: cancel.ok_or("--cancel is required")?,
            cancel_timeout: cancel_timeout.ok_or("--cancel-timeout-ms is required")?,
            replay,
            never_offered,
            fill_tool_call_kind,
            auth_method_kind: auth_method_kind.ok_or("--auth-method-kind is required")?,
            tool_sha256: tool_sha256.ok_or("--tool-sha256 is required")?,
            tool_args,
        })
    }
}

fn bounded_millis(value: &str, maximum: u64, flag: &str) -> Result<Duration, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|millis| *millis > 0 && *millis <= maximum)
        .map(Duration::from_millis)
        .ok_or_else(|| format!("{flag} must be 1..={maximum} milliseconds"))
}

fn is_bounded_word(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// The two values the launch hands down.
#[derive(Clone, Debug)]
pub struct Launch {
    pub capture_digest: String,
    pub tool_executable: PathBuf,
}

impl Launch {
    pub fn from_environment(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let capture_digest = get(CAPTURE_DIGEST_ENV)
            .filter(|digest| lillux::valid_hash(digest))
            .ok_or_else(|| {
                format!("{CAPTURE_DIGEST_ENV} does not carry the capture digest of this adapter")
            })?;
        let tool_executable = get(TOOL_EXECUTABLE_ENV)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| format!("{TOOL_EXECUTABLE_ENV} must name an absolute path"))?;
        Ok(Self {
            capture_digest,
            tool_executable,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|value| (*value).to_owned()).collect()
    }

    fn base() -> Vec<String> {
        args(&[
            "--cancel",
            "wait_for_prompt",
            "--cancel-timeout-ms",
            "500",
            "--replay",
            "session_resume",
            "--auth-method-kind",
            "none",
            "--tool-sha256",
            &"a".repeat(64),
        ])
    }

    #[test]
    fn the_tool_data_parses_and_refuses_what_it_does_not_admit() {
        let data = ToolData::from_args(base()).unwrap();
        assert_eq!(data.cancel, CancelBehaviour::WaitForPrompt);
        assert_eq!(data.replay, ReplayReadiness::SessionResume);
        assert!(!data.fill_tool_call_kind);

        let mut quiet = base();
        quiet[5] = "quiet_is_loaded".to_owned();
        assert!(ToolData::from_args(quiet.clone()).is_err());
        quiet.extend(args(&["--replay-quiet-ms", "200"]));
        assert_eq!(
            ToolData::from_args(quiet).unwrap().replay,
            ReplayReadiness::QuietIsLoaded {
                window: Duration::from_millis(200)
            }
        );

        for refused in [
            args(&["--cancel", "later"]),
            args(&["--cancel-timeout-ms", "0"]),
            args(&["--never-offer", "allow always"]),
            args(&["--unknown", "x"]),
            args(&["--cancel", "interrupt"]),
        ] {
            let mut list = base();
            list.extend(refused.clone());
            assert!(ToolData::from_args(list).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_launch_needs_a_digest_and_an_absolute_tool_path() {
        let digest = "b".repeat(64);
        let ok = Launch::from_environment(|name| match name {
            CAPTURE_DIGEST_ENV => Some(digest.clone()),
            TOOL_EXECUTABLE_ENV => Some("/realizations/tool/bin/tool".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(ok.capture_digest, digest);
        assert!(
            Launch::from_environment(|name| match name {
                CAPTURE_DIGEST_ENV => Some(digest.clone()),
                TOOL_EXECUTABLE_ENV => Some("tool".to_owned()),
                _ => None,
            })
            .is_err()
        );
        assert!(
            Launch::from_environment(|name| match name {
                TOOL_EXECUTABLE_ENV => Some("/bin/tool".to_owned()),
                _ => None,
            })
            .is_err()
        );
    }
}
