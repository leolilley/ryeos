use std::path::Path;

use crate::error::{CliError, NodeUnready};

pub async fn lifecycle_preflight(app_root: &Path) -> Result<(), CliError> {
    // A deliberate remote override is still valid for normal daemon-backed
    // dispatch. Lifecycle reads/mutations themselves ignore this env var.
    if std::env::var_os("RYEOSD_URL").is_some() {
        return Ok(());
    }

    let env = ryeos_node::LocalLifecycleEnv::load(Some(app_root.to_path_buf())).map_err(|e| {
        CliError::Local {
            detail: format!("resolve local node lifecycle env: {e:#}"),
            fix: crate::error::fix::NODE.into(),
        }
    })?;
    let controller = ryeos_node::LifecycleController::from_env(env);

    // A busy or incompatible live daemon cannot provide a usable status.
    // Retry a few bounded times, but never reclassify it as stopped and start
    // a replacement against the same state.
    const BUSY_ATTEMPTS: u32 = 3;
    let mut busy_message = String::new();
    for attempt in 1..=BUSY_ATTEMPTS {
        match controller.status().await.map_err(|e| CliError::Local {
            detail: format!("read lifecycle status: {e:#}"),
            fix: crate::error::fix::NODE.into(),
        })? {
            ryeos_node::LifecycleStatus::Running { .. } => return Ok(()),
            ryeos_node::LifecycleStatus::NotInitialized { diagnostics } => {
                return Err(CliError::NodeState {
                    state: NodeUnready::NotInitialized,
                    detail: format!("ryeos is not initialized\n{}", diagnostics.message),
                    fix: "run `ryeos init`".into(),
                });
            }
            ryeos_node::LifecycleStatus::Stopped { .. } => {
                return Err(CliError::NodeState {
                    state: NodeUnready::NotRunning,
                    detail: "ryeos is initialized but not running".into(),
                    fix: "run `ryeos start`".into(),
                });
            }
            ryeos_node::LifecycleStatus::Stale { diagnostics, .. } => {
                return Err(CliError::NodeState {
                    state: NodeUnready::NotRunning,
                    detail: format!("ryeos daemon metadata is stale: {}", diagnostics.message),
                    fix: "run `ryeos start`".into(),
                });
            }
            ryeos_node::LifecycleStatus::Starting {
                metadata, startup, ..
            } => {
                // Boot (including a projection rebuild/recovery after a deploy) can run for minutes,
                // far past the busy-retry budget — settle immediately with
                // the actual remediation: wait, don't start a second daemon.
                let pid = metadata.pid.unwrap_or_default();
                return Err(CliError::NodeState {
                    state: NodeUnready::Starting,
                    detail: format!(
                        "ryeos daemon (pid {pid}) is starting: {} ({}ms elapsed)",
                        startup.phase.as_str(),
                        startup.elapsed_ms,
                    ),
                    fix: "wait for `ryeos node status` to report running, then retry; do not \
                          start a second daemon"
                        .into(),
                });
            }
            ryeos_node::LifecycleStatus::Failed { metadata, startup } => {
                return Err(CliError::NodeState {
                    state: NodeUnready::NotRunning,
                    detail: format!(
                        "ryeos daemon startup failed{} during {}: {}",
                        metadata
                            .pid
                            .map(|pid| format!(" (pid {pid})"))
                            .unwrap_or_default(),
                        startup.phase.as_str(),
                        startup
                            .error
                            .as_deref()
                            .unwrap_or("unknown startup failure"),
                    ),
                    fix: "run `ryeos node doctor` for the cause, then `ryeos start`".into(),
                });
            }
            ryeos_node::LifecycleStatus::Unresponsive { diagnostics, .. } => {
                busy_message = diagnostics.message;
                if attempt < BUSY_ATTEMPTS {
                    tokio::time::sleep(std::time::Duration::from_millis(750)).await;
                }
            }
        }
    }
    Err(CliError::NodeState {
        state: NodeUnready::Unresponsive,
        detail: format!("ryeos daemon control is live but unusable ({busy_message})"),
        fix: "retry shortly if it is busy; otherwise stop it with `ryeos stop` — never start a \
              second daemon against the same state"
            .into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_uninitialized_root_is_a_typed_node_state() {
        let root = tempfile::tempdir().expect("app root");
        let error = lifecycle_preflight(root.path())
            .await
            .expect_err("no node is there");
        assert!(
            matches!(
                error,
                CliError::NodeState {
                    state: NodeUnready::NotInitialized,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(error.exit_code(), crate::exit::EX_CONFIG);
    }
}
