//! `remote/pull` — fetch arbitrary CAS objects from a remote node.
//!
//! Thin CLI wrapper over typed remote CAS reads. Operator pulls materialize
//! explicit artifacts; they never create unrooted local CAS entries that GC
//! could immediately collect.

use std::sync::Arc;
use std::{ffi::OsStr, ffi::OsString};

use anyhow::Result;
use serde_json::Value;

use crate::handlers::remote_push::named_remote_client;
use crate::registry::ServiceDescriptor;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

fn default_remote() -> String {
    "default".to_string()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Remote config name.
    #[serde(default = "default_remote")]
    pub remote: String,
    /// The root on the remote the requested hashes are read under. The remote
    /// serves only hashes reachable from it.
    pub root: crate::objects_read_scope::ReadRoot,
    /// Typed object hashes to fetch. Namespace is never inferred.
    #[serde(
        default,
        deserialize_with = "ryeos_runtime::scalar_or_vec::deserialize"
    )]
    pub object_hashes: Vec<String>,
    /// Typed blob hashes to fetch. Namespace is never inferred.
    #[serde(
        default,
        deserialize_with = "ryeos_runtime::scalar_or_vec::deserialize"
    )]
    pub blob_hashes: Vec<String>,
    /// Local directory in which typed artifacts are materialized.
    pub output_dir: String,
}

fn refuse(code: &str, status: u16, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ryeos_app::handler_error::typed_refusal(
        code, status, message,
    ))
}

pub async fn handle(
    req: Request,
    ctx: crate::handler_context::HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    if req.object_hashes.is_empty() && req.blob_hashes.is_empty() {
        return Err(refuse(
            "pull_hashes_empty",
            400,
            "object_hashes and blob_hashes must not both be empty",
        ));
    }

    // Only a pull of a named project's head is a move of that project; a pull
    // of a thread's result or of another root leaves no project record.
    let job = match &req.root {
        crate::objects_read_scope::ReadRoot::ProjectHead {
            project: ryeos_state::project_identity::PushedProject::Named { name },
            ..
        } => Some(crate::remote::move_job::begin(
            &state,
            crate::remote::move_job::MoveKind::Pull,
            &req.remote,
            name,
            // The head is read in the namespace of the principal the node
            // says the caller speaks for, so that is the project's owner.
            ryeos_app::project_owner::owner_principal(&state, &ctx.fingerprint)
                .ok()
                .map(|owner| {
                    ryeos_state::project_identity::ProjectIdentity::new(owner, name.clone())
                })
                .as_ref(),
        )?),
        _ => None,
    };
    let outcome = pull(&req, &ctx, &state).await;
    if let Some(job) = &job {
        crate::remote::move_job::finish(&state, job, &outcome);
    }
    outcome
}

async fn pull(
    req: &Request,
    ctx: &crate::handler_context::HandlerContext,
    state: &Arc<AppState>,
) -> Result<Value> {
    let client = named_remote_client(state, &req.remote, ctx)?;
    let presence = client
        .objects_has(&req.root, &req.object_hashes, &req.blob_hashes)
        .await?;
    let missing = presence
        .missing_object_hashes
        .iter()
        .chain(&presence.missing_blob_hashes)
        .cloned()
        .collect::<Vec<_>>();
    let requested_count = req.object_hashes.len() + req.blob_hashes.len();
    if !missing.is_empty() {
        return Err(refuse(
            "pull_hashes_not_found",
            404,
            format!(
                "remote.pull: {} of {} requested hashes not found on remote: {}",
                missing.len(),
                requested_count,
                missing.join(", ")
            ),
        ));
    }
    let resp = client
        .objects_get(&req.root, &req.object_hashes, &[])
        .await?;

    let mut fetched = 0usize;
    let mut stored_hashes: Vec<String> = Vec::new();

    let output_dir = std::path::PathBuf::from(&req.output_dir);
    if !output_dir.is_absolute() {
        return Err(refuse(
            "pull_output_dir_not_absolute",
            400,
            "remote.pull output_dir must be an absolute path",
        ));
    }
    let parent_path = output_dir.parent().ok_or_else(|| {
        refuse(
            "pull_output_dir_invalid",
            400,
            "remote.pull output_dir has no parent",
        )
    })?;
    let output_name = output_dir.file_name().ok_or_else(|| {
        refuse(
            "pull_output_dir_invalid",
            400,
            "remote.pull output_dir has no final name",
        )
    })?;
    let parent = lillux::PinnedDirectory::open_or_create(parent_path)?;
    if parent.open_entry(output_name, false)?.is_some() {
        return Err(refuse(
            "pull_output_dir_exists",
            409,
            "remote.pull output_dir already exists; refusing a partial merge",
        ));
    }
    let staging = PinnedStagingDirectory::create(parent)?;

    for entry in &resp.entries {
        match entry.kind.as_str() {
            "object" => {
                let value = entry
                    .value
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("object {} missing value field", entry.hash))?;
                stored_hashes.push(entry.hash.clone());
                fetched += 1;
                let content = serde_json::to_vec_pretty(value)?;
                let name = OsString::from(format!("{}.json", entry.hash));
                if staging
                    .directory()
                    .atomic_create_regular(&name, &content, 0o600, crate::API_TEMP_PURPOSE)?
                    .is_none()
                {
                    anyhow::bail!("duplicate remote object artifact name");
                }
            }
            "missing_object" | "missing_blob" => anyhow::bail!(
                "remote object disappeared after the preflight presence check: {}",
                entry.hash
            ),
            _ => {}
        }
    }

    for hash in presence.found_blob_hashes {
        let mut output =
            staging
                .directory()
                .open_regular_create(OsStr::new(&hash), true, true, 0o600)?;
        client.stream_blob(&req.root, &hash, &mut output).await?;
        output.sync_all()?;
        stored_hashes.push(hash);
        fetched += 1;
    }
    staging.directory().try_clone_descriptor()?.sync_all()?;
    staging.publish(output_name)?;

    Ok(serde_json::json!({
        "fetched": fetched,
        "requested": requested_count,
        "hashes": stored_hashes,
    }))
}

struct PinnedStagingDirectory {
    parent: lillux::PinnedDirectory,
    name: OsString,
    directory: Option<lillux::PinnedDirectory>,
}

impl PinnedStagingDirectory {
    fn create(parent: lillux::PinnedDirectory) -> Result<Self> {
        for _ in 0..16 {
            let name = OsString::from(format!(
                ".ryeos-remote-pull-{}.{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            match parent.create_child(&name, 0o700) {
                Ok(directory) => {
                    return Ok(Self {
                        parent,
                        name,
                        directory: Some(directory),
                    });
                }
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists) => {
                }
                Err(error) => return Err(error),
            }
        }
        anyhow::bail!("could not reserve a unique remote.pull staging directory")
    }

    fn directory(&self) -> &lillux::PinnedDirectory {
        self.directory
            .as_ref()
            .expect("staging directory exists until publication")
    }

    fn publish(mut self, target_name: &OsStr) -> Result<()> {
        let publication =
            self.parent
                .rename_child_directory_noreplace(&self.name, target_name, self.directory());
        match publication {
            Ok(()) => {
                self.directory.take();
                Ok(())
            }
            Err(error) => {
                // The rename may be visible even when the parent durability
                // barrier fails. Never let Drop mistake a committed output
                // directory for disposable staging in that state.
                if error.namespace_committed() {
                    self.directory.take();
                }
                Err(error.into())
            }
        }
    }
}

impl Drop for PinnedStagingDirectory {
    fn drop(&mut self) {
        let Some(directory) = self.directory.as_ref() else {
            return;
        };
        if let Err(error) = directory.remove_contents_recursive().and_then(|()| {
            self.parent
                .remove_empty_child_if_same(&self.name, directory)
                .map(|receipt| receipt.is_some())
                .and_then(|removed| {
                    if removed {
                        Ok(())
                    } else {
                        anyhow::bail!("staging directory remained non-empty")
                    }
                })
        }) {
            tracing::warn!(%error, "failed to clean remote.pull staging directory");
        }
    }
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:remote/pull",
    endpoint: "remote.pull",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            // The output directory is a host path this service creates and
            // writes into; the item declares no owner, so the gate admitted
            // the caller only at scope any.
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};
