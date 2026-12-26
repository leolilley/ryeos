use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
// This is the existing async framing transport only. Native peer
// authentication and every descriptor-derived authority must stay in Lillux
// (`authenticated_unix_peer_from_stream` below); do not add `AsFd`, platform
// branches or socket-control code to the daemon transport.
use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::DynamicServerState;
use crate::uds::protocol::RpcRequest;

const FRAME_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(super) async fn handle_connection(
    mut stream: UnixStream,
    state: DynamicServerState,
    frame_bytes: Arc<Semaphore>,
    surface: super::SocketSurface,
) -> Result<()> {
    loop {
        // A persistent callback client keeps this stream open between requests.
        // Once shutdown is visible, stop before admitting another frame. If a
        // frame wins this biased race first, it is the connection's one
        // already-admitted request and is allowed to drain below.
        if crate::shutdown_requested() {
            return Ok(());
        }
        let frame = read_frame(&mut stream, &frame_bytes).await?;
        let Some((frame, frame_permit)) = frame else {
            return Ok(());
        };

        let request: RpcRequest = rmp_serde::from_slice(&frame).context("invalid rpc frame")?;

        // Acquire the peer pidfd only for the one method that persists a
        // signalable process identity. Health/lifecycle traffic remains usable
        // on a host that cannot satisfy the runtime-attachment kernel contract.
        let peer = if request.method == "runtime.attach_process" {
            Some(authenticated_peer(&stream)?)
        } else {
            None
        };

        // Only the identity proof names the client in what it signs. Plain
        // SO_PEERCRED is enough for that, so it needs no pidfd support.
        let credentials = if request.method == ryeos_node::daemon_identity::IDENTITY_PROOF_METHOD {
            lillux::peer_credentials_from_stream(&stream).ok()
        } else {
            None
        };

        // INFO so the ndjson sink records span NEW/CLOSE per request — a
        // request that arrives and never closes is then attributable by
        // method + request_id + thread_id from the trace alone. Entered via
        // `instrument` (not a held `enter()` guard, which detaches from the
        // task across `.await`).
        let span = tracing::info_span!(
            "uds:request",
            method = %request.method,
            request_id = %request.request_id,
            thread_id = tracing::field::Empty,
        );
        if let Some(tid) = request.params.get("thread_id").and_then(|v| v.as_str()) {
            span.record("thread_id", tid);
            // This is a daemon-clock receive timestamp only. Callback
            // authentication remains in method routing and no authority
            // decision consumes this advisory observability marker.
            ryeos_app::launch_stage_timings::observe_child_callback(tid);
        }

        // The decoded request, its memory charge, and any kernel-authenticated
        // peer identity belong to an execution task rather than to the socket
        // waiter. A forced connection-task abort drops this JoinHandle, which
        // detaches (rather than aborts) the owner; shutdown's process-admission
        // fence and exact-identity drain can then settle any subprocess it owns.
        let request_state = state.clone();
        // The owner is registered with the state-holding task tracker, which
        // shutdown joins before it closes the scheduler database and the live
        // Store: a detached owner would otherwise keep a clone of both alive.
        let request_id = request.request_id;
        let owner_label = super::owner_label::request_owner_label(&request.method);
        let request_owner = match state.state_tasks().spawn_labelled(
            owner_label,
            tracing::Instrument::instrument(
                async move {
                    let _frame_permit = frame_permit;
                    let response = super::routing::dispatch_dynamic_with_credentials(
                        request,
                        &request_state,
                        peer.as_ref(),
                        credentials,
                        surface,
                    )
                    .await;
                    drop(_frame_permit);
                    response
                },
                span,
            ),
        ) {
            Ok(owner) => owner,
            // Shutdown closed admission after this frame was read: nothing ran,
            // so the caller is told so and writes nothing.
            Err(closed) => {
                let refused = super::routing::shutting_down(request_id, &closed);
                let encoded =
                    rmp_serde::to_vec_named(&refused).context("failed to encode response")?;
                write_frame(&mut stream, &encoded).await?;
                return Ok(());
            }
        };
        let response = request_owner
            .await
            .context("UDS request owner task failed")?;
        let encoded = rmp_serde::to_vec_named(&response).context("failed to encode response")?;
        write_frame(&mut stream, &encoded).await?;
    }
}

fn authenticated_peer(stream: &UnixStream) -> Result<super::AuthenticatedUnixPeer> {
    lillux::authenticated_unix_peer_from_stream(stream)
}

async fn read_frame(
    stream: &mut UnixStream,
    frame_bytes: &Arc<Semaphore>,
) -> Result<Option<(Vec<u8>, OwnedSemaphorePermit)>> {
    let mut len_buf = [0u8; 4];
    let length_read = tokio::time::timeout(FRAME_IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("timed out reading rpc frame length"))?;
    match length_read {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err).context("failed to read rpc frame length"),
    }

    let frame_len = validate_frame_len(u32::from_be_bytes(len_buf))?;
    let permit = tokio::time::timeout(
        FRAME_IO_TIMEOUT,
        Arc::clone(frame_bytes).acquire_many_owned(frame_len),
    )
    .await
    .map_err(|_| anyhow!("timed out waiting for rpc frame memory budget"))?
    .context("rpc frame memory budget closed")?;
    let mut frame = vec![0u8; frame_len as usize];
    tokio::time::timeout(FRAME_IO_TIMEOUT, stream.read_exact(&mut frame))
        .await
        .map_err(|_| anyhow!("timed out reading rpc frame body"))?
        .context("failed to read rpc frame body")?;
    Ok(Some((frame, permit)))
}

fn validate_frame_len(frame_len: u32) -> Result<u32> {
    if frame_len > ryeos_node::LIFECYCLE_FRAME_MAX_BYTES {
        return Err(anyhow!(
            "frame too large: {} bytes (max {})",
            frame_len,
            ryeos_node::LIFECYCLE_FRAME_MAX_BYTES
        ));
    }
    Ok(frame_len)
}

async fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    let frame_len = u32::try_from(bytes.len()).context("rpc response exceeds u32 framing")?;
    validate_frame_len(frame_len).context("rpc response exceeds frame limit")?;
    let len = frame_len.to_be_bytes();
    tokio::time::timeout(FRAME_IO_TIMEOUT, stream.write_all(&len))
        .await
        .map_err(|_| anyhow!("timed out writing rpc frame length"))?
        .context("failed to write rpc frame length")?;
    tokio::time::timeout(FRAME_IO_TIMEOUT, stream.write_all(bytes))
        .await
        .map_err(|_| anyhow!("timed out writing rpc frame body"))?
        .context("failed to write rpc frame body")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_size_boundary_is_inclusive() {
        assert_eq!(
            validate_frame_len(ryeos_node::LIFECYCLE_FRAME_MAX_BYTES).unwrap(),
            ryeos_node::LIFECYCLE_FRAME_MAX_BYTES
        );
    }

    #[test]
    fn oversized_frame_preserves_wire_error_wording() {
        let frame_len = ryeos_node::LIFECYCLE_FRAME_MAX_BYTES + 1;
        assert_eq!(
            validate_frame_len(frame_len).unwrap_err().to_string(),
            format!(
                "frame too large: {frame_len} bytes (max {})",
                ryeos_node::LIFECYCLE_FRAME_MAX_BYTES
            )
        );
    }
}
