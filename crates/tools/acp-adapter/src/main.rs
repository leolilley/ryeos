//! `ryeos-acp-adapter`: the workload the structured-session bridge runs for a
//! worker whose tool speaks ACP over stdio.
//!
//! The adapter starts the tool from its pinned, verified bytes, speaks the
//! protocol to it over stdio, and relays to the bridge the JSON-RPC the
//! worker's signed profile maps. It never resolves a tool by name or search
//! path and never branches on which tool it runs: per-tool behaviour arrives
//! as data in its immutable argv.
//!
//! Before anything runs, the adapter measures its own running image and
//! refuses to start unless it equals the capture digest the launch handed
//! down. That measurement is a cross-check only: the digest every upward
//! message names is the handed-down capture digest, which the bridge proved
//! against the admitted capture before starting this process.

mod acp;
mod config;
mod relay;
mod tool;

use std::io::{self, Write as _};
use std::process::ExitCode;
use std::sync::mpsc::channel;

use config::{Launch, ToolData};
use relay::{Flow, Relay, Side, spawn_reader};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Never echo input: a message can carry task data.
            let _ = writeln!(io::stderr(), "ryeos-acp-adapter: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let data = ToolData::from_args(std::env::args().skip(1))?;
    let launch = Launch::from_environment(|name| std::env::var(name).ok())?;
    let measured = lillux::sandbox::current_executable_digest()?;
    if measured != launch.capture_digest {
        return Err(
            "the running adapter's bytes are not the captured bytes the launch named".to_owned(),
        );
    }
    let (mut tool, tool_in, tool_out) =
        tool::start_verified(&launch.tool_executable, &data.tool_sha256, &data.tool_args)?;
    let group = tool.group();
    // On SIGTERM or SIGINT, stop the tool's whole group before exiting.
    lillux::child_group::exit_on_terminate(move || {
        lillux::child_group::signal_group(group, lillux::child_group::GroupSignal::Kill)
    })
    .map_err(|error| format!("install signal handler: {error}"))?;
    let (inputs, received) = channel();
    spawn_reader(io::stdin(), Side::Bridge, inputs.clone());
    spawn_reader(tool_out, Side::Tool, inputs);
    let mut relay = Relay::new(
        launch.capture_digest,
        data,
        Box::new(io::stdout()),
        Box::new(tool_in),
        group,
    );
    let outcome = relay.run(&received);
    tool::stop_group(&mut tool);
    match outcome? {
        Flow::Finished | Flow::Continue => Ok(()),
        Flow::ToolStopped => Err("the tool was stopped after its cancel timeout".to_owned()),
    }
}
