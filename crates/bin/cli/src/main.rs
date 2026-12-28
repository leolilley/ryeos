use clap::Parser;
use ryeos_cli::{dispatcher, error, tty};

fn init_tracing(debug: bool) {
    if debug {
        tracing_subscriber::fmt()
            .with_env_filter("ryeos_cli=debug")
            .with_target(false)
            .init();
    }
}

#[tokio::main]
async fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = ryeos_cli::host_profile_admin::run_if_requested(&raw) {
        std::process::exit(code);
    }
    let cli = dispatcher::Cli::parse();
    init_tracing(cli.debug);
    let console = tty::Console::detect(dispatcher::forces_plain_output(&cli.rest));
    let json_requested = dispatcher::json_output_requested(&cli.rest);

    match dispatcher::run(cli, &console).await {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            if matches!(&e, error::CliError::Io(error) if error.kind() == std::io::ErrorKind::BrokenPipe)
            {
                std::process::exit(0);
            }
            let code = e.exit_code();
            if !matches!(e, error::CliError::Reported { .. }) {
                let _ = console.error(&e.diagnostic());
                if json_requested {
                    let _ = tty::write_json(&e.json_error());
                }
            }
            std::process::exit(code);
        }
    }
}
