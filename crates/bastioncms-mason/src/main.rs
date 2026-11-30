//! The setup CLI: `bastion-mason <command> …` (see the library documentation).

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    // Logs to stderr; stdout carries only the result line.
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        tracing::error!("runtime could not start");
        return ExitCode::FAILURE;
    };
    match runtime.block_on(bastioncms_mason::execute(&args)) {
        Ok(line) => {
            if writeln!(std::io::stdout(), "{line}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            tracing::error!(?error, "{error}");
            ExitCode::FAILURE
        }
    }
}
