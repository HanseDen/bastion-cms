//! The delivery binary: `bastion-gatehouse <config.json>` (or `$BASTION_CONFIG`).

use std::process::ExitCode;

use bastioncms_gatehouse::{Config, run};

fn main() -> ExitCode {
    tracing_subscriber::fmt().json().init();
    let Some(path) = std::env::args_os()
        .nth(1)
        .or_else(|| std::env::var_os("BASTION_CONFIG"))
    else {
        tracing::error!("no configuration given");
        return ExitCode::FAILURE;
    };
    let config = match Config::load(std::path::Path::new(&path)) {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(?error, "configuration refused");
            return ExitCode::FAILURE;
        }
    };
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        tracing::error!("runtime could not start");
        return ExitCode::FAILURE;
    };
    let result = runtime.block_on(run(&config, shutdown_signal()));
    // Connections still open after the drain limit end here, without waiting long for
    // blocking work (re-review P0-16, R2).
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(?error, "delivery stopped");
            ExitCode::FAILURE
        }
    }
}

/// Completes on SIGTERM (Kubernetes) or Ctrl-C.
async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            // Without a SIGTERM handler, wait for Ctrl-C only.
            Err(_) => std::future::pending::<()>().await,
        }
    };
    let interrupt = async {
        // If Ctrl-C cannot be watched, wait for SIGTERM only instead of stopping at once.
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = terminate => {}
        () = interrupt => {}
    }
}
