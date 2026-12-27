//! Starting and stopping the service.

use std::future::{Future, IntoFuture};
use std::sync::Arc;

use bastioncms_keep_read::PageReader;
use bastioncms_render::Theme;

use crate::config::{Config, ConfigError, read_limited};
use crate::connection::{ConnectionLimits, GuardedListener};
use crate::delivery::{Gatehouse, PageSource, page_context};

/// Why delivery could not start or stopped with an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunError {
    /// The configuration was refused.
    Config(ConfigError),
    /// The theme was refused.
    Theme,
    /// The database URL could not be read, was refused, or the database is unreachable.
    Database,
    /// The listen address could not be bound, or serving failed.
    Serve,
}

impl core::fmt::Display for RunError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("delivery could not run")
    }
}

impl core::error::Error for RunError {}

/// Largest database URL file in bytes.
const MAX_SECRET_BYTES: u64 = 4096;

/// Starts delivery from `config` and serves until `shutdown` completes. Becomes ready only
/// after theme and database are available; on shutdown it reports not ready first and lets
/// running requests finish.
///
/// # Errors
///
/// [`RunError`].
pub async fn run(
    config: &Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    let theme = Theme::load_dir(&config.theme_dir, bastioncms_render::ThemeLimits::default())
        .map_err(|refused| {
            // Only the rule (`CharacterReference`, `UnsafePosition`, ...), never template text:
            // theme authors need to know which rule refused their theme (docs/anwender/themes.md).
            tracing::error!(?refused, "theme refused");
            RunError::Theme
        })?;
    // The page template must render with exactly the values delivery provides, for pages with
    // and without teaser; otherwise the service would be ready and answer pages with 500
    // (review P0-13, H1 and second re-review).
    for probe in [page_context("", None), page_context("", Some(""))] {
        theme.render("page.html", &probe).map_err(|refused| {
            tracing::error!(?refused, "page template does not render with page values");
            RunError::Theme
        })?;
    }
    let url =
        read_limited(&config.database_url_file, MAX_SECRET_BYTES).ok_or(RunError::Database)?;
    let options = sqlx_options(url.trim())?;
    let pool = match &config.database_ca_file {
        None => bastioncms_keep_read::LocalPool::connect(options, 8).await,
        Some(ca) => bastioncms_keep_read::LocalPool::connect_tls(options, ca, 8).await,
    }
    .map_err(|refused| {
        // only the variant (remote host, trust store, encoding, ...), never the URL
        // (review P0-27, L2)
        tracing::error!(?refused, "database connection refused");
        RunError::Database
    })?;
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .map_err(|_| RunError::Serve)?;
    let health = tokio::net::TcpListener::bind(&config.health_listen)
        .await
        .map_err(|_| RunError::Serve)?;
    let gatehouse = Arc::new(Gatehouse::new(&config.hosts, theme, PageReader::new(pool)));
    serve(listener, health, gatehouse, shutdown).await
}

fn sqlx_options(url: &str) -> Result<bastioncms_keep_read::PgConnectOptions, RunError> {
    bastioncms_keep_read::parse_url(url).map_err(|refused| {
        // only the variant, never the URL (it holds the password)
        tracing::error!(?refused, "database URL refused");
        RunError::Database
    })
}

/// Serves the pages of `gatehouse` on `listener` and its health endpoints on `health` until
/// `shutdown` completes, with the deadline and the connection limits of
/// [`crate::CONNECTION_DEADLINE`], [`crate::MAX_CONNECTIONS`] and
/// [`crate::MAX_HEALTH_CONNECTIONS`]. The health port keeps answering (not ready) while pages
/// drain and closes when serving ends; if it fails, serving stops (fail closed, I12).
///
/// # Errors
///
/// [`RunError::Serve`].
pub async fn serve<S: PageSource>(
    listener: tokio::net::TcpListener,
    health: tokio::net::TcpListener,
    gatehouse: Arc<Gatehouse<S>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    serve_with(
        listener,
        health,
        gatehouse,
        ConnectionLimits::default(),
        ConnectionLimits::health(),
        shutdown,
    )
    .await
}

/// [`serve`] with tighter `limits` (tests).
pub(crate) async fn serve_with<S: PageSource>(
    listener: tokio::net::TcpListener,
    health: tokio::net::TcpListener,
    gatehouse: Arc<Gatehouse<S>>,
    limits: ConnectionLimits,
    health_limits: ConnectionLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    gatehouse.set_ready(true);
    let probes = axum::serve(
        GuardedListener::new(health, health_limits),
        Arc::clone(&gatehouse).health_router(),
    )
    .into_future();
    let listener = GuardedListener::new(listener, limits);
    gatehouse.status.watch_connections(listener.usage());
    let database = Arc::clone(&gatehouse).watch_database();
    let router = Arc::clone(&gatehouse).router();
    let stopping = Arc::clone(&gatehouse);
    let signalled = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&signalled);
    let serving = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.await;
            stopping.set_ready(false);
            tracing::info!("shutting down");
            signal.notify_one();
        })
        .into_future();
    // Waiting is bounded: after the signal, running connections get the drain limit; then
    // serving returns without them (review P0-16, L1). Their tasks end with the runtime
    // (re-review R2).
    let drained = async {
        signalled.notified().await;
        tokio::time::sleep(limits.drain()).await;
    };
    tokio::select! {
        result = serving => result.map_err(|_| RunError::Serve),
        () = drained => {
            tracing::warn!("drain limit reached, no longer waiting for open connections");
            Ok(())
        }
        // defensive: serving the probes does not end on its own (accept errors are retried);
        // if it ever does, stop (fail closed). A broken health port otherwise shows as failing
        // probes, and the kubelet restarts the pod (review P0-22, L2).
        _ = probes => {
            tracing::error!("health endpoints stopped");
            Err(RunError::Serve)
        }
        // the database check runs until serving ends; should it ever return, stop (fail closed)
        () = database => {
            tracing::error!("database check stopped");
            Err(RunError::Serve)
        }
    }
}
