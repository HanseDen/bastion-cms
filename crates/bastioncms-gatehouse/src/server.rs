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
        .map_err(|_| RunError::Theme)?;
    // The page template must render with exactly the values delivery provides, for pages with
    // and without teaser; otherwise the service would be ready and answer pages with 500
    // (review P0-13, H1 and second re-review).
    for probe in [page_context("", None), page_context("", Some(""))] {
        theme
            .render("page.html", &probe)
            .map_err(|_| RunError::Theme)?;
    }
    let url =
        read_limited(&config.database_url_file, MAX_SECRET_BYTES).ok_or(RunError::Database)?;
    let options = sqlx_options(url.trim())?;
    let pool = bastioncms_keep_read::LocalPool::connect(options, 8)
        .await
        .map_err(|_| RunError::Database)?;
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .map_err(|_| RunError::Serve)?;
    let gatehouse = Arc::new(Gatehouse::new(&config.hosts, theme, PageReader::new(pool)));
    serve(listener, gatehouse, shutdown).await
}

fn sqlx_options(url: &str) -> Result<bastioncms_keep_read::PgConnectOptions, RunError> {
    url.parse().map_err(|_| RunError::Database)
}

/// Serves `gatehouse` on `listener` until `shutdown` completes, with the deadline and the
/// connection limit of [`crate::CONNECTION_DEADLINE`] and [`crate::MAX_CONNECTIONS`].
///
/// # Errors
///
/// [`RunError::Serve`].
pub async fn serve<S: PageSource>(
    listener: tokio::net::TcpListener,
    gatehouse: Arc<Gatehouse<S>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    serve_with(listener, gatehouse, ConnectionLimits::default(), shutdown).await
}

/// [`serve`] with tighter `limits` (tests).
pub(crate) async fn serve_with<S: PageSource>(
    listener: tokio::net::TcpListener,
    gatehouse: Arc<Gatehouse<S>>,
    limits: ConnectionLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    gatehouse.set_ready(true);
    let router = Arc::clone(&gatehouse).router();
    let stopping = Arc::clone(&gatehouse);
    let signalled = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&signalled);
    let serving = axum::serve(GuardedListener::new(listener, limits), router)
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
    }
}
