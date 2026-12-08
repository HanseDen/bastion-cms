//! Starting and stopping the service.

use std::future::Future;
use std::sync::Arc;

use bastioncms_keep_read::PageReader;
use bastioncms_render::Theme;

use crate::config::{Config, ConfigError, read_limited};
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

/// Serves `gatehouse` on `listener` until `shutdown` completes.
///
/// # Errors
///
/// [`RunError::Serve`].
pub async fn serve<S: PageSource>(
    listener: tokio::net::TcpListener,
    gatehouse: Arc<Gatehouse<S>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RunError> {
    gatehouse.set_ready(true);
    let router = Arc::clone(&gatehouse).router();
    let stopping = Arc::clone(&gatehouse);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            shutdown.await;
            stopping.set_ready(false);
            tracing::info!("shutting down");
        })
        .await
        .map_err(|_| RunError::Serve)
}
