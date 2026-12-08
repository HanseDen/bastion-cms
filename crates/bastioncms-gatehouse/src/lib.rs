//! Gatehouse: the delivery binary of BastionCMS (P0-13).
//!
//! # Security
//!
//! - Depends only on the read side of Keep (`bastioncms-keep-read`), never on
//!   `bastioncms-keep`; `scripts/check-delivery-deps.sh` verifies that (ADR 0006).
//! - Only `GET` and `HEAD`; request bodies are never read (limit 0).
//! - The site comes from the `Host` header and a fixed table from the configuration. Unknown
//!   hosts get a 404 without details; an ambiguous host (two `Host` headers, an absolute URI
//!   naming another host) a 400.
//! - Each page has a time limit and the number of pages in flight is bounded; beyond that the
//!   answer is 503 at once instead of a growing queue.
//! - Paths are accepted only in canonical form: `/` or `/slug/slug…` with slugs of
//!   `[a-z0-9]` words joined by single hyphens. Anything else (`..`, percent-encoding, double
//!   slashes, control characters, upper case, trailing slashes) is refused before any lookup.
//!   Query strings are ignored and never reach the response.
//! - Pages are rendered only through the template sandbox ([`Theme`]); every response carries
//!   the security headers of [`SECURITY_HEADERS`]. The CSP has no `unsafe-inline` and no nonce
//!   (ADR 0004): the linter keeps inline scripts and styles out of templates, so there is
//!   nothing to hash, and a cached response cannot carry a nonce.
//! - Errors are generic; details go to the log only.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bastioncms_domain::{MAX_TREE_DEPTH, SiteId};
use bastioncms_keep_read::{PageReader, ReadError, StoredPage};
use bastioncms_render::{TemplateContext, Theme};
use serde::Deserialize;

/// Content Security Policy of delivered pages: same-origin resources only, no inline code.
pub const CSP: &str = "default-src 'none'; img-src 'self'; style-src 'self'; \
                       font-src 'self'; script-src 'self'; base-uri 'none'; \
                       form-action 'self'; frame-ancestors 'none'";

/// Headers on every response.
pub const SECURITY_HEADERS: [(&str, &str); 8] = [
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    ),
    ("strict-transport-security", "max-age=31536000"),
];

/// Longest accepted request path in bytes.
pub const MAX_PATH_BYTES: usize = 1024;
/// Largest configuration file in bytes.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// Most hosts in the configuration.
pub const MAX_HOSTS: usize = 1024;

/// Configuration of the delivery binary (a JSON file, e.g. from a Kubernetes `ConfigMap`).
///
/// # Security
///
/// Unknown fields are refused, so a typo cannot silently disable a setting. The database
/// URL with its password comes from a separate file (a Secret), never from this one.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on, e.g. `127.0.0.1:8080`.
    pub listen: String,
    /// File with the database URL (role `bastion_delivery`).
    pub database_url_file: PathBuf,
    /// Directory of the theme.
    pub theme_dir: PathBuf,
    /// Host name (lower case, without port) to site.
    pub hosts: HostTable,
}

/// Host names to sites. Duplicate names are refused instead of silently keeping the last
/// one, and sites must fit the database range (review P0-13, L3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostTable(pub BTreeMap<String, u64>);

impl<'de> Deserialize<'de> for HostTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = HostTable;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a map of host names to sites")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut hosts = BTreeMap::new();
                while let Some((host, site)) = map.next_entry::<String, u64>()? {
                    if hosts.len() >= MAX_HOSTS {
                        return Err(serde::de::Error::custom("too many hosts"));
                    }
                    if hosts.insert(host, site).is_some() {
                        return Err(serde::de::Error::custom("duplicate host"));
                    }
                }
                Ok(HostTable(hosts))
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// Why the configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file could not be read or is too large.
    Io,
    /// The file is not valid configuration.
    Invalid,
    /// No hosts, too many, or a host name that is not lower-case ASCII.
    Hosts,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("configuration refused")
    }
}

impl core::error::Error for ConfigError {}

impl Config {
    /// Parses and checks a configuration.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] or [`ConfigError::Hosts`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = serde_json::from_str(text).map_err(|_| ConfigError::Invalid)?;
        let hosts = &config.hosts.0;
        let hosts_ok = !hosts.is_empty()
            && hosts.len() <= MAX_HOSTS
            && hosts.keys().all(|host| valid_host(host))
            && hosts.values().all(|site| i64::try_from(*site).is_ok());
        if hosts_ok {
            Ok(config)
        } else {
            Err(ConfigError::Hosts)
        }
    }

    /// Reads a configuration file of at most [`MAX_CONFIG_BYTES`].
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`], or as [`Config::parse`].
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text = read_limited(path, MAX_CONFIG_BYTES).ok_or(ConfigError::Io)?;
        Self::parse(&text)
    }
}

/// Reads at most `max` bytes of a file; `None` if it cannot be read or is larger. Reading
/// through `take` also bounds special files such as `/dev/zero` (review P0-13, L4).
fn read_limited(path: &std::path::Path, max: u64) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(max.saturating_add(1))
        .read_to_string(&mut text)
        .ok()?;
    (u64::try_from(text.len()).ok()? <= max).then_some(text)
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// Where delivery reads pages from.
pub trait PageSource: Send + Sync + 'static {
    /// The saved page at the slug path below the site's root.
    fn page_at(
        &self,
        site: SiteId,
        segments: &[&str],
    ) -> impl Future<Output = Result<Option<StoredPage>, ReadError>> + Send;
}

impl PageSource for PageReader {
    async fn page_at(
        &self,
        site: SiteId,
        segments: &[&str],
    ) -> Result<Option<StoredPage>, ReadError> {
        Ok(Self::page_at(self, site, segments)
            .await?
            .map(|(_, page)| page))
    }
}

/// Everything the handlers share.
pub struct Gatehouse<S> {
    hosts: BTreeMap<String, SiteId>,
    theme: Theme,
    source: S,
    ready: AtomicBool,
    timeout: core::time::Duration,
    permits: tokio::sync::Semaphore,
}

/// Longest time the page lookup may take. Rendering is not covered: it runs synchronously and
/// is bounded by the theme's fuel and output limits instead.
pub const REQUEST_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
/// Most pages delivered at the same time; more requests get a 503 at once.
pub const MAX_CONCURRENT_PAGES: usize = 256;

impl<S> core::fmt::Debug for Gatehouse<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Gatehouse")
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl<S: PageSource> Gatehouse<S> {
    /// Delivery for `hosts` with `theme`, reading from `source`. Not ready until
    /// [`Gatehouse::set_ready`].
    #[must_use]
    pub fn new(hosts: &HostTable, theme: Theme, source: S) -> Self {
        Self {
            hosts: hosts
                .0
                .iter()
                .map(|(host, site)| (host.clone(), SiteId::new(*site)))
                .collect(),
            theme,
            source,
            ready: AtomicBool::new(false),
            timeout: REQUEST_TIMEOUT,
            permits: tokio::sync::Semaphore::new(MAX_CONCURRENT_PAGES),
        }
    }

    /// Tightens the time limit per page and the number of pages delivered at once.
    #[must_use]
    pub fn with_limits(mut self, timeout: core::time::Duration, concurrent: usize) -> Self {
        self.timeout = self.timeout.min(timeout);
        self.permits = tokio::sync::Semaphore::new(concurrent.min(MAX_CONCURRENT_PAGES));
        self
    }

    /// Marks the service as ready (or not, e.g. while shutting down).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Relaxed);
    }

    /// The router: health endpoints and pages.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/_health/startup", get(health_started))
            .route("/_health/live", get(health_started))
            .route("/_health/ready", get(health_ready::<S>))
            .fallback(deliver::<S>)
            .layer(DefaultBodyLimit::max(0))
            // on every response, also those axum makes itself (405 of the health routes)
            .layer(axum::middleware::map_response(with_security_headers))
            .with_state(self)
    }
}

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
    let without_teaser = TemplateContext::new()
        .text("title", "")
        .flag("has_teaser", false);
    let with_teaser = TemplateContext::new()
        .text("title", "")
        .text("teaser", "")
        .flag("has_teaser", true);
    for probe in [without_teaser, with_teaser] {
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

/// The slugs of a canonical path, or `None` for anything else.
#[must_use]
pub fn path_segments(path: &str) -> Option<Vec<&str>> {
    if path.len() > MAX_PATH_BYTES {
        return None;
    }
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let segments: Vec<&str> = rest.split('/').collect();
    let valid = segments.len() <= MAX_TREE_DEPTH
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment.split('-').all(|word| {
                    !word.is_empty()
                        && word
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                })
        });
    valid.then_some(segments)
}

/// A host without its port, lower case.
fn host_name(host: &str) -> String {
    let name = host.rsplit_once(':').map_or(host, |(name, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            name
        } else {
            host
        }
    });
    name.to_ascii_lowercase()
}

/// The host a request is for, or `Err` if that is ambiguous: more than one `Host` header, or
/// an absolute URI whose authority names another host than the header (review P0-13, M3).
fn request_host(headers: &HeaderMap, uri: &Uri) -> Result<Option<String>, ()> {
    let mut values = headers.get_all(header::HOST).iter();
    let host = values.next().map(|value| value.to_str().map_err(|_| ()));
    if values.next().is_some() {
        return Err(());
    }
    let host = host.transpose()?.map(host_name);
    match (uri.authority(), &host) {
        (Some(authority), Some(host)) if host_name(authority.as_str()) != *host => Err(()),
        (Some(authority), None) => Ok(Some(host_name(authority.as_str()))),
        _ => Ok(host),
    }
}

async fn with_security_headers(response: Response) -> Response {
    add_security_headers(response)
}

fn add_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn status(code: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = code;
    add_security_headers(response)
}

async fn health_started() -> Response {
    status(StatusCode::NO_CONTENT)
}

async fn health_ready<S: PageSource>(State(gatehouse): State<Arc<Gatehouse<S>>>) -> Response {
    if gatehouse.ready.load(Ordering::Relaxed) {
        status(StatusCode::NO_CONTENT)
    } else {
        status(StatusCode::SERVICE_UNAVAILABLE)
    }
}

async fn deliver<S: PageSource>(
    State(gatehouse): State<Arc<Gatehouse<S>>>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Ok(host) = request_host(&headers, &uri) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some(site) = host.and_then(|host| gatehouse.hosts.get(&host).copied()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Some(segments) = path_segments(uri.path()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    // Shed load instead of queueing without bound (review P0-13, M4).
    let Ok(_permit) = gatehouse.permits.try_acquire() else {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let lookup = tokio::time::timeout(gatehouse.timeout, gatehouse.source.page_at(site, &segments));
    let Ok(lookup) = lookup.await else {
        tracing::warn!("page lookup timed out");
        return status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let page = match lookup {
        Ok(Some(page)) => page,
        Ok(None) => return status(StatusCode::NOT_FOUND),
        Err(error) => {
            tracing::error!(?error, "page could not be read");
            return status(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    let mut context = TemplateContext::new().text("title", &page.title);
    if let Some(teaser) = &page.teaser {
        context = context.text("teaser", teaser);
    }
    context = context.flag("has_teaser", page.teaser.is_some());
    match gatehouse.theme.render("page.html", &context) {
        Ok(html) => {
            let mut response = Response::new(Body::from(html.as_str().to_owned()));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            add_security_headers(response)
        }
        Err(error) => {
            tracing::error!(?error, "page could not be rendered");
            status(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
    .into_response()
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
