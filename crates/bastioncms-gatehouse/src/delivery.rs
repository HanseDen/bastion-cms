//! The handlers: health endpoints and page delivery.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bastioncms_domain::SiteId;
use bastioncms_keep_read::{PageReader, ReadError, StoredPage};
use bastioncms_render::{TemplateContext, Theme};

use crate::config::HostTable;
use crate::headers::{add_security_headers, status, with_security_headers};
use crate::routing::{path_segments, request_host};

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
    pub(crate) ready: AtomicBool,
    timeout: core::time::Duration,
    pub(crate) permits: tokio::sync::Semaphore,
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

    /// The router of the public port: pages only. Health paths are not canonical page paths
    /// and are refused there like any other (P0-22).
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .fallback(deliver::<S>)
            .layer(DefaultBodyLimit::max(0))
            .layer(axum::middleware::map_response(with_security_headers))
            .with_state(self)
    }

    /// The router of the health port: startup, liveness and readiness, nothing else (404).
    pub fn health_router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/_health/startup", get(health_started))
            .route("/_health/live", get(health_started))
            .route("/_health/ready", get(health_ready::<S>))
            .fallback(not_found)
            .layer(DefaultBodyLimit::max(0))
            // on every response, also those axum makes itself (405 of the health routes)
            .layer(axum::middleware::map_response(with_security_headers))
            .with_state(self)
    }
}

/// The template values of a page: `title`, `teaser` (only if there is one) and `has_teaser`.
/// Delivery and the startup probe both use this, so the probe checks exactly what pages get
/// (review P0-13, H1).
pub(crate) fn page_context(title: &str, teaser: Option<&str>) -> TemplateContext {
    let mut context = TemplateContext::new().text("title", title);
    if let Some(teaser) = teaser {
        context = context.text("teaser", teaser);
    }
    context.flag("has_teaser", teaser.is_some())
}

async fn not_found() -> Response {
    status(StatusCode::NOT_FOUND)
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
    let context = page_context(&page.title, page.teaser.as_deref());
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
