//! The machine-readable health status (P0-26): `/_health/status` on the health port only, in
//! the format `application/health+json` of the Internet-Draft "Health Check Response Format
//! for HTTP APIs" (not an RFC).
//!
//! # Security
//!
//! - The answer has a fixed set of fields with fixed words and bounded numbers: no versions,
//!   host names, addresses, error texts or configuration values ([`MAX_STATUS_BYTES`]).
//! - The database is checked in the background at a fixed interval ([`STATUS_INTERVAL`]); a
//!   request only reads the last result, so requests never cause database load.
//! - Fail closed (I12): no check yet, a check older than [`STALE_INTERVALS`] intervals, an
//!   unreachable database, a probe beyond [`PROBE_TIMEOUT`] and draining all report `fail`
//!   (HTTP 503). Liveness and readiness do not depend on this endpoint.
//! - `database:responseTime` measures waiting for a pooled connection and the query together:
//!   a pool exhausted by page requests shows as slow or failing although the database is
//!   healthy (review P0-26, N2). The pool is not enlarged for the probe.
//! - Utilization reveals load to whoever reaches the health port; that port has no Service and
//!   no network policy ingress, so only the kubelet reaches it. A monitoring that should read
//!   the status needs its own ingress rule.
//! - Each binary reports only itself; combining the status of several services is the
//!   monitoring's task, never a service's that would have to connect into other zones.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::watch;
use tokio::time::Instant;

use crate::delivery::{Gatehouse, PageSource};
use crate::headers::add_security_headers;

/// Interval of the database check.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(5);
/// Longest time a database check may take; a longer one counts as failed.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// A database answering slower than this is reported as `warn`.
pub const SLOW_DATABASE: Duration = Duration::from_millis(500);
/// A check older than this many intervals is no longer trusted (`fail`).
pub const STALE_INTERVALS: u32 = 3;
/// Utilization of connections or page slots from which the status is `warn`, in percent.
pub const BUSY_PERCENT: u64 = 90;
/// Upper bound of the answer in bytes (fixed fields, bounded numbers).
pub const MAX_STATUS_BYTES: usize = 512;

/// The result of one database check.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DatabaseCheck {
    reachable: bool,
    took: Duration,
    at: Instant,
}

/// How many of `max` are in use, from a counter the users keep themselves.
#[derive(Debug, Clone)]
pub(crate) struct Usage {
    used: Arc<AtomicUsize>,
    max: usize,
}

impl Usage {
    pub(crate) const fn new(used: Arc<AtomicUsize>, max: usize) -> Self {
        Self { used, max }
    }

    /// Use in percent of `max`, 0 to 100; 100 if `max` is 0 (nothing available).
    pub(crate) fn percent(&self) -> u64 {
        let max = u64::try_from(self.max).unwrap_or(u64::MAX);
        let taken = u64::try_from(self.used.load(Ordering::Relaxed)).unwrap_or(u64::MAX);
        taken
            .saturating_mul(100)
            .checked_div(max)
            .unwrap_or(100)
            .min(100)
    }
}

/// What the status endpoint reads: the last database check and the connection usage.
#[derive(Debug)]
pub(crate) struct Status {
    database: watch::Sender<Option<DatabaseCheck>>,
    connections: OnceLock<Usage>,
    interval: Duration,
}

impl Status {
    pub(crate) fn new() -> Self {
        Self {
            database: watch::Sender::new(None),
            connections: OnceLock::new(),
            interval: STATUS_INTERVAL,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval.min(STATUS_INTERVAL);
        self
    }

    pub(crate) const fn interval(&self) -> Duration {
        self.interval
    }

    /// Records the connection usage of the public port; set once when serving starts.
    pub(crate) fn watch_connections(&self, usage: Usage) {
        // a second call (never in serve) keeps the first: the port does not change
        drop(self.connections.set(usage));
    }

    fn record(&self, check: DatabaseCheck) {
        self.database.send_replace(Some(check));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Pass,
    Warn,
    Fail,
}

impl Level {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    fn of_percent(percent: u64) -> Self {
        if percent >= BUSY_PERCENT {
            Self::Warn
        } else {
            Self::Pass
        }
    }
}

impl<S: PageSource> Gatehouse<S> {
    /// Checks the database once and records the result (bounded by [`PROBE_TIMEOUT`]).
    pub(crate) async fn check_database(&self) {
        let started = Instant::now();
        let reachable = tokio::time::timeout(PROBE_TIMEOUT, self.source().reachable())
            .await
            .unwrap_or(false);
        self.status.record(DatabaseCheck {
            reachable,
            took: started.elapsed(),
            at: Instant::now(),
        });
    }

    /// Checks the database at the status interval until the task is dropped.
    pub(crate) async fn watch_database(self: Arc<Self>) {
        let mut ticks = tokio::time::interval(self.status.interval());
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            self.check_database().await;
        }
    }

    fn database_level(&self) -> (Level, u64) {
        let Some(check) = *self.status.database.borrow() else {
            return (Level::Fail, 0);
        };
        let millis = u64::try_from(check.took.as_millis())
            .unwrap_or(u64::MAX)
            .min(u64::try_from(PROBE_TIMEOUT.as_millis()).unwrap_or(u64::MAX));
        let stale = self.status.interval().saturating_mul(STALE_INTERVALS);
        let level = if !check.reachable || check.at.elapsed() > stale {
            Level::Fail
        } else if check.took > SLOW_DATABASE {
            Level::Warn
        } else {
            Level::Pass
        };
        (level, millis)
    }

    /// The status answer: HTTP status and body.
    fn status_report(&self) -> (StatusCode, String) {
        let (database, millis) = self.database_level();
        // not measured (serving has not started): full and failing, never an empty `pass`
        // (review P0-26, N1)
        let (connections, connections_level) =
            self.status
                .connections
                .get()
                .map_or((100, Level::Fail), |usage| {
                    let percent = usage.percent();
                    (percent, Level::of_percent(percent))
                });
        let pages = self.page_usage();
        let draining = !self.is_ready();
        let draining_level = if draining { Level::Fail } else { Level::Pass };
        let levels = [
            database,
            connections_level,
            Level::of_percent(pages),
            draining_level,
        ];
        let overall = levels.into_iter().max().unwrap_or(Level::Fail);
        let body = serde_json::json!({
            "status": overall.as_str(),
            "checks": {
                "database:responseTime": [{
                    "status": database.as_str(),
                    "observedValue": millis,
                    "observedUnit": "ms",
                }],
                "theme:loaded": [{ "status": Level::Pass.as_str() }],
                "connections:utilization": [{
                    "status": connections_level.as_str(),
                    "observedValue": connections,
                    "observedUnit": "percent",
                }],
                "pages:utilization": [{
                    "status": Level::of_percent(pages).as_str(),
                    "observedValue": pages,
                    "observedUnit": "percent",
                }],
                "service:draining": [{
                    "status": draining_level.as_str(),
                    "observedValue": draining,
                }],
            },
        });
        let code = if overall == Level::Fail {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        };
        (code, body.to_string())
    }
}

/// `GET /_health/status`. The theme is always loaded: delivery does not start without it.
pub(crate) async fn health_status<S: PageSource>(
    State(gatehouse): State<Arc<Gatehouse<S>>>,
) -> Response {
    let (code, body) = gatehouse.status_report();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = code;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/health+json"),
    );
    add_security_headers(response)
}
