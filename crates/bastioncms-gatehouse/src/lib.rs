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
//! - Each connection must deliver a complete request within [`CONNECTION_DEADLINE`] (counted
//!   from accepting it or from the last response byte), and at most [`MAX_CONNECTIONS`] are
//!   open; this bounds slow clients (Slowloris) without a proxy in front.
//! - Paths are accepted only in canonical form: `/` or `/slug/slug…` with slugs of
//!   `[a-z0-9]` words joined by single hyphens. Anything else (`..`, percent-encoding, double
//!   slashes, control characters, upper case, trailing slashes) is refused before any lookup.
//!   Query strings are ignored and never reach the response.
//! - Pages are rendered only through the template sandbox ([`Theme`]); every response carries
//!   the security headers of [`SECURITY_HEADERS`]. The CSP has no `unsafe-inline` and no nonce
//!   (ADR 0004): the linter keeps inline scripts and styles out of templates, so there is
//!   nothing to hash, and a cached response cannot carry a nonce.
//! - Health endpoints answer on their own port ([`Config::health_listen`]) with their own small
//!   connection limit ([`MAX_HEALTH_CONNECTIONS`]) and a short deadline
//!   ([`HEALTH_DEADLINE`]); the public port serves pages only, so page
//!   load cannot fail the probes and the probes are not reachable through the public service.
//! - `/_health/status` there reports fixed fields only and reads the result of a background
//!   database check; requests never reach the database (P0-26, see the `status` module).
//! - Errors are generic; details go to the log only.

//!
//! # Modules
//!
//! One responsibility each (CLAUDE.md, Code-Struktur): `config` reads and checks the
//! configuration, `routing` maps a request to a site and a slug path, `headers` sets the
//! security headers, `delivery` holds the handlers, `connection` bounds connections, `status`
//! reports the health status, `server` starts and stops the service.

mod config;
mod connection;
mod delivery;
mod headers;
mod routing;
mod server;
mod status;

pub use config::{Config, ConfigError, HostTable, MAX_CONFIG_BYTES, MAX_HOSTS};
pub use connection::{
    CONNECTION_DEADLINE, DRAIN_LIMIT, HEALTH_DEADLINE, IN_FLIGHT_LIMIT, MAX_CONNECTIONS,
    MAX_HEALTH_CONNECTIONS,
};
pub use delivery::{Gatehouse, MAX_CONCURRENT_PAGES, PageSource, REQUEST_TIMEOUT};
pub use headers::{CSP, SECURITY_HEADERS};
pub use routing::{MAX_PATH_BYTES, path_segments};
pub use server::{RunError, run, serve};
pub use status::{
    BUSY_PERCENT, MAX_STATUS_BYTES, PROBE_TIMEOUT, SLOW_DATABASE, STALE_INTERVALS, STATUS_INTERVAL,
};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
