//! Keep, read side: read-only repositories for delivery (ADR 0006, P0-11).
//!
//! Gatehouse depends only on this crate, never on `bastioncms-keep`; a CI check verifies that
//! with `cargo tree`.
//!
//! # Security
//!
//! - This crate contains no write path. The database role `bastion_delivery` is read-only and
//!   remains the actual guarantee; the crate boundary keeps write code out of the delivery
//!   binary.
//! - Every query runs in a transaction whose site context is set with
//!   `set_config('bastion.site', …, true)`, the function form of `SET LOCAL`: it ends with the
//!   transaction, so a pooled connection never carries it into the next one. Row-level
//!   security returns nothing without it (fail closed).
//! - Without TLS only connections to the local machine are accepted ([`check_local`]); to
//!   another machine only with `verify-full` against exactly the CA from the Secret and
//!   without any system trust store ([`LocalPool::connect_tls`], P0-16).
//! - Database URLs carry only `host`, `port`, `dbname`, `user` and `password` ([`parse_url`]);
//!   sqlx would log any other parameter with its value.
//! - SQL only through the `sqlx` macros, always parameterized (invariant I7). One exception:
//!   the constant release check of the pool, see `RELEASE_CHECK`.

use bastioncms_domain::{MAX_TREE_DEPTH, PageId, SiteId};
pub use sqlx::postgres::PgConnectOptions;

mod tls;
mod url;
use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Row, Transaction};
pub use url::parse_url;

/// Why a read failed. Details go to the log only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReadError {
    /// The database refused or failed the query.
    Database,
    /// An identifier does not fit the database's integer type.
    OutOfRange,
}

impl core::fmt::Display for ReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("content could not be read")
    }
}

impl core::error::Error for ReadError {}

/// Why connection settings were refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The database host is not the local machine; without TLS the connection would cross
    /// the network unencrypted.
    RemoteHost,
    /// A TLS connection was asked for where a system trust store exists (`SSL_CERT_FILE`,
    /// `SSL_CERT_DIR` or a system certificate directory): it would be trusted besides the CA
    /// from the Secret (P0-16).
    TrustStore,
    /// No connection could be made, or a new connection already carries a site context (a
    /// default from the role, the database or the connection options would make queries
    /// without context see that site instead of nothing).
    Connect,
    /// The database or the connection does not use UTF-8 (`server_encoding` and
    /// `client_encoding` must both be `UTF8`); BastionCMS never converts character sets
    /// (P0-27).
    Encoding,
    /// The database URL is malformed or carries a parameter outside `host`, `port`, `dbname`,
    /// `user`, `password`, or has no password ([`parse_url`]).
    Url,
    /// A `PG*` environment variable that sqlx would read is set; configuration comes only
    /// from Secret files ([`parse_url`]).
    Environment,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("database connection settings refused")
    }
}

impl core::error::Error for ConfigError {}

/// Accepts only connections to the local machine: a Unix socket, `127.0.0.1`, `::1` or
/// `localhost`.
///
/// # Errors
///
/// [`ConfigError::RemoteHost`] for any other host.
pub fn check_local(options: &PgConnectOptions) -> Result<(), ConfigError> {
    let local = options.get_socket().is_some()
        || matches!(
            options.get_host(),
            "127.0.0.1" | "::1" | "[::1]" | "localhost"
        );
    if local {
        Ok(())
    } else {
        Err(ConfigError::RemoteHost)
    }
}

/// How long [`LocalPool::connect`] waits for a usable connection.
const CONNECT_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(5);
/// Pause before the first connection is tried again within [`CONNECT_TIMEOUT`].
const CONNECT_RETRY: core::time::Duration = core::time::Duration::from_millis(250);

/// A connection pool to a database on the local machine (or, verified by TLS, on another; the
/// name predates P0-16) whose connections start without a site context, and are closed instead of reused if they come back with one. The only way to give Keep a database (review P0-11, L1 and L2).
#[derive(Debug, Clone)]
pub struct LocalPool(PgPool);

impl LocalPool {
    /// Connects with at most `max_connections` connections.
    ///
    /// # Errors
    ///
    /// [`ConfigError::RemoteHost`] before anything is sent over the network;
    /// [`ConfigError::Connect`] if the database is unreachable or a fresh connection has a
    /// site context or a search path other than `pg_catalog`; [`ConfigError::Encoding`] if
    /// the database or the connection is not UTF-8 (P0-27).
    pub async fn connect(
        options: PgConnectOptions,
        max_connections: u32,
    ) -> Result<Self, ConfigError> {
        check_local(&options)?;
        Self::connect_checked(options, max_connections).await
    }

    /// Connects to a database on any host over TLS with `verify-full` against exactly the CA
    /// in the file `ca` (P0-16); `sslmode` and `sslrootcert` from the URL or the environment
    /// are overwritten.
    ///
    /// # Errors
    ///
    /// [`ConfigError::TrustStore`] before anything is sent over the network if `ca` is not
    /// absolute, a system trust store exists, `SSL_CERT_DIR` is set or `SSL_CERT_FILE` names
    /// anything but `ca`; otherwise as
    /// [`LocalPool::connect`] (a certificate that does not verify is [`ConfigError::Connect`]).
    pub async fn connect_tls(
        options: PgConnectOptions,
        ca: &std::path::Path,
        max_connections: u32,
    ) -> Result<Self, ConfigError> {
        Self::connect_tls_with(
            options,
            ca,
            max_connections,
            tls::variable,
            tls::path_exists,
        )
        .await
    }

    /// [`LocalPool::connect_tls`] with the environment and the file system given, so tests
    /// on a machine with a system store can reach the network part (review P0-16, M1).
    pub(crate) async fn connect_tls_with(
        options: PgConnectOptions,
        ca: &std::path::Path,
        max_connections: u32,
        variable: impl Fn(&str) -> Option<std::ffi::OsString>,
        exists: impl Fn(&std::path::Path) -> bool,
    ) -> Result<Self, ConfigError> {
        tls::check_no_system_store(ca, variable, exists)?;
        Self::connect_checked(tls::verified(options, ca), max_connections).await
    }

    async fn connect_checked(
        options: PgConnectOptions,
        max_connections: u32,
    ) -> Result<Self, ConfigError> {
        // The search path is pinned for the session (source "client", above role and database
        // defaults): unqualified functions and operators in Keep's queries, e.g. `set_config`
        // in [`begin_for_site`], always mean pg_catalog's. Tables are always named `bastion.…`.
        // Re-review of the release check, N1.
        let options = options.options([("search_path", "pg_catalog")]);
        // Only UTF-8, never a conversion (P0-27): checked once with its own error before the
        // pool exists, and again in the check of every new connection below.
        // Bounded like the pool (review P0-27, M1): a peer that accepts and stays silent must
        // not hang the start. Within that bound a failed connection is tried again: a new pod
        // may be refused for a moment until its network policy is in place (P0-16, k3d).
        let utf8 = tokio::time::timeout(CONNECT_TIMEOUT, async {
            loop {
                match encoding_is_utf8(&options).await {
                    Err(Probe::Unreachable) => tokio::time::sleep(CONNECT_RETRY).await,
                    Err(Probe::Failed) => break Err(ConfigError::Connect),
                    Ok(utf8) => break Ok(utf8),
                }
            }
        })
        .await
        .map_err(|_| ConfigError::Connect)??;
        if !utf8 {
            return Err(ConfigError::Encoding);
        }
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(CONNECT_TIMEOUT)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    // qualified like RELEASE_CHECK; the pinned search path is verified, not assumed
                    let clean = sqlx::query_scalar!(
                        r#"SELECT coalesce(pg_catalog.current_setting('bastion.site', true), '')
                                  OPERATOR(pg_catalog.=) ''
                              AND pg_catalog.current_setting('search_path')
                                  OPERATOR(pg_catalog.=) 'pg_catalog'
                              AND pg_catalog.current_setting('server_encoding')
                                  OPERATOR(pg_catalog.=) 'UTF8'
                              AND pg_catalog.current_setting('client_encoding')
                                  OPERATOR(pg_catalog.=) 'UTF8' AS "clean!""#
                    )
                    .fetch_one(&mut *connection)
                    .await?;
                    if clean {
                        Ok(())
                    } else {
                        Err(sqlx::Error::Protocol("unexpected session state".to_owned()))
                    }
                })
            })
            // A connection that comes back with a site context set for the session, or inside
            // a transaction block (by code that used the pool directly), is closed instead of
            // reused (final review P0-15, M2 and open decision); a failed check, e.g. in an
            // aborted transaction, also closes it (fail closed).
            .after_release(|connection, _| Box::pin(released_clean(connection)))
            .connect_with(options)
            .await
            .map_err(|_| ConfigError::Connect)?;
        Ok(Self(pool))
    }

    /// The pool, for Keep's own queries.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.0
    }
}

/// Whether a fresh connection with `options` sees UTF-8 on both sides (P0-27).
async fn encoding_is_utf8(options: &PgConnectOptions) -> Result<bool, Probe> {
    let mut probe = <sqlx::PgConnection as sqlx::Connection>::connect_with(options)
        .await
        .map_err(|error| Probe::of(&error))?;
    let utf8 = sqlx::query_scalar!(
        r#"SELECT pg_catalog.current_setting('server_encoding') OPERATOR(pg_catalog.=) 'UTF8'
              AND pg_catalog.current_setting('client_encoding') OPERATOR(pg_catalog.=) 'UTF8'
              AS "utf8!""#
    )
    .fetch_one(&mut probe)
    .await
    .map_err(|_| Probe::Failed)?;
    drop(sqlx::Connection::close(probe).await);
    Ok(utf8)
}

/// Why the first connection failed: only an unreachable peer is worth trying again; a wrong
/// password, a missing right or a certificate that does not verify is not (review P0-16
/// cluster, L1: no burst of failed logins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Unreachable,
    Failed,
}

impl Probe {
    fn of(error: &sqlx::Error) -> Self {
        use std::io::ErrorKind;
        match error {
            sqlx::Error::Io(io)
                if matches!(
                    io.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::HostUnreachable
                        | ErrorKind::NetworkUnreachable
                ) =>
            {
                Self::Unreachable
            }
            _ => Self::Failed,
        }
    }
}

/// The release check, sent with the simple query protocol so it is a single statement in a
/// transaction of its own when no block is open: then `statement_timestamp()` equals
/// `transaction_timestamp()`; inside a block left open, the transaction started earlier.
/// Over the extended protocol (`sqlx::query!`) the two differ even without a block, so the
/// check cannot be a macro.
///
/// # Security
///
/// Deviates from the letter of invariant I7 (macros only), not from its purpose: the text is
/// a compile-time constant without parameters, so no runtime value reaches it. Keep it a
/// literal; never build or leak a string at runtime for `sqlx::raw_sql`.
///
/// Also checked: no transaction id assigned (leftover writes, independent of the clock), the
/// session role unchanged (`SET ROLE`), triggers active (`session_replication_role`), the
/// `search_path` as the session began (a changed one would redirect the next user's
/// unqualified function calls, e.g. `set_config` in [`begin_for_site`]). Not a
/// full session reset: other session settings and, once used, session-level
/// advisory locks are not checked (review of the release check, N2; advisory locks with P0-21).
/// `DISCARD ALL` is not an option, it drops the statements sqlx has prepared.
///
/// Every function and operator is named with `pg_catalog`: a schema placed before it in the
/// session's `search_path` would otherwise supply its own `current_setting` or `=` and make
/// any connection look clean (`coalesce`, `current_user`, `session_user` are keywords).
const RELEASE_CHECK: &str = "SELECT \
     coalesce(pg_catalog.current_setting('bastion.site', true), '') OPERATOR(pg_catalog.=) '' \
     AND pg_catalog.statement_timestamp() OPERATOR(pg_catalog.=) pg_catalog.transaction_timestamp() \
     AND pg_catalog.pg_current_xact_id_if_assigned() IS NULL \
     AND current_user OPERATOR(pg_catalog.=) session_user \
     AND pg_catalog.current_setting('session_replication_role') OPERATOR(pg_catalog.=) 'origin' \
     AND pg_catalog.current_setting('search_path') OPERATOR(pg_catalog.=) 'pg_catalog' \
     AND pg_catalog.current_setting('client_encoding') OPERATOR(pg_catalog.=) 'UTF8' \
     AND pg_catalog.pg_my_temp_schema() OPERATOR(pg_catalog.=) 0";

/// Whether a returned connection may be reused: no site context, no open transaction, no
/// changed session role, triggers active, `search_path` still the pinned `pg_catalog`,
/// `client_encoding` still UTF-8 (review P0-27, L3), no temporary schema (temporary tables
/// would shadow table and type names; second line behind migration 0008). The search path is compared with the
/// pinned value, not read from `pg_settings`: that view builds every setting on each call and
/// made this check the most expensive query of a page request (0.47 ms of database CPU against
/// 0.02 ms, P0-17). A database error or `false` closes it gracefully; a broken
/// connection is passed on as an error, so sqlx drops it without a goodbye (fail closed
/// either way).
async fn released_clean(connection: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    match sqlx::raw_sql(RELEASE_CHECK)
        .fetch_one(&mut *connection)
        .await
        .and_then(|row| row.try_get::<bool, _>(0))
    {
        Ok(clean) => Ok(clean),
        Err(sqlx::Error::Io(error)) => Err(sqlx::Error::Io(error)),
        Err(sqlx::Error::Protocol(error)) => Err(sqlx::Error::Protocol(error)),
        Err(_) => Ok(false),
    }
}

/// A database integer from an identifier; identifiers above `i64::MAX` do not exist there.
///
/// # Errors
///
/// [`ReadError::OutOfRange`].
pub fn db_id(raw: u64) -> Result<i64, ReadError> {
    i64::try_from(raw).map_err(|_| ReadError::OutOfRange)
}

/// Begins a transaction on `pool` with the site context set to `site` for this transaction
/// only. Shared by the read and the write side.
///
/// # Errors
///
/// [`ReadError::Database`] or [`ReadError::OutOfRange`].
pub async fn begin_for_site(
    pool: &PgPool,
    site: SiteId,
) -> Result<Transaction<'static, Postgres>, ReadError> {
    let site = db_id(site.get())?.to_string();
    let mut tx = pool.begin().await.map_err(|_| ReadError::Database)?;
    // qualified although the pool pins the search path (re-review, L2)
    sqlx::query!(
        "SELECT pg_catalog.set_config('bastion.site', $1, true)",
        site
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ReadError::Database)?;
    Ok(tx)
}

/// Begins a read-only transaction on `pool` that sees one snapshot for all its reads
/// (`REPEATABLE READ`), with the site context set to `site` for this transaction only. For
/// check transactions of the write side (ADR 0014, step 1): what was authorized and what is
/// read come from the same state. Takes no lock; read-only snapshot transactions never fail
/// on serialization.
///
/// # Errors
///
/// [`ReadError::Database`] or [`ReadError::OutOfRange`].
pub async fn begin_snapshot_for_site(
    pool: &PgPool,
    site: SiteId,
) -> Result<Transaction<'static, Postgres>, ReadError> {
    let site = db_id(site.get())?.to_string();
    let mut tx = pool.begin().await.map_err(|_| ReadError::Database)?;
    // must be the first statement of the transaction (before the snapshot is taken)
    sqlx::query!("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(|_| ReadError::Database)?;
    sqlx::query!(
        "SELECT pg_catalog.set_config('bastion.site', $1, true)",
        site
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| ReadError::Database)?;
    Ok(tx)
}

/// A saved page as delivery reads it. The values passed the firewall when they were saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPage {
    /// Title.
    pub title: String,
    /// Slug.
    pub slug: String,
    /// Teaser, if any.
    pub teaser: Option<String>,
    /// Link (external URL or `page:<id>`), if any.
    pub link: Option<String>,
    /// Layout.
    pub layout: String,
    /// Revision of the saved state.
    pub revision: u64,
}

/// Read-only access to saved pages.
#[derive(Debug, Clone)]
pub struct PageReader {
    pool: LocalPool,
}

impl PageReader {
    /// Reads through `pool`, which should connect as `bastion_delivery`.
    #[must_use]
    pub const fn new(pool: LocalPool) -> Self {
        Self { pool }
    }

    /// Whether the database answers a query without touching a table and without a site
    /// context (health status of Gatehouse, P0-26).
    ///
    /// # Errors
    ///
    /// [`ReadError::Database`].
    pub async fn ping(&self) -> Result<(), ReadError> {
        sqlx::query_scalar!(r#"SELECT 1 AS "one!""#)
            .fetch_one(self.pool.pool())
            .await
            .map(|_| ())
            .map_err(|_| ReadError::Database)
    }

    /// The saved page at the slug path `segments` below the site's root (empty: the root),
    /// resolved and read in one query (review P0-13, M4 and H2). `None` if a segment does not
    /// match, the page was never saved, or the path is deeper than the tree may be.
    ///
    /// # Errors
    ///
    /// [`ReadError`].
    pub async fn page_at(
        &self,
        site: SiteId,
        segments: &[&str],
    ) -> Result<Option<(PageId, StoredPage)>, ReadError> {
        if segments.len() > MAX_TREE_DEPTH {
            return Ok(None);
        }
        let site_id = db_id(site.get())?;
        let segments: Vec<String> = segments.iter().map(|s| (*s).to_owned()).collect();
        let mut tx = begin_for_site(self.pool.pool(), site).await?;
        let row = sqlx::query!(
            r#"WITH RECURSIVE path (page_id, depth) AS (
                   SELECT root_page, 0 FROM bastion.sites WHERE site_id = $1
                   UNION ALL
                   SELECT child.page_id, path.depth + 1
                   FROM path
                   JOIN bastion.pages child
                     ON child.site_id = $1
                    AND child.parent_id = path.page_id
                    AND child.slug = ($2::text[])[path.depth + 1]
                   WHERE path.depth < cardinality($2::text[])
               )
               SELECT page.page_id AS "page_id!", page.title AS "title!", page.slug AS "slug!",
                      page.teaser, page.link, page.layout AS "layout!",
                      page.revision AS "revision!"
               FROM path
               JOIN bastion.pages page ON page.site_id = $1 AND page.page_id = path.page_id
               WHERE path.depth = cardinality($2::text[]) AND page.revision IS NOT NULL"#,
            site_id,
            &segments,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ReadError::Database)?;
        tx.commit().await.map_err(|_| ReadError::Database)?;
        row.map(|row| {
            let page = PageId::new(u64::try_from(row.page_id).map_err(|_| ReadError::OutOfRange)?);
            Ok((
                page,
                StoredPage {
                    title: row.title,
                    slug: row.slug,
                    teaser: row.teaser,
                    link: row.link,
                    layout: row.layout,
                    revision: u64::try_from(row.revision).map_err(|_| ReadError::OutOfRange)?,
                },
            ))
        })
        .transpose()
    }

    /// The saved page, or `None` if it does not exist, was never saved, or belongs to
    /// another site.
    ///
    /// # Errors
    ///
    /// [`ReadError`].
    pub async fn page(&self, site: SiteId, page: PageId) -> Result<Option<StoredPage>, ReadError> {
        let mut tx = begin_for_site(self.pool.pool(), site).await?;
        let row = sqlx::query!(
            r#"SELECT title AS "title!", slug AS "slug!", teaser, link, layout AS "layout!",
                      revision AS "revision!"
               FROM bastion.pages
               WHERE site_id = $1 AND page_id = $2 AND revision IS NOT NULL"#,
            db_id(site.get())?,
            db_id(page.get())?,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ReadError::Database)?;
        tx.commit().await.map_err(|_| ReadError::Database)?;
        row.map(|row| {
            Ok(StoredPage {
                title: row.title,
                slug: row.slug,
                teaser: row.teaser,
                link: row.link,
                layout: row.layout,
                revision: u64::try_from(row.revision).map_err(|_| ReadError::OutOfRange)?,
            })
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn options(url: &str) -> PgConnectOptions {
        PgConnectOptions::from_str(url).unwrap()
    }

    #[test]
    fn only_an_unreachable_peer_is_tried_again() {
        // re-review P0-16 cluster, L3: the classification of the start retry
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
        ] {
            assert_eq!(
                Probe::of(&sqlx::Error::Io(Error::from(kind))),
                Probe::Unreachable,
                "{kind:?}"
            );
        }
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::Other,
            ErrorKind::PermissionDenied,
            ErrorKind::TimedOut,
        ] {
            assert_eq!(
                Probe::of(&sqlx::Error::Io(Error::from(kind))),
                Probe::Failed,
                "{kind:?}"
            );
        }
        for error in [
            sqlx::Error::Tls("certificate".into()),
            sqlx::Error::Protocol("unexpected".to_owned()),
            sqlx::Error::PoolTimedOut,
            sqlx::Error::Configuration("bad".into()),
        ] {
            assert_eq!(Probe::of(&error), Probe::Failed, "{error:?}");
        }
    }

    #[test]
    fn only_local_hosts_are_accepted() {
        for url in [
            "postgres://u@127.0.0.1/db",
            "postgres://u@localhost/db",
            "postgres://u@[::1]/db",
            "postgres:///db?host=/run/postgresql",
        ] {
            assert_eq!(check_local(&options(url)), Ok(()), "{url}");
        }
        for url in [
            "postgres://u@10.0.0.5/db",
            "postgres://u@db.example.org/db",
            "postgres://u@127.0.0.2/db",
            "postgres://u@localhost.example.org/db",
        ] {
            assert_eq!(
                check_local(&options(url)),
                Err(ConfigError::RemoteHost),
                "{url}"
            );
        }
    }

    /// Parts of `sql` that the session's `search_path` could resolve: calls not named with
    /// `pg_catalog.`, operators outside `OPERATOR(pg_catalog.…)`, casts, quoted identifiers,
    /// parentheses that open neither a call nor a subquery. String literals are skipped.
    fn search_path_dependent(sql: &str) -> Vec<String> {
        const OPERATOR_CHARS: &str = "=<>!~|+*/%^&@#-";
        // literals out, operators that are qualified out
        let mut text = String::new();
        for (index, part) in sql.split('\'').enumerate() {
            text.push_str(if index % 2 == 0 { part } else { " " });
        }
        let text = text.replace("OPERATOR(pg_catalog.=)", " AND ");
        let mut found = Vec::new();
        if text.contains('"') {
            found.push("quoted identifier".to_owned());
        }
        if text.contains("::") {
            found.push("cast".to_owned());
        }
        if let Some(op) = text.chars().find(|c| OPERATOR_CHARS.contains(*c)) {
            found.push(format!("unqualified operator {op}"));
        }
        for (at, _) in text.match_indices('(') {
            let before = text.get(..at).unwrap_or_default().trim_end();
            let name: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let after = text
                .get(at.saturating_add(1)..)
                .unwrap_or_default()
                .trim_start();
            let keyword = ["AND", "OR", "NOT", "SELECT", "WHERE"].contains(&name.as_str());
            if name.is_empty() || keyword {
                if !after.starts_with("SELECT") {
                    found.push(format!("parenthesis before {after:.20}"));
                }
            } else if !(name.starts_with("pg_catalog.") || name == "coalesce") {
                found.push(format!("unqualified call {name}"));
            }
        }
        found
    }

    /// Every function and operator in the release check resolves in `pg_catalog`, whatever the
    /// session's `search_path` (re-reviews of the release check, H1 and L1).
    #[test]
    fn the_release_check_names_pg_catalog_everywhere() {
        assert_eq!(search_path_dependent(RELEASE_CHECK), Vec::<String>::new());
        assert!(RELEASE_CHECK.matches("OPERATOR(pg_catalog.=)").count() >= 5);
        assert!(RELEASE_CHECK.matches("pg_catalog.").count() >= 10);
    }

    #[test]
    fn the_release_check_test_finds_what_the_search_path_could_resolve() {
        for sql in [
            "SELECT current_setting('x')",
            "SELECT current_setting ('x')",
            r#"SELECT "current_setting"('x')"#,
            "SELECT pg_catalog.now() = pg_catalog.now()",
            "SELECT 'a' <> 'b'",
            "SELECT 'a' || 'b' OPERATOR(pg_catalog.=) 'ab'",
            "SELECT '1'::text OPERATOR(pg_catalog.=) '1'",
            "SELECT pg_catalog.now() AND (pg_catalog.now())",
        ] {
            assert_ne!(search_path_dependent(sql), Vec::<String>::new(), "{sql}");
        }
        assert_eq!(
            search_path_dependent("SELECT (SELECT 'a=(b' OPERATOR(pg_catalog.=) 'c')"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn identifiers_beyond_the_database_range_are_refused() {
        assert_eq!(db_id(0), Ok(0));
        assert_eq!(db_id(u64::try_from(i64::MAX).unwrap()), Ok(i64::MAX));
        assert_eq!(db_id(u64::MAX), Err(ReadError::OutOfRange));
    }

    #[test]
    fn errors_show_only_generic_messages() {
        assert_eq!(ReadError::Database.to_string(), "content could not be read");
        assert_eq!(
            ConfigError::RemoteHost.to_string(),
            "database connection settings refused"
        );
    }
}
