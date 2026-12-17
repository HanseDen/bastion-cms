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
//! - Until TLS is built in (P0-16), only connections to the local machine are accepted
//!   ([`check_local`]).
//! - SQL only through the `sqlx` macros, always parameterized (invariant I7). One exception:
//!   the constant release check of the pool, see `RELEASE_CHECK`.

use bastioncms_domain::{MAX_TREE_DEPTH, PageId, SiteId};
pub use sqlx::postgres::PgConnectOptions;
use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Row, Transaction};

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
    /// The database host is not the local machine; without TLS (until P0-16) the connection
    /// would cross the network unencrypted.
    RemoteHost,
    /// No connection could be made, or a new connection already carries a site context (a
    /// default from the role, the database or the connection options would make queries
    /// without context see that site instead of nothing).
    Connect,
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

/// A connection pool to a database on the local machine whose connections start without a
/// site context, and are closed instead of reused if they come back with one. The only way to give Keep a database (review P0-11, L1 and L2).
#[derive(Debug, Clone)]
pub struct LocalPool(PgPool);

impl LocalPool {
    /// Connects with at most `max_connections` connections.
    ///
    /// # Errors
    ///
    /// [`ConfigError::RemoteHost`] before anything is sent over the network;
    /// [`ConfigError::Connect`] if the database is unreachable or a fresh connection has a
    /// site context.
    pub async fn connect(
        options: PgConnectOptions,
        max_connections: u32,
    ) -> Result<Self, ConfigError> {
        check_local(&options)?;
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(CONNECT_TIMEOUT)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    let preset = sqlx::query_scalar!(
                        r#"SELECT coalesce(current_setting('bastion.site', true), '') AS "site!""#
                    )
                    .fetch_one(&mut *connection)
                    .await?;
                    if preset.is_empty() {
                        Ok(())
                    } else {
                        Err(sqlx::Error::Protocol("site context preset".to_owned()))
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
/// session role unchanged (`SET ROLE`), triggers active (`session_replication_role`). Not a
/// full session reset: other session settings, temporary tables and, once used, session-level
/// advisory locks are not checked (review of the release check, N2; advisory locks with P0-21).
/// `DISCARD ALL` is not an option, it drops the statements sqlx has prepared.
const RELEASE_CHECK: &str = "SELECT coalesce(current_setting('bastion.site', true), '') = '' \
     AND statement_timestamp() = transaction_timestamp() \
     AND pg_catalog.pg_current_xact_id_if_assigned() IS NULL \
     AND current_user = session_user \
     AND current_setting('session_replication_role') = 'origin'";

/// Whether a returned connection may be reused: no site context, no open transaction, no
/// changed session role. A database error or `false` closes it gracefully; a broken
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
    sqlx::query!("SELECT set_config('bastion.site', $1, true)", site)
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
