//! PostgreSQL implementation of the write side (P0-11).
//!
//! # Security
//!
//! - A transaction is bound to one site: the site context for row-level security is set with
//!   `set_config('bastion.site', …, true)` (transaction-local), and the page tree is read and
//!   locked (`FOR NO KEY UPDATE` on the site row) in the same transaction. Write transactions
//!   of one site therefore run one after the other; two of them cannot both hold a shared
//!   lock and then deadlock when a tree change raises the version (review P0-13, L1). Tokens are issued only by
//!   [`PgTransaction::authorize`], with the transaction's brand, the store's policy and this
//!   tree (ADR 0007).
//! - Before writing, the token is re-checked against policy and tree (versions and decision
//!   basis), and the record's claims (site, schema, internal links) against the store.
//! - Slugs are unique among siblings by a database constraint, not by a check in Rust.
//! - Every write and its audit entry are in the same transaction; on any error the transaction
//!   is rolled back. A write that failed after touching the database poisons the transaction:
//!   it is rolled back even if the closure swallows the error and returns `Ok` (review P0-11,
//!   M1). Revision numbers come from a sequence and are never reused.
//! - Saving states the revision the editor started from; a concurrent save in between is a
//!   [`StoreError::Conflict`], never a silent overwrite (optimistic locking, review P0-11, M2).
//! - Only a [`LocalPool`] is accepted: local host (no TLS until P0-16) and connections
//!   without a preset site context.
//! - The connection should use the role `bastion_backend` (no table ownership, no
//!   `BYPASSRLS`); the migrations create the roles without login rights.
//! - SQL only through the `sqlx` macros, always parameterized (invariant I7).

use bastioncms_domain::TreeVersion;
use bastioncms_domain::{MAX_TREE_PAGES, PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep_read::{LocalPool, begin_for_site, db_id};
use bastioncms_portcullis::{PageRecord, PageSchema, Validated};
use bastioncms_warden::{
    Authorized, Brand, CreatePage, Denied, EditContent, Permission, PolicyEngine, with_brand_async,
};
use sqlx::migrate::Migrator;
use sqlx::{Postgres, Transaction};

use crate::audit_source::{AuditSource, source_names};
use crate::{AuditAction, Revision, StoreError, check_record, link_text, verify_token};

/// The migrations with their bookkeeping table named with its schema: Keep's pools pin the
/// search path to `pg_catalog` (keep-read, `LocalPool::connect`), where sqlx would otherwise
/// try to create it. `public` is where the table has always been, so existing databases keep
/// their history (the `dangerous_` in the name refers to changing it, which this does not).
static MIGRATOR: std::sync::LazyLock<Migrator> = std::sync::LazyLock::new(|| {
    let mut migrator = sqlx::migrate!();
    migrator.dangerous_set_table_name("public._sqlx_migrations");
    migrator
});

/// The schema migrations (`migrations/`), for the CLI (Mason).
///
/// # Security
///
/// Run only with the role `bastion_migrate` (or an administrative role during setup), never
/// with an application role.
#[must_use]
pub fn migrator() -> &'static Migrator {
    &MIGRATOR
}

fn database(_: sqlx::Error) -> StoreError {
    StoreError::Database
}

fn from_db(raw: i64) -> Result<u64, StoreError> {
    u64::try_from(raw).map_err(|_| StoreError::Database)
}

fn to_db(raw: u64) -> Result<i64, StoreError> {
    db_id(raw).map_err(|_| StoreError::UnknownPage)
}

/// The content store on PostgreSQL.
#[derive(Debug)]
pub struct PgContentStore {
    pool: LocalPool,
    policy: PolicyEngine,
    schema: PageSchema,
}

impl PgContentStore {
    /// A store on `pool` (role `bastion_backend`) with the authoritative policy and schema.
    #[must_use]
    pub const fn new(pool: LocalPool, policy: PolicyEngine, schema: PageSchema) -> Self {
        Self {
            pool,
            policy,
            schema,
        }
    }

    /// Runs `f` in a database transaction for `site`. The transaction is committed only if
    /// `f` returns `Ok`; otherwise it is rolled back. `f` may use its own error type (for
    /// example the hook pipeline's), as long as store errors convert into it.
    ///
    /// Tokens are used inside `f`:
    ///
    /// ```no_run
    /// use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
    /// use bastioncms_keep::{PgContentStore, StoreError};
    /// use bastioncms_warden::EditContent;
    ///
    /// async fn inside(store: &PgContentStore) -> Result<bool, StoreError> {
    ///     let site = SiteId::new(1);
    ///     store
    ///         .transaction(site, async |tx| {
    ///             Ok(tx
    ///                 .authorize::<EditContent>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1)))
    ///                 .is_ok())
    ///         })
    ///         .await
    /// }
    /// ```
    ///
    /// but cannot leave it (rustc: "lifetime may not live long enough"):
    ///
    /// ```compile_fail
    /// use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
    /// use bastioncms_keep::{PgContentStore, StoreError};
    /// use bastioncms_warden::EditContent;
    ///
    /// async fn escape(store: &PgContentStore) {
    ///     let site = SiteId::new(1);
    ///     let _token = store
    ///         .transaction(site, async |tx| {
    ///             tx.authorize::<EditContent>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1)))
    ///                 .map_err(|_| StoreError::NotPermitted)
    ///         })
    ///         .await;
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownSite`] if the site does not exist (or is hidden by row-level
    /// security), [`StoreError::TreeRefused`] if the stored tree is inconsistent,
    /// [`StoreError::Database`] (also when a write inside `f` failed in the database, even if
    /// `f` swallowed that error), or whatever `f` returns.
    pub async fn transaction<'s, R, E: From<StoreError>>(
        &'s self,
        site: SiteId,
        f: impl for<'b> AsyncFnOnce(&mut PgTransaction<'b, 's>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut tx = begin_for_site(self.pool.pool(), site)
            .await
            .map_err(|error| match error {
                bastioncms_keep_read::ReadError::OutOfRange => StoreError::UnknownSite,
                _ => StoreError::Database,
            })?;
        let tree = load_tree(&mut tx, site, SiteLock::ForWrite).await?;
        with_brand_async(async move |brand| {
            let mut unit = PgTransaction {
                tx,
                store: self,
                tree,
                brand,
                poisoned: false,
            };
            let value = f(&mut unit).await?;
            if unit.poisoned {
                // Dropping the transaction rolls it back.
                return Err(StoreError::Database.into());
            }
            unit.tx.commit().await.map_err(database)?;
            Ok(value)
        })
        .await
    }
}

/// Whether reading the tree locks the site row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiteLock {
    /// `FOR NO KEY UPDATE`: the tree cannot change until the transaction ends, and write
    /// transactions of the site run one after the other.
    ForWrite,
    /// No lock (check transactions, ADR 0014): other writes of the site do not wait.
    None,
}

/// Reads the site's tree, locking the site row as `lock` says.
async fn load_tree(
    tx: &mut Transaction<'static, Postgres>,
    site: SiteId,
    lock: SiteLock,
) -> Result<PageTree, StoreError> {
    let id = db_id(site.get()).map_err(|_| StoreError::UnknownSite)?;
    let row = match lock {
        SiteLock::ForWrite => sqlx::query!(
            "SELECT root_page, tree_version FROM bastion.sites WHERE site_id = $1
             FOR NO KEY UPDATE",
            id
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(database)?
        .map(|row| (row.root_page, row.tree_version)),
        SiteLock::None => sqlx::query!(
            "SELECT root_page, tree_version FROM bastion.sites WHERE site_id = $1",
            id
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(database)?
        .map(|row| (row.root_page, row.tree_version)),
    };
    let (root_page, tree_version) = row.ok_or(StoreError::UnknownSite)?;
    // One row more than a tree may hold, so an oversized tree is refused, not truncated.
    let limit = i64::try_from(MAX_TREE_PAGES).map_err(|_| StoreError::TreeRefused)?;
    let links = sqlx::query!(
        r#"SELECT page_id, parent_id AS "parent_id!" FROM bastion.pages
           WHERE site_id = $1 AND parent_id IS NOT NULL
           LIMIT $2"#,
        id,
        limit
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(database)?;
    let links = links
        .into_iter()
        .map(|link| {
            Ok((
                PageId::new(from_db(link.page_id)?),
                PageId::new(from_db(link.parent_id)?),
            ))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    PageTree::from_links(
        site,
        PageId::new(from_db(root_page)?),
        TreeVersion::new(from_db(tree_version)?),
        links,
    )
    .map_err(|_| StoreError::TreeRefused)
}

/// A database transaction for one site. Tokens carry the transaction's brand `'b`.
pub struct PgTransaction<'b, 's> {
    tx: Transaction<'static, Postgres>,
    store: &'s PgContentStore,
    tree: PageTree,
    brand: Brand<'b>,
    /// A write failed after it reached the database; the transaction must not commit.
    poisoned: bool,
}

impl core::fmt::Debug for PgTransaction<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PgTransaction")
            .field("site", &self.tree.site())
            .finish_non_exhaustive()
    }
}

impl<'b> PgTransaction<'b, '_> {
    /// Asks the store's policy whether `principal` may perform `P` on `resource`, using the
    /// tree read in this transaction. Resources of other sites are refused.
    ///
    /// # Errors
    ///
    /// [`Denied::NotPermitted`].
    pub fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        if resource.site() != Some(self.tree.site()) {
            return Err(Denied::NotPermitted);
        }
        self.store
            .policy
            .authorize::<P>(self.brand, &self.tree, principal, resource)
    }

    /// The page tree of the transaction's site, as read (and locked) in this transaction.
    #[must_use]
    pub const fn tree(&self) -> &PageTree {
        &self.tree
    }

    /// The authoritative policy (tests only: decisions go through tokens).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn policy(&self) -> &PolicyEngine {
        &self.store.policy
    }

    /// Stores the record of the page the token was issued for. `expected` is the revision
    /// the editor started from (`None` for a page that was never saved).
    ///
    /// # Errors
    ///
    /// As [`PgTransaction::save_page_attributed`].
    pub async fn save_page(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
    ) -> Result<Revision, StoreError> {
        self.save_page_attributed(auth, record, expected, &[]).await
    }

    /// Stores the record of the page the token was issued for, recording in the audit entry
    /// which extensions changed which fields.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of the token; [`StoreError::SiteMismatch`],
    /// [`StoreError::StaleSchema`], [`StoreError::UnknownLinkTarget`] for the record;
    /// [`StoreError::Conflict`] if the page was saved since `expected`;
    /// [`StoreError::SlugTaken`]; [`StoreError::TooManySources`]; [`StoreError::Database`].
    /// An error after the first database write poisons the transaction, as does dropping
    /// the future before it completes.
    pub async fn save_page_attributed(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        let sources = source_names(sources)?;
        let (site, page) = verify_token(auth, &self.store.policy, &self.tree)?;
        let record = record.into_inner();
        check_record(&record, &self.store.schema, &self.tree)?;
        // Every conversion happens before the first write (review P0-11, M1).
        let write = PageWrite {
            site: to_db(site.get())?,
            page: to_db(page.get())?,
            principal: to_db(auth.principal().get())?,
            permission: auth.permission_name(),
            // a revision beyond the database range was never stored: a conflict, as in the
            // in-memory store
            expected: expected
                .map(|revision| to_db(revision.get()).map_err(|_| StoreError::Conflict))
                .transpose()?,
            title: record.title().as_str().to_owned(),
            slug: record.slug().as_str().to_owned(),
            teaser: record.teaser().map(|teaser| teaser.as_str().to_owned()),
            link: record.link().map(link_text),
            layout: record.layout().to_owned(),
            sources,
        };
        // Poisoned while the write runs: if the future is dropped between the page update
        // and the audit entry (timeout, `select!`), the transaction is not committed
        // (security review P0-18, M1).
        let poisoned_before = core::mem::replace(&mut self.poisoned, true);
        let result = self.write_page(write).await;
        if result.is_ok() {
            self.poisoned = poisoned_before;
        }
        result
    }

    /// Creates an empty page below the token's page (the parent). The tree of this
    /// transaction changes, so tokens issued before no longer match it.
    ///
    /// # Errors
    ///
    /// As [`Self::create_page_attributed`].
    pub async fn create_page(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
    ) -> Result<Revision, StoreError> {
        self.create_page_attributed(auth, page, &[]).await
    }

    /// [`Self::create_page`], with the sources of the change recorded in the audit entry
    /// (e.g. [`AuditSource::cli`]).
    ///
    /// # Errors
    ///
    /// [`StoreError::TooManySources`]; any [`StoreError`] from the re-check of the token;
    /// [`StoreError::TreeRefused`] if the page exists or the tree would grow too deep or too
    /// large; [`StoreError::Database`]. An error after the first database write poisons the
    /// transaction.
    pub async fn create_page_attributed(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        let sources = source_names(sources)?;
        let (site, parent) = verify_token(auth, &self.store.policy, &self.tree)?;
        let mut tree = self.tree.clone();
        tree.insert(page, parent)
            .map_err(|_| StoreError::TreeRefused)?;
        let ids = (
            to_db(site.get())?,
            to_db(page.get())?,
            to_db(parent.get())?,
            to_db(auth.principal().get())?,
        );
        // Poisoned while the insert runs, as in `save_page_attributed` (review P0-18, M1).
        let poisoned_before = core::mem::replace(&mut self.poisoned, true);
        let revision = self
            .insert_page(ids, auth.permission_name(), &sources)
            .await?;
        self.poisoned = poisoned_before;
        // The database trigger raised the tree version by one, like `insert`.
        self.tree = tree;
        Ok(revision)
    }

    async fn insert_page(
        &mut self,
        (site, page, parent, principal): (i64, i64, i64, i64),
        permission: &'static str,
        sources: &[String],
    ) -> Result<Revision, StoreError> {
        sqlx::query!(
            "INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, $2, $3)",
            site,
            page,
            parent
        )
        .execute(&mut *self.tx)
        .await
        .map_err(database)?;
        audit(
            &mut self.tx,
            site,
            principal,
            AuditAction::CreatePage {
                parent: PageId::new(from_db(parent)?),
            },
            permission,
            page,
            sources,
        )
        .await
    }

    async fn write_page(&mut self, write: PageWrite) -> Result<Revision, StoreError> {
        let revision = sqlx::query_scalar!(r#"SELECT nextval('bastion.revisions') AS "revision!""#)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(database)?;
        let updated = sqlx::query!(
            "UPDATE bastion.pages
             SET title = $3, slug = $4, teaser = $5, link = $6, layout = $7, revision = $8
             WHERE site_id = $1 AND page_id = $2 AND revision IS NOT DISTINCT FROM $9",
            write.site,
            write.page,
            write.title,
            write.slug,
            write.teaser,
            write.link,
            write.layout,
            revision,
            write.expected,
        )
        .execute(&mut *self.tx)
        .await
        .map_err(|error| match error {
            sqlx::Error::Database(db) if db.is_unique_violation() => StoreError::SlugTaken,
            _ => StoreError::Database,
        })?;
        // The page exists (it is part of the tree read in this transaction), so no row means
        // it was saved since `expected`.
        if updated.rows_affected() != 1 {
            return Err(StoreError::Conflict);
        }
        sqlx::query!(
            "INSERT INTO bastion.audit
               (site_id, principal, action, permission, page_id, revision, sources,
                base_revision)
             VALUES ($1, $2, $8, $3, $4, $5, $6, $7)",
            write.site,
            write.principal,
            write.permission,
            write.page,
            revision,
            &write.sources,
            write.expected,
            AuditAction::SavePage { base: None }.name(),
        )
        .execute(&mut *self.tx)
        .await
        .map_err(database)?;
        Ok(Revision(from_db(revision)?))
    }
}

/// Takes a revision number and writes an audit entry.
async fn audit(
    tx: &mut Transaction<'static, Postgres>,
    site: i64,
    principal: i64,
    action: AuditAction,
    permission: &'static str,
    page: i64,
    sources: &[String],
) -> Result<Revision, StoreError> {
    let revision = sqlx::query_scalar!(r#"SELECT nextval('bastion.revisions') AS "revision!""#)
        .fetch_one(&mut **tx)
        .await
        .map_err(database)?;
    sqlx::query!(
        "INSERT INTO bastion.audit
           (site_id, principal, action, permission, page_id, revision, sources)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        site,
        principal,
        action.name(),
        permission,
        page,
        revision,
        sources,
    )
    .execute(&mut **tx)
    .await
    .map_err(database)?;
    Ok(Revision(from_db(revision)?))
}

/// Everything a page write sends to the database, converted before the first write.
struct PageWrite {
    site: i64,
    page: i64,
    principal: i64,
    permission: &'static str,
    expected: Option<i64>,
    title: String,
    slug: String,
    teaser: Option<String>,
    link: Option<String>,
    layout: String,
    sources: Vec<String>,
}

mod check;
mod setup;

pub use check::PgCheck;
pub use setup::{PgAdmin, PgSetup};

#[cfg(test)]
#[path = "pg_tests.rs"]
mod integration;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_integers_convert_without_wrapping() {
        assert_eq!(from_db(5), Ok(5));
        assert_eq!(from_db(-1), Err(StoreError::Database));
        assert_eq!(to_db(5), Ok(5));
        assert_eq!(to_db(u64::MAX), Err(StoreError::UnknownPage));
    }
}
