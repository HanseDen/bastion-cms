//! Check transactions on PostgreSQL (ADR 0014, step 1).

use bastioncms_domain::{PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep_read::begin_snapshot_for_site;
use bastioncms_warden::{
    Authorized, Brand, Denied, EditContent, Permission, PolicyEngine, ReadDraft, with_brand_async,
};
use sqlx::{Postgres, Transaction};

use super::{PgContentStore, SiteLock, database, from_db, load_tree, to_db};
use crate::{Revision, StoreError, StoredPage, verify_token};

impl PgContentStore {
    /// Runs `f` in a check transaction for `site` (ADR 0014, step 1): read-only in the
    /// database, one snapshot for all reads, and the site row is not locked, so other writes
    /// of the site do not wait for it. Tokens are used inside `f` and cannot leave it, as with
    /// [`PgContentStore::transaction`]; they carry the check's own brand and do not fit a
    /// write transaction.
    ///
    /// # Security
    ///
    /// All reads of a check see the state committed when it began (`REPEATABLE READ`): the
    /// tree a token was decided on and the content read with it belong together (security
    /// review of the check, M1). The state may change right after; whatever a check decided
    /// must be decided again by the write (ADR 0014, step 3). A failed read ends the check
    /// with an error even if `f` swallowed it (no decision on incomplete data).
    ///
    /// A token of a check does not fit a write transaction, even one opened inside the
    /// check (rustc: "lifetime may not live long enough"):
    ///
    /// ```compile_fail
    /// use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
    /// use bastioncms_keep::{PgContentStore, StoreError};
    /// use bastioncms_warden::EditContent;
    ///
    /// fn record() -> bastioncms_portcullis::Validated<bastioncms_portcullis::PageRecord> { todo!() }
    ///
    /// async fn smuggle(store: &PgContentStore) {
    ///     let site = SiteId::new(1);
    ///     let _ = store
    ///         .check(site, async |rx| {
    ///             let token = rx
    ///                 .authorize::<EditContent>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1)))
    ///                 .map_err(|_| StoreError::NotPermitted)?;
    ///             store
    ///                 .transaction(site, async |tx| tx.save_page(&token, record(), None).await)
    ///                 .await
    ///         })
    ///         .await;
    /// }
    /// ```
    ///
    /// Nor can it leave the check:
    ///
    /// ```compile_fail
    /// use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
    /// use bastioncms_keep::{PgContentStore, StoreError};
    /// use bastioncms_warden::EditContent;
    ///
    /// async fn escape(store: &PgContentStore) {
    ///     let site = SiteId::new(1);
    ///     let _token = store
    ///         .check(site, async |rx| {
    ///             rx.authorize::<EditContent>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1)))
    ///                 .map_err(|_| StoreError::NotPermitted)
    ///         })
    ///         .await;
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`PgContentStore::transaction`], or whatever `f` returns.
    pub async fn check<'s, R, E: From<StoreError>>(
        &'s self,
        site: SiteId,
        f: impl for<'b> AsyncFnOnce(&mut PgCheck<'b, 's>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut tx = begin_snapshot_for_site(self.pool.pool(), site)
            .await
            .map_err(|error| match error {
                bastioncms_keep_read::ReadError::OutOfRange => StoreError::UnknownSite,
                _ => StoreError::Database,
            })?;
        let tree = load_tree(&mut tx, site, SiteLock::None).await?;
        with_brand_async(async move |brand| {
            let mut check = PgCheck {
                tx,
                store: self,
                tree,
                brand,
                failed: false,
            };
            let value = f(&mut check).await?;
            if check.failed {
                return Err(StoreError::Database.into());
            }
            check.tx.commit().await.map_err(database)?;
            Ok(value)
        })
        .await
    }
}

/// A read-only database transaction for one site, without the site's lock. Tokens carry the
/// check's brand `'b`.
pub struct PgCheck<'b, 's> {
    pub(super) tx: Transaction<'static, Postgres>,
    store: &'s PgContentStore,
    tree: PageTree,
    brand: Brand<'b>,
    /// A read failed in the database; the check must not end with `Ok`.
    failed: bool,
}

impl core::fmt::Debug for PgCheck<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PgCheck")
            .field("site", &self.tree.site())
            .finish_non_exhaustive()
    }
}

impl<'b> PgCheck<'b, '_> {
    fn fail(&mut self, error: sqlx::Error) -> StoreError {
        self.failed = true;
        database(error)
    }

    /// As [`super::PgTransaction::authorize`], with the check's brand and tree.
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

    /// The page tree of the check's site, as read (without lock) in this check.
    #[must_use]
    pub const fn tree(&self) -> &PageTree {
        &self.tree
    }

    /// The authoritative policy.
    #[must_use]
    pub const fn policy(&self) -> &PolicyEngine {
        &self.store.policy
    }

    /// The revision of the stored state of the token's page; `None` if it was never saved.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of the token; [`StoreError::Database`].
    pub async fn revision(
        &mut self,
        auth: &Authorized<'b, EditContent>,
    ) -> Result<Option<Revision>, StoreError> {
        let (site, page) = verify_token(auth, &self.store.policy, &self.tree)?;
        let revision = sqlx::query_scalar!(
            "SELECT revision FROM bastion.pages WHERE site_id = $1 AND page_id = $2",
            to_db(site.get())?,
            to_db(page.get())?,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|error| self.fail(error))?
        .flatten();
        revision
            .map(|revision| from_db(revision).map(Revision))
            .transpose()
    }

    /// The stored state of the token's page; `None` if it was never saved.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of the token; [`StoreError::Database`].
    pub async fn stored_page(
        &mut self,
        auth: &Authorized<'b, ReadDraft>,
    ) -> Result<Option<StoredPage>, StoreError> {
        let (site, page) = verify_token(auth, &self.store.policy, &self.tree)?;
        let row = sqlx::query!(
            r#"SELECT title AS "title!", slug AS "slug!", teaser, link, layout AS "layout!",
                      revision AS "revision!"
               FROM bastion.pages
               WHERE site_id = $1 AND page_id = $2 AND revision IS NOT NULL"#,
            to_db(site.get())?,
            to_db(page.get())?,
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(|error| self.fail(error))?;
        row.map(|row| {
            Ok(StoredPage {
                title: row.title,
                slug: row.slug,
                teaser: row.teaser,
                link: row.link,
                layout: row.layout,
                revision: from_db(row.revision)?,
            })
        })
        .transpose()
    }
}
