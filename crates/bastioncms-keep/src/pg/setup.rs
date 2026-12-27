//! Setup operations of the operator (ADR 0011): creating sites, with a token for the
//! installation, through the role `bastion_setup`.

use bastioncms_domain::{PageId, PrincipalId, SiteId};
use bastioncms_keep_read::{LocalPool, begin_for_site};
use bastioncms_warden::{
    Authorized, Brand, CreateSite, Denied, Permission, PolicyEngine, with_brand_async,
};

use super::{audit, database, to_db};
use crate::audit_source::{AuditSource, source_names};
use crate::{Revision, StoreError, verify_installation_token};

/// Setup access of the operator, through a pool of the role `bastion_setup`, with the
/// authoritative policy.
///
/// # Security
///
/// Only the CLI (Mason) uses this. The role owns no table and cannot change content or the
/// audit; the application roles cannot create sites. Every operation needs a token for the
/// installation from this access's policy and is audited with its principal (invariants I4,
/// I13).
#[derive(Debug)]
pub struct PgAdmin {
    pool: LocalPool,
    policy: PolicyEngine,
}

impl PgAdmin {
    /// Operator access through `pool` (role `bastion_setup`), deciding with `policy`.
    #[must_use]
    pub const fn new(pool: LocalPool, policy: PolicyEngine) -> Self {
        Self { pool, policy }
    }

    /// Runs `f` with a fresh brand; tokens for the installation are issued and used inside.
    ///
    /// # Errors
    ///
    /// Whatever `f` returns.
    pub async fn setup<R, E>(
        &self,
        f: impl for<'b> AsyncFnOnce(&mut PgSetup<'b, '_>) -> Result<R, E>,
    ) -> Result<R, E> {
        with_brand_async(async |brand| {
            let mut unit = PgSetup { admin: self, brand };
            f(&mut unit).await
        })
        .await
    }
}

/// A unit of setup work. Tokens carry its brand `'b`.
#[derive(Debug)]
pub struct PgSetup<'b, 'a> {
    admin: &'a PgAdmin,
    brand: Brand<'b>,
}

impl<'b> PgSetup<'b, '_> {
    /// Asks the policy whether `principal` may perform `P` on the installation; only grants
    /// with `Scope::Installation` count.
    ///
    /// # Errors
    ///
    /// [`Denied::NotPermitted`] if the policy refuses.
    pub fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
    ) -> Result<Authorized<'b, P>, Denied> {
        self.admin
            .policy
            .authorize_installation(self.brand, principal)
    }

    /// Creates a site with its root page; `sources` go into the audit entry, whose
    /// principal is the token's.
    ///
    /// A site cannot be created without a token for the installation:
    ///
    /// ```compile_fail,E0061
    /// use bastioncms_domain::{PageId, SiteId};
    /// use bastioncms_keep::PgSetup;
    ///
    /// async fn sneak(setup: &PgSetup<'_, '_>) {
    ///     let _ = setup.create_site(SiteId::new(1), PageId::new(1), &[]).await;
    /// }
    /// ```
    ///
    /// nor with a token for another permission:
    ///
    /// ```compile_fail,E0308
    /// use bastioncms_domain::{PageId, PrincipalId, SiteId};
    /// use bastioncms_keep::PgSetup;
    /// use bastioncms_warden::EditContent;
    ///
    /// async fn sneak(setup: &PgSetup<'_, '_>) {
    ///     let auth = setup.authorize::<EditContent>(PrincipalId::new(1000)).unwrap();
    ///     let _ = setup.create_site(&auth, SiteId::new(1), PageId::new(1), &[]).await;
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of the token; [`StoreError::SiteExists`] if the
    /// site exists; [`StoreError::UnknownSite`] for an identifier beyond the database range;
    /// [`StoreError::TooManySources`]; [`StoreError::Database`].
    pub async fn create_site(
        &self,
        auth: &Authorized<'b, CreateSite>,
        site: SiteId,
        root: PageId,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        verify_installation_token(auth, &self.admin.policy)?;
        let sources = source_names(sources)?;
        let mut tx =
            begin_for_site(self.admin.pool.pool(), site)
                .await
                .map_err(|error| match error {
                    bastioncms_keep_read::ReadError::OutOfRange => StoreError::UnknownSite,
                    _ => StoreError::Database,
                })?;
        let (site, root, by) = (
            to_db(site.get()).map_err(|_| StoreError::UnknownSite)?,
            to_db(root.get())?,
            to_db(auth.principal().get())?,
        );
        sqlx::query!(
            "INSERT INTO bastion.sites (site_id, root_page) VALUES ($1, $2)",
            site,
            root
        )
        .execute(&mut *tx)
        .await
        .map_err(|error| match error {
            sqlx::Error::Database(db) if db.is_unique_violation() => StoreError::SiteExists,
            _ => StoreError::Database,
        })?;
        sqlx::query!(
            "INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, $2, NULL)",
            site,
            root
        )
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        let revision = audit(
            &mut tx,
            site,
            by,
            crate::AuditAction::AddSite,
            auth.permission_name(),
            root,
            &sources,
        )
        .await?;
        tx.commit().await.map_err(database)?;
        Ok(revision)
    }
}
