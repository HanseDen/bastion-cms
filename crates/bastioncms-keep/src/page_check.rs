//! The contract both content stores fulfil for check transactions (ADR 0014, step 1).

use core::future::Future;

use bastioncms_domain::{PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_warden::{Authorized, Denied, EditContent, Permission, PolicyEngine, ReadDraft};

use crate::{Check, PgCheck, Revision, StoreError, StoredPage};

mod sealed {
    /// Only the stores of this crate implement [`super::PageCheck`].
    pub trait Sealed {}
}

/// What step 1 of the hook pipeline (Casemate, ADR 0014) needs from a store: deciding,
/// validating and reading, without writing and without locking the site. Implemented the
/// same way by [`Check`] (in memory) and [`PgCheck`] (PostgreSQL); a shared contract test
/// checks both.
///
/// # Security
///
/// Sealed like [`crate::PageTransaction`]: no caller can hand the pipeline a "store" with a
/// policy of its own. Implementing it elsewhere does not compile:
///
/// ```compile_fail,E0277
/// use bastioncms_keep::PageCheck;
///
/// struct Fake;
/// impl<'b> PageCheck<'b> for Fake {
///     # fn authorize<P: bastioncms_warden::Permission>(&self, _: bastioncms_domain::PrincipalId, _: bastioncms_domain::ResourceRef) -> Result<bastioncms_warden::Authorized<'b, P>, bastioncms_warden::Denied> { todo!() }
///     # fn site_tree(&self, _: bastioncms_domain::SiteId) -> Option<&bastioncms_domain::PageTree> { todo!() }
///     # fn policy(&self) -> &bastioncms_warden::PolicyEngine { todo!() }
///     # async fn revision(&mut self, _: &bastioncms_warden::Authorized<'b, bastioncms_warden::EditContent>) -> Result<Option<bastioncms_keep::Revision>, bastioncms_keep::StoreError> { todo!() }
///     # async fn stored_page(&mut self, _: &bastioncms_warden::Authorized<'b, bastioncms_warden::ReadDraft>) -> Result<Option<bastioncms_keep::StoredPage>, bastioncms_keep::StoreError> { todo!() }
/// }
/// ```
///
/// A check has no write operation and writes no audit entry; with PostgreSQL its
/// transaction is also read-only in the database. Whatever a check decided is a snapshot:
/// a write must authorize and validate again in its own transaction (ADR 0014, step 3).
/// Tokens of a check carry its brand and do not fit a write transaction.
pub trait PageCheck<'b>: sealed::Sealed + Send {
    /// Asks the store's policy whether `principal` may perform `P` on `resource`.
    ///
    /// # Errors
    ///
    /// [`Denied`] if the policy refuses or the site is not the check's.
    fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied>;

    /// The tree of `site` as seen by this check; `None` for a site it does not cover.
    fn site_tree(&self, site: SiteId) -> Option<&PageTree>;

    /// The authoritative policy.
    fn policy(&self) -> &PolicyEngine;

    /// The revision of the stored state of the token's page; `None` if it was never saved.
    fn revision(
        &mut self,
        auth: &Authorized<'b, EditContent>,
    ) -> impl Future<Output = Result<Option<Revision>, StoreError>> + Send;

    /// The stored state of the token's page; `None` if it was never saved. Needs the right to
    /// read drafts, not only to edit.
    fn stored_page(
        &mut self,
        auth: &Authorized<'b, ReadDraft>,
    ) -> impl Future<Output = Result<Option<StoredPage>, StoreError>> + Send;
}

impl sealed::Sealed for Check<'_, '_> {}

impl<'b> PageCheck<'b> for Check<'b, '_> {
    fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        Check::authorize(self, principal, resource)
    }

    fn site_tree(&self, site: SiteId) -> Option<&PageTree> {
        self.tree(site)
    }

    fn policy(&self) -> &PolicyEngine {
        Check::policy(self)
    }

    async fn revision(
        &mut self,
        auth: &Authorized<'b, EditContent>,
    ) -> Result<Option<Revision>, StoreError> {
        Check::revision(self, auth)
    }

    async fn stored_page(
        &mut self,
        auth: &Authorized<'b, ReadDraft>,
    ) -> Result<Option<StoredPage>, StoreError> {
        Check::stored_page(self, auth)
    }
}

impl sealed::Sealed for PgCheck<'_, '_> {}

impl<'b> PageCheck<'b> for PgCheck<'b, '_> {
    fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        PgCheck::authorize(self, principal, resource)
    }

    fn site_tree(&self, site: SiteId) -> Option<&PageTree> {
        let tree = self.tree();
        (tree.site() == site).then_some(tree)
    }

    fn policy(&self) -> &PolicyEngine {
        PgCheck::policy(self)
    }

    fn revision(
        &mut self,
        auth: &Authorized<'b, EditContent>,
    ) -> impl Future<Output = Result<Option<Revision>, StoreError>> + Send {
        PgCheck::revision(self, auth)
    }

    fn stored_page(
        &mut self,
        auth: &Authorized<'b, ReadDraft>,
    ) -> impl Future<Output = Result<Option<StoredPage>, StoreError>> + Send {
        PgCheck::stored_page(self, auth)
    }
}
