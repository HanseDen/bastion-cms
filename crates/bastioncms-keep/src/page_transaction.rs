//! The contract both content stores fulfil for writing pages (ADR 0010).

use core::future::Future;

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{PageRecord, Validated};
use bastioncms_warden::{Authorized, CreatePage, Denied, EditContent, Permission, PolicyEngine};

use crate::{AuditSource, PgTransaction, Revision, StoreError, Transaction};

mod sealed {
    /// Only the stores of this crate implement [`super::PageTransaction`].
    pub trait Sealed {}
}

/// What a write workflow (such as the hook pipeline of Casemate) needs from a store
/// transaction, implemented the same way by [`Transaction`] (in memory) and
/// [`PgTransaction`] (PostgreSQL). A shared contract test checks both (CLAUDE.md,
/// Code-Struktur, L).
///
/// # Security
///
/// The trait is sealed: only this crate implements it, so no caller can hand a workflow a
/// "store" that issues tokens from a policy of its own or skips the re-checks of a write.
/// Implementing it elsewhere does not compile:
///
/// ```compile_fail,E0277
/// use bastioncms_keep::PageTransaction;
///
/// struct Fake;
/// impl<'b> PageTransaction<'b> for Fake {
///     # fn authorize<P: bastioncms_warden::Permission>(&self, _: bastioncms_domain::PrincipalId, _: bastioncms_domain::ResourceRef) -> Result<bastioncms_warden::Authorized<'b, P>, bastioncms_warden::Denied> { todo!() }
///     # fn site_tree(&self, _: bastioncms_domain::SiteId) -> Option<&bastioncms_domain::PageTree> { todo!() }
///     # fn policy(&self) -> &bastioncms_warden::PolicyEngine { todo!() }
///     # async fn save(&mut self, _: &bastioncms_warden::Authorized<'b, bastioncms_warden::EditContent>, _: bastioncms_portcullis::Validated<bastioncms_portcullis::PageRecord>, _: Option<bastioncms_keep::Revision>, _: &[bastioncms_keep::AuditSource]) -> Result<bastioncms_keep::Revision, bastioncms_keep::StoreError> { todo!() }
///     # async fn create(&mut self, _: &bastioncms_warden::Authorized<'b, bastioncms_warden::CreatePage>, _: bastioncms_domain::PageId, _: &[bastioncms_keep::AuditSource]) -> Result<bastioncms_keep::Revision, bastioncms_keep::StoreError> { todo!() }
/// }
/// ```
///
/// Every write re-checks its token against the store's own state (ADR 0007); `save` refuses
/// a record when the page was saved since `expected` ([`StoreError::Conflict`]), in both
/// stores.
///
/// A write happens when its future is awaited, in both stores. Treat a failed or abandoned
/// write as the end of the transaction: PostgreSQL rolls the transaction back even if the
/// caller swallows the error or drops the future (security review P0-18, M1); in the
/// in-memory store a failed write changes nothing, so there is nothing to roll back.
pub trait PageTransaction<'b>: sealed::Sealed + Send {
    /// Asks the store's policy whether `principal` may perform `P` on `resource`.
    ///
    /// # Errors
    ///
    /// [`Denied`] if the policy refuses or the site is not the transaction's.
    fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied>;

    /// The authoritative tree of `site` as seen by this transaction; `None` for a site the
    /// transaction does not cover.
    fn site_tree(&self, site: SiteId) -> Option<&PageTree>;

    /// The authoritative policy.
    fn policy(&self) -> &PolicyEngine;

    /// Saves the record of the token's page; `expected` is the revision the editor started
    /// from (`None` for a page never saved), `sources` go into the audit entry.
    fn save(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
        sources: &[AuditSource],
    ) -> impl Future<Output = Result<Revision, StoreError>> + Send;

    /// Creates an empty page below the token's page; `sources` go into the audit entry.
    fn create(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
        sources: &[AuditSource],
    ) -> impl Future<Output = Result<Revision, StoreError>> + Send;
}

impl sealed::Sealed for Transaction<'_, '_> {}

impl<'b> PageTransaction<'b> for Transaction<'b, '_> {
    fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        Transaction::authorize(self, principal, resource)
    }

    fn site_tree(&self, site: SiteId) -> Option<&PageTree> {
        self.tree(site)
    }

    fn policy(&self) -> &PolicyEngine {
        Transaction::policy(self)
    }

    // Written when awaited, as in PostgreSQL (security review P0-18, L1).
    async fn save(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        self.save_page_attributed(auth, record, expected, sources)
    }

    async fn create(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        self.create_page_attributed(auth, page, sources)
    }
}

impl sealed::Sealed for PgTransaction<'_, '_> {}

impl<'b> PageTransaction<'b> for PgTransaction<'b, '_> {
    fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        PgTransaction::authorize(self, principal, resource)
    }

    fn site_tree(&self, site: SiteId) -> Option<&PageTree> {
        let tree = self.tree();
        (tree.site() == site).then_some(tree)
    }

    fn policy(&self) -> &PolicyEngine {
        PgTransaction::policy(self)
    }

    fn save(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
        sources: &[AuditSource],
    ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.save_page_attributed(auth, record, expected, sources)
    }

    fn create(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
        sources: &[AuditSource],
    ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.create_page_attributed(auth, page, sources)
    }
}
