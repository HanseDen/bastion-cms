//! Check transactions of the in-memory store (ADR 0014, step 1).

use bastioncms_domain::{PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_warden::{
    Authorized, Brand, Denied, EditContent, Permission, PolicyEngine, ReadDraft,
};

use super::InMemoryContentStore;
use crate::{Revision, StoreError, StoredPage, stored_page_of};

/// A check transaction of the in-memory store: it reads, it never writes. Tokens carry the
/// check's brand `'b`.
///
/// # Security
///
/// The check borrows the store immutably, so nothing can change it while the check runs, and
/// it has no write operation (no audit entry either). Its tokens do not fit a write
/// transaction, whose brand differs.
#[derive(Debug)]
pub struct Check<'b, 's> {
    store: &'s InMemoryContentStore,
    site: SiteId,
    brand: Brand<'b>,
}

impl<'b, 's> Check<'b, 's> {
    pub(super) const fn new(
        store: &'s InMemoryContentStore,
        site: SiteId,
        brand: Brand<'b>,
    ) -> Self {
        Self { store, site, brand }
    }

    /// As [`crate::Transaction::authorize`], with the check's brand. Resources of other
    /// sites than the check's are refused.
    ///
    /// # Errors
    ///
    /// [`Denied::NotPermitted`] if the policy refuses or the site is not the check's.
    pub fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        let tree = resource
            .site()
            .filter(|site| *site == self.site)
            .and_then(|site| self.store.trees.get(&site))
            .ok_or(Denied::NotPermitted)?;
        self.store
            .policy
            .authorize::<P>(self.brand, tree, principal, resource)
    }

    /// The authoritative page tree of the check's site; `None` for any other site.
    #[must_use]
    pub fn tree(&self, site: SiteId) -> Option<&PageTree> {
        (site == self.site)
            .then(|| self.store.trees.get(&site))
            .flatten()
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
    /// Any [`StoreError`] from the re-check of the token.
    pub fn revision(
        &self,
        auth: &Authorized<'b, EditContent>,
    ) -> Result<Option<Revision>, StoreError> {
        let (site, page) = self.store.verify(auth)?;
        Ok(self
            .store
            .pages
            .get(&(site, page))
            .map(|(revision, _)| *revision))
    }

    /// The stored state of the token's page; `None` if it was never saved.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of the token.
    pub fn stored_page(
        &self,
        auth: &Authorized<'b, ReadDraft>,
    ) -> Result<Option<StoredPage>, StoreError> {
        let (site, page) = self.store.verify(auth)?;
        Ok(self
            .store
            .pages
            .get(&(site, page))
            .map(|(revision, record)| stored_page_of(*revision, record)))
    }
}
