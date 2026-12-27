//! The in-memory reference implementation of the content store (P0-07).

use std::collections::{BTreeMap, BTreeSet};

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{PageRecord, PageSchema, Validated};
use bastioncms_warden::{
    Authorized, Brand, CreatePage, CreateSite, Denied, EditContent, Permission, PolicyEngine,
    with_brand, with_brand_async,
};

use crate::audit_source::source_names;
use crate::{
    AuditAction, AuditEntry, AuditSource, Revision, StoreError, check_record, verify_token,
};

mod moves;

use moves::MoveRequest;
pub use moves::{MAX_PENDING_MOVES, MoveRequestId, MoveReview};

/// In-memory reference implementation of the content store.
#[derive(Debug, Clone)]
pub struct InMemoryContentStore {
    policy: PolicyEngine,
    schema: PageSchema,
    trees: BTreeMap<SiteId, PageTree>,
    pages: BTreeMap<(SiteId, PageId), (Revision, PageRecord)>,
    audit: Vec<AuditEntry>,
    last_revision: u64,
    move_review: MoveReview,
    four_eyes_sites: BTreeSet<SiteId>,
    move_requests: BTreeMap<MoveRequestId, MoveRequest>,
}

impl InMemoryContentStore {
    /// Creates an empty store with the authoritative policy and page schema. Moves need a
    /// second principal ([`MoveReview::FourEyes`]).
    #[must_use]
    pub fn new(policy: PolicyEngine, schema: PageSchema) -> Self {
        Self::with_move_review(policy, schema, MoveReview::default())
    }

    /// Like [`InMemoryContentStore::new`], with the installation-wide rule for moves.
    #[must_use]
    pub const fn with_move_review(
        policy: PolicyEngine,
        schema: PageSchema,
        move_review: MoveReview,
    ) -> Self {
        Self {
            policy,
            schema,
            trees: BTreeMap::new(),
            pages: BTreeMap::new(),
            audit: Vec::new(),
            last_revision: 0,
            move_review,
            four_eyes_sites: BTreeSet::new(),
            move_requests: BTreeMap::new(),
        }
    }

    /// Registers the page tree of a new site. Setup only (migrations, CLI); `by` is the
    /// operator recorded in the audit trail.
    ///
    /// # Errors
    ///
    /// [`StoreError::SiteExists`] if the site is already known; an existing tree is never
    /// replaced. [`StoreError::RevisionOverflow`].
    pub fn add_site(&mut self, by: PrincipalId, tree: PageTree) -> Result<(), StoreError> {
        let site = tree.site();
        if self.trees.contains_key(&site) {
            return Err(StoreError::SiteExists);
        }
        let revision = self.next_revision()?;
        let root = tree.root();
        self.trees.insert(site, tree);
        // recorded like the PostgreSQL store (ADR 0012): the permission that creates sites
        // and the new root page
        self.audit.push(AuditEntry {
            sources: Vec::new(),
            principal: by,
            permission: CreateSite::NAME,
            resource: Some(ResourceRef::Page(site, root)),
            action: AuditAction::AddSite,
            revision,
            policy_version: self.policy.version(),
        });
        Ok(())
    }

    /// Replaces the policy. Setup only (CLI, policy deployment); `by` is the operator
    /// recorded in the audit trail. Tokens issued under the old policy are refused afterwards,
    /// and all pending move requests lapse (each with an audit entry).
    ///
    /// # Errors
    ///
    /// [`StoreError::StalePolicy`] unless the new version is greater than the current one;
    /// [`StoreError::RevisionOverflow`]. A refused replacement changes nothing and is not
    /// audited.
    pub fn replace_policy(
        &mut self,
        by: PrincipalId,
        policy: PolicyEngine,
    ) -> Result<(), StoreError> {
        let from = self.policy.version();
        let to = policy.version();
        if to <= from {
            return Err(StoreError::StalePolicy);
        }
        // one number for the replacement, one for each request that lapses
        ensure_revisions(
            self.last_revision,
            self.move_requests.len().saturating_add(1),
        )?;
        let mut counter = self.last_revision;
        let revision = next_revision(&mut counter)?;
        self.policy = policy;
        // the cause is recorded before its consequences
        self.audit.push(AuditEntry {
            sources: Vec::new(),
            principal: by,
            permission: "setup.replace_policy",
            resource: None,
            action: AuditAction::ReplacePolicy { from, to },
            revision,
            policy_version: to,
        });
        let lapsed = self.lapse_stale(by, &mut counter);
        self.last_revision = counter;
        lapsed
    }

    /// Runs `f` in a transaction on a copy of the store. The copy replaces the store only if
    /// `f` returns `Ok`; after an error or a panic the store is unchanged.
    ///
    /// # Errors
    ///
    /// Whatever `f` returns.
    pub fn transaction<R, E>(
        &mut self,
        f: impl for<'b> FnOnce(&mut Transaction<'b, '_>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut working = self.clone();
        // The revision counter lives outside the working copy, so numbers handed out in a
        // transaction that fails or panics are never handed out again.
        let revisions = &mut self.last_revision;
        let result = with_brand(|brand| {
            let mut tx = Transaction {
                store: &mut working,
                revisions,
                brand,
                requested_here: BTreeSet::new(),
            };
            f(&mut tx)
        });
        if result.is_ok() {
            let last_revision = self.last_revision;
            *self = working;
            self.last_revision = last_revision;
        }
        result
    }

    /// [`InMemoryContentStore::transaction`] for asynchronous work, such as the hook pipeline
    /// of Casemate, which runs against both stores (ADR 0010). Same guarantees: the copy
    /// replaces the store only if `f` returns `Ok`.
    ///
    /// # Errors
    ///
    /// Whatever `f` returns.
    pub async fn transaction_async<R, E>(
        &mut self,
        f: impl for<'b> AsyncFnOnce(&mut Transaction<'b, '_>) -> Result<R, E>,
    ) -> Result<R, E> {
        let mut working = self.clone();
        let revisions = &mut self.last_revision;
        let result = with_brand_async(async |brand| {
            let mut tx = Transaction {
                store: &mut working,
                revisions,
                brand,
                requested_here: BTreeSet::new(),
            };
            f(&mut tx).await
        })
        .await;
        if result.is_ok() {
            let last_revision = self.last_revision;
            *self = working;
            self.last_revision = last_revision;
        }
        result
    }

    /// Runs `f` in a check transaction for `site` (ADR 0014, step 1): it reads the store as
    /// it is and cannot write. Like a PostgreSQL check it covers one site; tokens carry the
    /// check's own brand, so none of them fits a write transaction.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownSite`], or whatever `f` returns.
    pub async fn check<R, E: From<StoreError>>(
        &self,
        site: SiteId,
        f: impl for<'b> AsyncFnOnce(&mut Check<'b, '_>) -> Result<R, E>,
    ) -> Result<R, E> {
        if !self.trees.contains_key(&site) {
            return Err(StoreError::UnknownSite.into());
        }
        with_brand_async(async |brand| f(&mut Check::new(self, site, brand)).await).await
    }

    /// Returns the stored record of a page, if any.
    #[must_use]
    pub fn page(&self, site: SiteId, page: PageId) -> Option<&PageRecord> {
        self.pages.get(&(site, page)).map(|(_, record)| record)
    }

    /// The revision of the stored state of a page, if it was ever saved; an editor passes it
    /// back as `expected` when saving (ADR 0010).
    #[must_use]
    pub fn revision(&self, site: SiteId, page: PageId) -> Option<Revision> {
        self.pages.get(&(site, page)).map(|(revision, _)| *revision)
    }

    /// The page tree of a site.
    #[must_use]
    pub fn tree(&self, site: SiteId) -> Option<&PageTree> {
        self.trees.get(&site)
    }

    /// The audit trail, oldest entry first.
    #[must_use]
    pub fn audit_trail(&self) -> &[AuditEntry] {
        &self.audit
    }

    fn next_revision(&mut self) -> Result<Revision, StoreError> {
        next_revision(&mut self.last_revision)
    }

    /// Re-checks everything a token's decision rested on. Returns the token's page.
    fn verify<P: Permission>(
        &self,
        auth: &Authorized<'_, P>,
    ) -> Result<(SiteId, PageId), StoreError> {
        let ResourceRef::Page(site, _) = auth.resource() else {
            return Err(StoreError::WrongResourceKind);
        };
        let tree = self.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        verify_token(auth, &self.policy, tree)
    }

    /// Whether another page with the same parent already uses `slug`.
    fn slug_taken(&self, site: SiteId, page: PageId, parent: Option<PageId>, slug: &str) -> bool {
        let Some(tree) = self.trees.get(&site) else {
            return false;
        };
        self.pages.iter().any(|((s, other), (_, record))| {
            *s == site
                && *other != page
                && tree.parent(*other) == parent
                && record.slug().as_str() == slug
        })
    }

    fn audit<P: Permission>(
        &mut self,
        auth: &Authorized<'_, P>,
        action: AuditAction,
        revision: Revision,
    ) {
        self.audit_with_sources(auth, action, revision, Vec::new());
    }

    fn audit_with_sources<P: Permission>(
        &mut self,
        auth: &Authorized<'_, P>,
        action: AuditAction,
        revision: Revision,
        sources: Vec<AuditSource>,
    ) {
        self.audit_on(auth, auth.resource(), action, revision, sources);
    }

    /// As `audit_with_sources`, for a resource other than the authorized one (the page a
    /// creation made, authorized on its parent; like the PostgreSQL store, ADR 0012).
    fn audit_on<P: Permission>(
        &mut self,
        auth: &Authorized<'_, P>,
        resource: ResourceRef,
        action: AuditAction,
        revision: Revision,
        sources: Vec<AuditSource>,
    ) {
        self.audit.push(AuditEntry {
            sources,
            principal: auth.principal(),
            permission: P::NAME,
            resource: Some(resource),
            action,
            revision,
            policy_version: auth.policy_version(),
        });
    }
}

/// Fails unless `count` more revision numbers are available, so that a multi-step write can
/// check before it changes anything.
fn ensure_revisions(counter: u64, count: usize) -> Result<(), StoreError> {
    u64::try_from(count)
        .ok()
        .and_then(|count| counter.checked_add(count))
        .map(drop)
        .ok_or(StoreError::RevisionOverflow)
}

fn next_revision(counter: &mut u64) -> Result<Revision, StoreError> {
    let next = counter.checked_add(1).ok_or(StoreError::RevisionOverflow)?;
    *counter = next;
    Ok(Revision(next))
}

/// A transaction of the in-memory store. Tokens carry the transaction's brand `'b`.
#[derive(Debug)]
pub struct Transaction<'b, 's> {
    store: &'s mut InMemoryContentStore,
    revisions: &'s mut u64,
    brand: Brand<'b>,
    /// Requests made in this transaction; they cannot be approved in it.
    requested_here: BTreeSet<MoveRequestId>,
}

impl<'b> Transaction<'b, '_> {
    /// Asks the store's policy whether `principal` may perform `P` on `resource`, using the
    /// store's own tree of the resource's site.
    ///
    /// # Errors
    ///
    /// [`Denied::NotPermitted`] if the policy refuses or the site is unknown.
    pub fn authorize<P: Permission>(
        &self,
        principal: PrincipalId,
        resource: ResourceRef,
    ) -> Result<Authorized<'b, P>, Denied> {
        let tree = resource
            .site()
            .and_then(|site| self.store.trees.get(&site))
            .ok_or(Denied::NotPermitted)?;
        self.store
            .policy
            .authorize::<P>(self.brand, tree, principal, resource)
    }

    /// The authoritative page tree of a site, as seen by this transaction.
    #[must_use]
    pub fn tree(&self, site: SiteId) -> Option<&PageTree> {
        self.store.trees.get(&site)
    }

    /// The authoritative policy, as seen by this transaction (tests only: decisions go
    /// through tokens).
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
    /// As [`Transaction::save_page_attributed`].
    pub fn save_page(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
    ) -> Result<Revision, StoreError> {
        self.save_page_attributed(auth, record, expected, &[])
    }

    /// Stores the record of the page the token was issued for, recording in the audit entry
    /// where the change came from.
    ///
    /// # Errors
    ///
    /// [`StoreError::TooManySources`]; any [`StoreError`] from the re-check of the token,
    /// [`StoreError::SiteMismatch`], [`StoreError::StaleSchema`],
    /// [`StoreError::UnknownLinkTarget`]; [`StoreError::Conflict`] if the page was saved since
    /// `expected` (ADR 0010: no silent overwrite); [`StoreError::SlugTaken`] or
    /// [`StoreError::RevisionOverflow`]. On error nothing is written and no audit entry is
    /// created.
    pub fn save_page_attributed(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
        expected: Option<Revision>,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        source_names(sources)?;
        let (site, page) = self.store.verify(auth)?;
        let record = record.into_inner();
        let tree = self.store.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        check_record(&record, &self.store.schema, tree)?;
        let current = self
            .store
            .pages
            .get(&(site, page))
            .map(|(revision, _)| *revision);
        if current != expected {
            return Err(StoreError::Conflict);
        }
        let parent = tree.parent(page);
        if self
            .store
            .slug_taken(site, page, parent, record.slug().as_str())
        {
            return Err(StoreError::SlugTaken);
        }
        let revision = next_revision(self.revisions)?;
        self.store.pages.insert((site, page), (revision, record));
        self.store.audit_with_sources(
            auth,
            AuditAction::SavePage { base: expected },
            revision,
            sources.to_vec(),
        );
        Ok(revision)
    }

    /// Creates an empty page below the token's page (the parent). The site's tree changes,
    /// so tokens issued before no longer match it.
    ///
    /// # Errors
    ///
    /// As [`Transaction::create_page_attributed`].
    pub fn create_page(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
    ) -> Result<Revision, StoreError> {
        self.create_page_attributed(auth, page, &[])
    }

    /// [`Transaction::create_page`], recording in the audit entry where the change came from.
    ///
    /// # Errors
    ///
    /// [`StoreError::TooManySources`]; any [`StoreError`] from the re-check of the token;
    /// [`StoreError::TreeRefused`] if the page exists or the tree would grow too deep or too
    /// large; [`StoreError::RevisionOverflow`]. On error nothing changes.
    pub fn create_page_attributed(
        &mut self,
        auth: &Authorized<'b, CreatePage>,
        page: PageId,
        sources: &[AuditSource],
    ) -> Result<Revision, StoreError> {
        source_names(sources)?;
        let (site, parent) = self.store.verify(auth)?;
        let mut tree = self
            .store
            .trees
            .get(&site)
            .ok_or(StoreError::UnknownSite)?
            .clone();
        tree.insert(page, parent)
            .map_err(|_| StoreError::TreeRefused)?;
        // one number for the page, one for each move request that lapses with the tree
        // change (ADR 0009)
        ensure_revisions(
            *self.revisions,
            self.store.move_requests.len().saturating_add(1),
        )?;
        let revision = next_revision(self.revisions)?;
        self.store.trees.insert(site, tree);
        // the entry names the new page; the parent (the authorized resource) is in the action
        self.store.audit_on(
            auth,
            ResourceRef::Page(site, page),
            AuditAction::CreatePage { parent },
            revision,
            sources.to_vec(),
        );
        self.store.lapse_stale(auth.principal(), self.revisions)?;
        Ok(revision)
    }
}

mod check;

pub use check::Check;

#[cfg(test)]
mod tests;
