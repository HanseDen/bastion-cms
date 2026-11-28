//! Keep: the repository layer of BastionCMS.
//!
//! Every write needs two proofs at once: an [`Authorized`] token from Warden
//! (invariant I4) and a [`Validated`] value from Portcullis (invariant I3).
//! Every successful write produces an audit entry in the same step (invariant I13).
//!
//! This crate currently contains an in-memory store as a reference for the API shape.
//! The PostgreSQL implementation follows in task P0-11.
//!
//! # Security
//!
//! - Keep holds the authoritative policy and page trees. Inside a transaction, tokens are
//!   only issued by [`Transaction::authorize`], which decides with exactly this state. The
//!   brand of the transaction is not handed out, so a token made with any other policy
//!   engine or tree does not type-check for the transaction (ADR 0007).
//! - Before writing, Keep still re-checks the token against its state (policy version,
//!   tree version, decision basis) as a second line of defence.
//! - A record's claims are re-checked: its site and its effective schema must match the
//!   store (compared for equality), every internal link must point into the site's tree,
//!   and its slug must be unique among its siblings.
//! - Moving a page requires [`MovePage`] on the page and on the new parent, and
//!   [`EditContent`] on every page of the moved subtree; after the move the principal must
//!   still hold [`MovePage`] on the page at its new position (ADR 0009, proposed).
//! - A transaction works on a copy; only a successful closure is committed. An error or a
//!   panic leaves the store unchanged, and a refused write never produces an audit entry.
//!   Revision numbers are never reused, also not after a rollback.
//!
//! Unvalidated data does not compile:
//!
//! ```compile_fail,E0308
//! use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::InMemoryContentStore;
//! use bastioncms_warden::EditContent;
//!
//! let site = SiteId::new(1);
//! let mut store: InMemoryContentStore = todo!();
//! let _ = store.transaction(|tx| {
//!     let auth = tx.authorize::<EditContent>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1))).unwrap();
//!     tx.save_page(&auth, String::from("<script>"))
//! });
//! ```
//!
//! A token for a different permission does not compile either:
//!
//! ```compile_fail,E0308
//! use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::InMemoryContentStore;
//! use bastioncms_warden::ReadDraft;
//!
//! fn record() -> bastioncms_portcullis::Validated<bastioncms_portcullis::PageRecord> { todo!() }
//!
//! let site = SiteId::new(1);
//! let mut store: InMemoryContentStore = todo!();
//! let _ = store.transaction(|tx| {
//!     let auth = tx.authorize::<ReadDraft>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1))).unwrap();
//!     tx.save_page(&auth, record())
//! });
//! ```
//!
//! A token made with a self-built policy engine does not fit a transaction:
//!
//! ```compile_fail,E0521
//! use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::InMemoryContentStore;
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand};
//!
//! fn record() -> bastioncms_portcullis::Validated<bastioncms_portcullis::PageRecord> { todo!() }
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let mut store: InMemoryContentStore = todo!();
//! let me = PrincipalId::new(1);
//! let evil = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(me, Scope::Site(site))]);
//! with_brand(|foreign| {
//!     let auth = evil.authorize::<EditContent>(foreign, &tree, me, ResourceRef::Page(site, PageId::new(1))).unwrap();
//!     let _ = store.transaction(|tx| tx.save_page(&auth, record()));
//! });
//! ```
//!
//! The brand of a transaction is not available to callers:
//!
//! ```compile_fail,E0599
//! use bastioncms_keep::InMemoryContentStore;
//! let mut store: InMemoryContentStore = todo!();
//! let _ = store.transaction(|tx| Ok::<_, ()>(tx.brand()));
//! ```
//!
//! Within the transaction a token works (counterpart of the next example):
//!
//! ```
//! # use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
//! # use bastioncms_keep::InMemoryContentStore;
//! # use bastioncms_portcullis::{DeploymentBase, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits};
//! # use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope};
//! let site = SiteId::new(1);
//! let me = PrincipalId::new(1);
//! let policy = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(me, Scope::Site(site))]);
//! let schema = PageSchema::new(
//!     &DeploymentBase::new(TextLimits::default(), 2048, 64),
//!     SchemaVersion::new(1),
//!     PageSchemaSpec { title: TextLimits::default(), teaser: TextLimits::default(), max_slug_len: 64, max_link_bytes: 2048, layouts: vec![] },
//! );
//! let mut store = InMemoryContentStore::new(policy, schema);
//! store.add_site(PageTree::new(site, PageId::new(1))).unwrap();
//! let ok = store.transaction(|tx| {
//!     tx.authorize::<EditContent>(me, ResourceRef::Page(site, PageId::new(1))).map(|_| ())
//! });
//! assert!(ok.is_ok());
//! ```
//!
//! A token cannot leave its transaction (rustc reports "lifetime may not live long
//! enough", which has no error code):
//!
//! ```compile_fail
//! # use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
//! # use bastioncms_keep::InMemoryContentStore;
//! # use bastioncms_warden::EditContent;
//! let site = SiteId::new(1);
//! let mut store: InMemoryContentStore = todo!();
//! let escaped = store.transaction(|tx| {
//!     tx.authorize::<EditContent>(PrincipalId::new(1), ResourceRef::Page(site, PageId::new(1)))
//! });
//! ```

use std::collections::BTreeMap;

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{LinkTarget, PageRecord, PageSchema, Validated};
use bastioncms_warden::{
    Authorized, Brand, DecisionBasis, Denied, EditContent, MovePage, Permission, PolicyEngine,
    PolicyVersion, with_brand,
};

/// Monotonically increasing revision number of a stored value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Revision(u64);

impl Revision {
    /// Raw revision number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// What an audit entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    /// The content of a page was saved.
    SavePage,
    /// A page was moved together with its subtree.
    MovePage {
        /// Previous parent.
        from: PageId,
        /// New parent.
        to: PageId,
        /// Number of pages that moved (the page and its descendants).
        pages: usize,
    },
}

/// One entry of the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Who acted.
    pub principal: PrincipalId,
    /// Which permission was used.
    pub permission: &'static str,
    /// On which resource.
    pub resource: ResourceRef,
    /// What happened.
    pub action: AuditAction,
    /// Resulting revision.
    pub revision: Revision,
    /// Policy version the authorization was based on.
    pub policy_version: PolicyVersion,
}

/// Errors of the store.
///
/// # Security
///
/// The variants are for logs. Callers should show a generic message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The authorization was granted for a resource that is not a page.
    WrongResourceKind,
    /// The site is not known to the store.
    UnknownSite,
    /// The site is already known to the store.
    SiteExists,
    /// The page is not part of the site's tree.
    UnknownPage,
    /// The record was validated for another site than the token's resource, or two tokens
    /// of one operation belong to different sites or principals.
    SiteMismatch,
    /// The record was validated against another schema.
    StaleSchema,
    /// An internal link of the record points to a page that is not part of the site.
    UnknownLinkTarget,
    /// Another page with the same parent already uses the slug.
    SlugTaken,
    /// The policy changed since the authorization, or a policy update does not increase
    /// the version.
    StalePolicy,
    /// The page tree changed since the authorization.
    StaleTree,
    /// The decision basis recorded in the token does not match the store's state.
    BasisMismatch,
    /// The principal lacks a permission that the operation needs beyond the tokens.
    NotPermitted,
    /// The tree refused the change.
    TreeRefused,
    /// The revision counter would overflow.
    RevisionOverflow,
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("storage operation failed")
    }
}

impl core::error::Error for StoreError {}

/// In-memory reference implementation of the content store.
#[derive(Debug, Clone)]
pub struct InMemoryContentStore {
    policy: PolicyEngine,
    schema: PageSchema,
    trees: BTreeMap<SiteId, PageTree>,
    pages: BTreeMap<(SiteId, PageId), (Revision, PageRecord)>,
    audit: Vec<AuditEntry>,
    last_revision: u64,
}

impl InMemoryContentStore {
    /// Creates an empty store with the authoritative policy and page schema.
    #[must_use]
    pub const fn new(policy: PolicyEngine, schema: PageSchema) -> Self {
        Self {
            policy,
            schema,
            trees: BTreeMap::new(),
            pages: BTreeMap::new(),
            audit: Vec::new(),
            last_revision: 0,
        }
    }

    /// Registers the page tree of a new site (setup; later done by migrations and the CLI).
    ///
    /// # Errors
    ///
    /// [`StoreError::SiteExists`] if the site is already known; an existing tree is never
    /// replaced.
    pub fn add_site(&mut self, tree: PageTree) -> Result<(), StoreError> {
        if self.trees.contains_key(&tree.site()) {
            return Err(StoreError::SiteExists);
        }
        self.trees.insert(tree.site(), tree);
        Ok(())
    }

    /// Replaces the policy. Tokens issued under the old policy are refused afterwards.
    ///
    /// # Errors
    ///
    /// [`StoreError::StalePolicy`] unless the new version is greater than the current one.
    pub fn replace_policy(&mut self, policy: PolicyEngine) -> Result<(), StoreError> {
        if policy.version() <= self.policy.version() {
            return Err(StoreError::StalePolicy);
        }
        self.policy = policy;
        Ok(())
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
        let result = with_brand(|brand| {
            let mut tx = Transaction {
                store: &mut working,
                brand,
            };
            f(&mut tx)
        });
        // Revision numbers are never reused, also not after a rollback.
        let last_revision = working.last_revision;
        if result.is_ok() {
            *self = working;
        }
        self.last_revision = self.last_revision.max(last_revision);
        result
    }

    /// Returns the stored record of a page, if any.
    #[must_use]
    pub fn page(&self, site: SiteId, page: PageId) -> Option<&PageRecord> {
        self.pages.get(&(site, page)).map(|(_, record)| record)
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
        let next = self
            .last_revision
            .checked_add(1)
            .ok_or(StoreError::RevisionOverflow)?;
        self.last_revision = next;
        Ok(Revision(next))
    }

    /// Re-checks everything a token's decision rested on. Returns the token's page.
    fn verify<P: Permission>(
        &self,
        auth: &Authorized<'_, P>,
    ) -> Result<(SiteId, PageId), StoreError> {
        let ResourceRef::Page(site, page) = auth.resource() else {
            return Err(StoreError::WrongResourceKind);
        };
        if auth.policy_version() != self.policy.version() {
            return Err(StoreError::StalePolicy);
        }
        let tree = self.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        if auth.tree_version() != tree.version() {
            return Err(StoreError::StaleTree);
        }
        if !tree.contains(page) {
            return Err(StoreError::UnknownPage);
        }
        if let DecisionBasis::Subtree(chain) = auth.basis() {
            let links_hold = chain.first() == Some(&page)
                && chain.windows(2).all(
                    |pair| matches!(pair, [child, parent] if tree.parent(*child) == Some(*parent)),
                );
            if !links_hold {
                return Err(StoreError::BasisMismatch);
            }
        }
        Ok((site, page))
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
        self.audit.push(AuditEntry {
            principal: auth.principal(),
            permission: P::NAME,
            resource: auth.resource(),
            action,
            revision,
            policy_version: auth.policy_version(),
        });
    }
}

/// A transaction of the in-memory store. Tokens carry the transaction's brand `'b`.
#[derive(Debug)]
pub struct Transaction<'b, 's> {
    store: &'s mut InMemoryContentStore,
    brand: Brand<'b>,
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
        let tree = self
            .store
            .trees
            .get(&resource.site())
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

    /// Stores the record of the page the token was issued for.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of the token, [`StoreError::SiteMismatch`],
    /// [`StoreError::StaleSchema`], [`StoreError::UnknownLinkTarget`],
    /// [`StoreError::SlugTaken`] or [`StoreError::RevisionOverflow`]. On error nothing is
    /// written and no audit entry is created.
    pub fn save_page(
        &mut self,
        auth: &Authorized<'b, EditContent>,
        record: Validated<PageRecord>,
    ) -> Result<Revision, StoreError> {
        let (site, page) = self.store.verify(auth)?;
        let record = record.into_inner();
        if record.site() != site {
            return Err(StoreError::SiteMismatch);
        }
        if record.schema() != &self.store.schema {
            return Err(StoreError::StaleSchema);
        }
        let tree = self.store.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        if let Some(link) = record.link()
            && let LinkTarget::Internal {
                site: link_site,
                page: target,
            } = link.target()
            && (link_site != site || !tree.contains(target))
        {
            return Err(StoreError::UnknownLinkTarget);
        }
        let parent = tree.parent(page);
        if self
            .store
            .slug_taken(site, page, parent, record.slug().as_str())
        {
            return Err(StoreError::SlugTaken);
        }
        let revision = self.store.next_revision()?;
        self.store.pages.insert((site, page), (revision, record));
        self.store.audit(auth, AuditAction::SavePage, revision);
        Ok(revision)
    }

    /// Moves the token's page, with its subtree, below the page of `target`.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of both tokens; [`StoreError::SiteMismatch`] if
    /// the tokens are for different sites or principals; [`StoreError::NotPermitted`] if the
    /// principal may not edit every page of the subtree or may not move the page at its new
    /// position; [`StoreError::TreeRefused`]; [`StoreError::SlugTaken`]. The tree may already
    /// be changed when an error is returned; the surrounding transaction is rolled back when
    /// the closure returns the error.
    pub fn move_page(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        target: &Authorized<'b, MovePage>,
    ) -> Result<Revision, StoreError> {
        let (site, page) = self.store.verify(auth)?;
        let (target_site, new_parent) = self.store.verify(target)?;
        let principal = auth.principal();
        if site != target_site || principal != target.principal() {
            return Err(StoreError::SiteMismatch);
        }
        let tree = self.store.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        let from = tree.parent(page).ok_or(StoreError::TreeRefused)?;
        let subtree = tree.subtree(page).map_err(|_| StoreError::TreeRefused)?;
        // Moving changes who may edit the moved pages, so the principal must be allowed to
        // edit every one of them.
        for &moved in &subtree {
            self.authorize::<EditContent>(principal, ResourceRef::Page(site, moved))
                .map(drop)
                .map_err(|_| StoreError::NotPermitted)?;
        }
        if let Some(record) = self.store.page(site, page) {
            let slug = record.slug().as_str().to_owned();
            if self.store.slug_taken(site, page, Some(new_parent), &slug) {
                return Err(StoreError::SlugTaken);
            }
        }
        let tree = self
            .store
            .trees
            .get_mut(&site)
            .ok_or(StoreError::UnknownSite)?;
        tree.move_page(page, new_parent)
            .map_err(|_| StoreError::TreeRefused)?;
        // The principal must still be allowed to move the page where it now is; otherwise
        // the move would take it out of the principal's own reach.
        self.authorize::<MovePage>(principal, ResourceRef::Page(site, page))
            .map(drop)
            .map_err(|_| StoreError::NotPermitted)?;
        let revision = self.store.next_revision()?;
        self.store.audit(
            auth,
            AuditAction::MovePage {
                from,
                to: new_parent,
                pages: subtree.len(),
            },
            revision,
        );
        Ok(revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_portcullis::{
        DeploymentBase, PageInput, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
        validate_page,
    };
    use bastioncms_warden::{Grant, Scope};

    const SITE: SiteId = SiteId::new(1);
    const OTHER_SITE: SiteId = SiteId::new(2);
    const ROOT: PageId = PageId::new(1);
    const PRESSE: PageId = PageId::new(10);
    const PRESSE_2026: PageId = PageId::new(11);
    const KARRIERE: PageId = PageId::new(30);
    const KARRIERE_JOBS: PageId = PageId::new(31);
    const IMPRESSUM: PageId = PageId::new(40);
    const EDITOR: PrincipalId = PrincipalId::new(7);
    const OTHER: PrincipalId = PrincipalId::new(8);
    const SCHEMA: SchemaVersion = SchemaVersion::new(1);

    /// root ── presse ── 2026
    ///      ├─ karriere ── jobs
    ///      └─ impressum
    fn tree(site: SiteId) -> PageTree {
        let mut tree = PageTree::new(site, ROOT);
        tree.insert(PRESSE, ROOT).unwrap();
        tree.insert(PRESSE_2026, PRESSE).unwrap();
        tree.insert(KARRIERE, ROOT).unwrap();
        tree.insert(KARRIERE_JOBS, KARRIERE).unwrap();
        tree.insert(IMPRESSUM, ROOT).unwrap();
        tree
    }

    fn spec() -> PageSchemaSpec {
        PageSchemaSpec {
            title: TextLimits::default(),
            teaser: TextLimits::default(),
            max_slug_len: 64,
            max_link_bytes: 2048,
            layouts: vec!["standard".to_owned()],
        }
    }

    fn schema_with(spec: PageSchemaSpec) -> PageSchema {
        PageSchema::new(
            &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
            SCHEMA,
            spec,
        )
    }

    fn schema() -> PageSchema {
        schema_with(spec())
    }

    fn store_with(grants: Vec<Grant>) -> InMemoryContentStore {
        let mut store =
            InMemoryContentStore::new(PolicyEngine::new(PolicyVersion::new(1), grants), schema());
        store.add_site(tree(SITE)).unwrap();
        store.add_site(tree(OTHER_SITE)).unwrap();
        store
    }

    fn input(slug: &str, link: Option<&str>) -> PageInput {
        PageInput {
            title: "Titel".to_owned(),
            slug: slug.to_owned(),
            teaser: None,
            link: link.map(str::to_owned),
            layout: "standard".to_owned(),
        }
    }

    fn record_on(
        tree: &PageTree,
        schema: &PageSchema,
        slug: &str,
        link: Option<&str>,
    ) -> Validated<PageRecord> {
        validate_page(Untrusted::new(input(slug, link)), schema, tree).unwrap()
    }

    fn record(slug: &str) -> Validated<PageRecord> {
        record_on(&tree(SITE), &schema(), slug, None)
    }

    fn page(id: PageId) -> ResourceRef {
        ResourceRef::Page(SITE, id)
    }

    fn save(
        store: &mut InMemoryContentStore,
        principal: PrincipalId,
        target: PageId,
        record: Validated<PageRecord>,
    ) -> Result<Revision, StoreError> {
        store.transaction(|tx| {
            let auth = tx
                .authorize::<EditContent>(principal, page(target))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.save_page(&auth, record)
        })
    }

    fn move_to(
        store: &mut InMemoryContentStore,
        moved: PageId,
        new_parent: PageId,
    ) -> Result<Revision, StoreError> {
        store.transaction(|tx| {
            let mv = tx
                .authorize::<MovePage>(EDITOR, page(moved))
                .map_err(|_| StoreError::NotPermitted)?;
            let target = tx
                .authorize::<MovePage>(EDITOR, page(new_parent))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.move_page(&mv, &target)
        })
    }

    fn site_editor() -> Vec<Grant> {
        vec![Grant::new::<EditContent>(EDITOR, Scope::Site(SITE))]
    }

    // --- saving --------------------------------------------------------------------------

    #[test]
    fn save_writes_only_the_page_of_the_token_and_audits_it() {
        let mut store = store_with(vec![Grant::new::<EditContent>(
            EDITOR,
            Scope::Subtree(SITE, PRESSE),
        )]);
        let revision = save(&mut store, EDITOR, PRESSE_2026, record("startseite")).unwrap();
        assert_eq!(
            store.page(SITE, PRESSE_2026).unwrap().slug().as_str(),
            "startseite"
        );
        assert!(store.page(SITE, PRESSE).is_none());
        assert_eq!(
            store.audit_trail(),
            &[AuditEntry {
                principal: EDITOR,
                permission: "content.edit",
                resource: page(PRESSE_2026),
                action: AuditAction::SavePage,
                revision,
                policy_version: PolicyVersion::new(1),
            }]
        );
    }

    #[test]
    fn principal_without_rights_gets_no_token() {
        let mut store = store_with(site_editor());
        assert_eq!(
            save(&mut store, OTHER, PRESSE, record("x")),
            Err(StoreError::NotPermitted)
        );
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn token_for_an_unknown_site_is_not_issued() {
        let mut store = store_with(site_editor());
        let result = store.transaction(|tx| {
            tx.authorize::<EditContent>(EDITOR, ResourceRef::Page(SiteId::new(99), ROOT))
                .map(|_| ())
        });
        assert_eq!(result, Err(Denied::NotPermitted));
    }

    #[test]
    fn record_of_another_site_is_refused() {
        let mut store = store_with(site_editor());
        let foreign = record_on(&tree(OTHER_SITE), &schema(), "fremd", None);
        assert_eq!(
            save(&mut store, EDITOR, PRESSE, foreign),
            Err(StoreError::SiteMismatch)
        );
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn record_validated_against_another_schema_is_refused() {
        let mut store = store_with(site_editor());
        // same version, looser rules; compared for equality, not by fingerprint
        let forged = schema_with(PageSchemaSpec {
            title: TextLimits::hard_maximum(),
            ..spec()
        });
        let record = record_on(&tree(SITE), &forged, "seite", None);
        assert_eq!(
            save(&mut store, EDITOR, PRESSE, record),
            Err(StoreError::StaleSchema)
        );
    }

    #[test]
    fn record_validated_against_a_forged_tree_is_refused() {
        let mut store = store_with(site_editor());
        let forged_tree = PageTree::new(SITE, PageId::new(500));
        let record = record_on(&forged_tree, &schema(), "seite", Some("page:500"));
        assert_eq!(
            save(&mut store, EDITOR, PRESSE, record),
            Err(StoreError::UnknownLinkTarget)
        );
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn record_with_a_valid_internal_link_is_stored() {
        let mut store = store_with(site_editor());
        let record = record_on(&tree(SITE), &schema(), "seite", Some("page:30"));
        assert!(save(&mut store, EDITOR, PRESSE, record).is_ok());
    }

    #[test]
    fn sibling_slug_collision_is_refused() {
        let mut store = store_with(site_editor());
        save(&mut store, EDITOR, IMPRESSUM, record("impressum")).unwrap();
        assert_eq!(
            save(&mut store, EDITOR, KARRIERE, record("impressum")),
            Err(StoreError::SlugTaken)
        );
        // the same slug below another parent is fine, and a page may keep its own slug
        assert!(save(&mut store, EDITOR, PRESSE_2026, record("impressum")).is_ok());
        assert!(save(&mut store, EDITOR, IMPRESSUM, record("impressum")).is_ok());
    }

    // --- policy and site changes ---------------------------------------------------------

    #[test]
    fn token_is_refused_after_the_policy_changed() {
        let mut store = store_with(site_editor());
        let result = store.transaction(|tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            // a token that outlived a policy change is refused by the re-check
            tx.store.policy = PolicyEngine::new(PolicyVersion::new(2), site_editor());
            tx.save_page(&auth, record("x"))
        });
        assert_eq!(result, Err(StoreError::StalePolicy));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn policy_version_must_increase_and_revocation_takes_effect() {
        let mut store = store_with(site_editor());
        for stale in [0, 1] {
            assert_eq!(
                store.replace_policy(PolicyEngine::new(PolicyVersion::new(stale), vec![])),
                Err(StoreError::StalePolicy)
            );
        }
        assert!(
            store
                .replace_policy(PolicyEngine::new(PolicyVersion::new(2), vec![]))
                .is_ok()
        );
        assert_eq!(
            save(&mut store, EDITOR, PRESSE, record("x")),
            Err(StoreError::NotPermitted)
        );
    }

    #[test]
    fn existing_site_cannot_be_replaced() {
        let mut store = store_with(site_editor());
        let mut forged = PageTree::new(SITE, ROOT);
        forged.insert(KARRIERE, ROOT).unwrap();
        assert_eq!(store.add_site(forged), Err(StoreError::SiteExists));
        assert!(store.tree(SITE).unwrap().contains(PRESSE));
    }

    // --- moving --------------------------------------------------------------------------

    #[test]
    fn move_within_own_area_works_and_records_from_and_to() {
        let mut store = store_with(vec![
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
        ]);
        let revision = move_to(&mut store, KARRIERE, PRESSE).unwrap();
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(PRESSE));
        let entry = store.audit_trail().last().unwrap();
        assert_eq!(
            entry.action,
            AuditAction::MovePage {
                from: ROOT,
                to: PRESSE,
                pages: 2
            }
        );
        assert_eq!(entry.revision, revision);
        assert_eq!(entry.permission, "page.move");
    }

    #[test]
    fn site_move_right_cannot_pull_foreign_pages_into_own_subtree() {
        // Review P0-07, H2 scenario A: structure right on the whole site, edit right only
        // below /presse. Moving /karriere below /presse would grant edit rights on it.
        let mut store = store_with(vec![
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
            Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, PRESSE)),
        ]);
        assert_eq!(
            move_to(&mut store, KARRIERE, PRESSE),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn subtree_with_descendants_the_principal_cannot_edit_is_not_moved() {
        // Scenario B: rights on /karriere itself, but not on /karriere/jobs.
        let mut store = store_with(vec![
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
            Grant::new::<EditContent>(EDITOR, Scope::Page(SITE, KARRIERE)),
        ]);
        assert_eq!(
            move_to(&mut store, KARRIERE, IMPRESSUM),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
    }

    #[test]
    fn edit_right_on_the_target_alone_is_not_enough() {
        // Scenario C: the target must be covered by a structure right (MovePage).
        let mut store = store_with(vec![
            Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, PRESSE)),
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
        ]);
        assert_eq!(
            move_to(&mut store, PRESSE_2026, IMPRESSUM),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(PRESSE_2026), Some(PRESSE));
    }

    #[test]
    fn move_that_leaves_the_own_move_area_is_rolled_back() {
        // MovePage on /presse (subtree) and on /impressum (page only): the target token
        // exists, but afterwards the page lies outside the area where it may be moved.
        let mut store = store_with(vec![
            Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, PRESSE)),
            Grant::new::<MovePage>(EDITOR, Scope::Page(SITE, IMPRESSUM)),
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
        ]);
        assert_eq!(
            move_to(&mut store, PRESSE_2026, IMPRESSUM),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(PRESSE_2026), Some(PRESSE));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn move_tokens_must_belong_to_one_principal() {
        let mut store = store_with(vec![
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(OTHER, Scope::Site(SITE)),
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
        ]);
        let result = store.transaction(|tx| {
            let mv = tx.authorize::<MovePage>(EDITOR, page(KARRIERE)).unwrap();
            let target = tx.authorize::<MovePage>(OTHER, page(PRESSE)).unwrap();
            tx.move_page(&mv, &target)
        });
        assert_eq!(result, Err(StoreError::SiteMismatch));
    }

    #[test]
    fn moving_into_a_slug_collision_is_refused() {
        let mut store = store_with(vec![
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
        ]);
        save(&mut store, EDITOR, PRESSE_2026, record("jobs")).unwrap();
        save(&mut store, EDITOR, KARRIERE_JOBS, record("jobs")).unwrap();
        assert_eq!(
            move_to(&mut store, KARRIERE_JOBS, PRESSE),
            Err(StoreError::SlugTaken)
        );
    }

    #[test]
    fn edit_token_is_refused_after_a_move_in_the_same_transaction() {
        let mut store = store_with(vec![
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
        ]);
        let result = store.transaction(|tx| {
            let edit = tx.authorize::<EditContent>(EDITOR, page(KARRIERE)).unwrap();
            let mv = tx.authorize::<MovePage>(EDITOR, page(KARRIERE)).unwrap();
            let target = tx.authorize::<MovePage>(EDITOR, page(PRESSE)).unwrap();
            tx.move_page(&mv, &target)?;
            tx.save_page(&edit, record("nachher"))
        });
        assert_eq!(result, Err(StoreError::StaleTree));
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert!(store.audit_trail().is_empty());
    }

    // --- transactions --------------------------------------------------------------------

    #[test]
    fn failed_transaction_rolls_back_earlier_writes() {
        let mut store = store_with(site_editor());
        let result: Result<(), StoreError> = store.transaction(|tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            tx.save_page(&auth, record("erst"))?;
            Err(StoreError::StaleSchema)
        });
        assert!(result.is_err());
        assert!(store.page(SITE, PRESSE).is_none());
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn panic_in_transaction_leaves_store_unchanged() {
        let mut store = store_with(site_editor());
        let hook_fails = true;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = store.transaction(|tx| {
                let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
                tx.save_page(&auth, record("halb"))?;
                assert!(!hook_fails, "hook failed");
                Ok::<(), StoreError>(())
            });
        }));
        assert!(outcome.is_err());
        assert!(store.page(SITE, PRESSE).is_none());
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn revision_numbers_are_not_reused_after_a_rollback() {
        let mut store = store_with(site_editor());
        let lost: Result<(), StoreError> = store.transaction(|tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            tx.save_page(&auth, record("a"))?;
            Err(StoreError::StaleSchema)
        });
        assert!(lost.is_err());
        let next = save(&mut store, EDITOR, PRESSE, record("b")).unwrap();
        assert_eq!(next.get(), 2);
    }

    #[test]
    fn revisions_increase() {
        let mut store = store_with(site_editor());
        let first = save(&mut store, EDITOR, PRESSE, record("a")).unwrap();
        let second = save(&mut store, EDITOR, PRESSE, record("b")).unwrap();
        assert!(second > first);
        assert_eq!(store.audit_trail().len(), 2);
    }
}
