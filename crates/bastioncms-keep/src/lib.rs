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
//! - Writes only happen inside [`InMemoryContentStore::transaction`]. Keep creates the
//!   [`Brand`] of the transaction itself, so only tokens issued inside this transaction are
//!   accepted (ADR 0007).
//! - Before writing, Keep re-checks the facts the authorization was based on against its
//!   own authoritative state: site, policy version, tree version and the decision basis
//!   (for subtree rules every parent link of the recorded chain). A token decided on a
//!   made-up tree is therefore refused even if it carries the right version.
//! - A record's claims are re-checked as well: its site, schema version and schema
//!   fingerprint must match the store's schema, and every internal link must point to a
//!   page of the store's own tree of that site.
//! - The target is always taken from the token, never from a separate argument.
//! - A transaction whose closure returns an error leaves the store unchanged; a refused
//!   write never produces an audit entry.
//!
//! Unvalidated data does not compile:
//!
//! ```compile_fail,E0308
//! use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::{InMemoryContentStore, StoreError};
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope};
//!
//! let site = SiteId::new(1);
//! let mut store = InMemoryContentStore::new(PolicyVersion::new(1), todo!());
//! store.add_site(PageTree::new(site, PageId::new(1)));
//! let editor = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(editor, Scope::Site(site))]);
//! let _ = store.transaction(|tx| {
//!     let tree = tx.tree(site).unwrap();
//!     let auth = engine.authorize::<EditContent>(tx.brand(), tree, editor, ResourceRef::Page(site, PageId::new(1))).unwrap();
//!     tx.save_page(&auth, String::from("<script>"))
//! });
//! ```
//!
//! A token for a different permission does not compile either:
//!
//! ```compile_fail,E0308
//! use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::InMemoryContentStore;
//! use bastioncms_warden::{Grant, PolicyEngine, PolicyVersion, ReadDraft, Scope};
//!
//! fn record() -> bastioncms_portcullis::Validated<bastioncms_portcullis::PageRecord> { todo!() }
//!
//! let site = SiteId::new(1);
//! let mut store = InMemoryContentStore::new(PolicyVersion::new(1), todo!());
//! store.add_site(PageTree::new(site, PageId::new(1)));
//! let reader = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<ReadDraft>(reader, Scope::Site(site))]);
//! let _ = store.transaction(|tx| {
//!     let tree = tx.tree(site).unwrap();
//!     let auth = engine.authorize::<ReadDraft>(tx.brand(), tree, reader, ResourceRef::Page(site, PageId::new(1))).unwrap();
//!     tx.save_page(&auth, record())
//! });
//! ```
//!
//! A token from another unit of work is not accepted by a transaction:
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
//! let mut store = InMemoryContentStore::new(PolicyVersion::new(1), todo!());
//! store.add_site(tree.clone());
//! let editor = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(editor, Scope::Site(site))]);
//! with_brand(|foreign| {
//!     let auth = engine.authorize::<EditContent>(foreign, &tree, editor, ResourceRef::Page(site, PageId::new(1))).unwrap();
//!     let _ = store.transaction(|tx| tx.save_page(&auth, record()));
//! });
//! ```

use std::collections::BTreeMap;

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{LinkTarget, PageRecord, PageSchema, Validated};
use bastioncms_warden::{
    Authorized, Brand, DecisionBasis, EditContent, MovePage, Permission, PolicyVersion, with_brand,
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

/// One entry of the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Who acted.
    pub principal: PrincipalId,
    /// Which permission was used.
    pub permission: &'static str,
    /// On which resource.
    pub resource: ResourceRef,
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
    /// The page is not part of the site's tree.
    UnknownPage,
    /// The record was validated for another site than the token's resource.
    SiteMismatch,
    /// The record was validated against another schema (version or rules).
    StaleSchema,
    /// An internal link of the record points to a page that is not part of the site.
    UnknownLinkTarget,
    /// The policy changed since the authorization.
    StalePolicy,
    /// The page tree changed since the authorization.
    StaleTree,
    /// The decision basis recorded in the token does not match the store's state.
    BasisMismatch,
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
    policy_version: PolicyVersion,
    schema: PageSchema,
    trees: BTreeMap<SiteId, PageTree>,
    pages: BTreeMap<(SiteId, PageId), (Revision, PageRecord)>,
    audit: Vec<AuditEntry>,
    last_revision: u64,
}

impl InMemoryContentStore {
    /// Creates an empty store with the current policy version and page schema.
    #[must_use]
    pub const fn new(policy_version: PolicyVersion, schema: PageSchema) -> Self {
        Self {
            policy_version,
            schema,
            trees: BTreeMap::new(),
            pages: BTreeMap::new(),
            audit: Vec::new(),
            last_revision: 0,
        }
    }

    /// Registers the page tree of a site (setup; later done by migrations and the CLI).
    pub fn add_site(&mut self, tree: PageTree) {
        self.trees.insert(tree.site(), tree);
    }

    /// Records that the policy changed. Tokens issued under an older version are refused.
    pub const fn set_policy_version(&mut self, version: PolicyVersion) {
        self.policy_version = version;
    }

    /// Runs `f` in a transaction. If `f` returns an error, every change made in the
    /// transaction is undone.
    ///
    /// # Errors
    ///
    /// Whatever `f` returns.
    pub fn transaction<R, E>(
        &mut self,
        f: impl for<'b> FnOnce(&mut Transaction<'b, '_>) -> Result<R, E>,
    ) -> Result<R, E> {
        let snapshot = self.clone();
        let result = with_brand(|brand| {
            let mut tx = Transaction { store: self, brand };
            f(&mut tx)
        });
        if result.is_err() {
            *self = snapshot;
        }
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

    fn next_revision(&self) -> Result<Revision, StoreError> {
        self.last_revision
            .checked_add(1)
            .map(Revision)
            .ok_or(StoreError::RevisionOverflow)
    }

    /// Re-checks everything a token's decision rested on. Returns the token's page.
    fn verify<P: Permission>(
        &self,
        auth: &Authorized<'_, P>,
    ) -> Result<(SiteId, PageId), StoreError> {
        let ResourceRef::Page(site, page) = auth.resource() else {
            return Err(StoreError::WrongResourceKind);
        };
        if auth.policy_version() != self.policy_version {
            return Err(StoreError::StalePolicy);
        }
        let tree = self.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        if auth.tree_version() != tree.version() {
            return Err(StoreError::StaleTree);
        }
        if !tree.contains(page) {
            return Err(StoreError::UnknownPage);
        }
        match auth.basis() {
            DecisionBasis::Site | DecisionBasis::Page => {}
            DecisionBasis::Subtree(chain) => {
                if chain.first() != Some(&page) {
                    return Err(StoreError::BasisMismatch);
                }
                let links_hold = chain.windows(2).all(
                    |pair| matches!(pair, [child, parent] if tree.parent(*child) == Some(*parent)),
                );
                if !links_hold {
                    return Err(StoreError::BasisMismatch);
                }
            }
        }
        Ok((site, page))
    }

    fn audit<P: Permission>(&mut self, auth: &Authorized<'_, P>, revision: Revision) {
        self.audit.push(AuditEntry {
            principal: auth.principal(),
            permission: P::NAME,
            resource: auth.resource(),
            revision,
            policy_version: auth.policy_version(),
        });
    }
}

/// A transaction of the in-memory store. Tokens must carry the transaction's brand `'b`.
#[derive(Debug)]
pub struct Transaction<'b, 's> {
    store: &'s mut InMemoryContentStore,
    brand: Brand<'b>,
}

impl<'b> Transaction<'b, '_> {
    /// The brand of this transaction, for [`bastioncms_warden::PolicyEngine::authorize`].
    #[must_use]
    pub const fn brand(&self) -> Brand<'b> {
        self.brand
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
    /// [`StoreError::StaleSchema`], [`StoreError::UnknownLinkTarget`] or
    /// [`StoreError::RevisionOverflow`]. On error nothing is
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
        if record.schema_version() != self.store.schema.version()
            || record.schema_fingerprint() != self.store.schema.fingerprint()
        {
            return Err(StoreError::StaleSchema);
        }
        if let Some(link) = record.link()
            && let LinkTarget::Internal {
                site: link_site,
                page: target,
            } = link.target()
        {
            let tree = self.store.trees.get(&site).ok_or(StoreError::UnknownSite)?;
            if link_site != site || !tree.contains(target) {
                return Err(StoreError::UnknownLinkTarget);
            }
        }
        let revision = self.store.next_revision()?;
        self.store.last_revision = revision.0;
        self.store.pages.insert((site, page), (revision, record));
        self.store.audit(auth, revision);
        Ok(revision)
    }

    /// Moves the token's page below `target`'s page.
    ///
    /// Moving needs [`MovePage`] on the page and [`EditContent`] on the new parent, so a
    /// page can only be moved into a part of the tree the principal may edit.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`] from the re-check of both tokens, [`StoreError::SiteMismatch`] if
    /// the tokens are for different sites or principals, [`StoreError::TreeRefused`] if the
    /// tree refuses the move. On error nothing changes and no audit entry is created.
    pub fn move_page(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        target: &Authorized<'b, EditContent>,
    ) -> Result<Revision, StoreError> {
        let (site, page) = self.store.verify(auth)?;
        let (target_site, new_parent) = self.store.verify(target)?;
        if site != target_site || auth.principal() != target.principal() {
            return Err(StoreError::SiteMismatch);
        }
        let revision = self.store.next_revision()?;
        let tree = self
            .store
            .trees
            .get_mut(&site)
            .ok_or(StoreError::UnknownSite)?;
        tree.move_page(page, new_parent)
            .map_err(|_| StoreError::TreeRefused)?;
        self.store.last_revision = revision.0;
        self.store.audit(auth, revision);
        Ok(revision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_domain::TreeVersion;
    use bastioncms_portcullis::{
        DeploymentBase, PageInput, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
        validate_page,
    };
    use bastioncms_warden::{Grant, PolicyEngine, Scope};

    const SITE: SiteId = SiteId::new(1);
    const OTHER_SITE: SiteId = SiteId::new(2);
    const ROOT: PageId = PageId::new(1);
    const PRESSE: PageId = PageId::new(10);
    const PRESSE_2026: PageId = PageId::new(11);
    const KARRIERE: PageId = PageId::new(30);
    const EDITOR: PrincipalId = PrincipalId::new(7);
    const POLICY: PolicyVersion = PolicyVersion::new(1);
    const SCHEMA: SchemaVersion = SchemaVersion::new(1);

    fn tree(site: SiteId) -> PageTree {
        let mut tree = PageTree::new(site, ROOT);
        tree.insert(PRESSE, ROOT).unwrap();
        tree.insert(PRESSE_2026, PRESSE).unwrap();
        tree.insert(KARRIERE, ROOT).unwrap();
        tree
    }

    fn store() -> InMemoryContentStore {
        let mut store = InMemoryContentStore::new(POLICY, schema(SCHEMA));
        store.add_site(tree(SITE));
        store.add_site(tree(OTHER_SITE));
        store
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

    fn schema_with(version: SchemaVersion, spec: PageSchemaSpec) -> PageSchema {
        PageSchema::new(
            &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
            version,
            spec,
        )
    }

    fn schema(version: SchemaVersion) -> PageSchema {
        schema_with(version, spec())
    }

    fn page_input(title: &str, link: Option<&str>) -> PageInput {
        PageInput {
            title: title.to_owned(),
            slug: "seite".to_owned(),
            teaser: None,
            link: link.map(str::to_owned),
            layout: "standard".to_owned(),
        }
    }

    fn save_with_site_editor(
        store: &mut InMemoryContentStore,
        record: Validated<PageRecord>,
    ) -> Result<Revision, StoreError> {
        let engine = site_editor();
        store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let auth = engine
                .authorize::<EditContent>(tx.brand(), tree, EDITOR, ResourceRef::Page(SITE, PRESSE))
                .unwrap();
            tx.save_page(&auth, record)
        })
    }

    #[test]
    fn record_validated_against_a_forged_schema_is_refused() {
        // same version number, but looser rules
        let forged = schema_with(
            SCHEMA,
            PageSchemaSpec {
                title: TextLimits::hard_maximum(),
                ..spec()
            },
        );
        let input = page_input(&"x".repeat(300), None);
        let record = validate_page(Untrusted::new(input), &forged, &tree(SITE)).unwrap();
        let mut store = store();
        assert_eq!(
            save_with_site_editor(&mut store, record),
            Err(StoreError::StaleSchema)
        );
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn record_validated_against_a_forged_tree_is_refused() {
        // A made-up tree of SITE whose root is a page id that does not exist in the real
        // tree; the internal link passes validation against it.
        let forged_tree = PageTree::new(SITE, PageId::new(500));
        let input = page_input("Link", Some("page:500"));
        let record = validate_page(Untrusted::new(input), &schema(SCHEMA), &forged_tree).unwrap();
        let mut store = store();
        assert_eq!(
            save_with_site_editor(&mut store, record),
            Err(StoreError::UnknownLinkTarget)
        );
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn record_whose_link_target_was_deleted_is_refused() {
        let mut validated_against = tree(SITE);
        validated_against.insert(PageId::new(77), ROOT).unwrap();
        let input = page_input("Link", Some("page:77"));
        let record =
            validate_page(Untrusted::new(input), &schema(SCHEMA), &validated_against).unwrap();
        let mut store = store(); // page 77 does not (or no longer) exist
        assert_eq!(
            save_with_site_editor(&mut store, record),
            Err(StoreError::UnknownLinkTarget)
        );
    }

    #[test]
    fn record_with_a_valid_internal_link_is_stored() {
        let input = page_input("Link", Some("page:30"));
        let record = validate_page(Untrusted::new(input), &schema(SCHEMA), &tree(SITE)).unwrap();
        let mut store = store();
        assert!(save_with_site_editor(&mut store, record).is_ok());
    }

    fn record_for(site: SiteId, version: SchemaVersion, title: &str) -> Validated<PageRecord> {
        let input = PageInput {
            title: title.to_owned(),
            slug: "seite".to_owned(),
            teaser: None,
            link: None,
            layout: "standard".to_owned(),
        };
        validate_page(Untrusted::new(input), &schema(version), &tree(site)).unwrap()
    }

    fn record(title: &str) -> Validated<PageRecord> {
        record_for(SITE, SCHEMA, title)
    }

    fn presse_editor() -> PolicyEngine {
        PolicyEngine::new(
            POLICY,
            vec![
                Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, PRESSE)),
                Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, PRESSE)),
            ],
        )
    }

    fn site_editor() -> PolicyEngine {
        PolicyEngine::new(
            POLICY,
            vec![Grant::new::<EditContent>(EDITOR, Scope::Site(SITE))],
        )
    }

    #[test]
    fn save_writes_the_page_from_the_token_and_audits_it() {
        let mut store = store();
        let engine = presse_editor();
        let revision = store
            .transaction(|tx| {
                let tree = tx.tree(SITE).unwrap();
                let auth = engine
                    .authorize::<EditContent>(
                        tx.brand(),
                        tree,
                        EDITOR,
                        ResourceRef::Page(SITE, PRESSE_2026),
                    )
                    .unwrap();
                tx.save_page(&auth, record("Startseite"))
            })
            .unwrap();
        assert_eq!(
            store.page(SITE, PRESSE_2026).unwrap().title().as_str(),
            "Startseite"
        );
        assert_eq!(
            store.audit_trail(),
            &[AuditEntry {
                principal: EDITOR,
                permission: "content.edit",
                resource: ResourceRef::Page(SITE, PRESSE_2026),
                revision,
                policy_version: POLICY,
            }]
        );
    }

    #[test]
    fn token_decided_on_a_forged_tree_is_refused() {
        // Attack from the review of P0-03: a made-up tree puts /karriere below /presse and
        // carries the correct version number.
        let mut store = store();
        let engine = presse_editor();
        let real_version = store.tree(SITE).unwrap().version();
        let forged = PageTree::from_links(
            SITE,
            ROOT,
            real_version,
            [(PRESSE, ROOT), (PRESSE_2026, PRESSE), (KARRIERE, PRESSE)],
        )
        .unwrap();
        let result = store.transaction(|tx| {
            let auth = engine
                .authorize::<EditContent>(
                    tx.brand(),
                    &forged,
                    EDITOR,
                    ResourceRef::Page(SITE, KARRIERE),
                )
                .unwrap();
            tx.save_page(&auth, record("übernommen"))
        });
        assert_eq!(result, Err(StoreError::BasisMismatch));
        assert!(store.page(SITE, KARRIERE).is_none());
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn token_is_refused_after_the_tree_changed_in_the_same_transaction() {
        let mut store = store();
        let engine = PolicyEngine::new(
            POLICY,
            vec![
                Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, PRESSE)),
                Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
                Grant::new::<EditContent>(EDITOR, Scope::Page(SITE, KARRIERE)),
            ],
        );
        let result = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let edit = engine
                .authorize::<EditContent>(
                    tx.brand(),
                    tree,
                    EDITOR,
                    ResourceRef::Page(SITE, PRESSE_2026),
                )
                .unwrap();
            let mv = engine
                .authorize::<MovePage>(
                    tx.brand(),
                    tree,
                    EDITOR,
                    ResourceRef::Page(SITE, PRESSE_2026),
                )
                .unwrap();
            let target = engine
                .authorize::<EditContent>(
                    tx.brand(),
                    tree,
                    EDITOR,
                    ResourceRef::Page(SITE, KARRIERE),
                )
                .unwrap();
            // move /presse/2026 out of /presse, then use the old edit token
            tx.move_page(&mv, &target)?;
            tx.save_page(&edit, record("nach dem Verschieben"))
        });
        assert_eq!(result, Err(StoreError::StaleTree));
        // the whole transaction was rolled back, including the move and its audit entry
        assert_eq!(store.tree(SITE).unwrap().parent(PRESSE_2026), Some(PRESSE));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn token_is_refused_after_the_policy_changed() {
        let mut store = store();
        store.set_policy_version(PolicyVersion::new(2));
        let engine = presse_editor(); // still version 1
        let result = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let auth = engine
                .authorize::<EditContent>(tx.brand(), tree, EDITOR, ResourceRef::Page(SITE, PRESSE))
                .unwrap();
            tx.save_page(&auth, record("x"))
        });
        assert_eq!(result, Err(StoreError::StalePolicy));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn record_of_another_site_is_refused() {
        let mut store = store();
        let engine = site_editor();
        let result = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let auth = engine
                .authorize::<EditContent>(tx.brand(), tree, EDITOR, ResourceRef::Page(SITE, PRESSE))
                .unwrap();
            tx.save_page(&auth, record_for(OTHER_SITE, SCHEMA, "fremd"))
        });
        assert_eq!(result, Err(StoreError::SiteMismatch));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn record_of_an_old_schema_is_refused() {
        let mut store = store();
        let engine = site_editor();
        let result = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let auth = engine
                .authorize::<EditContent>(tx.brand(), tree, EDITOR, ResourceRef::Page(SITE, PRESSE))
                .unwrap();
            tx.save_page(&auth, record_for(SITE, SchemaVersion::new(0), "alt"))
        });
        assert_eq!(result, Err(StoreError::StaleSchema));
    }

    #[test]
    fn site_level_token_cannot_write_without_a_page() {
        let mut store = store();
        let engine = site_editor();
        let result = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let auth = engine
                .authorize::<EditContent>(tx.brand(), tree, EDITOR, ResourceRef::Site(SITE))
                .unwrap();
            tx.save_page(&auth, record("x"))
        });
        assert_eq!(result, Err(StoreError::WrongResourceKind));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn token_with_a_forged_version_number_for_an_unchanged_tree_is_refused() {
        let mut store = store();
        let engine = site_editor();
        let stale = PageTree::from_links(
            SITE,
            ROOT,
            TreeVersion::new(999),
            [(PRESSE, ROOT), (PRESSE_2026, PRESSE), (KARRIERE, ROOT)],
        )
        .unwrap();
        let result = store.transaction(|tx| {
            let auth = engine
                .authorize::<EditContent>(
                    tx.brand(),
                    &stale,
                    EDITOR,
                    ResourceRef::Page(SITE, PRESSE),
                )
                .unwrap();
            tx.save_page(&auth, record("x"))
        });
        assert_eq!(result, Err(StoreError::StaleTree));
    }

    #[test]
    fn moving_needs_edit_rights_on_the_target() {
        let mut store = store();
        let engine = presse_editor();
        // EDITOR may move pages in /presse and edit /presse, but not /karriere
        let target_refused = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            engine
                .authorize::<EditContent>(
                    tx.brand(),
                    tree,
                    EDITOR,
                    ResourceRef::Page(SITE, KARRIERE),
                )
                .map(|_| ())
        });
        assert!(target_refused.is_err());
        // moving within the own subtree works and is audited
        let mut tree = tree(SITE);
        tree.insert(PageId::new(12), PRESSE).unwrap();
        let mut store2 = InMemoryContentStore::new(POLICY, schema(SCHEMA));
        store2.add_site(tree);
        let revision = store2
            .transaction(|tx| {
                let tree = tx.tree(SITE).unwrap();
                let mv = engine
                    .authorize::<MovePage>(
                        tx.brand(),
                        tree,
                        EDITOR,
                        ResourceRef::Page(SITE, PageId::new(12)),
                    )
                    .unwrap();
                let target = engine
                    .authorize::<EditContent>(
                        tx.brand(),
                        tree,
                        EDITOR,
                        ResourceRef::Page(SITE, PRESSE_2026),
                    )
                    .unwrap();
                tx.move_page(&mv, &target)
            })
            .unwrap();
        assert_eq!(
            store2.tree(SITE).unwrap().parent(PageId::new(12)),
            Some(PRESSE_2026)
        );
        assert_eq!(store2.audit_trail().len(), 1);
        assert_eq!(store2.audit_trail()[0].revision, revision);
        assert_eq!(store2.audit_trail()[0].permission, "page.move");
        drop(store);
    }

    #[test]
    fn refused_move_changes_nothing() {
        let mut store = store();
        let engine = presse_editor();
        let result = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let mv = engine
                .authorize::<MovePage>(tx.brand(), tree, EDITOR, ResourceRef::Page(SITE, PRESSE))
                .unwrap();
            let target = engine
                .authorize::<EditContent>(
                    tx.brand(),
                    tree,
                    EDITOR,
                    ResourceRef::Page(SITE, PRESSE_2026),
                )
                .unwrap();
            // moving /presse below its own child
            tx.move_page(&mv, &target)
        });
        assert_eq!(result, Err(StoreError::TreeRefused));
        assert_eq!(store.tree(SITE).unwrap().parent(PRESSE), Some(ROOT));
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn failed_transaction_rolls_back_earlier_writes() {
        let mut store = store();
        let engine = site_editor();
        let result: Result<(), StoreError> = store.transaction(|tx| {
            let tree = tx.tree(SITE).unwrap();
            let auth = engine
                .authorize::<EditContent>(tx.brand(), tree, EDITOR, ResourceRef::Page(SITE, PRESSE))
                .unwrap();
            tx.save_page(&auth, record("erst"))?;
            Err(StoreError::StaleSchema)
        });
        assert!(result.is_err());
        assert!(store.page(SITE, PRESSE).is_none());
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn revisions_increase() {
        let mut store = store();
        let engine = site_editor();
        store
            .transaction(|tx| {
                let tree = tx.tree(SITE).unwrap();
                let auth = engine
                    .authorize::<EditContent>(
                        tx.brand(),
                        tree,
                        EDITOR,
                        ResourceRef::Page(SITE, PRESSE),
                    )
                    .unwrap();
                let first = tx.save_page(&auth, record("a"))?;
                let second = tx.save_page(&auth, record("b"))?;
                assert!(second > first);
                Ok::<(), StoreError>(())
            })
            .unwrap();
        assert_eq!(store.audit_trail().len(), 2);
    }
}
