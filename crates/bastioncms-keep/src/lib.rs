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
//!   still hold [`MovePage`] on the page at its new position and must not have gained any
//!   permission on a moved page (ADR 0009). By default ([`MoveReview::FourEyes`]) a move is
//!   only a request until another principal with [`MovePage`] approves it; the rules are
//!   then checked again for the requester.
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
//! store.add_site(PrincipalId::new(1000), PageTree::new(site, PageId::new(1))).unwrap();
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

use std::collections::{BTreeMap, BTreeSet};

mod audit_source;
mod page_transaction;
mod pg;

pub use audit_source::{AuditSource, MAX_AUDIT_SOURCES};
pub use page_transaction::PageTransaction;
pub use pg::{PgAdmin, PgContentStore, PgTransaction, migrator};

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId, TreeVersion};
use bastioncms_portcullis::{LinkTarget, PageRecord, PageSchema, Validated};
use bastioncms_warden::{
    Authorized, Brand, CreatePage, DecisionBasis, Denied, EditContent, MovePage, Permission,
    PolicyEngine, PolicyVersion, with_brand, with_brand_async,
};

use crate::audit_source::source_names;

/// Monotonically increasing revision number of a stored value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Revision(u64);

impl Revision {
    /// A revision number as an editor or client reported it, e.g. the revision a save
    /// started from (optimistic locking). It proves nothing; the store compares it.
    #[must_use]
    pub const fn from_stored(raw: u64) -> Self {
        Self(raw)
    }

    /// Raw revision number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Whether moving a page needs a second principal (ADR 0009).
///
/// # Security
///
/// The default is [`MoveReview::FourEyes`]. The installation may switch to
/// [`MoveReview::Direct`]; a single site can only tighten this again
/// ([`InMemoryContentStore::require_move_review`]), never loosen it (invariant I9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MoveReview {
    /// A move is a request that another principal with [`MovePage`] must approve.
    #[default]
    FourEyes,
    /// A principal with the required rights moves directly.
    Direct,
}

/// Maximum number of pending move requests per site. Requests of one site never block
/// another site.
pub const MAX_PENDING_MOVES: usize = 256;

/// Identifies a pending move request. Equal to the revision of the request's audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MoveRequestId(u64);

impl MoveRequestId {
    /// Raw identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A move that waits for approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MoveRequest {
    site: SiteId,
    page: PageId,
    new_parent: PageId,
    requested_by: PrincipalId,
    tree_version: TreeVersion,
    policy_version: PolicyVersion,
}

/// A move whose rules hold, computed on a copy of the tree.
struct MovePlan {
    tree: PageTree,
    from: PageId,
    subtree: Vec<PageId>,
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
    /// A move was requested and waits for approval (four eyes).
    RequestMove {
        /// The request.
        request: MoveRequestId,
        /// Current parent.
        from: PageId,
        /// Requested new parent.
        to: PageId,
        /// Number of pages that would move.
        pages: usize,
    },
    /// A requested move was approved and performed; the entry's principal is the approver.
    ApproveMove {
        /// The request.
        request: MoveRequestId,
        /// Who requested the move.
        requested_by: PrincipalId,
        /// Previous parent.
        from: PageId,
        /// New parent.
        to: PageId,
        /// Number of pages that moved.
        pages: usize,
    },
    /// A pending request lapsed because the site's tree or the policy changed; the entry's
    /// principal is the one whose action caused it.
    LapseMove {
        /// The request.
        request: MoveRequestId,
        /// Who requested the move.
        requested_by: PrincipalId,
    },
    /// A requested move was withdrawn or rejected; nothing moved.
    RejectMove {
        /// The request.
        request: MoveRequestId,
        /// Who requested the move.
        requested_by: PrincipalId,
    },
    /// An empty page was created below `parent`.
    CreatePage {
        /// The parent of the new page.
        parent: PageId,
    },
    /// A site was registered (setup).
    AddSite,
    /// A site was switched to four eyes for moves (setup).
    RequireMoveReview,
    /// The policy was replaced (setup).
    ReplacePolicy {
        /// Previous policy version.
        from: PolicyVersion,
        /// New policy version.
        to: PolicyVersion,
    },
}

/// One entry of the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Who acted.
    pub principal: PrincipalId,
    /// Which permission was used.
    pub permission: &'static str,
    /// On which resource; `None` for installation-wide setup actions.
    pub resource: Option<ResourceRef>,
    /// What happened.
    pub action: AuditAction,
    /// Resulting revision.
    pub revision: Revision,
    /// Policy version the authorization was based on.
    pub policy_version: PolicyVersion,
    /// Where the change came from beyond the principal (extensions and fields, the CLI).
    pub sources: Vec<AuditSource>,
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
    /// The site requires a second principal for moves; use a move request.
    ReviewRequired,
    /// The move request does not exist (any more), or the token is for another page or
    /// site than the request (deliberately the same error).
    UnknownRequest,
    /// The requester may not approve their own move request.
    SelfApproval,
    /// A request cannot be approved in the transaction that made it.
    SameTransaction,
    /// The page already has a pending move request.
    MoveAlreadyRequested,
    /// Too many move requests are pending.
    TooManyRequests,
    /// The page was saved by someone else since the revision the editor started from.
    Conflict,
    /// An audit entry would record more than [`MAX_AUDIT_SOURCES`] sources.
    TooManySources,
    /// The database refused or failed the operation (details in the log only).
    Database,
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

    /// Requires four eyes for moves on one site, even if the installation allows direct
    /// moves. Setup only; `by` is the operator recorded in the audit trail. There is no
    /// way back for a single site (invariant I9).
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownSite`], [`StoreError::RevisionOverflow`]. If the site was already
    /// switched, nothing changes and no audit entry is written.
    pub fn require_move_review(&mut self, by: PrincipalId, site: SiteId) -> Result<(), StoreError> {
        if !self.trees.contains_key(&site) {
            return Err(StoreError::UnknownSite);
        }
        if self.four_eyes_sites.contains(&site) {
            return Ok(());
        }
        let revision = self.next_revision()?;
        // recorded even if the installation uses four eyes anyway, so that the site keeps
        // them if the installation setting is relaxed later
        self.four_eyes_sites.insert(site);
        self.audit.push(AuditEntry {
            sources: Vec::new(),
            principal: by,
            permission: "setup.require_move_review",
            resource: Some(ResourceRef::Site(site)),
            action: AuditAction::RequireMoveReview,
            revision,
            policy_version: self.policy.version(),
        });
        Ok(())
    }

    /// The rule for moves that applies to `site`.
    #[must_use]
    pub fn move_review(&self, site: SiteId) -> MoveReview {
        if self.four_eyes_sites.contains(&site) {
            MoveReview::FourEyes
        } else {
            self.move_review
        }
    }

    /// Number of pending move requests.
    #[must_use]
    pub fn pending_moves(&self) -> usize {
        self.move_requests.len()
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
        self.trees.insert(site, tree);
        self.audit.push(AuditEntry {
            sources: Vec::new(),
            principal: by,
            permission: "setup.add_site",
            resource: Some(ResourceRef::Site(site)),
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

    /// Re-checks both tokens of a move. Returns site, page and new parent.
    fn verify_move_tokens(
        &self,
        auth: &Authorized<'_, MovePage>,
        target: &Authorized<'_, MovePage>,
    ) -> Result<(SiteId, PageId, PageId), StoreError> {
        let (site, page) = self.verify(auth)?;
        let (target_site, new_parent) = self.verify(target)?;
        if site != target_site || auth.principal() != target.principal() {
            return Err(StoreError::SiteMismatch);
        }
        Ok((site, page, new_parent))
    }

    /// Checks the rules of ADR 0009 for `principal` moving `page` below `new_parent`, on a
    /// copy of the tree. Rules 1 and 2 are covered by the tokens of the caller (and, for an
    /// approval, checked again here for the requester).
    fn check_move(
        &self,
        site: SiteId,
        page: PageId,
        new_parent: PageId,
        principal: PrincipalId,
    ) -> Result<MovePlan, StoreError> {
        let tree = self.trees.get(&site).ok_or(StoreError::UnknownSite)?;
        let policy = &self.policy;
        // Rules 1 and 2, for approvals where the requester's tokens are long gone.
        for resource in [page, new_parent] {
            if !policy
                .effective_permissions(tree, principal, ResourceRef::Page(site, resource))
                .contains(MovePage::NAME)
            {
                return Err(StoreError::NotPermitted);
            }
        }
        let from = tree.parent(page).ok_or(StoreError::TreeRefused)?;
        let subtree = tree.subtree(page).map_err(|_| StoreError::TreeRefused)?;
        if let Some(record) = self.page(site, page)
            && self.slug_taken(site, page, Some(new_parent), record.slug().as_str())
        {
            return Err(StoreError::SlugTaken);
        }

        let mut moved_tree = tree.clone();
        moved_tree
            .move_page(page, new_parent)
            .map_err(|_| StoreError::TreeRefused)?;
        for &moved in &subtree {
            let resource = ResourceRef::Page(site, moved);
            let before = policy.effective_permissions(tree, principal, resource);
            // Rule 3: only pages the principal may edit are moved.
            if !before.contains(EditContent::NAME) {
                return Err(StoreError::NotPermitted);
            }
            // Rule 5: a move must not grant any permission on a moved page that was not
            // held before.
            let after = policy.effective_permissions(&moved_tree, principal, resource);
            if !after.is_subset(&before) {
                return Err(StoreError::NotPermitted);
            }
        }
        // Rule 4: the page must stay within the principal's move area.
        let still_movable = policy
            .effective_permissions(&moved_tree, principal, ResourceRef::Page(site, page))
            .contains(MovePage::NAME);
        if !still_movable {
            return Err(StoreError::NotPermitted);
        }
        Ok(MovePlan {
            tree: moved_tree,
            from,
            subtree,
        })
    }

    /// The pending request `id`, if the token (re-checked first) is for its page. A missing
    /// request and a request for another page or site give the same error, so a token does
    /// not reveal which requests exist elsewhere.
    fn pending_request(
        &self,
        auth: &Authorized<'_, MovePage>,
        id: MoveRequestId,
    ) -> Result<MoveRequest, StoreError> {
        let (site, page) = self.verify(auth)?;
        match self.move_requests.get(&id) {
            Some(pending) if pending.site == site && pending.page == page => Ok(*pending),
            _ => Err(StoreError::UnknownRequest),
        }
    }

    /// Removes every request whose site tree or policy changed since it was made, with one
    /// audit entry each; `by` is the principal whose action caused it. Fails before changing anything if the revision
    /// counter would overflow.
    fn lapse_stale(&mut self, by: PrincipalId, counter: &mut u64) -> Result<(), StoreError> {
        let policy_version = self.policy.version();
        let stale: Vec<(MoveRequestId, MoveRequest)> = self
            .move_requests
            .iter()
            .filter(|(_, request)| {
                request.policy_version != policy_version
                    || self
                        .trees
                        .get(&request.site)
                        .is_none_or(|tree| tree.version() != request.tree_version)
            })
            .map(|(id, request)| (*id, *request))
            .collect();
        let mut probe = *counter;
        for _ in &stale {
            next_revision(&mut probe)?;
        }
        for (id, request) in stale {
            let revision = next_revision(counter)?;
            self.move_requests.remove(&id);
            self.audit.push(AuditEntry {
                sources: Vec::new(),
                principal: by,
                // not a permission the principal used on that page: the store acted
                permission: "system.lapse_move",
                resource: Some(ResourceRef::Page(request.site, request.page)),
                action: AuditAction::LapseMove {
                    request: id,
                    requested_by: request.requested_by,
                },
                revision,
                policy_version,
            });
        }
        Ok(())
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
        self.audit.push(AuditEntry {
            sources,
            principal: auth.principal(),
            permission: P::NAME,
            resource: Some(auth.resource()),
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

/// Re-checks a record's claims against the store: its site, its effective schema (compared
/// for equality) and every internal link (must point into the site's tree).
fn check_record(
    record: &PageRecord,
    schema: &PageSchema,
    tree: &PageTree,
) -> Result<(), StoreError> {
    let site = tree.site();
    if record.site() != site {
        return Err(StoreError::SiteMismatch);
    }
    if record.schema() != schema {
        return Err(StoreError::StaleSchema);
    }
    if let Some(link) = record.link()
        && let LinkTarget::Internal {
            site: link_site,
            page: target,
        } = link.target()
        && (link_site != site || !tree.contains(target))
    {
        return Err(StoreError::UnknownLinkTarget);
    }
    Ok(())
}

/// Re-checks everything a token's decision rested on against the store's own policy and
/// the authoritative tree of the token's site. Returns the token's site and page.
fn verify_token<P: Permission>(
    auth: &Authorized<'_, P>,
    policy: &PolicyEngine,
    tree: &PageTree,
) -> Result<(SiteId, PageId), StoreError> {
    let ResourceRef::Page(site, page) = auth.resource() else {
        return Err(StoreError::WrongResourceKind);
    };
    if tree.site() != site {
        return Err(StoreError::SiteMismatch);
    }
    if auth.policy_version() != policy.version() {
        return Err(StoreError::StalePolicy);
    }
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

    /// The authoritative policy, as seen by this transaction. For decisions that must use
    /// exactly the store's rules outside a token (for example what an extension may read for
    /// a user, P0-10).
    #[must_use]
    pub const fn policy(&self) -> &PolicyEngine {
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
        let current = self.store.pages.get(&(site, page)).map(|(revision, _)| *revision);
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
        self.store
            .audit_with_sources(auth, AuditAction::SavePage, revision, sources.to_vec());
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
        self.store.audit_with_sources(
            auth,
            AuditAction::CreatePage { parent },
            revision,
            sources.to_vec(),
        );
        self.store.lapse_stale(auth.principal(), self.revisions)?;
        Ok(revision)
    }

    /// Moves the token's page, with its subtree, below the page of `target` (ADR 0009).
    ///
    /// Only allowed where moves need no second principal ([`MoveReview::Direct`]); otherwise
    /// use [`Transaction::request_move`].
    ///
    /// # Errors
    ///
    /// [`StoreError::ReviewRequired`] if the site requires four eyes for moves; any
    /// [`StoreError`] from the re-check of both tokens; [`StoreError::SiteMismatch`] if
    /// the tokens are for different sites or principals; [`StoreError::NotPermitted`] if the
    /// principal may not edit every page of the subtree, would gain any permission on a
    /// moved page, or may not move the page at its new position; [`StoreError::TreeRefused`];
    /// [`StoreError::SlugTaken`]. On error nothing changes, even if the caller ignores the
    /// error: the move is computed on a copy of the tree and applied only at the end.
    pub fn move_page(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        target: &Authorized<'b, MovePage>,
    ) -> Result<Revision, StoreError> {
        let (site, page, new_parent) = self.store.verify_move_tokens(auth, target)?;
        if self.store.move_review(site) == MoveReview::FourEyes {
            return Err(StoreError::ReviewRequired);
        }
        let plan = self
            .store
            .check_move(site, page, new_parent, auth.principal())?;
        // one number for the move, one for each request that may lapse
        ensure_revisions(
            *self.revisions,
            self.store.move_requests.len().saturating_add(1),
        )?;
        let revision = next_revision(self.revisions)?;
        let action = AuditAction::MovePage {
            from: plan.from,
            to: new_parent,
            pages: plan.subtree.len(),
        };
        self.store.trees.insert(site, plan.tree);
        self.store.audit(auth, action, revision);
        self.store.lapse_stale(auth.principal(), self.revisions)?;
        Ok(revision)
    }

    /// Requests moving the token's page, with its subtree, below the page of `target`. The
    /// move happens only once another principal approves it ([`Transaction::approve_move`]).
    ///
    /// All rules of [`Transaction::move_page`] are checked for the requesting principal now
    /// and again at approval.
    ///
    /// # Errors
    ///
    /// The errors of [`Transaction::move_page`] except [`StoreError::ReviewRequired`];
    /// [`StoreError::MoveAlreadyRequested`] if the page already has a pending request;
    /// [`StoreError::TooManyRequests`] if [`MAX_PENDING_MOVES`] requests of the site are
    /// pending.
    pub fn request_move(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        target: &Authorized<'b, MovePage>,
    ) -> Result<MoveRequestId, StoreError> {
        let (site, page, new_parent) = self.store.verify_move_tokens(auth, target)?;
        if self
            .store
            .move_requests
            .values()
            .any(|request| request.site == site && request.page == page)
        {
            return Err(StoreError::MoveAlreadyRequested);
        }
        let pending_on_site = self
            .store
            .move_requests
            .values()
            .filter(|request| request.site == site)
            .count();
        if pending_on_site >= MAX_PENDING_MOVES {
            return Err(StoreError::TooManyRequests);
        }
        let plan = self
            .store
            .check_move(site, page, new_parent, auth.principal())?;
        let tree_version = self
            .store
            .trees
            .get(&site)
            .ok_or(StoreError::UnknownSite)?
            .version();
        let revision = next_revision(self.revisions)?;
        let id = MoveRequestId(revision.get());
        self.store.move_requests.insert(
            id,
            MoveRequest {
                site,
                page,
                new_parent,
                requested_by: auth.principal(),
                tree_version,
                policy_version: self.store.policy.version(),
            },
        );
        self.store.audit(
            auth,
            AuditAction::RequestMove {
                request: id,
                from: plan.from,
                to: new_parent,
                pages: plan.subtree.len(),
            },
            revision,
        );
        self.requested_here.insert(id);
        Ok(id)
    }

    /// Approves a pending move request and performs the move.
    ///
    /// `approval` must be a [`MovePage`] token of a principal other than the requester for
    /// the requested page, and that principal must also hold [`MovePage`] on the new parent.
    /// Neither the requester nor the approver may gain any permission on a moved page. A
    /// request lapses (and is removed) as soon as the site's tree or the policy changes; all
    /// rules are checked again for the requester.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownRequest`] if there is no such request for the token's page;
    /// [`StoreError::SameTransaction`] if the request was made in this transaction;
    /// [`StoreError::SelfApproval`] if the approver is the requester;
    /// [`StoreError::NotPermitted`] if the approver lacks [`MovePage`] on the new parent or
    /// would gain a permission; [`StoreError::StaleTree`] or [`StoreError::StalePolicy`]
    /// (second line of defence); the errors of [`Transaction::move_page`] from the re-check.
    pub fn approve_move(
        &mut self,
        approval: &Authorized<'b, MovePage>,
        request: MoveRequestId,
    ) -> Result<Revision, StoreError> {
        let pending = self.store.pending_request(approval, request)?;
        if self.requested_here.contains(&request) {
            return Err(StoreError::SameTransaction);
        }
        let approver = approval.principal();
        if approver == pending.requested_by {
            return Err(StoreError::SelfApproval);
        }
        let tree = self
            .store
            .trees
            .get(&pending.site)
            .ok_or(StoreError::UnknownSite)?;
        if tree.version() != pending.tree_version {
            return Err(StoreError::StaleTree);
        }
        if self.store.policy.version() != pending.policy_version {
            return Err(StoreError::StalePolicy);
        }
        let approver_may_target = self
            .store
            .policy
            .effective_permissions(
                tree,
                approver,
                ResourceRef::Page(pending.site, pending.new_parent),
            )
            .contains(MovePage::NAME);
        if !approver_may_target {
            return Err(StoreError::NotPermitted);
        }
        let plan = self.store.check_move(
            pending.site,
            pending.page,
            pending.new_parent,
            pending.requested_by,
        )?;
        // Rule 5 for the approver as well: approving must not pay off for the approver.
        let policy = &self.store.policy;
        for &moved in &plan.subtree {
            let resource = ResourceRef::Page(pending.site, moved);
            let before = policy.effective_permissions(tree, approver, resource);
            let after = policy.effective_permissions(&plan.tree, approver, resource);
            if !after.is_subset(&before) {
                return Err(StoreError::NotPermitted);
            }
        }
        ensure_revisions(*self.revisions, self.store.move_requests.len())?;
        let revision = next_revision(self.revisions)?;
        let action = AuditAction::ApproveMove {
            request,
            requested_by: pending.requested_by,
            from: plan.from,
            to: pending.new_parent,
            pages: plan.subtree.len(),
        };
        self.store.move_requests.remove(&request);
        self.store.trees.insert(pending.site, plan.tree);
        self.store.audit(approval, action, revision);
        self.store.lapse_stale(approver, self.revisions)?;
        Ok(revision)
    }

    /// Withdraws or rejects a pending move request. Any principal with [`MovePage`] on the
    /// requested page may do so, the requester included. Nothing moves.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnknownRequest`] if there is no such request for the token's page, any
    /// [`StoreError`] from the re-check of the token, [`StoreError::RevisionOverflow`].
    pub fn reject_move(
        &mut self,
        auth: &Authorized<'b, MovePage>,
        request: MoveRequestId,
    ) -> Result<Revision, StoreError> {
        let pending = self.store.pending_request(auth, request)?;
        let revision = next_revision(self.revisions)?;
        self.store.move_requests.remove(&request);
        self.store.audit(
            auth,
            AuditAction::RejectMove {
                request,
                requested_by: pending.requested_by,
            },
            revision,
        );
        Ok(revision)
    }
}

#[cfg(test)]
#[path = "contract_tests.rs"]
mod contract;

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_portcullis::{
        DeploymentBase, PageInput, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
        validate_page,
    };
    use bastioncms_warden::{Grant, PublishContent, Scope};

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
    const OPERATOR: PrincipalId = PrincipalId::new(1000);
    const SCHEMA: SchemaVersion = SchemaVersion::new(1);

    /// Audit entries of content actions (without the setup entries of `store_with`).
    fn content_audit(store: &InMemoryContentStore) -> Vec<&AuditEntry> {
        store
            .audit_trail()
            .iter()
            .filter(|entry| entry.principal != OPERATOR)
            .collect()
    }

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

    fn store_reviewed(grants: Vec<Grant>, move_review: MoveReview) -> InMemoryContentStore {
        let mut store = InMemoryContentStore::with_move_review(
            PolicyEngine::new(PolicyVersion::new(1), grants),
            schema(),
            move_review,
        );
        store.add_site(OPERATOR, tree(SITE)).unwrap();
        store.add_site(OPERATOR, tree(OTHER_SITE)).unwrap();
        store
    }

    /// Store with direct moves, for the rules of ADR 0009 without the four-eyes step.
    fn store_with(grants: Vec<Grant>) -> InMemoryContentStore {
        store_reviewed(grants, MoveReview::Direct)
    }

    /// Store with the default rule (four eyes) where `EDITOR` and `OTHER` may move and edit
    /// everywhere.
    fn four_eyes_store() -> InMemoryContentStore {
        let mut grants = Vec::new();
        for principal in [EDITOR, OTHER] {
            grants.push(Grant::new::<EditContent>(principal, Scope::Site(SITE)));
            grants.push(Grant::new::<MovePage>(principal, Scope::Site(SITE)));
        }
        store_reviewed(grants, MoveReview::default())
    }

    fn request(
        store: &mut InMemoryContentStore,
        principal: PrincipalId,
        moved: PageId,
        new_parent: PageId,
    ) -> Result<MoveRequestId, StoreError> {
        store.transaction(|tx| {
            let mv = tx
                .authorize::<MovePage>(principal, page(moved))
                .map_err(|_| StoreError::NotPermitted)?;
            let target = tx
                .authorize::<MovePage>(principal, page(new_parent))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.request_move(&mv, &target)
        })
    }

    fn approve(
        store: &mut InMemoryContentStore,
        principal: PrincipalId,
        on: PageId,
        id: MoveRequestId,
    ) -> Result<Revision, StoreError> {
        store.transaction(|tx| {
            let auth = tx
                .authorize::<MovePage>(principal, page(on))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.approve_move(&auth, id)
        })
    }

    fn reject(
        store: &mut InMemoryContentStore,
        principal: PrincipalId,
        on: PageId,
        id: MoveRequestId,
    ) -> Result<Revision, StoreError> {
        store.transaction(|tx| {
            let auth = tx
                .authorize::<MovePage>(principal, page(on))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.reject_move(&auth, id)
        })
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

    /// The stored revision of `id` on the test site, as an editor would have read it.
    fn current(tx: &Transaction<'_, '_>, id: PageId) -> Option<Revision> {
        tx.store.pages.get(&(SITE, id)).map(|(revision, _)| *revision)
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
            let expected = current(tx, target);
            tx.save_page(&auth, record, expected)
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
            content_audit(&store),
            vec![&AuditEntry {
                sources: Vec::new(),
                principal: EDITOR,
                permission: "content.edit",
                resource: Some(page(PRESSE_2026)),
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
        assert!(content_audit(&store).is_empty());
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
        assert!(content_audit(&store).is_empty());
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
        assert!(content_audit(&store).is_empty());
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
            tx.save_page(&auth, record("x"), None)
        });
        assert_eq!(result, Err(StoreError::StalePolicy));
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn transaction_exposes_the_store_policy() {
        let mut store = store_with(vec![]);
        let version = store
            .transaction(|tx| Ok::<_, StoreError>(tx.policy().version()))
            .unwrap();
        assert_eq!(version, PolicyVersion::new(1));
    }

    #[test]
    fn policy_version_must_increase_and_revocation_takes_effect() {
        let mut store = store_with(site_editor());
        for stale in [0, 1] {
            assert_eq!(
                store.replace_policy(
                    OPERATOR,
                    PolicyEngine::new(PolicyVersion::new(stale), vec![])
                ),
                Err(StoreError::StalePolicy)
            );
        }
        assert!(
            store
                .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), vec![]))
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
        assert_eq!(
            store.add_site(OPERATOR, forged),
            Err(StoreError::SiteExists)
        );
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
        assert!(content_audit(&store).is_empty());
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
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn refused_move_is_not_committed_even_if_the_caller_ignores_the_error() {
        let mut store = store_with(vec![
            Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, PRESSE)),
            Grant::new::<MovePage>(EDITOR, Scope::Page(SITE, IMPRESSUM)),
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
        ]);
        let result = store.transaction(|tx| {
            let mv = tx.authorize::<MovePage>(EDITOR, page(PRESSE_2026)).unwrap();
            let target = tx.authorize::<MovePage>(EDITOR, page(IMPRESSUM)).unwrap();
            let refused = tx.move_page(&mv, &target);
            assert_eq!(refused, Err(StoreError::NotPermitted));
            Ok::<(), StoreError>(())
        });
        assert!(result.is_ok());
        assert_eq!(store.tree(SITE).unwrap().parent(PRESSE_2026), Some(PRESSE));
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn move_must_not_grant_publish_rights() {
        let mut store = store_with(vec![
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
            Grant::new::<PublishContent>(EDITOR, Scope::Subtree(SITE, PRESSE)),
        ]);
        assert_eq!(
            move_to(&mut store, KARRIERE, PRESSE),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
    }

    #[test]
    fn move_must_not_grant_move_rights_on_descendants() {
        let mut store = store_with(vec![
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, PRESSE)),
            Grant::new::<MovePage>(EDITOR, Scope::Page(SITE, KARRIERE)),
        ]);
        assert_eq!(
            move_to(&mut store, KARRIERE, PRESSE),
            Err(StoreError::NotPermitted)
        );
    }

    #[test]
    fn setup_actions_are_audited() {
        let mut store = store_with(site_editor());
        let setup: Vec<_> = store
            .audit_trail()
            .iter()
            .filter(|entry| entry.principal == OPERATOR)
            .map(|entry| entry.action)
            .collect();
        assert_eq!(setup, vec![AuditAction::AddSite, AuditAction::AddSite]);
        store
            .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), vec![]))
            .unwrap();
        assert_eq!(
            store.audit_trail().last().unwrap().action,
            AuditAction::ReplacePolicy {
                from: PolicyVersion::new(1),
                to: PolicyVersion::new(2)
            }
        );
        let entries = store.audit_trail().len();
        let _ = store.replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), vec![]));
        assert_eq!(
            store.audit_trail().len(),
            entries,
            "refused replacement is not audited"
        );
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
            tx.save_page(&edit, record("nachher"), None)
        });
        assert_eq!(result, Err(StoreError::StaleTree));
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert!(content_audit(&store).is_empty());
    }

    // --- four eyes for moves ------------------------------------------------------------

    #[test]
    fn four_eyes_is_the_default() {
        assert_eq!(MoveReview::default(), MoveReview::FourEyes);
        let store =
            InMemoryContentStore::new(PolicyEngine::new(PolicyVersion::new(1), vec![]), schema());
        assert_eq!(store.move_review(SITE), MoveReview::FourEyes);
    }

    #[test]
    fn direct_move_is_refused_under_four_eyes() {
        let mut store = four_eyes_store();
        assert_eq!(
            move_to(&mut store, KARRIERE, PRESSE),
            Err(StoreError::ReviewRequired)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn requested_move_happens_only_after_approval_by_another_principal() {
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert_eq!(store.pending_moves(), 1);
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));

        let revision = approve(&mut store, OTHER, KARRIERE, id).unwrap();
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(PRESSE));
        assert_eq!(store.pending_moves(), 0);

        let audit = content_audit(&store);
        assert_eq!(audit.len(), 2);
        assert_eq!(audit[0].principal, EDITOR);
        assert_eq!(
            audit[0].action,
            AuditAction::RequestMove {
                request: id,
                from: ROOT,
                to: PRESSE,
                pages: 2
            }
        );
        assert_eq!(audit[0].revision.get(), id.get());
        assert_eq!(audit[1].principal, OTHER);
        assert_eq!(audit[1].permission, "page.move");
        assert_eq!(audit[1].revision, revision);
        assert_eq!(
            audit[1].action,
            AuditAction::ApproveMove {
                request: id,
                requested_by: EDITOR,
                from: ROOT,
                to: PRESSE,
                pages: 2
            }
        );
        // an approved request cannot be used twice
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, id),
            Err(StoreError::UnknownRequest)
        );
    }

    #[test]
    fn requester_cannot_approve_their_own_move() {
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert_eq!(
            approve(&mut store, EDITOR, KARRIERE, id),
            Err(StoreError::SelfApproval)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert_eq!(store.pending_moves(), 1);
    }

    #[test]
    fn approver_needs_move_rights_on_page_and_target() {
        let mut store = store_reviewed(
            vec![
                Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
                Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
                // OTHER may restructure /karriere, but not /presse
                Grant::new::<MovePage>(OTHER, Scope::Subtree(SITE, KARRIERE)),
            ],
            MoveReview::FourEyes,
        );
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, id),
            Err(StoreError::NotPermitted)
        );
        // without any right on the page there is no token at all
        assert_eq!(
            approve(&mut store, PrincipalId::new(99), KARRIERE, id),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert_eq!(store.pending_moves(), 1);
    }

    #[test]
    fn request_is_checked_against_the_move_rules() {
        // scenario A of ADR 0009 must also fail as a request
        let mut store = store_reviewed(
            vec![
                Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
                Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, PRESSE)),
            ],
            MoveReview::FourEyes,
        );
        assert_eq!(
            request(&mut store, EDITOR, KARRIERE, PRESSE),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.pending_moves(), 0);
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn request_lapses_when_the_tree_changed() {
        let mut store = four_eyes_store();
        let first = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        let second = request(&mut store, EDITOR, IMPRESSUM, PRESSE).unwrap();
        approve(&mut store, OTHER, IMPRESSUM, second).unwrap();
        // the approval changed the tree: the other request is gone, with an audit entry
        assert_eq!(store.pending_moves(), 0);
        let entry = store.audit_trail().last().unwrap();
        assert_eq!(entry.principal, OTHER);
        assert_eq!(
            entry.action,
            AuditAction::LapseMove {
                request: first,
                requested_by: EDITOR
            }
        );
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, first),
            Err(StoreError::UnknownRequest)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
    }

    #[test]
    fn request_lapses_when_the_policy_changed() {
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        let mut grants = Vec::new();
        for principal in [EDITOR, OTHER] {
            grants.push(Grant::new::<EditContent>(principal, Scope::Site(SITE)));
            grants.push(Grant::new::<MovePage>(principal, Scope::Site(SITE)));
        }
        store
            .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), grants))
            .unwrap();
        assert_eq!(store.pending_moves(), 0);
        let lapsed: Vec<_> = store
            .audit_trail()
            .iter()
            .filter(|entry| matches!(entry.action, AuditAction::LapseMove { .. }))
            .collect();
        assert_eq!(lapsed.len(), 1);
        assert_eq!(lapsed[0].principal, OPERATOR);
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, id),
            Err(StoreError::UnknownRequest)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
    }

    #[test]
    fn stale_request_is_refused_as_a_second_line_of_defence() {
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        let result = store.transaction(|tx| {
            // a tree change that bypassed the clean-up must still void the request
            let mut changed = tx.store.trees.get(&SITE).unwrap().clone();
            changed.insert(PageId::new(77), ROOT).unwrap();
            tx.store.trees.insert(SITE, changed);
            let auth = tx.authorize::<MovePage>(OTHER, page(KARRIERE)).unwrap();
            tx.approve_move(&auth, id)
        });
        assert_eq!(result, Err(StoreError::StaleTree));
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
    }

    #[test]
    fn token_for_another_page_does_not_fit_the_request() {
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        let missing = MoveRequestId(id.get() + 1000);
        // another page, the same page on another site, and a missing request look alike
        assert_eq!(
            approve(&mut store, OTHER, IMPRESSUM, id),
            Err(StoreError::UnknownRequest)
        );
        assert_eq!(
            reject(&mut store, OTHER, IMPRESSUM, id),
            Err(StoreError::UnknownRequest)
        );
        assert_eq!(
            approve(&mut store, OTHER, IMPRESSUM, missing),
            Err(StoreError::UnknownRequest)
        );
        assert_eq!(store.pending_moves(), 1);
        let mut grants = Vec::new();
        for principal in [EDITOR, OTHER] {
            for site in [SITE, OTHER_SITE] {
                grants.push(Grant::new::<EditContent>(principal, Scope::Site(site)));
                grants.push(Grant::new::<MovePage>(principal, Scope::Site(site)));
            }
        }
        let mut both_sites = store_reviewed(grants, MoveReview::FourEyes);
        let id = request(&mut both_sites, EDITOR, KARRIERE, PRESSE).unwrap();
        let cross_site = both_sites.transaction(|tx| {
            let auth = tx
                .authorize::<MovePage>(OTHER, ResourceRef::Page(OTHER_SITE, KARRIERE))
                .unwrap();
            tx.approve_move(&auth, id)
        });
        assert_eq!(cross_site, Err(StoreError::UnknownRequest));
        assert_eq!(both_sites.pending_moves(), 1);
    }

    #[test]
    fn approver_must_not_gain_permissions_by_approving() {
        // Review finding M1: A requests, B approves and would gain publish rights.
        let mut store = store_reviewed(
            vec![
                Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, KARRIERE)),
                Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, KARRIERE)),
                Grant::new::<MovePage>(EDITOR, Scope::Page(SITE, PRESSE)),
                Grant::new::<MovePage>(OTHER, Scope::Subtree(SITE, KARRIERE)),
                Grant::new::<MovePage>(OTHER, Scope::Page(SITE, PRESSE)),
                Grant::new::<PublishContent>(OTHER, Scope::Subtree(SITE, PRESSE)),
            ],
            MoveReview::FourEyes,
        );
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, id),
            Err(StoreError::NotPermitted)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert!(
            !store
                .audit_trail()
                .iter()
                .any(|entry| matches!(entry.action, AuditAction::ApproveMove { .. }))
        );
    }

    #[test]
    fn approver_without_any_gain_may_approve() {
        // counterpart of the previous test: same setup without the publish right
        let mut store = store_reviewed(
            vec![
                Grant::new::<EditContent>(EDITOR, Scope::Subtree(SITE, KARRIERE)),
                Grant::new::<MovePage>(EDITOR, Scope::Subtree(SITE, KARRIERE)),
                Grant::new::<MovePage>(EDITOR, Scope::Page(SITE, PRESSE)),
                Grant::new::<MovePage>(OTHER, Scope::Subtree(SITE, KARRIERE)),
                Grant::new::<MovePage>(OTHER, Scope::Page(SITE, PRESSE)),
            ],
            MoveReview::FourEyes,
        );
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert!(approve(&mut store, OTHER, KARRIERE, id).is_ok());
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(PRESSE));
    }

    #[test]
    fn request_cannot_be_approved_in_its_own_transaction() {
        let mut store = four_eyes_store();
        let result = store.transaction(|tx| {
            let mv = tx.authorize::<MovePage>(EDITOR, page(KARRIERE)).unwrap();
            let target = tx.authorize::<MovePage>(EDITOR, page(PRESSE)).unwrap();
            let id = tx.request_move(&mv, &target)?;
            let approval = tx.authorize::<MovePage>(OTHER, page(KARRIERE)).unwrap();
            tx.approve_move(&approval, id)
        });
        assert_eq!(result, Err(StoreError::SameTransaction));
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert_eq!(store.pending_moves(), 0);
    }

    #[test]
    fn slug_collision_between_request_and_approval_is_refused() {
        let mut store = four_eyes_store();
        save(&mut store, EDITOR, KARRIERE_JOBS, record("jobs")).unwrap();
        let id = request(&mut store, EDITOR, KARRIERE_JOBS, PRESSE).unwrap();
        // meanwhile a sibling below the new parent takes the slug
        save(&mut store, OTHER, PRESSE_2026, record("jobs")).unwrap();
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE_JOBS, id),
            Err(StoreError::SlugTaken)
        );
        assert_eq!(
            store.tree(SITE).unwrap().parent(KARRIERE_JOBS),
            Some(KARRIERE)
        );
    }

    #[test]
    fn a_page_has_at_most_one_pending_request() {
        let mut store = four_eyes_store();
        request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert_eq!(
            request(&mut store, OTHER, KARRIERE, IMPRESSUM),
            Err(StoreError::MoveAlreadyRequested)
        );
        assert_eq!(store.pending_moves(), 1);
    }

    #[test]
    fn rejected_or_withdrawn_request_moves_nothing() {
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        let revision = reject(&mut store, OTHER, KARRIERE, id).unwrap();
        assert_eq!(store.pending_moves(), 0);
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        let entry = store.audit_trail().last().unwrap();
        assert_eq!(entry.principal, OTHER);
        assert_eq!(entry.revision, revision);
        assert_eq!(
            entry.action,
            AuditAction::RejectMove {
                request: id,
                requested_by: EDITOR
            }
        );
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, id),
            Err(StoreError::UnknownRequest)
        );
        // the requester may withdraw their own request
        let again = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        assert!(reject(&mut store, EDITOR, KARRIERE, again).is_ok());
        assert_eq!(store.pending_moves(), 0);
    }

    #[test]
    fn request_in_a_failed_transaction_is_rolled_back() {
        let mut store = four_eyes_store();
        let result: Result<(), StoreError> = store.transaction(|tx| {
            let mv = tx.authorize::<MovePage>(EDITOR, page(KARRIERE)).unwrap();
            let target = tx.authorize::<MovePage>(EDITOR, page(PRESSE)).unwrap();
            tx.request_move(&mv, &target)?;
            Err(StoreError::StaleSchema)
        });
        assert!(result.is_err());
        assert_eq!(store.pending_moves(), 0);
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn number_of_pending_requests_is_limited() {
        let target = PageId::new(2);
        let mut tree = PageTree::new(SITE, ROOT);
        tree.insert(target, ROOT).unwrap();
        let first_child = 100_u64;
        let children = u64::try_from(MAX_PENDING_MOVES).unwrap() + 1;
        for offset in 0..children {
            tree.insert(PageId::new(first_child + offset), ROOT)
                .unwrap();
        }
        let mut store = InMemoryContentStore::new(
            PolicyEngine::new(
                PolicyVersion::new(1),
                vec![
                    Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
                    Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
                ],
            ),
            schema(),
        );
        store.add_site(OPERATOR, tree).unwrap();
        for offset in 0..children - 1 {
            request(
                &mut store,
                EDITOR,
                PageId::new(first_child + offset),
                target,
            )
            .unwrap();
        }
        assert_eq!(store.pending_moves(), MAX_PENDING_MOVES);
        assert_eq!(
            request(
                &mut store,
                EDITOR,
                PageId::new(first_child + children - 1),
                target
            ),
            Err(StoreError::TooManyRequests)
        );
        assert_eq!(store.pending_moves(), MAX_PENDING_MOVES);
        // the policy change clears the full site
        store
            .replace_policy(
                OPERATOR,
                PolicyEngine::new(
                    PolicyVersion::new(2),
                    vec![
                        Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
                        Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
                    ],
                ),
            )
            .unwrap();
        assert_eq!(store.pending_moves(), 0);
        assert!(request(&mut store, EDITOR, PageId::new(first_child), target).is_ok());
    }

    #[test]
    fn requests_of_one_site_do_not_count_for_another() {
        let mut grants = Vec::new();
        for site in [SITE, OTHER_SITE] {
            grants.push(Grant::new::<EditContent>(EDITOR, Scope::Site(site)));
            grants.push(Grant::new::<MovePage>(EDITOR, Scope::Site(site)));
        }
        let mut store = store_reviewed(grants, MoveReview::FourEyes);
        request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        // the same page id on the other site is a different page
        let other = store.transaction(|tx| {
            let mv = tx
                .authorize::<MovePage>(EDITOR, ResourceRef::Page(OTHER_SITE, KARRIERE))
                .map_err(|_| StoreError::NotPermitted)?;
            let target = tx
                .authorize::<MovePage>(EDITOR, ResourceRef::Page(OTHER_SITE, PRESSE))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.request_move(&mv, &target)
        });
        assert!(other.is_ok());
        assert_eq!(store.pending_moves(), 2);
    }

    #[test]
    fn revision_overflow_is_detected_before_anything_changes() {
        assert_eq!(ensure_revisions(u64::MAX - 2, 2), Ok(()));
        assert_eq!(
            ensure_revisions(u64::MAX - 2, 3),
            Err(StoreError::RevisionOverflow)
        );
        let mut store = four_eyes_store();
        let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        request(&mut store, EDITOR, IMPRESSUM, PRESSE).unwrap();
        // one number left, but the approval needs two (approval and one lapse)
        store.last_revision = u64::MAX - 1;
        assert_eq!(
            approve(&mut store, OTHER, KARRIERE, id),
            Err(StoreError::RevisionOverflow)
        );
        assert_eq!(store.tree(SITE).unwrap().parent(KARRIERE), Some(ROOT));
        assert_eq!(store.pending_moves(), 2);
    }

    #[test]
    fn refused_policy_replacement_keeps_pending_requests() {
        let mut store = four_eyes_store();
        request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        store.last_revision = u64::MAX - 1; // room for the policy entry, not for the lapse
        assert_eq!(
            store.replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), vec![])),
            Err(StoreError::RevisionOverflow)
        );
        assert_eq!(store.policy.version(), PolicyVersion::new(1));
        assert_eq!(store.pending_moves(), 1);
        assert_eq!(store.last_revision, u64::MAX - 1);
    }

    #[test]
    fn single_site_can_tighten_but_the_rule_is_audited() {
        let mut store = store_with(vec![
            Grant::new::<EditContent>(EDITOR, Scope::Site(SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Site(SITE)),
            Grant::new::<EditContent>(EDITOR, Scope::Site(OTHER_SITE)),
            Grant::new::<MovePage>(EDITOR, Scope::Site(OTHER_SITE)),
        ]);
        store.require_move_review(OPERATOR, SITE).unwrap();
        assert_eq!(store.move_review(SITE), MoveReview::FourEyes);
        assert_eq!(store.move_review(OTHER_SITE), MoveReview::Direct);
        assert_eq!(
            store.audit_trail().last().unwrap().action,
            AuditAction::RequireMoveReview
        );
        assert_eq!(
            move_to(&mut store, KARRIERE, PRESSE),
            Err(StoreError::ReviewRequired)
        );
        let on_other_site = store.transaction(|tx| {
            let mv = tx
                .authorize::<MovePage>(EDITOR, ResourceRef::Page(OTHER_SITE, KARRIERE))
                .map_err(|_| StoreError::NotPermitted)?;
            let target = tx
                .authorize::<MovePage>(EDITOR, ResourceRef::Page(OTHER_SITE, PRESSE))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.move_page(&mv, &target)
        });
        assert!(on_other_site.is_ok());
        assert_eq!(
            store.require_move_review(OPERATOR, SiteId::new(99)),
            Err(StoreError::UnknownSite)
        );
        // tightening twice changes nothing and writes no second entry
        let entries = store.audit_trail().len();
        store.require_move_review(OPERATOR, SITE).unwrap();
        assert_eq!(store.audit_trail().len(), entries);
        // with four eyes for the whole installation the site is still pinned (review N-b),
        // so a later relaxation of the installation setting cannot reach it
        let mut default_store = four_eyes_store();
        default_store.require_move_review(OPERATOR, SITE).unwrap();
        assert!(default_store.four_eyes_sites.contains(&SITE));
        assert_eq!(
            default_store.audit_trail().last().unwrap().action,
            AuditAction::RequireMoveReview
        );
        default_store.move_review = MoveReview::Direct;
        assert_eq!(default_store.move_review(SITE), MoveReview::FourEyes);
        assert_eq!(default_store.move_review(OTHER_SITE), MoveReview::Direct);
    }

    #[test]
    fn policy_replacement_is_audited_before_the_requests_it_voids() {
        let mut store = four_eyes_store();
        request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
        request(&mut store, EDITOR, IMPRESSUM, PRESSE).unwrap();
        store
            .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), vec![]))
            .unwrap();
        let tail: Vec<_> = store.audit_trail().iter().rev().take(3).rev().collect();
        assert!(matches!(tail[0].action, AuditAction::ReplacePolicy { .. }));
        for entry in &tail[1..] {
            assert!(matches!(entry.action, AuditAction::LapseMove { .. }));
            assert_eq!(entry.permission, "system.lapse_move");
        }
        let revisions: Vec<_> = store.audit_trail().iter().map(|e| e.revision).collect();
        assert!(revisions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    // --- transactions --------------------------------------------------------------------

    #[test]
    fn failed_transaction_rolls_back_earlier_writes() {
        let mut store = store_with(site_editor());
        let result: Result<(), StoreError> = store.transaction(|tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            tx.save_page(&auth, record("erst"), None)?;
            Err(StoreError::StaleSchema)
        });
        assert!(result.is_err());
        assert!(store.page(SITE, PRESSE).is_none());
        assert!(content_audit(&store).is_empty());
    }

    #[test]
    fn panic_in_transaction_leaves_store_unchanged() {
        let mut store = store_with(site_editor());
        let hook_fails = true;
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = store.transaction(|tx| {
                let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
                tx.save_page(&auth, record("halb"), None)?;
                assert!(!hook_fails, "hook failed");
                Ok::<(), StoreError>(())
            });
        }));
        assert!(outcome.is_err());
        assert!(store.page(SITE, PRESSE).is_none());
        assert!(content_audit(&store).is_empty());
        // the number handed out before the panic is not handed out again
        assert_eq!(
            save(&mut store, EDITOR, PRESSE, record("b")).unwrap().get(),
            4
        );
    }

    #[test]
    fn revision_numbers_are_not_reused_after_a_rollback() {
        let mut store = store_with(site_editor());
        let lost: Result<(), StoreError> = store.transaction(|tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            tx.save_page(&auth, record("a"), None)?;
            Err(StoreError::StaleSchema)
        });
        assert!(lost.is_err());
        let lost_number = 3; // two setup entries, then the rolled-back save
        let next = save(&mut store, EDITOR, PRESSE, record("b")).unwrap();
        assert_eq!(next.get(), lost_number + 1);
    }

    #[test]
    fn revisions_increase() {
        let mut store = store_with(site_editor());
        let first = save(&mut store, EDITOR, PRESSE, record("a")).unwrap();
        let second = save(&mut store, EDITOR, PRESSE, record("b")).unwrap();
        assert!(second > first);
        assert_eq!(content_audit(&store).len(), 2);
    }
}
