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
//!     tx.save_page(&auth, String::from("<script>"), None)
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
//!     tx.save_page(&auth, record(), None)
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
//!     let _ = store.transaction(|tx| tx.save_page(&auth, record(), None));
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

mod audit_source;
mod memory;
mod page_check;
mod page_transaction;
mod pg;

pub use audit_source::{AuditSource, MAX_AUDIT_SOURCES};
pub use bastioncms_keep_read::StoredPage;
pub use memory::{
    Check, InMemoryContentStore, MAX_PENDING_MOVES, MoveRequestId, MoveReview, Transaction,
};
pub use page_check::PageCheck;
pub use page_transaction::PageTransaction;
pub use pg::{PgAdmin, PgCheck, PgContentStore, PgSetup, PgTransaction, migrator};

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{LinkTarget, PageRecord, PageSchema, SafeLink};
use bastioncms_warden::{Authorized, DecisionBasis, Permission, PolicyEngine, PolicyVersion};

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

/// What an audit entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    /// The content of a page was saved.
    SavePage {
        /// The revision the save was based on: the one the editor started from and the hooks
        /// decided on (ADR 0014); `None` for a page never saved before.
        base: Option<Revision>,
    },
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

impl AuditAction {
    /// The name of the action in the audit trail, the same in every store (the `action`
    /// column of `bastion.audit`; ADR 0012). Names are fixed: database policies and checks
    /// refer to them (`add_site` in 0004, `save_page` in 0006).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SavePage { .. } => "save_page",
            Self::MovePage { .. } => "move_page",
            Self::RequestMove { .. } => "request_move",
            Self::ApproveMove { .. } => "approve_move",
            Self::LapseMove { .. } => "lapse_move",
            Self::RejectMove { .. } => "reject_move",
            Self::CreatePage { .. } => "create_page",
            Self::AddSite => "add_site",
            Self::RequireMoveReview => "require_move_review",
            Self::ReplacePolicy { .. } => "replace_policy",
        }
    }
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

/// The content type of every page in Phase 0 (ADR 0014). The only place it is defined; a
/// real type field (Phase 1) replaces this source, not the checks that use it.
pub const PAGE_KIND: &str = "page";

/// How a link is stored and handed to extensions: the external URL, or `page:<id>` for an
/// internal link.
#[must_use]
pub fn link_text(link: &SafeLink) -> String {
    match link.target() {
        LinkTarget::External(url) => url.as_str().to_owned(),
        LinkTarget::Internal { page, .. } => format!("page:{}", page.get()),
    }
}

/// A stored record as a check transaction hands it out, in the form PostgreSQL stores it.
fn stored_page_of(revision: Revision, record: &PageRecord) -> StoredPage {
    StoredPage {
        title: record.title().as_str().to_owned(),
        slug: record.slug().as_str().to_owned(),
        teaser: record.teaser().map(|teaser| teaser.as_str().to_owned()),
        link: record.link().map(link_text),
        layout: record.layout().to_owned(),
        revision: revision.get(),
    }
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

/// Re-checks a token for the installation (ADR 0011) against the store's own policy: it
/// must be for the installation, from the current policy version, decided on an installation
/// grant, and that policy must still grant `P` on the installation (defence in depth, review
/// P0-19, N1). The token is not bound to a site: within one unit of setup work it may create
/// several sites.
fn verify_installation_token<P: Permission>(
    auth: &Authorized<'_, P>,
    policy: &PolicyEngine,
) -> Result<(), StoreError> {
    if auth.resource() != ResourceRef::Installation {
        return Err(StoreError::WrongResourceKind);
    }
    if auth.policy_version() != policy.version() {
        return Err(StoreError::StalePolicy);
    }
    if auth.basis() != &DecisionBasis::Installation {
        return Err(StoreError::BasisMismatch);
    }
    if !policy
        .effective_installation_permissions(auth.principal())
        .contains(P::NAME)
    {
        return Err(StoreError::NotPermitted);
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
    if auth.tree_version() != Some(tree.version()) {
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

#[cfg(test)]
#[path = "contract_tests.rs"]
mod contract;

#[cfg(test)]
mod tests {
    //! The shared re-check of tokens, against trees that differ from the one the token was
    //! issued on in exactly one respect (defence in depth behind the stores' own checks).

    use super::*;
    use bastioncms_domain::TreeVersion;
    use bastioncms_warden::{CreateSite, EditContent, Grant, Scope, with_brand};

    const SITE: SiteId = SiteId::new(1);
    const ROOT: PageId = PageId::new(1);
    const SECTION: PageId = PageId::new(2);
    const PAGE: PageId = PageId::new(3);
    const EDITOR: PrincipalId = PrincipalId::new(7);

    fn tree(links: &[(PageId, PageId)]) -> PageTree {
        PageTree::from_links(SITE, ROOT, TreeVersion::new(5), links.iter().copied()).unwrap()
    }

    /// Issues an `EditContent` token for `resource` on `issued` and re-checks it on `checked`.
    fn recheck(
        scope: Scope,
        resource: ResourceRef,
        issued: &PageTree,
        checked: &PageTree,
    ) -> Result<(SiteId, PageId), StoreError> {
        let policy = PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(EDITOR, scope)],
        );
        with_brand(|brand| {
            let auth = policy
                .authorize::<EditContent>(brand, issued, EDITOR, resource)
                .unwrap();
            verify_token(&auth, &policy, checked)
        })
    }

    #[test]
    fn a_token_is_rechecked_against_the_stores_tree() {
        let nested = tree(&[(SECTION, ROOT), (PAGE, SECTION)]);
        let page = ResourceRef::Page(SITE, PAGE);
        assert_eq!(
            recheck(Scope::Site(SITE), page, &nested, &nested),
            Ok((SITE, PAGE))
        );
        // a site token is not a page token
        assert_eq!(
            recheck(Scope::Site(SITE), ResourceRef::Site(SITE), &nested, &nested),
            Err(StoreError::WrongResourceKind)
        );
        // another site's tree
        let foreign = PageTree::from_links(SiteId::new(2), ROOT, TreeVersion::new(5), []).unwrap();
        assert_eq!(
            recheck(Scope::Site(SITE), page, &nested, &foreign),
            Err(StoreError::SiteMismatch)
        );
        // same version, but the page is gone
        assert_eq!(
            recheck(Scope::Site(SITE), page, &nested, &tree(&[(SECTION, ROOT)])),
            Err(StoreError::UnknownPage)
        );
        // same version, but the page no longer lies below the granted subtree
        let moved = tree(&[(SECTION, ROOT), (PAGE, ROOT)]);
        assert_eq!(
            recheck(Scope::Subtree(SITE, SECTION), page, &nested, &moved),
            Err(StoreError::BasisMismatch)
        );
        assert_eq!(
            StoreError::BasisMismatch.to_string(),
            "storage operation failed"
        );
    }
    #[test]
    fn an_installation_token_is_rechecked_against_the_policy() {
        // ADR 0011: as every other token, against the store's own policy
        let grants = || {
            vec![
                Grant::new::<CreateSite>(EDITOR, Scope::Installation),
                Grant::new::<CreateSite>(EDITOR, Scope::Site(SITE)),
            ]
        };
        let current = PolicyEngine::new(PolicyVersion::new(2), grants());
        let older = PolicyEngine::new(PolicyVersion::new(1), grants());
        let site_tree = tree(&[]);
        with_brand(|brand| {
            let installation = current
                .authorize_installation::<CreateSite>(brand, EDITOR)
                .unwrap();
            assert_eq!(verify_installation_token(&installation, &current), Ok(()));
            assert_eq!(
                verify_installation_token(&installation, &older),
                Err(StoreError::StalePolicy)
            );
            // same version, but the grant is gone: refused (review P0-19, N1)
            let without = PolicyEngine::new(PolicyVersion::new(2), Vec::new());
            assert_eq!(
                verify_installation_token(&installation, &without),
                Err(StoreError::NotPermitted)
            );
            // a site token is no installation token, and vice versa
            let on_site = current
                .authorize::<CreateSite>(brand, &site_tree, EDITOR, ResourceRef::Site(SITE))
                .unwrap();
            assert_eq!(
                verify_installation_token(&on_site, &current),
                Err(StoreError::WrongResourceKind)
            );
            assert_eq!(
                verify_token(&installation, &current, &site_tree),
                Err(StoreError::WrongResourceKind)
            );
        });
    }
}
