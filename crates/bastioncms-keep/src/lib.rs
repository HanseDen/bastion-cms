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
//! Unvalidated data does not compile:
//!
//! ```compile_fail,E0308
//! use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::InMemoryContentStore;
//! use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope, with_brand};
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let page = ResourceRef::Page(site, PageId::new(1));
//! let editor = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<EditContent>(editor, Scope::Site(site))]);
//! let mut store = InMemoryContentStore::default();
//! with_brand(|brand| {
//!     let auth = engine.authorize::<EditContent>(brand, &tree, editor, page).unwrap();
//!     store.save_title(&auth, String::from("<script>"));
//! });
//! ```
//!
//! A token for a different permission does not compile either:
//!
//! ```compile_fail,E0308
//! use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
//! use bastioncms_keep::InMemoryContentStore;
//! use bastioncms_portcullis::{validate_plain_text, TextLimits, Untrusted};
//! use bastioncms_warden::{Grant, PolicyEngine, PolicyVersion, ReadDraft, Scope, with_brand};
//!
//! let site = SiteId::new(1);
//! let tree = PageTree::new(site, PageId::new(1));
//! let page = ResourceRef::Page(site, PageId::new(1));
//! let reader = PrincipalId::new(1);
//! let engine = PolicyEngine::new(PolicyVersion::new(1), vec![Grant::new::<ReadDraft>(reader, Scope::Site(site))]);
//! let title = validate_plain_text(Untrusted::new("Hallo".into()), &TextLimits::default()).unwrap();
//! let mut store = InMemoryContentStore::default();
//! with_brand(|brand| {
//!     let auth = engine.authorize::<ReadDraft>(brand, &tree, reader, page).unwrap();
//!     store.save_title(&auth, title);
//! });
//! ```

use std::collections::HashMap;

use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{PlainText, Validated};
use bastioncms_warden::{Authorized, EditContent, Permission};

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
}

/// Errors of the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// The authorization was granted for a resource that is not a page.
    WrongResourceKind,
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
#[derive(Debug, Default)]
pub struct InMemoryContentStore {
    titles: HashMap<(SiteId, PageId), (Revision, PlainText)>,
    audit: Vec<AuditEntry>,
    last_revision: u64,
}

impl InMemoryContentStore {
    /// Stores the title of the page the token was issued for.
    ///
    /// The target page is taken from the token, never from a separate argument,
    /// so a token for page A cannot be used to write page B.
    ///
    /// # Errors
    ///
    /// [`StoreError::WrongResourceKind`] if the token is not bound to a page,
    /// [`StoreError::RevisionOverflow`] if no further revision number is available.
    pub fn save_title(
        &mut self,
        auth: &Authorized<'_, EditContent>,
        title: Validated<PlainText>,
    ) -> Result<Revision, StoreError> {
        let ResourceRef::Page(site, page) = auth.resource() else {
            return Err(StoreError::WrongResourceKind);
        };
        let next = self
            .last_revision
            .checked_add(1)
            .ok_or(StoreError::RevisionOverflow)?;
        let revision = Revision(next);
        self.last_revision = next;
        self.titles
            .insert((site, page), (revision, title.into_inner()));
        self.audit.push(AuditEntry {
            principal: auth.principal(),
            permission: EditContent::NAME,
            resource: auth.resource(),
            revision,
        });
        Ok(revision)
    }

    /// Returns the stored title of a page, if any.
    #[must_use]
    pub fn title(&self, site: SiteId, page: PageId) -> Option<&PlainText> {
        self.titles.get(&(site, page)).map(|(_, title)| title)
    }

    /// The audit trail, oldest entry first.
    #[must_use]
    pub fn audit_trail(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_domain::PageTree;
    use bastioncms_portcullis::{TextLimits, Untrusted, validate_plain_text};
    use bastioncms_warden::{Grant, PolicyEngine, PolicyVersion, Scope, with_brand};

    const SITE: SiteId = SiteId::new(1);
    const ROOT: PageId = PageId::new(1);
    const PAGE: PageId = PageId::new(3);
    const EDITOR: PrincipalId = PrincipalId::new(7);

    fn title(text: &str) -> Validated<PlainText> {
        validate_plain_text(Untrusted::new(text.to_owned()), &TextLimits::default()).unwrap()
    }

    fn tree() -> PageTree {
        let mut tree = PageTree::new(SITE, ROOT);
        tree.insert(PAGE, ROOT).unwrap();
        tree
    }

    fn engine() -> PolicyEngine {
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(EDITOR, Scope::Site(SITE))],
        )
    }

    #[test]
    fn save_writes_the_page_from_the_token_and_audits_it() {
        let page = ResourceRef::Page(SITE, PAGE);
        let tree = tree();
        let mut store = InMemoryContentStore::default();
        let revision = with_brand(|brand| {
            let auth = engine()
                .authorize::<EditContent>(brand, &tree, EDITOR, page)
                .unwrap();
            store.save_title(&auth, title("Startseite")).unwrap()
        });

        assert_eq!(store.title(SITE, PAGE).unwrap().as_str(), "Startseite");
        assert_eq!(
            store.audit_trail(),
            &[AuditEntry {
                principal: EDITOR,
                permission: "content.edit",
                resource: page,
                revision,
            }]
        );
    }

    #[test]
    fn site_level_token_cannot_write_without_a_page() {
        let tree = tree();
        let mut store = InMemoryContentStore::default();
        let result = with_brand(|brand| {
            let auth = engine()
                .authorize::<EditContent>(brand, &tree, EDITOR, ResourceRef::Site(SITE))
                .unwrap();
            store.save_title(&auth, title("x"))
        });
        assert_eq!(result.unwrap_err(), StoreError::WrongResourceKind);
        assert!(store.audit_trail().is_empty());
    }

    #[test]
    fn revisions_increase() {
        let tree = tree();
        let mut store = InMemoryContentStore::default();
        with_brand(|brand| {
            let auth = engine()
                .authorize::<EditContent>(brand, &tree, EDITOR, ResourceRef::Page(SITE, PAGE))
                .unwrap();
            let first = store.save_title(&auth, title("a")).unwrap();
            let second = store.save_title(&auth, title("b")).unwrap();
            assert!(second > first);
        });
    }
}
