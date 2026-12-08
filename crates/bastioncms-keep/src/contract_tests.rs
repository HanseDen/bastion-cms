//! The contract of the content store (CLAUDE.md, Code-Struktur, L): every implementation
//! behaves the same for the operations they share. The scenarios run against
//! [`InMemoryContentStore`] here and against `PgContentStore` in the integration tests.
//!
//! Known divergence: only `PgContentStore` has optimistic locking (`expected`); the in-memory
//! store overwrites (see [`Contract::OPTIMISTIC_LOCKING`] and the plan, P0-13).

use bastioncms_domain::{PageId, PageTree, PrincipalId, ResourceRef, SiteId};
use bastioncms_portcullis::{
    DeploymentBase, PageInput, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
    validate_page,
};
use bastioncms_warden::{EditContent, Grant, PolicyEngine, PolicyVersion, Scope};

use crate::{InMemoryContentStore, Revision, StoreError};

/// May edit the whole contract site.
pub(crate) const EDITOR: PrincipalId = PrincipalId::new(1);
/// May do nothing.
pub(crate) const STRANGER: PrincipalId = PrincipalId::new(2);
/// Root of the contract site.
pub(crate) const ROOT: PageId = PageId::new(1);
/// Below the root.
pub(crate) const NEWS: PageId = PageId::new(2);
/// Below the root, sibling of [`NEWS`].
pub(crate) const EVENTS: PageId = PageId::new(3);

/// A store under test, holding one site `root ── news, events` on which [`EDITOR`] has
/// `EditContent` for the whole site and [`STRANGER`] nothing.
pub(crate) trait Contract {
    /// Whether a save with an outdated `expected` revision is refused with
    /// [`StoreError::Conflict`].
    const OPTIMISTIC_LOCKING: bool;

    /// Validates `input` against the store's tree and saves it as `principal` in one
    /// transaction. A refused authorization is [`StoreError::NotPermitted`].
    async fn save(
        &mut self,
        principal: PrincipalId,
        page: PageId,
        input: PageInput,
        expected: Option<Revision>,
    ) -> Result<Revision, StoreError>;

    /// The stored title of `page`, if it was ever saved.
    async fn title(&self, page: PageId) -> Option<String>;

    /// The revision of the stored state of `page`, if it was ever saved.
    async fn revision(&self, page: PageId) -> Option<Revision>;

    /// Number of audit entries of the site.
    async fn audit_entries(&self) -> usize;
}

/// The page schema of the contract.
pub(crate) fn schema() -> PageSchema {
    PageSchema::new(
        &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
        SchemaVersion::new(1),
        PageSchemaSpec {
            title: TextLimits::default(),
            teaser: TextLimits::default(),
            max_slug_len: 64,
            max_link_bytes: 2048,
            layouts: vec!["standard".to_owned()],
        },
    )
}

/// The policy of the contract for `site`.
pub(crate) fn policy(site: SiteId) -> PolicyEngine {
    PolicyEngine::new(
        PolicyVersion::new(1),
        vec![Grant::new::<EditContent>(EDITOR, Scope::Site(site))],
    )
}

pub(crate) fn input(title: &str, slug: &str) -> PageInput {
    PageInput {
        title: title.to_owned(),
        slug: slug.to_owned(),
        teaser: None,
        link: None,
        layout: "standard".to_owned(),
    }
}

/// Runs every scenario of the contract against `store`.
pub(crate) async fn check(store: &mut impl Contract) {
    a_permitted_save_is_stored_and_audited(store).await;
    revisions_grow_with_every_save(store).await;
    a_refused_save_changes_nothing(store).await;
    sibling_slugs_stay_unique(store).await;
}

async fn a_permitted_save_is_stored_and_audited(store: &mut impl Contract) {
    let before = store.audit_entries().await;
    store
        .save(EDITOR, NEWS, input("News", "news"), None)
        .await
        .unwrap();
    assert_eq!(store.title(NEWS).await.as_deref(), Some("News"));
    assert_eq!(store.audit_entries().await, before.saturating_add(1));
}

async fn revisions_grow_with_every_save<S: Contract>(store: &mut S) {
    let first = store
        .save(EDITOR, EVENTS, input("Termine", "termine"), None)
        .await
        .unwrap();
    let second = store
        .save(EDITOR, EVENTS, input("Termine 2", "termine"), Some(first))
        .await
        .unwrap();
    assert!(second.get() > first.get());
    let outdated = store
        .save(EDITOR, EVENTS, input("Termine 3", "termine"), Some(first))
        .await;
    if S::OPTIMISTIC_LOCKING {
        assert_eq!(outdated, Err(StoreError::Conflict));
        assert_eq!(store.title(EVENTS).await.as_deref(), Some("Termine 2"));
    }
}

async fn a_refused_save_changes_nothing(store: &mut impl Contract) {
    let before = store.audit_entries().await;
    let title = store.title(NEWS).await;
    assert_eq!(
        store
            .save(STRANGER, NEWS, input("Fremd", "fremd"), None)
            .await,
        Err(StoreError::NotPermitted)
    );
    assert_eq!(store.title(NEWS).await, title);
    assert_eq!(store.audit_entries().await, before);
}

async fn sibling_slugs_stay_unique(store: &mut impl Contract) {
    let before = store.audit_entries().await;
    // `news` belongs to NEWS; EVENTS is its sibling
    let current = store.title(EVENTS).await;
    let expected = store.revision(EVENTS).await;
    let taken = store
        .save(EDITOR, EVENTS, input("Doppelt", "news"), expected)
        .await;
    assert_eq!(taken, Err(StoreError::SlugTaken));
    assert_eq!(store.title(EVENTS).await, current);
    assert_eq!(store.audit_entries().await, before);
}

/// The in-memory store as a [`Contract`].
struct InMemory {
    store: InMemoryContentStore,
    site: SiteId,
}

impl Contract for InMemory {
    const OPTIMISTIC_LOCKING: bool = false;

    async fn save(
        &mut self,
        principal: PrincipalId,
        page: PageId,
        input: PageInput,
        _expected: Option<Revision>,
    ) -> Result<Revision, StoreError> {
        let (site, schema) = (self.site, schema());
        self.store.transaction(|tx| {
            let auth = tx
                .authorize::<EditContent>(principal, ResourceRef::Page(site, page))
                .map_err(|_| StoreError::NotPermitted)?;
            let tree = tx.tree(site).ok_or(StoreError::UnknownSite)?;
            let record = validate_page(Untrusted::new(input), &schema, tree)
                .map_err(|_| StoreError::StaleSchema)?;
            tx.save_page(&auth, record)
        })
    }

    async fn title(&self, page: PageId) -> Option<String> {
        self.store
            .page(self.site, page)
            .map(|record| record.title().as_str().to_owned())
    }

    async fn revision(&self, page: PageId) -> Option<Revision> {
        self.store
            .pages
            .get(&(self.site, page))
            .map(|(revision, _)| *revision)
    }

    async fn audit_entries(&self) -> usize {
        self.store.audit_trail().len()
    }
}

#[tokio::test]
async fn the_in_memory_store_fulfils_the_contract() {
    let site = SiteId::new(1);
    let mut tree = PageTree::new(site, ROOT);
    tree.insert(NEWS, ROOT).unwrap();
    tree.insert(EVENTS, ROOT).unwrap();
    let mut store = InMemoryContentStore::new(policy(site), schema());
    store.add_site(PrincipalId::new(1000), tree).unwrap();
    check(&mut InMemory { store, site }).await;
}
