//! Tests of the in-memory store.

use super::*;
use bastioncms_portcullis::{
    DeploymentBase, PageInput, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted, validate_page,
};
use bastioncms_warden::{CreatePage, Grant, MovePage, PolicyVersion, PublishContent, Scope};

use crate::MAX_AUDIT_SOURCES;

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
    tx.store
        .pages
        .get(&(SITE, id))
        .map(|(revision, _)| *revision)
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
            action: AuditAction::SavePage { base: None },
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

// --- creating pages and async transactions (P0-18, ADR 0010) -----------------------------

/// A page created below `parent` by the editor.
fn create(
    store: &mut InMemoryContentStore,
    parent: PageId,
    created: PageId,
) -> Result<Revision, StoreError> {
    store.transaction(|tx| {
        let auth = tx
            .authorize::<CreatePage>(EDITOR, page(parent))
            .map_err(|_| StoreError::NotPermitted)?;
        tx.create_page(&auth, created)
    })
}

fn creating_store() -> InMemoryContentStore {
    let mut store = four_eyes_store();
    let mut grants = Vec::new();
    for principal in [EDITOR, OTHER] {
        grants.push(Grant::new::<EditContent>(principal, Scope::Site(SITE)));
        grants.push(Grant::new::<MovePage>(principal, Scope::Site(SITE)));
    }
    grants.push(Grant::new::<CreatePage>(EDITOR, Scope::Site(SITE)));
    store
        .replace_policy(OPERATOR, PolicyEngine::new(PolicyVersion::new(2), grants))
        .unwrap();
    store
}

#[test]
fn creating_a_page_lapses_pending_moves_with_an_audit_entry() {
    // ADR 0009: a request decided on an older tree must not be approved after a change
    let mut store = creating_store();
    let id = request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
    create(&mut store, PRESSE, PageId::new(50)).unwrap();
    assert_eq!(store.pending_moves(), 0);
    let entry = store.audit_trail().last().unwrap();
    assert_eq!(
        entry.action,
        AuditAction::LapseMove {
            request: id,
            requested_by: EDITOR
        }
    );
    assert_eq!(
        approve(&mut store, OTHER, KARRIERE, id),
        Err(StoreError::UnknownRequest)
    );
    assert_eq!(
        store.tree(SITE).unwrap().parent(PageId::new(50)),
        Some(PRESSE)
    );
}

#[test]
fn a_token_from_before_a_created_page_is_stale() {
    let mut store = creating_store();
    let result = store.transaction(|tx| {
        let edit = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
        let create = tx.authorize::<CreatePage>(EDITOR, page(PRESSE)).unwrap();
        tx.create_page(&create, PageId::new(51))?;
        tx.save_page(&edit, record("vorher"), None)
    });
    assert_eq!(result, Err(StoreError::StaleTree));
    assert!(store.tree(SITE).unwrap().parent(PageId::new(51)).is_none());
}

#[test]
fn creating_a_page_changes_nothing_on_revision_overflow() {
    let mut store = creating_store();
    request(&mut store, EDITOR, KARRIERE, PRESSE).unwrap();
    // one number left, but the page and the lapse need two
    store.last_revision = u64::MAX - 1;
    let audit_before = store.audit_trail().len();
    assert_eq!(
        create(&mut store, PRESSE, PageId::new(52)),
        Err(StoreError::RevisionOverflow)
    );
    assert!(store.tree(SITE).unwrap().parent(PageId::new(52)).is_none());
    assert_eq!(store.pending_moves(), 1);
    assert_eq!(store.audit_trail().len(), audit_before);
}

#[test]
fn creating_needs_the_right_and_a_free_page_id() {
    let mut store = creating_store();
    let refused = store.transaction(|tx| {
        tx.authorize::<CreatePage>(OTHER, page(PRESSE))
            .map(drop)
            .map_err(|_| StoreError::NotPermitted)
    });
    assert_eq!(refused, Err(StoreError::NotPermitted));
    assert_eq!(
        create(&mut store, PRESSE, KARRIERE),
        Err(StoreError::TreeRefused)
    );
    let too_many = vec![AuditSource::cli(); MAX_AUDIT_SOURCES.saturating_add(1)];
    let result = store.transaction(|tx| {
        let auth = tx.authorize::<CreatePage>(EDITOR, page(PRESSE)).unwrap();
        tx.create_page_attributed(&auth, PageId::new(53), &too_many)
    });
    assert_eq!(result, Err(StoreError::TooManySources));
}

#[test]
fn an_expected_revision_for_a_page_never_saved_is_a_conflict() {
    // ADR 0010: the in-memory store compares like PostgreSQL
    let mut store = store_with(site_editor());
    let result = store.transaction(|tx| {
        let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
        tx.save_page(&auth, record("neu"), Some(Revision::from_stored(1)))
    });
    assert_eq!(result, Err(StoreError::Conflict));
    assert!(store.page(SITE, PRESSE).is_none());
    assert_eq!(store.revision(SITE, PRESSE), None);
}

#[tokio::test]
async fn async_transaction_rolls_back_and_never_reuses_revisions() {
    let mut store = store_with(site_editor());
    let lost: Result<(), StoreError> = store
        .transaction_async(async |tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            tx.save_page(&auth, record("a"), None)?;
            Err(StoreError::StaleSchema)
        })
        .await;
    assert!(lost.is_err());
    assert!(store.page(SITE, PRESSE).is_none());
    let lost_number = 3; // two setup entries, then the rolled-back save
    let saved = store
        .transaction_async(async |tx| {
            let auth = tx.authorize::<EditContent>(EDITOR, page(PRESSE)).unwrap();
            tx.save_page(&auth, record("b"), None)
        })
        .await
        .unwrap();
    assert!(saved.get() > lost_number);
    assert_eq!(store.revision(SITE, PRESSE), Some(saved));
}

#[test]
fn audit_action_names_are_fixed_and_match_the_database() {
    // ADR 0012: one vocabulary; the names fit the `action` column (at most 64 bytes) and
    // are the ones database policies check (0004: add_site, 0006: save_page)
    let request = MoveRequestId(1);
    let all = [
        AuditAction::SavePage { base: None },
        AuditAction::MovePage {
            from: ROOT,
            to: PRESSE,
            pages: 1,
        },
        AuditAction::RequestMove {
            request,
            from: ROOT,
            to: PRESSE,
            pages: 1,
        },
        AuditAction::ApproveMove {
            request,
            requested_by: EDITOR,
            from: ROOT,
            to: PRESSE,
            pages: 1,
        },
        AuditAction::LapseMove {
            request,
            requested_by: EDITOR,
        },
        AuditAction::RejectMove {
            request,
            requested_by: EDITOR,
        },
        AuditAction::CreatePage { parent: ROOT },
        AuditAction::AddSite,
        AuditAction::RequireMoveReview,
        AuditAction::ReplacePolicy {
            from: PolicyVersion::new(1),
            to: PolicyVersion::new(2),
        },
    ];
    let names: std::collections::BTreeSet<&str> = all.iter().map(AuditAction::name).collect();
    assert_eq!(names.len(), all.len());
    assert!(
        names.iter().all(
            |name| name.len() <= 64 && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
        )
    );
    assert!(
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/0004_setup_role.sql"
        ))
        .contains(&format!("action = '{}'", AuditAction::AddSite.name()))
    );
    assert!(
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/0006_audit_base_revision.sql"
        ))
        .contains(&format!(
            "action = '{}'",
            AuditAction::SavePage { base: None }.name()
        ))
    );
}
