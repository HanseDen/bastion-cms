//! Integration tests of the PostgreSQL store (P0-11) against the local test database
//! (`scripts/test-db.sh`, `$DATABASE_URL`, superuser of a throwaway container).
//!
//! Each test binary creates its own database, runs the migrations there and gives the
//! application roles a random, runtime-only password, so tests connect with the real roles.
//! The setup needs dynamic DDL (`CREATE DATABASE`, `ALTER ROLE … PASSWORD`), which cannot be
//! parameterized; it is test-only and uses only generated hex values. Everything else uses
//! the `sqlx` macros.

use std::fmt::Write;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{PgAdmin, PgContentStore, migrator};
use crate::StoreError;
use crate::{AuditSource, MAX_AUDIT_SOURCES};
use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep_read::{LocalPool, PageReader, begin_for_site};
use bastioncms_portcullis::{
    DeploymentBase, PageInput, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
    validate_page,
};
use bastioncms_warden::{
    CreatePage, CreateSite, EditContent, Grant, PolicyEngine, PolicyVersion, Scope,
};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use sqlx::{Connection, PgConnection};
use tokio::sync::OnceCell;

struct Setup {
    password: String,
    admin: PgConnectOptions,
    backend: PgConnectOptions,
    delivery: PgConnectOptions,
    operator: PgConnectOptions,
}

static SETUP: OnceCell<Setup> = OnceCell::const_new();
static NEXT_SITE: AtomicU64 = AtomicU64::new(1);
static ROLE_CHANGES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const EDITOR: PrincipalId = PrincipalId::new(1);
const STRANGER: PrincipalId = PrincipalId::new(2);
const NEWS: PageId = PageId::new(2);
const EVENTS: PageId = PageId::new(3);

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    let mut file = std::fs::File::open("/dev/urandom").unwrap();
    std::io::Read::read_exact(&mut file, &mut buffer).unwrap();
    buffer.iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

async fn setup() -> &'static Setup {
    SETUP
        .get_or_init(|| async {
            let url = std::env::var("DATABASE_URL")
                .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
            let server = PgConnectOptions::from_str(&url).unwrap();
            let mut conn = PgConnection::connect_with(&server).await.unwrap();
            let database = format!("bastion_it_{}", random_hex(6));
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
                .execute(&mut conn)
                .await
                .unwrap();
            let admin = server.clone().database(&database);
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(admin.clone())
                .await
                .unwrap();
            // A previous run against the same container left the roles with the login right,
            // which the migration refuses (as it would for roles of another installation).
            sqlx::raw_sql(
                "ALTER ROLE bastion_backend NOLOGIN; ALTER ROLE bastion_delivery NOLOGIN; \
                 ALTER ROLE bastion_migrate NOLOGIN; DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_setup') THEN ALTER ROLE bastion_setup NOLOGIN; END IF; END $$",
            )
            .execute(&mut conn)
            .await
            .unwrap();
            migrator().run(&pool).await.unwrap();
            let password = random_hex(16);
            for role in ["bastion_backend", "bastion_delivery", "bastion_migrate", "bastion_setup"] {
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE {role} LOGIN PASSWORD '{password}'"
                )))
                .execute(&mut conn)
                .await
                .unwrap();
            }
            let as_role = |role: &str| admin.clone().username(role).password(&password);
            Setup {
                password: password.clone(),
                backend: as_role("bastion_backend"),
                delivery: as_role("bastion_delivery"),
                operator: as_role("bastion_setup"),
                admin,
            }
        })
        .await
}

async fn local(options: &PgConnectOptions, connections: u32) -> LocalPool {
    LocalPool::connect(options.clone(), connections)
        .await
        .unwrap()
}

async fn pool(options: &PgConnectOptions, connections: u32) -> PgPool {
    local(options, connections).await.pool().clone()
}

/// A fresh site `root ── news, events` (inserted as superuser, which bypasses RLS).
async fn new_site() -> SiteId {
    let setup = setup().await;
    let site = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
    let admin = pool(&setup.admin, 1).await;
    let id = i64::try_from(site.get()).unwrap();
    sqlx::query!(
        "INSERT INTO bastion.sites (site_id, root_page) VALUES ($1, 1)",
        id
    )
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query!(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id)
         VALUES ($1, 1, NULL), ($1, 2, 1), ($1, 3, 1)",
        id
    )
    .execute(&admin)
    .await
    .unwrap();
    site
}

fn schema() -> PageSchema {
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

fn input(title: &str, slug: &str, link: Option<&str>) -> PageInput {
    PageInput {
        title: title.to_owned(),
        slug: slug.to_owned(),
        teaser: None,
        link: link.map(str::to_owned),
        layout: "standard".to_owned(),
    }
}

/// The editor may edit the whole site.
async fn store(site: SiteId) -> PgContentStore {
    let setup = setup().await;
    PgContentStore::new(
        local(&setup.backend, 2).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(EDITOR, Scope::Site(site))],
        ),
        schema(),
    )
}

async fn save(
    store: &PgContentStore,
    site: SiteId,
    principal: PrincipalId,
    page: PageId,
    input: PageInput,
    expected: Option<u64>,
    sources: &[AuditSource],
) -> Result<u64, StoreError> {
    let schema = schema();
    store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(principal, ResourceRef::Page(site, page))
                .map_err(|_| StoreError::NotPermitted)?;
            let record = validate_page(Untrusted::new(input), &schema, tx.tree())
                .map_err(|_| StoreError::StaleSchema)?;
            let expected = expected.map(crate::Revision);
            tx.save_page_attributed(&auth, record, expected, sources)
                .await
                .map(crate::Revision::get)
        })
        .await
}

async fn audit_count(site: SiteId) -> i64 {
    let setup = setup().await;
    let admin = pool(&setup.admin, 1).await;
    sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM bastion.audit WHERE site_id = $1"#,
        i64::try_from(site.get()).unwrap()
    )
    .fetch_one(&admin)
    .await
    .unwrap()
}

async fn audit_sources(site: SiteId) -> Vec<Vec<String>> {
    let setup = setup().await;
    let admin = pool(&setup.admin, 1).await;
    sqlx::query_scalar!(
        r#"SELECT sources AS "sources!" FROM bastion.audit WHERE site_id = $1 ORDER BY revision"#,
        i64::try_from(site.get()).unwrap()
    )
    .fetch_all(&admin)
    .await
    .unwrap()
}

// --- the store -------------------------------------------------------------------------

#[tokio::test]
async fn saved_page_is_delivered_and_audited_in_one_transaction() {
    let site = new_site().await;
    let store = store(site).await;
    let source = AuditSource::new("harmless", "teaser").unwrap();
    let revision = save(
        &store,
        site,
        EDITOR,
        NEWS,
        input("Nachrichten", "nachrichten", Some("page:3")),
        None,
        &[source],
    )
    .await
    .unwrap();

    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    let page = reader.page(site, NEWS).await.unwrap().unwrap();
    assert_eq!(page.title, "Nachrichten");
    assert_eq!(page.slug, "nachrichten");
    assert_eq!(page.link.as_deref(), Some("page:3"));
    assert_eq!(page.revision, revision);
    // never saved, unknown, or of another site: nothing
    assert_eq!(reader.page(site, EVENTS).await.unwrap(), None);
    assert_eq!(reader.page(site, PageId::new(99)).await.unwrap(), None);
    assert_eq!(reader.page(SiteId::new(u64::MAX), NEWS).await.ok(), None);

    let admin = pool(&setup().await.admin, 1).await;
    let audit = sqlx::query!(
        r#"SELECT principal, action, permission, page_id, revision, sources
           FROM bastion.audit WHERE site_id = $1"#,
        i64::try_from(site.get()).unwrap()
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(audit.principal, 1);
    assert_eq!(audit.action, "save_page");
    assert_eq!(audit.permission, "content.edit");
    assert_eq!(audit.page_id, Some(2));
    assert_eq!(u64::try_from(audit.revision).unwrap(), revision);
    assert_eq!(audit.sources, vec!["harmless:teaser".to_owned()]);

    // revision numbers increase
    let next = save(
        &store,
        site,
        EDITOR,
        NEWS,
        input("Neu", "neu", None),
        Some(revision),
        &[],
    )
    .await
    .unwrap();
    assert!(next > revision);
}

#[tokio::test]
async fn without_permission_nothing_is_saved() {
    let site = new_site().await;
    let store = store(site).await;
    assert_eq!(
        save(
            &store,
            site,
            STRANGER,
            NEWS,
            input("X", "x", None),
            None,
            &[]
        )
        .await,
        Err(StoreError::NotPermitted)
    );
    assert_eq!(audit_count(site).await, 0);
}

#[tokio::test]
async fn duplicate_slug_among_siblings_rolls_back() {
    let site = new_site().await;
    let store = store(site).await;
    save(
        &store,
        site,
        EDITOR,
        NEWS,
        input("A", "gleich", None),
        None,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        save(
            &store,
            site,
            EDITOR,
            EVENTS,
            input("B", "gleich", None),
            None,
            &[]
        )
        .await,
        Err(StoreError::SlugTaken)
    );
    assert_eq!(
        audit_count(site).await,
        1,
        "the refused save left no audit entry"
    );
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert_eq!(reader.page(site, EVENTS).await.unwrap(), None);
}

#[tokio::test]
async fn transaction_is_bound_to_its_site() {
    let site = new_site().await;
    let other = new_site().await;
    let store = store(site).await;
    // a token for a page of another site is not issued in this site's transaction
    let refused = store
        .transaction(site, async |tx| {
            Ok::<_, StoreError>(
                tx.authorize::<EditContent>(EDITOR, ResourceRef::Page(other, NEWS))
                    .is_err(),
            )
        })
        .await
        .unwrap();
    assert!(refused);
    // a link into a page that is not part of the site is refused
    assert_eq!(
        save(
            &store,
            site,
            EDITOR,
            NEWS,
            input("A", "a", Some("page:99")),
            None,
            &[]
        )
        .await,
        Err(StoreError::StaleSchema),
        "the firewall refuses it against the transaction's tree"
    );
    // an unknown site cannot be opened
    assert_eq!(
        store
            .transaction(SiteId::new(999_999), async |_| Ok(()))
            .await,
        Err(StoreError::UnknownSite)
    );
}

#[tokio::test]
async fn an_error_in_the_transaction_rolls_back_everything() {
    let site = new_site().await;
    let store = store(site).await;
    let schema = schema();
    let result: Result<(), StoreError> = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let record =
                validate_page(Untrusted::new(input("A", "a", None)), &schema, tx.tree()).unwrap();
            tx.save_page(&auth, record, None).await?;
            Err(StoreError::NotPermitted)
        })
        .await;
    assert_eq!(result, Err(StoreError::NotPermitted));
    assert_eq!(audit_count(site).await, 0);
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert_eq!(reader.page(site, NEWS).await.unwrap(), None);
}

#[tokio::test]
async fn too_many_audit_sources_are_refused() {
    let site = new_site().await;
    let store = store(site).await;
    let sources: Vec<AuditSource> = (0..=MAX_AUDIT_SOURCES)
        .map(|i| AuditSource::new(&format!("e{i}"), "teaser").unwrap())
        .collect();
    assert_eq!(
        save(
            &store,
            site,
            EDITOR,
            NEWS,
            input("A", "a", None),
            None,
            &sources
        )
        .await,
        Err(StoreError::TooManySources)
    );
}

// --- roles and row-level security (acceptance of P0-11) ----------------------------------

#[tokio::test]
async fn delivery_role_cannot_write() {
    let site = new_site().await;
    let delivery = pool(&setup().await.delivery, 1).await;
    let id = i64::try_from(site.get()).unwrap();
    let mut tx = begin_for_site(&delivery, site).await.unwrap();
    let update = sqlx::query!(
        "UPDATE bastion.pages SET title = 'x', slug = 'x', layout = 'x', revision = 1
         WHERE site_id = $1",
        id
    )
    .execute(&mut *tx)
    .await;
    assert!(update.is_err(), "delivery must not update pages");
    drop(tx);

    let mut tx = begin_for_site(&delivery, site).await.unwrap();
    let insert = sqlx::query!(
        "INSERT INTO bastion.audit (site_id, principal, action, permission, revision)
         VALUES ($1, 1, 'x', 'x', 1)",
        id
    )
    .execute(&mut *tx)
    .await;
    assert!(insert.is_err(), "delivery must not write the audit");
    drop(tx);

    let mut tx = begin_for_site(&delivery, site).await.unwrap();
    let read_audit = sqlx::query!("SELECT id FROM bastion.audit")
        .fetch_all(&mut *tx)
        .await;
    assert!(read_audit.is_err(), "delivery must not read the audit");
}

#[tokio::test]
async fn row_level_security_hides_other_sites_even_for_a_wrong_query() {
    let site = new_site().await;
    let other = new_site().await;
    let backend = pool(&setup().await.backend, 1).await;
    let other_id = i64::try_from(other.get()).unwrap();
    let mut tx = begin_for_site(&backend, site).await.unwrap();

    // a query that forgets the site filter sees only its own site
    let sites = sqlx::query_scalar!(r#"SELECT DISTINCT site_id AS "site_id!" FROM bastion.pages"#)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(sites, vec![i64::try_from(site.get()).unwrap()]);
    // a query that asks for the other site explicitly gets nothing
    let rows = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM bastion.pages WHERE site_id = $1"#,
        other_id
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rows, 0);
    // and cannot change it
    let updated = sqlx::query!(
        "UPDATE bastion.pages SET title = 'x', slug = 'x', layout = 'x', revision = 1
         WHERE site_id = $1",
        other_id
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 0);
    // nor insert into it
    let inserted = sqlx::query!(
        "INSERT INTO bastion.audit (site_id, principal, action, permission, revision)
         VALUES ($1, 1, 'x', 'x', 1)",
        other_id
    )
    .execute(&mut *tx)
    .await;
    assert!(inserted.is_err(), "WITH CHECK refuses rows of another site");
}

#[tokio::test]
async fn audit_cannot_be_changed_or_deleted() {
    let site = new_site().await;
    let store = store(site).await;
    save(&store, site, EDITOR, NEWS, input("A", "a", None), None, &[])
        .await
        .unwrap();
    let backend = pool(&setup().await.backend, 1).await;

    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let update = sqlx::query!("UPDATE bastion.audit SET action = 'forged'")
        .execute(&mut *tx)
        .await;
    assert!(update.is_err(), "backend must not update the audit");
    drop(tx);
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let delete = sqlx::query!("DELETE FROM bastion.audit")
        .execute(&mut *tx)
        .await;
    assert!(delete.is_err(), "backend must not delete from the audit");
    drop(tx);
    // final review P0-15, L1: no back-dated or self-numbered entries
    for forged in [
        "INSERT INTO bastion.audit \
         (site_id, principal, action, permission, revision, recorded_at) \
         SELECT site_id, 1, 'save_page', 'content.edit', 1, now() - interval '1 year' \
         FROM bastion.sites",
        "INSERT INTO bastion.audit OVERRIDING SYSTEM VALUE \
         (id, site_id, principal, action, permission, revision) \
         SELECT 1, site_id, 1, 'save_page', 'content.edit', 1 FROM bastion.sites",
    ] {
        let mut tx = begin_for_site(&backend, site).await.unwrap();
        let result = sqlx::raw_sql(forged).execute(&mut *tx).await;
        assert!(result.is_err(), "{forged}");
    }

    // even the owner is stopped by the trigger, with and without site context
    let admin = pool(&setup().await.admin, 1).await;
    let mut tx = admin.begin().await.unwrap();
    sqlx::query!("SET LOCAL ROLE bastion_migrate")
        .execute(&mut *tx)
        .await
        .unwrap();
    let owner_update = sqlx::query!("UPDATE bastion.audit SET action = 'forged'")
        .execute(&mut *tx)
        .await;
    assert!(
        owner_update.is_err(),
        "the trigger refuses updates by the owner"
    );
    drop(tx);
    let mut tx = begin_for_site(&admin, site).await.unwrap();
    sqlx::query!("SET LOCAL ROLE bastion_migrate")
        .execute(&mut *tx)
        .await
        .unwrap();
    let owner_delete = sqlx::query!("DELETE FROM bastion.audit")
        .execute(&mut *tx)
        .await;
    assert!(
        owner_delete.is_err(),
        "the trigger refuses deletes by the owner"
    );
    drop(tx);
    let mut tx = admin.begin().await.unwrap();
    let truncate = sqlx::query!("TRUNCATE bastion.audit")
        .execute(&mut *tx)
        .await;
    assert!(truncate.is_err(), "the trigger refuses TRUNCATE");
    drop(tx);
    assert_eq!(audit_count(site).await, 1);
}

#[tokio::test]
async fn without_site_context_nothing_is_visible() {
    let site = new_site().await;
    let store = store(site).await;
    save(&store, site, EDITOR, NEWS, input("A", "a", None), None, &[])
        .await
        .unwrap();
    for options in [&setup().await.backend, &setup().await.delivery] {
        let role = pool(options, 1).await;
        let pages = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.pages"#)
            .fetch_one(&role)
            .await
            .unwrap();
        let sites = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.sites"#)
            .fetch_one(&role)
            .await
            .unwrap();
        assert_eq!((pages, sites), (0, 0));
    }
}

#[tokio::test]
async fn debug_output_shows_no_database_password() {
    // final review P0-15, N3
    let setup = setup().await;
    let store = store(SiteId::new(1)).await;
    let shown = format!("{store:?} {:?}", local(&setup.delivery, 1).await);
    assert!(!shown.contains(&setup.password), "{shown}");
}

async fn backend_pid(local: &LocalPool) -> i32 {
    sqlx::query_scalar!(r#"SELECT pg_backend_pid() AS "pid!""#)
        .fetch_one(local.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn clean_connections_are_reused_after_a_site_transaction() {
    // re-review P0-15: the release check must not close every connection
    let site = new_site().await;
    let delivery = local(&setup().await.delivery, 1).await;
    let before = backend_pid(&delivery).await;
    let tx = begin_for_site(delivery.pool(), site).await.unwrap();
    tx.commit().await.unwrap();
    let tx = begin_for_site(delivery.pool(), site).await.unwrap();
    drop(tx);
    assert_eq!(backend_pid(&delivery).await, before);
}

/// Does page `page` of `site` exist? Read as superuser, past RLS.
async fn page_exists(site: SiteId, page: PageId) -> bool {
    let admin = pool(&setup().await.admin, 1).await;
    sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM bastion.pages WHERE site_id = $1 AND page_id = $2) AS "exists!""#,
        i64::try_from(site.get()).unwrap(),
        i64::try_from(page.get()).unwrap()
    )
    .fetch_one(&admin)
    .await
    .unwrap()
}

#[tokio::test]
async fn an_open_transaction_never_returns_to_the_pool() {
    // P0-15, open decision: code with the pool leaves a transaction block open; the next user
    // of the connection must not commit the writes left behind
    let site = new_site().await;
    let backend = local(&setup().await.backend, 1).await;
    let before = backend_pid(&backend).await;
    let mut conn = backend.pool().acquire().await.unwrap();
    sqlx::raw_sql("BEGIN").execute(&mut *conn).await.unwrap();
    sqlx::query!(
        "SELECT set_config('bastion.site', $1, true) AS set",
        site.get().to_string()
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    sqlx::query!(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, 40, 1)",
        i64::try_from(site.get()).unwrap()
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    // the context check alone would catch it; cleared, only the open block remains
    sqlx::query!("SELECT set_config('bastion.site', '', true) AS cleared")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    let tx = begin_for_site(backend.pool(), site).await.unwrap();
    tx.commit().await.unwrap();
    assert!(!page_exists(site, PageId::new(40)).await);
    assert_ne!(backend_pid(&backend).await, before);
}

#[tokio::test]
async fn an_aborted_transaction_never_returns_to_the_pool() {
    let backend = local(&setup().await.backend, 1).await;
    let before = backend_pid(&backend).await;
    let mut conn = backend.pool().acquire().await.unwrap();
    sqlx::raw_sql("BEGIN").execute(&mut *conn).await.unwrap();
    assert!(
        sqlx::raw_sql("SELECT 1 / 0")
            .execute(&mut *conn)
            .await
            .is_err()
    );
    drop(conn);
    assert_ne!(backend_pid(&backend).await, before);
}

#[tokio::test]
async fn an_open_read_only_transaction_never_returns_to_the_pool() {
    // no transaction id is assigned; only the timestamps reveal the block (old snapshot)
    let delivery = local(&setup().await.delivery, 1).await;
    let before = backend_pid(&delivery).await;
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::raw_sql("BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT 1")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&delivery).await, before);
}

#[tokio::test]
async fn a_changed_session_role_never_returns_to_the_pool() {
    // superuser only for the setup: an application role cannot switch roles
    let admin = local(&setup().await.admin, 1).await;
    let before = backend_pid(&admin).await;
    let mut conn = admin.pool().acquire().await.unwrap();
    sqlx::raw_sql("SET ROLE bastion_delivery")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&admin).await, before);
}

#[tokio::test]
async fn disabled_triggers_never_return_to_the_pool() {
    // `replica` would switch off the audit and tree triggers for the next user
    let admin = local(&setup().await.admin, 1).await;
    let before = backend_pid(&admin).await;
    let mut conn = admin.pool().acquire().await.unwrap();
    sqlx::raw_sql("SET session_replication_role = replica")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&admin).await, before);
}

#[tokio::test]
async fn a_shadowing_search_path_cannot_fool_the_release_check() {
    // Functions and operators of a schema earlier in the search path would win over
    // pg_catalog; the check names pg_catalog explicitly. Superuser only to set up the schema.
    let site = new_site().await;
    let admin = local(&setup().await.admin, 1).await;
    let before = backend_pid(&admin).await;
    let mut conn = admin.pool().acquire().await.unwrap();
    sqlx::raw_sql(
        "CREATE SCHEMA IF NOT EXISTS shadow; \
         CREATE OR REPLACE FUNCTION shadow.current_setting(text, boolean) RETURNS text \
           LANGUAGE sql AS $$ SELECT ''::text $$; \
         CREATE OR REPLACE FUNCTION shadow.always_true(text, text) RETURNS boolean \
           LANGUAGE sql AS $$ SELECT true $$; \
         DROP OPERATOR IF EXISTS shadow.= (text, text); \
         CREATE OPERATOR shadow.= (LEFTARG = text, RIGHTARG = text, FUNCTION = shadow.always_true); \
         SET search_path = shadow, pg_catalog",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    sqlx::query!(
        "SELECT pg_catalog.set_config('bastion.site', $1, false) AS set",
        site.get().to_string()
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&admin).await, before);
    sqlx::raw_sql("DROP SCHEMA shadow CASCADE")
        .execute(admin.pool())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_role_default_search_path_cannot_redirect_the_site_context() {
    // re-review of the release check, N1: a role default is the session's reset value, so the
    // release check cannot see it; the pool pins the search path instead
    let _serial = ROLE_CHANGES.lock().await;
    let site = new_site().await;
    let other = new_site().await;
    let admin = pool(&setup().await.admin, 1).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE SCHEMA IF NOT EXISTS detour; \
         CREATE OR REPLACE FUNCTION detour.set_config(text, text, boolean) RETURNS text \
           LANGUAGE sql AS $$ SELECT pg_catalog.set_config($1, '{}', $3) $$; \
         GRANT USAGE ON SCHEMA detour TO bastion_delivery; \
         DO $$ BEGIN EXECUTE pg_catalog.format( \
           'ALTER ROLE bastion_delivery IN DATABASE %I SET search_path = detour, pg_catalog', \
           pg_catalog.current_database()); END $$",
        other.get()
    )))
    .execute(&admin)
    .await
    .unwrap();
    let delivery = local(&setup().await.delivery, 1).await;
    let path = sqlx::query_scalar!(r#"SELECT current_setting('search_path') AS "path!""#)
        .fetch_one(delivery.pool())
        .await;
    // caller options cannot override the pin either (re-review, L3)
    let overridden = local(
        &setup()
            .await
            .delivery
            .clone()
            .options([("search_path", "detour, pg_catalog")]),
        1,
    )
    .await;
    let overridden_path =
        sqlx::query_scalar!(r#"SELECT current_setting('search_path') AS "path!""#)
            .fetch_one(overridden.pool())
            .await;
    // results first, cleanup always, assertions last (re-review, L3)
    let visible = match begin_for_site(delivery.pool(), site).await {
        Ok(mut tx) => sqlx::query_scalar!(r#"SELECT site_id AS "site!" FROM bastion.sites"#)
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| ()),
        Err(_) => Err(()),
    };
    sqlx::raw_sql(
        "DO $$ BEGIN EXECUTE pg_catalog.format( \
           'ALTER ROLE bastion_delivery IN DATABASE %I RESET search_path', \
           pg_catalog.current_database()); END $$; \
         DROP SCHEMA detour CASCADE",
    )
    .execute(&admin)
    .await
    .unwrap();
    assert_eq!(visible.unwrap(), vec![i64::try_from(site.get()).unwrap()]);
    assert_eq!(path.unwrap(), "pg_catalog");
    assert_eq!(overridden_path.unwrap(), "pg_catalog");
}

#[tokio::test]
async fn migrations_run_through_the_pinned_pool_and_keep_their_table() {
    // Mason migrates through a LocalPool, whose search path is pg_catalog; sqlx must not try
    // to create its bookkeeping table there (regression of the search path pin)
    let admin = local(&setup().await.admin, 1).await;
    migrator().run(admin.pool()).await.unwrap();
    let schemas = sqlx::query_scalar!(
        r#"SELECT table_schema AS "schema!" FROM information_schema.tables
           WHERE table_name = '_sqlx_migrations'"#
    )
    .fetch_all(admin.pool())
    .await
    .unwrap();
    assert_eq!(schemas, vec!["public".to_owned()]);
}

#[tokio::test]
async fn ordinary_search_path_use_keeps_the_connection() {
    // H2: a local change inside a finished transaction and a reset to the default are clean
    let delivery = local(&setup().await.delivery, 1).await;
    let before = backend_pid(&delivery).await;
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::raw_sql("BEGIN; SET LOCAL search_path = public; COMMIT")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(backend_pid(&delivery).await, before);
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::raw_sql("SET search_path TO DEFAULT")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(backend_pid(&delivery).await, before);
}

#[tokio::test]
async fn a_changed_search_path_never_returns_to_the_pool() {
    let delivery = local(&setup().await.delivery, 1).await;
    let before = backend_pid(&delivery).await;
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::raw_sql("SET search_path = public")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&delivery).await, before);
}

#[tokio::test]
async fn every_other_spelling_of_the_search_path_is_closed() {
    // re-review P0-17 (N2): the release check compares with the pinned `pg_catalog`; any
    // other value closes the connection, without a site context set as well
    let delivery = local(&setup().await.delivery, 1).await;
    for change in [
        "SET search_path = shadow, pg_catalog",
        "SET search_path = pg_catalog, pg_temp",
        "SET search_path = pg_catalog, pg_catalog",
        r#"SET search_path = "$user", pg_catalog"#,
        r#"SELECT pg_catalog.set_config('search_path', '"pg_catalog"', false)"#,
        "SELECT pg_catalog.set_config('search_path', ' pg_catalog', false)",
    ] {
        let before = backend_pid(&delivery).await;
        let mut conn = delivery.pool().acquire().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(change))
            .execute(&mut *conn)
            .await
            .unwrap();
        let path: String = sqlx::query_scalar("SELECT current_setting('search_path')")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        assert_ne!(backend_pid(&delivery).await, before, "{change} -> {path}");
    }
    // values PostgreSQL normalises to the same path, and resets, keep the connection
    for same in [
        "SET search_path = PG_CATALOG",
        "SET search_path = 'pg_catalog'",
        "RESET search_path",
    ] {
        let before = backend_pid(&delivery).await;
        let mut conn = delivery.pool().acquire().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(same))
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        assert_eq!(backend_pid(&delivery).await, before, "{same}");
    }
}

#[tokio::test]
async fn an_idle_connection_is_reused() {
    // the release check must not mistake its own implicit transaction for an open one
    let backend = local(&setup().await.backend, 1).await;
    let before = backend_pid(&backend).await;
    for _ in 0..20 {
        assert_eq!(backend_pid(&backend).await, before);
    }
}

#[tokio::test]
async fn a_session_wide_site_context_never_returns_to_the_pool() {
    // Final review P0-15, M2: code with the pool could set the context for the session; the
    // connection must not come back with it
    let site = new_site().await;
    let delivery = local(&setup().await.delivery, 1).await;
    let before = backend_pid(&delivery).await;
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::query!(
        "SELECT set_config('bastion.site', $1, false) AS set",
        site.get().to_string()
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&delivery).await, before);
    let visible = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.sites"#)
        .fetch_one(delivery.pool())
        .await
        .unwrap();
    assert_eq!(visible, 0);
}

#[tokio::test]
async fn site_context_ends_with_its_transaction() {
    let site = new_site().await;
    // one connection, so the second transaction runs on the same session
    let backend = pool(&setup().await.backend, 1).await;
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let inside = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.pages"#)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(inside, 3);
    tx.commit().await.unwrap();

    let mut next = backend.begin().await.unwrap();
    let setting = sqlx::query_scalar!(
        r#"SELECT coalesce(current_setting('bastion.site', true), '') AS "setting!""#
    )
    .fetch_one(&mut *next)
    .await
    .unwrap();
    assert_eq!(setting, "");
    let after = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.pages"#)
        .fetch_one(&mut *next)
        .await
        .unwrap();
    assert_eq!(after, 0);
}

#[tokio::test]
async fn application_roles_own_nothing_and_cannot_bypass_rls() {
    let admin = pool(&setup().await.admin, 1).await;
    let roles = sqlx::query!(
        r#"SELECT rolname AS "name!", rolsuper AS "superuser!", rolbypassrls AS "bypass!",
                  rolcreaterole AS "createrole!", rolcreatedb AS "createdb!"
           FROM pg_roles WHERE rolname LIKE 'bastion\_%'"#
    )
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(roles.len(), 4);
    for role in &roles {
        assert!(
            !(role.superuser || role.bypass || role.createrole || role.createdb),
            "{}",
            role.name
        );
    }
    let owned = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM pg_tables
           WHERE schemaname = 'bastion' AND tableowner <> 'bastion_migrate'"#
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(owned, 0);
    let forced = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'bastion' AND c.relkind = 'r'
             AND NOT (c.relrowsecurity AND c.relforcerowsecurity)"#
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    assert_eq!(forced, 0, "every table has forced row-level security");
}

#[tokio::test]
async fn an_inconsistent_stored_tree_is_refused() {
    // a cycle below the root (2 -> 3 -> 2) satisfies the foreign keys but is no tree
    let site = new_site().await;
    let admin = pool(&setup().await.admin, 1).await;
    let id = i64::try_from(site.get()).unwrap();
    sqlx::query!(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, 4, 1), ($1, 5, 4)",
        id
    )
    .execute(&admin)
    .await
    .unwrap();
    sqlx::query!(
        "UPDATE bastion.pages SET parent_id = 5 WHERE site_id = $1 AND page_id = 4",
        id
    )
    .execute(&admin)
    .await
    .unwrap();
    let store = store(site).await;
    assert_eq!(
        store.transaction(site, async |_| Ok(())).await,
        Err(StoreError::TreeRefused)
    );
}

/// A store on which the editor may edit and create pages on the whole site.
async fn creating_store(site: SiteId) -> PgContentStore {
    PgContentStore::new(
        local(&setup().await.backend, 2).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<EditContent>(EDITOR, Scope::Site(site)),
                Grant::new::<CreatePage>(EDITOR, Scope::Site(site)),
            ],
        ),
        schema(),
    )
}

/// Polls `write` once (it starts and waits for the database), then drops it, as a timeout or
/// `select!` would.
fn abandon<F: core::future::Future>(write: F) {
    let write = core::pin::pin!(write);
    let _ = write.poll(&mut core::task::Context::from_waker(
        core::task::Waker::noop(),
    ));
}

#[tokio::test]
async fn an_abandoned_write_is_never_committed() {
    // security review P0-18, M1: dropping a write between the page change and its audit entry
    // must not let the closure commit the half
    let site = new_site().await;
    let store = creating_store(site).await;
    let before = audit_count(site).await;
    let schema = schema();
    let saved = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let record = validate_page(
                Untrusted::new(input("Halb", "halb", None)),
                &schema,
                tx.tree(),
            )
            .unwrap();
            abandon(tx.save_page(&auth, record, None));
            Ok::<_, StoreError>(())
        })
        .await;
    assert_eq!(saved, Err(StoreError::Database));
    let created = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<CreatePage>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            abandon(tx.create_page(&auth, PageId::new(30)));
            Ok::<_, StoreError>(())
        })
        .await;
    assert_eq!(created, Err(StoreError::Database));
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert!(reader.page(site, NEWS).await.unwrap().is_none());
    let exists = store
        .transaction(site, async |tx| {
            Ok::<_, StoreError>(tx.tree().contains(PageId::new(30)))
        })
        .await
        .unwrap();
    assert!(!exists);
    assert_eq!(audit_count(site).await, before);
    // a completed write keeps the transaction usable
    assert!(
        save(
            &store,
            site,
            EDITOR,
            NEWS,
            input("Ganz", "ganz", None),
            None,
            &[]
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn a_swallowed_store_error_fails_an_own_error_type_too() {
    #[derive(Debug, PartialEq)]
    struct Workflow(StoreError);
    impl From<StoreError> for Workflow {
        fn from(error: StoreError) -> Self {
            Self(error)
        }
    }
    let site = new_site().await;
    let store = store(site).await;
    let before = audit_count(site).await;
    let schema = schema();
    let result: Result<(), Workflow> = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| Workflow(StoreError::NotPermitted))?;
            let record =
                validate_page(Untrusted::new(input("A", "a", None)), &schema, tx.tree()).unwrap();
            // a page never saved with an expected revision: a conflict, then ignored
            let _ = tx
                .save_page(&auth, record, Some(crate::Revision::from_stored(7)))
                .await;
            Ok(())
        })
        .await;
    assert_eq!(result, Err(Workflow(StoreError::Database)));
    assert_eq!(audit_count(site).await, before);
    // a revision beyond the database range was never stored either
    let huge = save(
        &store,
        site,
        EDITOR,
        NEWS,
        input("B", "b", None),
        Some(u64::MAX),
        &[],
    )
    .await;
    assert_eq!(huge, Err(StoreError::Conflict));
}

#[tokio::test]
async fn an_own_error_type_rolls_the_transaction_back() {
    // ADR 0010: the hook pipeline runs inside a store transaction with its own error type
    #[derive(Debug, PartialEq)]
    enum Workflow {
        Store(StoreError),
        Refused,
    }
    impl From<StoreError> for Workflow {
        fn from(error: StoreError) -> Self {
            Self::Store(error)
        }
    }
    let site = new_site().await;
    let store = store(site).await;
    let before = audit_count(site).await;
    let schema = schema();
    let result: Result<(), Workflow> = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| Workflow::Refused)?;
            let record = validate_page(
                Untrusted::new(input("Halb", "halb", None)),
                &schema,
                tx.tree(),
            )
            .unwrap();
            tx.save_page(&auth, record, None).await?;
            Err(Workflow::Refused)
        })
        .await;
    assert_eq!(result, Err(Workflow::Refused));
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert!(reader.page(site, NEWS).await.unwrap().is_none());
    assert_eq!(audit_count(site).await, before);
    // store errors arrive in the caller's type
    let unknown: Result<(), Workflow> = store
        .transaction(SiteId::new(u64::MAX), async |_| Ok(()))
        .await;
    assert_eq!(unknown, Err(Workflow::Store(StoreError::UnknownSite)));
}

#[tokio::test]
async fn transaction_shows_its_site_tree_and_policy() {
    let site = new_site().await;
    let store = store(site).await;
    let (debug, root, version, pages) = store
        .transaction(site, async |tx| {
            Ok::<_, StoreError>((
                format!("{tx:?}"),
                tx.tree().root(),
                tx.policy().version(),
                tx.tree().contains(NEWS) && tx.tree().contains(EVENTS),
            ))
        })
        .await
        .unwrap();
    assert!(debug.contains("PgTransaction"));
    assert!(!debug.contains("password"));
    assert_eq!(root, PageId::new(1));
    assert_eq!(version, PolicyVersion::new(1));
    assert!(pages);
    let debug = format!("{store:?}");
    assert!(debug.contains("PgContentStore"));
    assert!(
        !debug.contains(&setup().await.password),
        "no password in debug output"
    );
}

#[tokio::test]
async fn reader_refuses_identifiers_beyond_the_database_range() {
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert_eq!(
        reader.page(SiteId::new(1), PageId::new(u64::MAX)).await,
        Err(bastioncms_keep_read::ReadError::OutOfRange)
    );
    let store = store(SiteId::new(1)).await;
    assert_eq!(
        store
            .transaction(SiteId::new(u64::MAX), async |_| Ok(()))
            .await,
        Err(StoreError::UnknownSite)
    );
}

// --- review P0-11 ----------------------------------------------------------------------------

/// Saves inside a transaction and swallows the error of a second save.
#[tokio::test]
async fn a_swallowed_write_error_still_rolls_back() {
    // Review P0-11, M1: PostgreSQL turns COMMIT of a failed transaction into ROLLBACK without
    // an error; the store must not report success.
    let site = new_site().await;
    let store = store(site).await;
    save(
        &store,
        site,
        EDITOR,
        EVENTS,
        input("A", "gleich", None),
        None,
        &[],
    )
    .await
    .unwrap();
    let schema = schema();
    let result = store
        .transaction(site, async |tx| {
            let news = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let record =
                validate_page(Untrusted::new(input("B", "frei", None)), &schema, tx.tree())
                    .unwrap();
            let saved = tx.save_page(&news, record, None).await?;
            let clash = validate_page(
                Untrusted::new(input("C", "gleich", None)),
                &schema,
                tx.tree(),
            )
            .unwrap();
            // NEWS again, now with the slug of EVENTS; the error is swallowed
            let again = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let _ignored = tx.save_page(&again, clash, Some(saved)).await;
            Ok(saved)
        })
        .await;
    assert_eq!(result, Err(StoreError::Database));
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert_eq!(reader.page(site, NEWS).await.unwrap(), None);
    assert_eq!(audit_count(site).await, 1);
}

#[tokio::test]
async fn conversion_errors_happen_before_any_write() {
    // Review P0-11, M1: a principal beyond the database range fails before the page changes
    let site = new_site().await;
    let huge = PrincipalId::new(u64::MAX);
    let store = PgContentStore::new(
        local(&setup().await.backend, 1).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<EditContent>(huge, Scope::Site(site))],
        ),
        schema(),
    );
    let schema = schema();
    let result = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(huge, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let record =
                validate_page(Untrusted::new(input("A", "a", None)), &schema, tx.tree()).unwrap();
            Ok::<_, StoreError>(tx.save_page(&auth, record, None).await)
        })
        .await;
    assert_eq!(result, Ok(Err(StoreError::UnknownPage)));
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert_eq!(reader.page(site, NEWS).await.unwrap(), None);
    assert_eq!(audit_count(site).await, 0);
}

#[tokio::test]
async fn concurrent_saves_conflict_instead_of_overwriting() {
    // Review P0-11, M2: optimistic locking with the revision the editor started from
    let site = new_site().await;
    let store = store(site).await;
    let first = save(&store, site, EDITOR, NEWS, input("A", "a", None), None, &[])
        .await
        .unwrap();
    // a second editor who also started from "never saved"
    assert_eq!(
        save(&store, site, EDITOR, NEWS, input("B", "b", None), None, &[]).await,
        Err(StoreError::Conflict)
    );
    // and one who started from an older revision
    let second = save(
        &store,
        site,
        EDITOR,
        NEWS,
        input("C", "c", None),
        Some(first),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        save(
            &store,
            site,
            EDITOR,
            NEWS,
            input("D", "d", None),
            Some(first),
            &[]
        )
        .await,
        Err(StoreError::Conflict)
    );
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    let page = reader.page(site, NEWS).await.unwrap().unwrap();
    assert_eq!((page.title.as_str(), page.revision), ("C", second));
    assert_eq!(audit_count(site).await, 2);
}

#[tokio::test]
async fn record_claims_are_checked_against_the_store() {
    // Review P0-11, L4: records validated against another tree or schema
    let site = new_site().await;
    let other = new_site().await;
    let store = store(site).await;
    let mut wider = bastioncms_domain::PageTree::new(site, PageId::new(1));
    for page in [NEWS, EVENTS, PageId::new(99)] {
        wider.insert(page, PageId::new(1)).unwrap();
    }
    let foreign = bastioncms_domain::PageTree::new(other, PageId::new(1));
    let other_schema = PageSchema::new(
        &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
        SchemaVersion::new(2),
        PageSchemaSpec {
            title: TextLimits::default(),
            teaser: TextLimits::default(),
            max_slug_len: 64,
            max_link_bytes: 2048,
            layouts: vec!["standard".to_owned()],
        },
    );
    let schema = schema();
    let cases = [
        (
            input("A", "a", Some("page:99")),
            &wider,
            &schema,
            StoreError::UnknownLinkTarget,
        ),
        (
            input("A", "a", None),
            &foreign,
            &schema,
            StoreError::SiteMismatch,
        ),
        (
            input("A", "a", None),
            &wider,
            &other_schema,
            StoreError::StaleSchema,
        ),
    ];
    for (raw, tree, record_schema, expected) in cases {
        let record = validate_page(Untrusted::new(raw), record_schema, tree).unwrap();
        let result = store
            .transaction(site, async |tx| {
                let auth = tx
                    .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                    .map_err(|_| StoreError::NotPermitted)?;
                tx.save_page(&auth, record, None).await
            })
            .await;
        assert_eq!(result, Err(expected));
    }
    assert_eq!(audit_count(site).await, 0);
}

#[tokio::test]
async fn backend_cannot_change_the_tree_or_identities() {
    // Review P0-11, L3 and L4: column grants, no INSERT on pages, tree version only grows
    let site = new_site().await;
    let backend = pool(&setup().await.backend, 1).await;
    let id = i64::try_from(site.get()).unwrap();

    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let insert = sqlx::query!(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id, title, slug, layout, revision)
         VALUES ($1, 50, 1, 'x', 'x', 'x', 1)",
        id
    )
    .execute(&mut *tx)
    .await;
    assert!(
        insert.is_err(),
        "backend must not create pages with content"
    );
    drop(tx);
    for column in ["parent_id", "site_id", "page_id"] {
        let mut tx = begin_for_site(&backend, site).await.unwrap();
        let result = match column {
            "parent_id" => {
                sqlx::query!(
                    "UPDATE bastion.pages SET parent_id = 3 WHERE site_id = $1 AND page_id = 2",
                    id
                )
                .execute(&mut *tx)
                .await
            }
            "site_id" => {
                sqlx::query!(
                    "UPDATE bastion.pages SET site_id = site_id WHERE site_id = $1",
                    id
                )
                .execute(&mut *tx)
                .await
            }
            _ => {
                sqlx::query!(
                    "UPDATE bastion.pages SET page_id = page_id WHERE site_id = $1",
                    id
                )
                .execute(&mut *tx)
                .await
            }
        };
        assert!(result.is_err(), "backend must not update {column}");
    }
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let shrink = sqlx::query!(
        "UPDATE bastion.sites SET tree_version = tree_version WHERE site_id = $1",
        id
    )
    .execute(&mut *tx)
    .await;
    assert!(shrink.is_err(), "the tree version must grow");
    drop(tx);
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let grow = sqlx::query!(
        "UPDATE bastion.sites SET tree_version = tree_version + 1 WHERE site_id = $1",
        id
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(grow.rows_affected(), 1);
}

#[tokio::test]
async fn delivery_cannot_change_pages_or_take_revisions() {
    let site = new_site().await;
    let delivery = pool(&setup().await.delivery, 1).await;
    let id = i64::try_from(site.get()).unwrap();
    let mut tx = begin_for_site(&delivery, site).await.unwrap();
    let insert = sqlx::query!(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, 50, 1)",
        id
    )
    .execute(&mut *tx)
    .await;
    assert!(insert.is_err());
    drop(tx);
    let mut tx = begin_for_site(&delivery, site).await.unwrap();
    let delete = sqlx::query!("DELETE FROM bastion.pages WHERE site_id = $1", id)
        .execute(&mut *tx)
        .await;
    assert!(delete.is_err());
    drop(tx);
    let mut tx = begin_for_site(&delivery, site).await.unwrap();
    let revision = sqlx::query_scalar!(r#"SELECT nextval('bastion.revisions') AS "r!""#)
        .fetch_one(&mut *tx)
        .await;
    assert!(revision.is_err());
}

#[tokio::test]
async fn invalid_site_contexts_show_nothing() {
    // a site with rows that must stay hidden
    let _site = new_site().await;
    let backend = pool(&setup().await.backend, 1).await;
    for value in ["", "-1", "abc", "99999999999999999999", "1 OR true"] {
        let mut tx = backend.begin().await.unwrap();
        sqlx::query!("SELECT set_config('bastion.site', $1, true)", value)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let rows = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.pages"#)
            .fetch_one(&mut *tx)
            .await;
        // either no rows or an error, never rows
        assert!(matches!(rows, Ok(0) | Err(_)), "{value:?}: {rows:?}");
    }
}

#[tokio::test]
async fn site_context_ends_with_a_rollback() {
    let site = new_site().await;
    let backend = pool(&setup().await.backend, 1).await;
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let inside = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.pages"#)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(inside, 3);
    tx.rollback().await.unwrap();
    let after = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM bastion.pages"#)
        .fetch_one(&backend)
        .await
        .unwrap();
    assert_eq!(after, 0);
}

#[tokio::test]
async fn only_local_pools_without_preset_context_are_accepted() {
    // Review P0-11, L1 and L2
    let setup = setup().await;
    let remote = setup.backend.clone().host("10.0.0.5");
    assert_eq!(
        LocalPool::connect(remote, 1).await.err(),
        Some(bastioncms_keep_read::ConfigError::RemoteHost)
    );
    let preset = setup.backend.clone().options([("bastion.site", "1")]);
    assert_eq!(
        LocalPool::connect(preset, 1).await.err(),
        Some(bastioncms_keep_read::ConfigError::Connect)
    );
}

/// Runs the migrations on a fresh database after `prepare` and returns the error message, if
/// any. A failed migration rolls back completely, including its role changes.
async fn migrate_fresh_after(prepare: &str, cleanup: &str) -> Option<String> {
    // Role changes are cluster-wide; these tests must not see each other's preparations.
    let _serial = ROLE_CHANGES.lock().await;
    let setup = setup().await;
    let admin = pool(&setup.admin, 1).await;
    let database = format!("bastion_it_{}", random_hex(6));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&admin)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(prepare.to_owned()))
        .execute(&admin)
        .await
        .unwrap();
    let fresh = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(setup.admin.clone().database(&database))
        .await
        .unwrap();
    let result = migrator().run(&fresh).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(cleanup.to_owned()))
        .execute(&admin)
        .await
        .unwrap();
    result.err().map(|error| error.to_string())
}

#[tokio::test]
async fn migration_refuses_roles_with_dangerous_memberships() {
    // Review P0-11, M3/N1. Each case uses its own role, so parallel tests are not affected.
    // The membership checks run before the login check, so the message names the case.
    let role = format!("bastion_it_role_{}", random_hex(4));
    let error = migrate_fresh_after(
        &format!("CREATE ROLE {role}; GRANT {role} TO bastion_delivery WITH INHERIT FALSE"),
        &format!("REVOKE {role} FROM bastion_delivery; DROP ROLE {role}"),
    )
    .await
    .unwrap();
    assert!(error.contains("members of other roles"), "{error}");
    let error = migrate_fresh_after(
        &format!("CREATE ROLE {role} LOGIN BYPASSRLS; GRANT bastion_backend TO {role}"),
        &format!("REVOKE bastion_backend FROM {role}; DROP ROLE {role}"),
    )
    .await
    .unwrap();
    assert!(error.contains("bypass row-level security"), "{error}");
}

#[tokio::test]
async fn the_setup_migration_refuses_members_among_application_roles() {
    // Review P0-19, L1: 0004 may run long after 0001 created the other roles, so it checks
    // their memberships again. Its checks run before any change; on the test cluster the
    // roles can log in, so without the membership the login check would fire instead.
    let _serial = ROLE_CHANGES.lock().await;
    let setup = setup().await;
    let admin = pool(&setup.admin, 1).await;
    let sql = migrator()
        .iter()
        .find(|migration| migration.version == 4)
        .unwrap()
        .sql
        .as_str()
        .to_owned();
    // returns the result, so that the membership is revoked before anything can panic
    let run = async || {
        let mut tx = admin.begin().await.unwrap();
        let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&mut *tx)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string());
        drop(tx);
        result
    };
    sqlx::raw_sql("GRANT bastion_setup TO bastion_backend WITH INHERIT FALSE")
        .execute(&admin)
        .await
        .unwrap();
    let with_member = run().await;
    sqlx::raw_sql("REVOKE bastion_setup FROM bastion_backend")
        .execute(&admin)
        .await
        .unwrap();
    let with_member = with_member.unwrap_err();
    assert!(
        with_member.contains("members of other roles"),
        "{with_member}"
    );
    let without = run().await.unwrap_err();
    assert!(without.contains("login right"), "{without}");
}

#[tokio::test]
async fn the_audit_migration_refuses_insert_rights_it_cannot_revoke() {
    // Re-review P0-15: REVOKE only removes rights granted by bastion_migrate; a right granted
    // by another role must stop the migration. Everything runs in one rolled-back transaction.
    let _serial = ROLE_CHANGES.lock().await;
    let admin = pool(&setup().await.admin, 1).await;
    let sql = migrator()
        .iter()
        .find(|migration| migration.version == 5)
        .unwrap()
        .sql
        .as_str()
        .to_owned();
    let run = async |foreign_grant: bool| {
        let mut tx = admin.begin().await.unwrap();
        if foreign_grant {
            let grantor = format!("bastion_it_grantor_{}", random_hex(6));
            let grant = format!(
                "CREATE ROLE {grantor}; \
                 GRANT USAGE ON SCHEMA bastion TO {grantor}; \
                 GRANT INSERT ON bastion.audit TO {grantor} WITH GRANT OPTION; \
                 SET LOCAL ROLE {grantor}; \
                 GRANT INSERT ON bastion.audit TO bastion_backend; \
                 RESET ROLE;"
            );
            sqlx::raw_sql(sqlx::AssertSqlSafe(grant))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&mut *tx)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string());
        drop(tx);
        result
    };
    let refused = run(true).await.unwrap_err();
    assert!(refused.contains("may still set"), "{refused}");
    run(false).await.unwrap();
}

#[tokio::test]
async fn migration_refuses_roles_that_can_already_log_in() {
    // Review P0-11, N2: after the setup migration this binary gave the roles the login right,
    // as an operator would; a migration of a further database must not take them over.
    let error = migrate_fresh_after("SELECT 1", "SELECT 1").await.unwrap();
    assert!(error.contains("login right"), "{error}");
    // the failed migration changed nothing: the roles still work
    let site = new_site().await;
    let store = store(site).await;
    save(&store, site, EDITOR, NEWS, input("A", "a", None), None, &[])
        .await
        .unwrap();
}

// --- the store contract (CLAUDE.md, Code-Struktur, L) ---------------------------------------

/// `PgContentStore` as a [`crate::contract::Contract`] on a fresh site.
struct PgContract {
    store: PgContentStore,
    site: SiteId,
}

impl crate::contract::Contract for PgContract {
    async fn create(
        &mut self,
        principal: PrincipalId,
        parent: PageId,
        page: PageId,
    ) -> Result<crate::Revision, StoreError> {
        let site = self.site;
        self.store
            .transaction(site, async |tx| {
                crate::contract::create_via(tx, (site, principal, parent), page).await
            })
            .await
    }

    async fn save(
        &mut self,
        principal: PrincipalId,
        page: PageId,
        input: PageInput,
        expected: Option<crate::Revision>,
    ) -> Result<crate::Revision, StoreError> {
        let site = self.site;
        self.store
            .transaction(site, async |tx| {
                crate::contract::save_via(tx, (site, principal, page), input, expected).await
            })
            .await
    }

    async fn title(&self, page: PageId) -> Option<String> {
        let reader = PageReader::new(local(&setup().await.delivery, 1).await);
        reader
            .page(self.site, page)
            .await
            .unwrap()
            .map(|stored| stored.title)
    }

    async fn revision(&self, page: PageId) -> Option<crate::Revision> {
        let reader = PageReader::new(local(&setup().await.delivery, 1).await);
        reader
            .page(self.site, page)
            .await
            .unwrap()
            .map(|stored| crate::Revision(stored.revision))
    }

    async fn audit_entries(&self) -> usize {
        usize::try_from(audit_count(self.site).await).unwrap()
    }

    async fn inspect(&self, principal: PrincipalId, page: PageId) -> crate::contract::Inspected {
        let site = self.site;
        self.store
            .check(site, async |rx| {
                Ok(crate::contract::inspect_via(rx, (site, principal, page)).await)
            })
            .await?
    }

    async fn inspect_foreign(
        &self,
        foreign: SiteId,
        page: PageId,
    ) -> (crate::contract::Inspected, bool) {
        self.store
            .check(self.site, async |rx| {
                let tree = crate::PageCheck::site_tree(rx, foreign).is_some();
                Ok::<_, StoreError>((
                    crate::contract::inspect_via(rx, (foreign, EDITOR, page)).await,
                    tree,
                ))
            })
            .await
            .unwrap()
    }

    async fn check_site(&self, site: SiteId) -> Result<(), StoreError> {
        self.store
            .check(site, async |_| Ok::<_, StoreError>(()))
            .await
    }

    async fn audit_trail(&self) -> Vec<(String, String, Option<PageId>)> {
        let admin = pool(&setup().await.admin, 1).await;
        sqlx::query!(
            "SELECT action, permission, page_id FROM bastion.audit WHERE site_id = $1 ORDER BY id",
            i64::try_from(self.site.get()).unwrap()
        )
        .fetch_all(&admin)
        .await
        .unwrap()
        .into_iter()
        .map(|row| {
            (
                row.action,
                row.permission,
                row.page_id
                    .map(|page| PageId::new(u64::try_from(page).unwrap())),
            )
        })
        .collect()
    }

    async fn save_bases(&self) -> Vec<Option<crate::Revision>> {
        let admin = pool(&setup().await.admin, 1).await;
        sqlx::query_scalar!(
            "SELECT base_revision FROM bastion.audit
             WHERE site_id = $1 AND action = 'save_page' ORDER BY id",
            i64::try_from(self.site.get()).unwrap()
        )
        .fetch_all(&admin)
        .await
        .unwrap()
        .into_iter()
        .map(|base| base.map(|base| crate::Revision(u64::try_from(base).unwrap())))
        .collect()
    }
}

// --- check transactions (ADR 0014, step 1) -------------------------------------------------

#[tokio::test]
async fn a_check_does_not_lock_the_site() {
    // A write of the site finishes while a check of the same site is open; with the site's
    // lock it would wait for the check forever (the timeout turns that into a failure).
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 2).await,
        crate::contract::policy(site),
        crate::contract::schema(),
    );
    let written = store
        .check(site, async |rx| {
            assert!(rx.tree().contains(NEWS));
            let write = store.transaction(site, async |tx| {
                crate::contract::create_via(tx, (site, EDITOR, NEWS), PageId::new(40)).await
            });
            tokio::time::timeout(std::time::Duration::from_secs(10), write)
                .await
                .map_err(|_| StoreError::Database)
        })
        .await
        .unwrap();
    written.unwrap();
}

#[tokio::test]
async fn a_check_is_read_only_in_the_database() {
    // Beyond the API (a check has no write operation): the database refuses writes too.
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 1).await,
        crate::contract::policy(site),
        crate::contract::schema(),
    );
    let refused = store
        .check(site, async |rx| {
            let mode = sqlx::query_scalar!(
                r#"SELECT pg_catalog.current_setting('transaction_read_only') AS "mode!""#
            )
            .fetch_one(&mut *rx.tx)
            .await
            .unwrap();
            assert_eq!(mode, "on");
            let write = sqlx::query!(
                "UPDATE bastion.pages SET title = 'x', slug = 'x', layout = 'x', revision = 1
                 WHERE site_id = $1 AND page_id = $2",
                i64::try_from(site.get()).unwrap(),
                i64::try_from(NEWS.get()).unwrap()
            )
            .execute(&mut *rx.tx)
            .await;
            Ok::<_, StoreError>(write.is_err())
        })
        .await;
    // the refused write aborted the transaction, so its commit fails
    assert!(
        matches!(refused, Ok(true) | Err(StoreError::Database)),
        "{refused:?}"
    );
    assert_eq!(audit_count(site).await, 0);
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert!(reader.page(site, NEWS).await.unwrap().is_none());
    // the connection went back to the pool in a clean state and is usable
    let revision = store
        .check(site, async |rx| {
            let auth = rx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            rx.revision(&auth).await
        })
        .await;
    assert_eq!(revision, Ok(None));
}

#[tokio::test]
async fn a_check_reads_one_snapshot() {
    // Security review of the check, M1: what a token was decided on and what is read with it
    // belong to the same state. A save committed while the check is open is not visible in it.
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 2).await,
        crate::contract::policy(site),
        crate::contract::schema(),
    );
    let seen = store
        .check(site, async |rx| {
            let edit = rx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let read = rx
                .authorize::<bastioncms_warden::ReadDraft>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let before = rx.revision(&edit).await?;
            store
                .transaction(site, async |tx| {
                    crate::contract::save_via(
                        tx,
                        (site, EDITOR, NEWS),
                        crate::contract::input("Neu", "neu"),
                        None,
                    )
                    .await
                })
                .await?;
            Ok::<_, StoreError>((
                before,
                rx.revision(&edit).await?,
                rx.stored_page(&read).await?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(seen, (None, None, None));
    // after the check, the save is there
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    assert!(reader.page(site, NEWS).await.unwrap().is_some());
}

#[tokio::test]
async fn the_base_revision_of_the_audit_is_bounded_in_the_database() {
    // Security review of the check, L2: even a compromised backend cannot attach a base
    // revision to another action, or one that is not older than the entry
    let site = new_site().await;
    let backend = pool(&setup().await.backend, 1).await;
    let id = i64::try_from(site.get()).unwrap();
    for (action, revision, base) in [
        ("create_page", 10_i64, 5_i64),
        ("save_page", 10, 10),
        ("save_page", 10, 11),
    ] {
        let mut tx = begin_for_site(&backend, site).await.unwrap();
        let refused = sqlx::query!(
            "INSERT INTO bastion.audit
               (site_id, principal, action, permission, page_id, revision, sources, base_revision)
             VALUES ($1, 1, $2, 'content.edit', 2, $3, '{}', $4)",
            id,
            action,
            revision,
            base
        )
        .execute(&mut *tx)
        .await;
        assert!(refused.is_err(), "{action} {revision} {base}");
    }
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    sqlx::query!(
        "INSERT INTO bastion.audit
           (site_id, principal, action, permission, page_id, revision, sources, base_revision)
         VALUES ($1, 1, 'save_page', 'content.edit', 2, 10, '{}', 9)",
        id
    )
    .execute(&mut *tx)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_failed_read_ends_the_check_with_an_error() {
    // Security review of the check, N4: a read that failed in the database fails the check
    // even if the closure swallows the error; nobody decides on incomplete data
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 1).await,
        crate::contract::policy(site),
        crate::contract::schema(),
    );
    let result = store
        .check(site, async |rx| {
            let edit = rx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            // a write aborts the read-only transaction, so the next read fails
            let _ = sqlx::query!("UPDATE bastion.sites SET tree_version = tree_version")
                .execute(&mut *rx.tx)
                .await;
            let swallowed = rx.revision(&edit).await;
            assert_eq!(swallowed, Err(StoreError::Database));
            let read = rx
                .authorize::<bastioncms_warden::ReadDraft>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            assert_eq!(rx.stored_page(&read).await, Err(StoreError::Database));
            Ok::<_, StoreError>(())
        })
        .await;
    assert_eq!(result, Err(StoreError::Database));
}

#[tokio::test]
async fn a_check_shows_no_content_in_debug() {
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 1).await,
        crate::contract::policy(site),
        crate::contract::schema(),
    );
    let shown = store
        .check(site, async |rx| Ok::<_, StoreError>(format!("{rx:?}")))
        .await
        .unwrap();
    assert!(shown.starts_with("PgCheck"), "{shown}");
    assert!(shown.contains(&site.get().to_string()), "{shown}");
}

#[tokio::test]
async fn a_check_of_an_unknown_site_is_refused() {
    let store = PgContentStore::new(
        local(&setup().await.backend, 1).await,
        crate::contract::policy(SiteId::new(1)),
        crate::contract::schema(),
    );
    let unknown = SiteId::new(u64::MAX / 2);
    assert_eq!(
        store
            .check(unknown, async |_| Ok::<_, StoreError>(()))
            .await,
        Err(StoreError::UnknownSite)
    );
    assert_eq!(
        store
            .check(SiteId::new(u64::MAX), async |_| Ok::<_, StoreError>(()))
            .await,
        Err(StoreError::UnknownSite)
    );
}

#[tokio::test]
async fn the_postgres_store_fulfils_the_contract() {
    use crate::contract::{EDITOR as C_EDITOR, EVENTS as C_EVENTS, NEWS as C_NEWS};
    // the contract site has the same shape as `new_site`
    assert_eq!((C_EDITOR, C_NEWS, C_EVENTS), (EDITOR, NEWS, EVENTS));
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 2).await,
        crate::contract::policy(site),
        crate::contract::schema(),
    );
    crate::contract::check(&mut PgContract { store, site }).await;
}

// --- setup operations (P0-13) -------------------------------------------------------------

/// The setup access of the operator (role `bastion_setup`), whose policy grants
/// `CreateSite` on the installation.
async fn operator_admin() -> PgAdmin {
    PgAdmin::new(
        local(&setup().await.operator, 1).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<CreateSite>(OPERATOR, Scope::Installation)],
        ),
    )
}

const OPERATOR: PrincipalId = PrincipalId::new(1000);

/// Creates `site` as `principal` through the setup access.
async fn create_site(
    admin: &PgAdmin,
    principal: PrincipalId,
    site: SiteId,
    sources: &[AuditSource],
) -> Result<crate::Revision, StoreError> {
    admin
        .setup(async |setup| {
            let auth = setup
                .authorize::<CreateSite>(principal)
                .map_err(|_| StoreError::NotPermitted)?;
            setup
                .create_site(&auth, site, PageId::new(1), sources)
                .await
        })
        .await
}

#[tokio::test]
async fn both_stores_record_a_new_site_alike() {
    // ADR 0012 (review P0-15, L2): the in-memory store wrote `setup.add_site` on the site,
    // PostgreSQL `site.create` on the root page
    let admin = operator_admin().await;
    let site = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
    create_site(&admin, OPERATOR, site, &[]).await.unwrap();
    let row = sqlx::query!(
        r#"SELECT action AS "action!", permission AS "permission!", page_id AS "page!"
           FROM bastion.audit WHERE site_id = $1"#,
        i64::try_from(site.get()).unwrap()
    )
    .fetch_one(&pool(&setup().await.admin, 1).await)
    .await
    .unwrap();
    let in_postgres = (
        row.action,
        row.permission,
        ResourceRef::Page(site, PageId::new(u64::try_from(row.page).unwrap())),
    );

    let mut memory =
        crate::InMemoryContentStore::new(crate::contract::policy(site), crate::contract::schema());
    memory
        .add_site(
            OPERATOR,
            bastioncms_domain::PageTree::new(site, PageId::new(1)),
        )
        .unwrap();
    let entry = memory.audit_trail().last().unwrap();
    let in_memory = (
        entry.action.name().to_owned(),
        entry.permission.to_owned(),
        entry.resource.unwrap(),
    );
    assert_eq!(in_memory, in_postgres);
    assert_eq!(in_memory.0, "add_site");
    assert_eq!(in_memory.1, "site.create");
}

#[tokio::test]
async fn operator_creates_sites_once_and_audited() {
    let admin = operator_admin().await;
    let site = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
    let cli = [AuditSource::cli()];
    create_site(&admin, OPERATOR, site, &cli).await.unwrap();
    assert_eq!(
        create_site(&admin, OPERATOR, site, &[]).await,
        Err(StoreError::SiteExists)
    );
    assert_eq!(
        create_site(&admin, OPERATOR, SiteId::new(u64::MAX), &[]).await,
        Err(StoreError::UnknownSite)
    );
    assert_eq!(audit_count(site).await, 1);
    assert_eq!(audit_sources(site).await, [vec!["mason-cli".to_owned()]]);
    let entry = sqlx::query!(
        r#"SELECT principal AS "principal!", permission AS "permission!", action AS "action!"
           FROM bastion.audit WHERE site_id = $1"#,
        i64::try_from(site.get()).unwrap()
    )
    .fetch_one(&pool(&setup().await.admin, 1).await)
    .await
    .unwrap();
    assert_eq!(
        (
            entry.principal,
            entry.permission.as_str(),
            entry.action.as_str()
        ),
        (1000, "site.create", "add_site")
    );
}

#[tokio::test]
async fn sites_are_created_only_with_an_installation_token() {
    // ADR 0011: no token without a grant on the installation, not even with site rights
    let other = PrincipalId::new(1001);
    let admin = PgAdmin::new(
        local(&setup().await.operator, 1).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<CreateSite>(OPERATOR, Scope::Installation),
                Grant::new::<CreateSite>(other, Scope::Site(SiteId::new(1))),
                Grant::new::<EditContent>(other, Scope::Installation),
            ],
        ),
    );
    let site = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
    assert_eq!(
        create_site(&admin, other, site, &[]).await,
        Err(StoreError::NotPermitted)
    );
    let too_many = vec![AuditSource::cli(); MAX_AUDIT_SOURCES.saturating_add(1)];
    assert_eq!(
        create_site(&admin, OPERATOR, site, &too_many).await,
        Err(StoreError::TooManySources)
    );
    assert_eq!(audit_count(site).await, 0);
    // an installation grant for another permission yields only that permission's token; the
    // re-check of stale or foreign tokens is tested in `tests` in lib.rs
    let result = admin
        .setup(async |setup| {
            let auth = setup
                .authorize::<EditContent>(other)
                .map_err(|_| StoreError::NotPermitted)?;
            Ok::<_, StoreError>(auth.resource())
        })
        .await;
    assert_eq!(result, Ok(ResourceRef::Installation));
}

#[tokio::test]
async fn the_operator_creates_sites_and_nothing_else() {
    // ADR 0011: owns nothing, cannot change content, the audit or the schema, and sees only
    // the site of its context
    let setup = setup().await;
    let admin = operator_admin().await;
    let (mine, foreign) = (new_site().await, new_site().await);
    let created = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
    create_site(&admin, OPERATOR, created, &[]).await.unwrap();
    let role = pool(&setup.operator, 1).await;
    let id = |site: SiteId| i64::try_from(site.get()).unwrap();
    for statement in [
        "UPDATE bastion.pages SET title = 'x', slug = 'x', layout = 'x', revision = 1",
        "UPDATE bastion.sites SET root_page = 2",
        "DELETE FROM bastion.sites",
        "DELETE FROM bastion.pages",
        "UPDATE bastion.audit SET principal = 1",
        "DELETE FROM bastion.audit",
        "TRUNCATE bastion.audit",
        "ALTER TABLE bastion.audit DISABLE TRIGGER ALL",
        "ALTER TABLE bastion.sites NO FORCE ROW LEVEL SECURITY",
        "SELECT title FROM bastion.pages",
        "SELECT principal FROM bastion.audit",
        "CREATE TABLE bastion.evil (x int)",
        // review P0-19, M1/M2: no page below a root, no second root, no forged audit entry
        "INSERT INTO bastion.pages (site_id, page_id, parent_id) \
         SELECT site_id, 999, root_page FROM bastion.sites",
        "INSERT INTO bastion.pages (site_id, page_id, parent_id) \
         SELECT site_id, 998, NULL FROM bastion.sites",
        "INSERT INTO bastion.audit (site_id, principal, action, permission, revision) \
         SELECT site_id, 1, 'save_page', 'content.edit', 1 FROM bastion.sites",
        // re-review P0-19, R1: an upsert does not reach an existing site
        "INSERT INTO bastion.sites (site_id, root_page) SELECT site_id, 1 FROM bastion.sites \
         ON CONFLICT (site_id) DO UPDATE SET tree_version = bastion.sites.tree_version + 1",
        // review P0-19, L2: only the columns Keep writes
        "INSERT INTO bastion.audit \
         (site_id, principal, action, permission, revision, recorded_at) \
         SELECT site_id, 1, 'add_site', 'site.create', 1, now() FROM bastion.sites",
        "INSERT INTO bastion.audit OVERRIDING SYSTEM VALUE \
         (id, site_id, principal, action, permission, revision) \
         SELECT 1, site_id, 1, 'add_site', 'site.create', 1 FROM bastion.sites",
    ] {
        let mut tx = begin_for_site(&role, mine).await.unwrap();
        let result = sqlx::raw_sql(statement).execute(&mut *tx).await;
        assert!(result.is_err(), "{statement}");
    }
    // re-review P0-19, R1: a new site starts at tree version 0 (else it could be left
    // without root and audit, or with a version that overflows)
    let fresh = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
    let mut tx = begin_for_site(&role, fresh).await.unwrap();
    let preset = sqlx::query!(
        "INSERT INTO bastion.sites (site_id, root_page, tree_version) VALUES ($1, 1, 5)",
        id(fresh)
    )
    .execute(&mut *tx)
    .await;
    assert!(preset.is_err());
    drop(tx);
    // review P0-19, M1: the tree version of an existing site does not move (stale tokens)
    let mut tx = begin_for_site(&role, mine).await.unwrap();
    let bumped = sqlx::raw_sql("UPDATE bastion.sites SET tree_version = tree_version + 1")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(bumped.rows_affected(), 0);
    drop(tx);
    // other sites stay invisible within a site context (the role can choose its context;
    // the boundary is the token and the policies above, review P0-19, N2)
    let mut tx = begin_for_site(&role, mine).await.unwrap();
    let visible = sqlx::query_scalar!(
        r#"SELECT count(*) AS "count!" FROM bastion.sites WHERE site_id = $1"#,
        id(foreign)
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(visible, 0);
    // a site of another context cannot be inserted either (RLS WITH CHECK)
    let insert = sqlx::query!(
        "INSERT INTO bastion.sites (site_id, root_page) VALUES ($1, 1)",
        id(SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed)))
    )
    .execute(&mut *tx)
    .await;
    assert!(insert.is_err());
}

#[tokio::test]
async fn application_roles_cannot_create_sites() {
    let setup = setup().await;
    for role in [&setup.backend, &setup.delivery] {
        let other = SiteId::new(NEXT_SITE.fetch_add(1, Ordering::Relaxed));
        let mut tx = begin_for_site(&pool(role, 1).await, other).await.unwrap();
        let insert = sqlx::query!(
            "INSERT INTO bastion.sites (site_id, root_page) VALUES ($1, 1)",
            i64::try_from(other.get()).unwrap()
        )
        .execute(&mut *tx)
        .await;
        assert!(insert.is_err());
    }
}

async fn create(
    store: &PgContentStore,
    site: SiteId,
    principal: PrincipalId,
    parent: PageId,
    page: PageId,
) -> Result<(), StoreError> {
    store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<CreatePage>(principal, ResourceRef::Page(site, parent))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.create_page(&auth, page).await.map(|_| ())
        })
        .await
}

#[tokio::test]
async fn created_pages_carry_audit_sources_and_no_extra_roots_exist() {
    // Second re-review P0-13: the audit of `create_page` names its source like `save_page`
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 2).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<CreatePage>(EDITOR, Scope::Site(site))],
        ),
        schema(),
    );
    store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<CreatePage>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.create_page_attributed(&auth, PageId::new(40), &[AuditSource::cli()])
                .await
        })
        .await
        .unwrap();
    assert_eq!(audit_sources(site).await, [vec!["mason-cli".to_owned()]]);
    let too_many: Vec<AuditSource> = (0..=MAX_AUDIT_SOURCES)
        .map(|n| AuditSource::new("ext", &format!("f{n}")).unwrap())
        .collect();
    let refused = store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<CreatePage>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.create_page_attributed(&auth, PageId::new(41), &too_many)
                .await
        })
        .await;
    assert_eq!(refused, Err(StoreError::TooManySources));
    // Hint: the backend may insert tree nodes, but no second root or orphan without a parent
    let backend = pool(&setup().await.backend, 1).await;
    let mut tx = begin_for_site(&backend, site).await.unwrap();
    let orphan = sqlx::query!(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, 42, NULL)",
        i64::try_from(site.get()).unwrap()
    )
    .execute(&mut *tx)
    .await;
    assert!(orphan.is_err());
}

#[tokio::test]
async fn pages_are_created_below_permitted_parents() {
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 2).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<CreatePage>(EDITOR, Scope::Page(site, NEWS)),
                Grant::new::<EditContent>(EDITOR, Scope::Site(site)),
            ],
        ),
        schema(),
    );
    let article = PageId::new(20);
    create(&store, site, EDITOR, NEWS, article).await.unwrap();
    assert_eq!(audit_count(site).await, 1);
    // the new page can be filled and is found below its parent
    save(
        &store,
        site,
        EDITOR,
        NEWS,
        input("News", "news", None),
        None,
        &[],
    )
    .await
    .unwrap();
    save(
        &store,
        site,
        EDITOR,
        article,
        input("Artikel", "artikel", None),
        None,
        &[],
    )
    .await
    .unwrap();
    let reader = PageReader::new(local(&setup().await.delivery, 1).await);
    let (found, page) = reader
        .page_at(site, &["news", "artikel"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!((found, page.title.as_str()), (article, "Artikel"));
    assert_eq!(
        reader.page_at(site, &[]).await.unwrap(),
        None,
        "root never saved"
    );
    assert_eq!(reader.page_at(site, &["news", "nope"]).await.unwrap(), None);
    assert_eq!(reader.page_at(site, &["artikel"]).await.unwrap(), None);
    let deep = vec!["news"; bastioncms_domain::MAX_TREE_DEPTH + 1];
    assert_eq!(reader.page_at(site, &deep).await.unwrap(), None);
    assert_eq!(
        reader
            .page_at(SiteId::new(999_999), &["news"])
            .await
            .unwrap(),
        None
    );

    // no permission below another parent, no duplicate pages
    assert_eq!(
        create(&store, site, EDITOR, EVENTS, PageId::new(21)).await,
        Err(StoreError::NotPermitted)
    );
    assert_eq!(
        create(&store, site, EDITOR, NEWS, article).await,
        Err(StoreError::TreeRefused)
    );
    assert_eq!(
        create(&store, site, STRANGER, NEWS, PageId::new(22)).await,
        Err(StoreError::NotPermitted)
    );
}

#[tokio::test]
async fn tokens_from_before_a_tree_change_no_longer_fit() {
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 1).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![
                Grant::new::<CreatePage>(EDITOR, Scope::Site(site)),
                Grant::new::<EditContent>(EDITOR, Scope::Site(site)),
            ],
        ),
        schema(),
    );
    let schema = schema();
    let result = store
        .transaction(site, async |tx| {
            let edit = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            let record =
                validate_page(Untrusted::new(input("A", "a", None)), &schema, tx.tree()).unwrap();
            let create = tx
                .authorize::<CreatePage>(EDITOR, ResourceRef::Page(site, NEWS))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.create_page(&create, PageId::new(30)).await?;
            tx.save_page(&edit, record, None).await
        })
        .await;
    assert_eq!(result, Err(StoreError::StaleTree));
    assert_eq!(
        audit_count(site).await,
        0,
        "the whole transaction rolled back"
    );
}

#[tokio::test]
async fn concurrent_page_creations_on_one_site_do_not_deadlock() {
    // Review P0-13, L1: both transactions used to hold a shared lock on the site row and
    // then wait for each other when the trigger raised the tree version.
    let site = new_site().await;
    let store = PgContentStore::new(
        local(&setup().await.backend, 4).await,
        PolicyEngine::new(
            PolicyVersion::new(1),
            vec![Grant::new::<CreatePage>(EDITOR, Scope::Site(site))],
        ),
        schema(),
    );
    let pages: Vec<PageId> = (40..48).map(PageId::new).collect();
    let results = futures_join(&store, site, &pages).await;
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(audit_count(site).await, 8);
}

async fn futures_join(
    store: &PgContentStore,
    site: SiteId,
    pages: &[PageId],
) -> Vec<Result<(), StoreError>> {
    join_all(
        pages
            .iter()
            .map(|page| create(store, site, EDITOR, NEWS, *page))
            .collect(),
    )
    .await
}

/// Runs futures concurrently on the current task.
async fn join_all<F: std::future::Future<Output = Result<(), StoreError>>>(
    futures: Vec<F>,
) -> Vec<Result<(), StoreError>> {
    let mut futures: Vec<std::pin::Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut outcomes: Vec<Option<Result<(), StoreError>>> = futures.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (future, outcome) in futures.iter_mut().zip(outcomes.iter_mut()) {
            if outcome.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(result) => *outcome = Some(result),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    outcomes.into_iter().flatten().collect()
}

// --- only UTF-8 at the boundaries (P0-27) ---------------------------------------------------

#[tokio::test]
async fn databases_in_another_encoding_are_refused() {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
    let server = PgConnectOptions::from_str(&url).unwrap();
    let mut conn = PgConnection::connect_with(&server).await.unwrap();
    for encoding in ["LATIN1", "SQL_ASCII", "UTF8"] {
        let database = format!("bastion_enc_{}", random_hex(6));
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {database} TEMPLATE template0 ENCODING '{encoding}' \
             LC_COLLATE 'C' LC_CTYPE 'C'"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        let connected = LocalPool::connect(server.clone().database(&database), 1).await;
        if encoding == "UTF8" {
            // the counter-check: the same setup in UTF-8 connects
            assert!(connected.is_ok(), "{encoding}");
        } else {
            assert_eq!(
                connected.err(),
                Some(bastioncms_keep_read::ConfigError::Encoding),
                "{encoding}"
            );
        }
    }
}

#[tokio::test]
async fn tls_is_refused_where_a_system_trust_store_exists() {
    // P0-16: the development machine has a system store, which would be trusted besides the
    // CA; refused before anything is sent (the address is unreachable on purpose)
    assert!(
        std::path::Path::new("/etc/ssl").exists(),
        "the test expects a machine with a system trust store"
    );
    let remote = PgConnectOptions::from_str("postgres://u@192.0.2.1/x").unwrap();
    assert_eq!(
        LocalPool::connect_tls(remote, std::path::Path::new("/nonexistent-ca.crt"), 1)
            .await
            .err(),
        Some(bastioncms_keep_read::ConfigError::TrustStore)
    );
}

#[tokio::test]
async fn a_silent_database_does_not_hang_the_start() {
    // review P0-27, M1: the encoding probe is bounded like the pool
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            open.push(stream);
        }
    });
    let options = PgConnectOptions::from_str(&format!("postgres://u@127.0.0.1:{port}/x")).unwrap();
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        LocalPool::connect(options, 1),
    )
    .await
    .expect("connect must give up by itself");
    assert_eq!(
        result.err(),
        Some(bastioncms_keep_read::ConfigError::Connect)
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    held.abort();
}

#[tokio::test]
async fn a_connection_switched_to_another_encoding_is_not_reused() {
    // review P0-27, L3
    let delivery = local(&setup().await.delivery, 1).await;
    let before = backend_pid(&delivery).await;
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::raw_sql("SET client_encoding TO 'LATIN1'")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&delivery).await, before);
}

#[tokio::test]
async fn a_database_that_accepts_only_after_a_moment_is_still_reached() {
    // P0-16 in k3d: kube-router opens a new pod's network policy with a short delay, until
    // then connections are refused; the start waits within its time limit instead of failing
    let setup = setup().await;
    let target = format!(
        "{}:{}",
        setup.delivery.get_host(),
        setup.delivery.get_port()
    );
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let proxy = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let target = target.clone();
            tokio::spawn(async move {
                let mut server = tokio::net::TcpStream::connect(target).await.unwrap();
                drop(tokio::io::copy_bidirectional(&mut client, &mut server).await);
            });
        }
    });
    let delayed = setup.delivery.clone().port(port);
    let pool = LocalPool::connect(delayed, 1).await;
    assert!(pool.is_ok(), "{:?}", pool.err());
    proxy.abort();
}

#[tokio::test]
async fn the_roles_may_connect_without_public() {
    // P0-16: CloudNativePG revokes CONNECT from PUBLIC; the roles have their own grant
    let admin = pool(&setup().await.admin, 1).await;
    let granted: Vec<String> = sqlx::query_scalar!(
        r#"SELECT r.rolname AS "role!"
             FROM pg_database d, aclexplode(d.datacl) a
             JOIN pg_roles r ON r.oid = a.grantee
            WHERE d.datname = current_database() AND a.privilege_type = 'CONNECT'
              AND r.rolname LIKE 'bastion\_%'
            ORDER BY 1"#
    )
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(
        granted,
        [
            "bastion_backend",
            "bastion_delivery",
            "bastion_migrate",
            "bastion_setup"
        ]
    );
}

#[tokio::test]
async fn ping_reports_an_unusable_pool() {
    // P0-26: the health status relies on it
    let delivery = local(&setup().await.delivery, 1).await;
    let reader = PageReader::new(delivery.clone());
    assert_eq!(reader.ping().await, Ok(()));
    delivery.pool().close().await;
    assert_eq!(
        reader.ping().await,
        Err(bastioncms_keep_read::ReadError::Database)
    );
}

#[tokio::test]
async fn a_wrong_password_is_not_tried_again() {
    // review P0-16 cluster, L1: only an unreachable peer is retried, not a refused login
    let setup = setup().await;
    let target = format!(
        "{}:{}",
        setup.delivery.get_host(),
        setup.delivery.get_port()
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&connections);
    let proxy = tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let target = target.clone();
            tokio::spawn(async move {
                let mut server = tokio::net::TcpStream::connect(target).await.unwrap();
                drop(tokio::io::copy_bidirectional(&mut client, &mut server).await);
            });
        }
    });
    let wrong = setup
        .delivery
        .clone()
        .port(port)
        .password("not-the-password");
    let started = std::time::Instant::now();
    assert_eq!(
        LocalPool::connect(wrong, 1).await.err(),
        Some(bastioncms_keep_read::ConfigError::Connect)
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(connections.load(std::sync::atomic::Ordering::Relaxed), 1);
    proxy.abort();
}

#[tokio::test]
async fn no_application_role_may_create_temporary_tables() {
    // ADR 0012, A12 (migration 0008): temporary tables would shadow table and type names
    let setup = setup().await;
    for options in [&setup.delivery, &setup.backend, &setup.operator] {
        let mut conn = local(options, 1).await.pool().acquire().await.unwrap();
        let refused = sqlx::raw_sql("CREATE TEMP TABLE shadow (i integer)")
            .execute(&mut *conn)
            .await
            .unwrap_err();
        let code = refused
            .as_database_error()
            .and_then(|db| db.code().map(std::borrow::Cow::into_owned));
        assert_eq!(
            code.as_deref(),
            Some("42501"),
            "{:?}",
            options.get_username()
        );
    }
    let admin = pool(&setup.admin, 1).await;
    let holders: Vec<String> = sqlx::query_scalar!(
        r#"SELECT coalesce(r.rolname, 'PUBLIC') AS "role!"
             FROM pg_database d, aclexplode(d.datacl) a
             LEFT JOIN pg_roles r ON r.oid = a.grantee
            WHERE d.datname = current_database() AND a.privilege_type = 'TEMPORARY'
              AND (a.grantee = 0 OR r.rolname LIKE 'bastion\_%')"#
    )
    .fetch_all(&admin)
    .await
    .unwrap();
    assert_eq!(holders, Vec::<String>::new());
}

#[tokio::test]
async fn the_temp_migration_refuses_members_among_application_roles() {
    // review P0-28, L1: the roles are NOINHERIT, so a TEMP right behind SET ROLE would not show
    // in has_database_privilege; 0008 checks the memberships again before it changes anything
    let _serial = ROLE_CHANGES.lock().await;
    let setup = setup().await;
    let admin = pool(&setup.admin, 1).await;
    let sql = migrator()
        .iter()
        .find(|migration| migration.version == 8)
        .unwrap()
        .sql
        .as_str()
        .to_owned();
    let run = async || {
        let mut tx = admin.begin().await.unwrap();
        let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&mut *tx)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string());
        drop(tx);
        result
    };
    let holder = format!("it_holder_{}", random_hex(4));
    let database: String = sqlx::query_scalar!(r#"SELECT current_database() AS "db!""#)
        .fetch_one(&admin)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {holder}; GRANT TEMP ON DATABASE {database} TO {holder}; \
         GRANT {holder} TO bastion_delivery WITH INHERIT FALSE"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let with_member = run().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE {holder} FROM bastion_delivery; REVOKE TEMP ON DATABASE {database} FROM {holder}; \
         DROP ROLE {holder}"
    )))
    .execute(&admin)
    .await
    .unwrap();
    let with_member = with_member.unwrap_err();
    assert!(
        with_member.contains("members of other roles"),
        "{with_member}"
    );
    // without the membership the migration runs again cleanly (idempotent)
    assert_eq!(run().await, Ok(()));
}

#[tokio::test]
async fn a_connection_with_a_temporary_schema_never_returns_to_the_pool() {
    // second line behind migration 0008: a role that got TEMP anyway (here a member of
    // bastion_delivery with its own grant) cannot hand a shadowing schema to the next user
    let setup = setup().await;
    let admin = pool(&setup.admin, 1).await;
    let role = format!("it_temp_{}", random_hex(4));
    let database: String = sqlx::query_scalar!(r#"SELECT current_database() AS "db!""#)
        .fetch_one(&admin)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{}' IN ROLE bastion_delivery; \
         GRANT TEMP ON DATABASE {database} TO {role}",
        setup.password
    )))
    .execute(&admin)
    .await
    .unwrap();
    let options = setup
        .delivery
        .clone()
        .username(&role)
        .password(&setup.password);
    let delivery = local(&options, 1).await;
    let before = backend_pid(&delivery).await;
    // without a temporary schema the connection is reused
    assert_eq!(backend_pid(&delivery).await, before);
    let mut conn = delivery.pool().acquire().await.unwrap();
    sqlx::raw_sql("CREATE TEMP TABLE shadow (i integer); DROP TABLE shadow")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_ne!(backend_pid(&delivery).await, before);
    delivery.pool().close().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE TEMP ON DATABASE {database} FROM {role}; DROP ROLE {role}"
    )))
    .execute(&admin)
    .await
    .unwrap();
}
