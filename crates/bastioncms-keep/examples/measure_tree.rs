//! Measures saving and creating a page in the PostgreSQL store for sites with 1,000 and
//! 99,900 pages (P0-23; just below `MAX_TREE_PAGES`, so the created pages still fit). Every write transaction loads the whole tree of its site, so the
//! cost grows with the size of the site.
//!
//! Runs against a throwaway PostgreSQL (superuser URL in `DATABASE_URL`), creates its own
//! database and drops it at the end. The application roles are cluster-wide, so do not run it
//! in parallel with the integration tests:
//!
//! ```text
//! eval "$(scripts/test-db.sh start)"
//! cargo run --release -p bastioncms-keep --example measure_tree
//! scripts/test-db.sh stop
//! ```
//!
//! The sites are filled with bulk inserts as superuser (setup only); the measured writes go
//! through the real store: role `bastion_backend`, row-level security, tokens and firewall.

use std::error::Error;
use std::io::Write;
use std::str::FromStr;
use std::time::{Duration, Instant};

use bastioncms_domain::{PageId, PrincipalId, ResourceRef, SiteId};
use bastioncms_keep::{PgContentStore, Revision, StoreError, migrator};
use bastioncms_keep_read::{LocalPool, PgConnectOptions};
use bastioncms_portcullis::{
    DeploymentBase, PageInput, PageSchema, PageSchemaSpec, SchemaVersion, TextLimits, Untrusted,
    validate_page,
};
use bastioncms_warden::{CreatePage, EditContent, Grant, PolicyEngine, PolicyVersion, Scope};
use sqlx::{Connection, Executor, PgConnection};

const EDITOR: PrincipalId = PrincipalId::new(1);
/// Children per page: 100,000 pages are then six levels deep.
const FAN_OUT: u64 = 10;

fn main() -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(measure())
}

async fn measure() -> Result<(), Box<dyn Error>> {
    let url = std::env::var("DATABASE_URL")?;
    let server = PgConnectOptions::from_str(&url)?;
    let mut conn = PgConnection::connect_with(&server).await?;
    let database = format!("bastion_measure_{}", random_hex(6)?);
    conn.execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .await?;
    let result = measure_in(&mut conn, &server, &database).await;
    conn.execute(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {database} WITH (FORCE)"
    )))
    .await?;
    result
}

async fn measure_in(
    conn: &mut PgConnection,
    server: &PgConnectOptions,
    database: &str,
) -> Result<(), Box<dyn Error>> {
    let admin_options = server.clone().database(database);
    let mut admin = PgConnection::connect_with(&admin_options).await?;
    // roles of an earlier run in the same container still have the login right
    conn.execute(
        "DO $$ DECLARE r text; BEGIN \
         FOR r IN SELECT rolname FROM pg_roles WHERE rolname IN \
         ('bastion_backend', 'bastion_delivery', 'bastion_migrate', 'bastion_setup') LOOP \
         EXECUTE format('ALTER ROLE %I NOLOGIN', r); END LOOP; END $$",
    )
    .await?;
    migrator().run(&mut admin).await?;
    let password = random_hex(16)?;
    conn.execute(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE bastion_backend LOGIN PASSWORD '{password}'"
    )))
    .await?;
    let backend = admin_options
        .clone()
        .username("bastion_backend")
        .password(&password);

    let mut out = std::io::stdout().lock();
    for (raw_site, pages, saves) in [(1_u64, 1_000_u64, 300_usize), (2, 99_900, 60)] {
        let site = SiteId::new(raw_site);
        let started = Instant::now();
        fill_site(&mut admin, site, pages).await?;
        writeln!(
            out,
            "{pages:>7} pages: bulk insert {:.1} s",
            started.elapsed().as_secs_f64()
        )?;
        let store = PgContentStore::new(
            LocalPool::connect(backend.clone(), 2).await?,
            PolicyEngine::new(
                PolicyVersion::new(1),
                vec![
                    Grant::new::<EditContent>(EDITOR, Scope::Site(site)),
                    Grant::new::<CreatePage>(EDITOR, Scope::Site(site)),
                ],
            ),
            schema(),
        );
        // a leaf at the bottom of the tree, and the parent for new pages
        let leaf = PageId::new(pages);
        let mut revision = None;
        let save_samples = sample(saves, async || {
            revision = Some(save(&store, site, leaf, revision).await?);
            Ok::<(), StoreError>(())
        })
        .await?;
        report(&mut out, pages, "save page  ", &save_samples)?;
        let mut next = pages;
        let create_samples = sample(saves, async || {
            next = next.saturating_add(1);
            create(&store, site, PageId::new(1), PageId::new(next)).await
        })
        .await?;
        report(&mut out, pages, "create page", &create_samples)?;
        writeln!(
            out,
            "{pages:>7} pages: peak memory of the process {}",
            peak_memory()
        )?;
    }
    Ok(())
}

/// The site `site` with `pages` pages in a tree with [`FAN_OUT`] children per page.
async fn fill_site(
    admin: &mut PgConnection,
    site: SiteId,
    pages: u64,
) -> Result<(), Box<dyn Error>> {
    let id = i64::try_from(site.get())?;
    let last = i64::try_from(pages)?;
    let fan_out = i64::try_from(FAN_OUT)?;
    sqlx::query("INSERT INTO bastion.sites (site_id, root_page) VALUES ($1, 1)")
        .bind(id)
        .execute(&mut *admin)
        .await?;
    sqlx::query("INSERT INTO bastion.pages (site_id, page_id, parent_id) VALUES ($1, 1, NULL)")
        .bind(id)
        .execute(&mut *admin)
        .await?;
    sqlx::query(
        "INSERT INTO bastion.pages (site_id, page_id, parent_id)
         SELECT $1, g, (g - 2) / $3 + 1 FROM generate_series(2, $2::bigint) AS g",
    )
    .bind(id)
    .bind(last)
    .bind(fan_out)
    .execute(&mut *admin)
    .await?;
    admin.execute("ANALYZE bastion.pages").await?;
    Ok(())
}

async fn save(
    store: &PgContentStore,
    site: SiteId,
    page: PageId,
    expected: Option<Revision>,
) -> Result<Revision, StoreError> {
    let schema = schema();
    store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<EditContent>(EDITOR, ResourceRef::Page(site, page))
                .map_err(|_| StoreError::NotPermitted)?;
            let input = PageInput {
                title: "Messung".to_owned(),
                slug: "messung".to_owned(),
                teaser: Some("Ein kurzer Teaser".to_owned()),
                link: None,
                layout: "standard".to_owned(),
            };
            let record = validate_page(Untrusted::new(input), &schema, tx.tree())
                .map_err(|_| StoreError::StaleSchema)?;
            tx.save_page(&auth, record, expected).await
        })
        .await
}

async fn create(
    store: &PgContentStore,
    site: SiteId,
    parent: PageId,
    page: PageId,
) -> Result<(), Box<dyn Error>> {
    store
        .transaction(site, async |tx| {
            let auth = tx
                .authorize::<CreatePage>(EDITOR, ResourceRef::Page(site, parent))
                .map_err(|_| StoreError::NotPermitted)?;
            tx.create_page(&auth, page).await.map(|_| ())
        })
        .await?;
    Ok(())
}

/// Runs `step` `count` times after a short warm-up and returns the sorted durations.
async fn sample<E: Into<Box<dyn Error>>>(
    count: usize,
    mut step: impl AsyncFnMut() -> Result<(), E>,
) -> Result<Vec<Duration>, Box<dyn Error>> {
    for _ in 0..5 {
        step().await.map_err(Into::into)?;
    }
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        step().await.map_err(Into::into)?;
        samples.push(start.elapsed());
    }
    samples.sort();
    Ok(samples)
}

fn report(
    out: &mut impl Write,
    pages: u64,
    label: &str,
    samples: &[Duration],
) -> Result<(), Box<dyn Error>> {
    let pick = |per_mille: usize| {
        let index = samples.len().saturating_mul(per_mille) / 1000;
        samples
            .get(index.min(samples.len().saturating_sub(1)))
            .copied()
            .unwrap_or(Duration::ZERO)
    };
    let millis = |d: Duration| d.as_secs_f64() * 1000.0;
    writeln!(
        out,
        "{pages:>7} pages: {label} ({} runs): p50 {:.2} ms, p99 {:.2} ms, max {:.2} ms",
        samples.len(),
        millis(pick(500)),
        millis(pick(990)),
        millis(samples.last().copied().unwrap_or(Duration::ZERO))
    )?;
    Ok(())
}

/// Peak resident memory of this process (`VmHWM`), as Linux reports it.
fn peak_memory() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmHWM:"))
                .map(|line| line.trim_start_matches("VmHWM:").trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned())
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

/// Random hex for names and the runtime-only role password (never printed).
fn random_hex(bytes: usize) -> Result<String, Box<dyn Error>> {
    use std::fmt::Write as _;
    let mut buffer = vec![0_u8; bytes];
    let mut file = std::fs::File::open("/dev/urandom")?;
    std::io::Read::read_exact(&mut file, &mut buffer)?;
    Ok(buffer.iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}
