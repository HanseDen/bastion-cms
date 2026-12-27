//! End-to-end tests of the CLI against the local test database (`$DATABASE_URL`): migrate a
//! fresh database, create a site and pages, save content, and read it as delivery would.
//! Test-only setup (database, role logins) uses dynamic SQL with generated hex values.

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::str::FromStr;

use bastioncms_domain::{PageId, SiteId};
use bastioncms_keep_read::{PageReader, PgConnectOptions};
use sqlx::Connection;

use super::*;

fn random_hex(bytes: usize) -> String {
    use std::io::Read;
    let mut buffer = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut buffer)
        .unwrap();
    buffer.iter().fold(String::new(), |mut hex, b| {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

/// Reserved service principals (see `PrincipalId::is_service`).
const OPERATOR: &str = "4611686018427388904";
const SERVICE: &str = "4611686018427388404";

/// Role login rights are cluster-wide; the tests of this binary run one after the other.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Env {
    dir: std::path::PathBuf,
    admin: String,
    setup: String,
    backend: String,
    delivery: PgConnectOptions,
}

fn write_url(dir: &Path, name: &str, options: &PgConnectOptions, password: &str) -> String {
    let url = format!(
        "postgres://{}:{password}@{}:{}/{}",
        options.get_username(),
        options.get_host(),
        options.get_port(),
        options.get_database().unwrap()
    );
    let path = dir.join(name);
    // the file holds a password: created with 0600, never readable by others for a moment
    // (review P0-13, H7 and second re-review)
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut file, url.as_bytes()).unwrap();
    path.to_str().unwrap().to_owned()
}

/// A fresh database, migrated through the CLI, with login rights for the roles.
async fn env() -> Env {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
    let server = PgConnectOptions::from_str(&url).unwrap();
    let mut conn = sqlx::PgConnection::connect_with(&server).await.unwrap();
    let database = format!("bastion_mason_{}", random_hex(6));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&mut conn)
        .await
        .unwrap();
    // earlier test binaries may have given the roles login rights; the migration refuses that
    sqlx::raw_sql(
        "ALTER ROLE bastion_migrate NOLOGIN; ALTER ROLE bastion_backend NOLOGIN; \
         ALTER ROLE bastion_delivery NOLOGIN; DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_setup') THEN ALTER ROLE bastion_setup NOLOGIN; END IF; END $$",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    let dir = std::env::temp_dir().join(format!("bastion-mason-{}", random_hex(4)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let admin_options = server.clone().database(&database);
    let admin_password = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .and_then(|(user, _)| user.split_once(':'))
        .map(|(_, password)| password.to_owned())
        .unwrap();
    let admin = write_url(&dir, "admin", &admin_options, &admin_password);
    execute(&["migrate", &admin]).await.unwrap();

    let password = random_hex(16);
    for role in [
        "bastion_migrate",
        "bastion_backend",
        "bastion_delivery",
        "bastion_setup",
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE {role} LOGIN PASSWORD '{password}'"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
    }
    let as_role = |role: &str| admin_options.clone().username(role).password(&password);
    Env {
        setup: write_url(&dir, "setup", &as_role("bastion_setup"), &password),
        backend: write_url(&dir, "backend", &as_role("bastion_backend"), &password),
        delivery: as_role("bastion_delivery"),
        admin,
        dir,
    }
}

fn input_file(env: &Env, name: &str, json: &str) -> String {
    let path = env.dir.join(name);
    std::fs::write(&path, json).unwrap();
    path.to_str().unwrap().to_owned()
}

#[tokio::test]
async fn site_pages_and_content_are_created_through_the_cli() {
    let _serial = SERIAL.lock().await;
    let env = env().await;
    let out = execute(&["create-site", &env.setup, OPERATOR, "1", "1"])
        .await
        .unwrap();
    assert!(out.starts_with("site created"));
    execute(&["create-page", &env.backend, SERVICE, "1", "1", "2"])
        .await
        .unwrap();
    let start = input_file(
        &env,
        "start.json",
        r#"{"title": "Start", "slug": "start", "layout": "standard"}"#,
    );
    let news = input_file(
        &env,
        "news.json",
        r#"{"title": "Nachrichten", "slug": "news", "teaser": "Neu", "layout": "standard"}"#,
    );
    execute(&["save-page", &env.backend, SERVICE, "1", "1", "new", &start])
        .await
        .unwrap();
    let saved = execute(&["save-page", &env.backend, SERVICE, "1", "2", "new", &news])
        .await
        .unwrap();
    let revision: u64 = saved
        .trim_start_matches("page saved (revision ")
        .trim_end_matches(')')
        .parse()
        .unwrap();

    let reader = PageReader::new(LocalPool::connect(env.delivery.clone(), 1).await.unwrap());
    let (page, stored) = reader
        .page_at(SiteId::new(1), &["news"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (page, stored.title.as_str()),
        (PageId::new(2), "Nachrichten")
    );
    assert_eq!(stored.revision, revision);

    // saving again needs the current revision
    assert_eq!(
        execute(&["save-page", &env.backend, SERVICE, "1", "2", "new", &news]).await,
        Err(MasonError::Store(StoreError::Conflict))
    );
    // the audit marks CLI changes (review P0-13, M1)
    let admin_url = std::fs::read_to_string(&env.admin).unwrap();
    let mut admin = sqlx::PgConnection::connect(&admin_url).await.unwrap();
    // all of them, also creating the site and pages (second re-review P0-13)
    let rows = sqlx::query!(
        r#"SELECT action AS "action!", sources AS "sources!" FROM bastion.audit ORDER BY revision"#
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    let actions: Vec<&str> = rows.iter().map(|row| row.action.as_str()).collect();
    assert_eq!(
        actions,
        ["add_site", "create_page", "save_page", "save_page"]
    );
    assert!(rows.iter().all(|row| row.sources == ["mason-cli"]));
    let rev = revision.to_string();
    execute(&["save-page", &env.backend, SERVICE, "1", "2", &rev, &news])
        .await
        .unwrap();
    drop(std::fs::remove_dir_all(&env.dir));
}

#[tokio::test]
async fn the_setup_role_creates_sites_only() {
    // ADR 0011: the role for sites owns nothing and cannot touch pages
    let _serial = SERIAL.lock().await;
    let env = env().await;
    execute(&["create-site", &env.setup, OPERATOR, "1", "1"])
        .await
        .unwrap();
    // the setup role cannot create or save pages: its policy hides existing sites from the
    // row lock (review P0-19, M1), so the store does not even find the site
    assert_eq!(
        execute(&["create-page", &env.setup, SERVICE, "1", "1", "5"]).await,
        Err(MasonError::Store(StoreError::UnknownSite))
    );
    let page = input_file(
        &env,
        "setup-page.json",
        r#"{"title":"T","slug":"t","teaser":null,"link":null,"layout":"standard"}"#,
    );
    assert_eq!(
        execute(&["save-page", &env.setup, SERVICE, "1", "1", "new", &page]).await,
        Err(MasonError::Store(StoreError::UnknownSite))
    );
}

#[tokio::test]
async fn the_cli_refuses_bad_input_and_wrong_roles() {
    let _serial = SERIAL.lock().await;
    let env = env().await;
    execute(&["create-site", &env.setup, OPERATOR, "1", "1"])
        .await
        .unwrap();
    // the backend role cannot create sites (ADR 0011)
    assert_eq!(
        execute(&["create-site", &env.backend, OPERATOR, "2", "1"]).await,
        Err(MasonError::Store(StoreError::Database))
    );
    assert_eq!(
        execute(&["create-site", &env.setup, OPERATOR, "1", "1"]).await,
        Err(MasonError::Store(StoreError::SiteExists))
    );
    // firewall: a script URL; strict DTO: unknown field; size limit
    let evil = input_file(
        &env,
        "evil.json",
        r#"{"title": "X", "slug": "x", "link": "javascript:alert(1)", "layout": "standard"}"#,
    );
    assert_eq!(
        execute(&["save-page", &env.backend, SERVICE, "1", "1", "new", &evil]).await,
        Err(MasonError::Firewall)
    );
    let unknown = input_file(
        &env,
        "unknown.json",
        r#"{"title": "X", "slug": "x", "layout": "standard", "owner": 1}"#,
    );
    assert_eq!(
        execute(&[
            "save-page",
            &env.backend,
            SERVICE,
            "1",
            "1",
            "new",
            &unknown
        ])
        .await,
        Err(MasonError::Input)
    );
    let big = input_file(&env, "big.json", &" ".repeat(300 * 1024));
    assert_eq!(
        execute(&["save-page", &env.backend, SERVICE, "1", "1", "new", &big]).await,
        Err(MasonError::Io)
    );
    // unknown parent, usage errors, missing and remote URL files
    assert_eq!(
        execute(&["create-page", &env.backend, SERVICE, "1", "77", "3"]).await,
        Err(MasonError::Store(StoreError::NotPermitted))
    );
    for args in [
        &["frobnicate"][..],
        &["migrate"],
        &["create-site", &env.setup, "x", "1", "1"],
        &["save-page", &env.backend, SERVICE, "1", "1", "maybe", &evil],
    ] {
        assert_eq!(execute(args).await, Err(MasonError::Usage), "{args:?}");
    }
    assert_eq!(
        execute(&["migrate", "/nonexistent-bastion-url"]).await,
        Err(MasonError::Io)
    );
    assert_eq!(
        execute(&["migrate", "/dev/zero"]).await,
        Err(MasonError::Io)
    );
    // user principals cannot act through the CLI (review P0-13, M1)
    assert_eq!(
        execute(&["create-page", &env.backend, "42", "1", "1", "3"]).await,
        Err(MasonError::Usage)
    );
    assert_eq!(
        execute(&["create-site", &env.setup, "42", "3", "1"]).await,
        Err(MasonError::Usage)
    );
    let remote = input_file(&env, "remote", "postgres://u:p@10.0.0.5/db");
    assert_eq!(
        execute(&["migrate", &remote]).await,
        Err(MasonError::Connect)
    );
    let garbage = input_file(&env, "garbage", "not a url");
    assert_eq!(
        execute(&["migrate", &garbage]).await,
        Err(MasonError::Connect)
    );
    // migrating as an application role fails
    assert_eq!(
        execute(&["migrate", &env.backend]).await,
        Err(MasonError::Migrate)
    );
    assert!(MasonError::Usage.to_string().starts_with("usage"));
    assert_eq!(MasonError::Io.to_string(), "command failed");
    drop(std::fs::remove_dir_all(&env.dir));
}

#[tokio::test]
async fn migrate_refuses_a_database_in_another_encoding() {
    // review P0-27, L2: the migration stops before it changes anything
    let _serial = SERIAL.lock().await;
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
    let server = PgConnectOptions::from_str(&url).unwrap();
    let mut conn = sqlx::PgConnection::connect_with(&server).await.unwrap();
    let database = format!("bastion_latin_{}", random_hex(6));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {database} TEMPLATE template0 ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C'"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    let dir = std::env::temp_dir().join(format!("bastion-mason-{}", random_hex(4)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let password = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .and_then(|(user, _)| user.split_once(':'))
        .map(|(_, password)| password.to_owned())
        .unwrap();
    let latin = server.clone().database(&database);
    let admin = write_url(&dir, "latin", &latin, &password);
    assert_eq!(
        execute(&["migrate", &admin]).await,
        Err(MasonError::Connect)
    );
    let mut check = sqlx::PgConnection::connect_with(&latin).await.unwrap();
    let schema: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'bastion')",
    )
    .fetch_one(&mut check)
    .await
    .unwrap();
    assert!(!schema, "the migration must not have started");
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn a_url_with_another_parameter_is_refused_before_connecting() {
    // ADR 0012 (TLS review H4): only host, port, dbname, user, password; the database is
    // real and fresh, so without the check the migration would run
    let _serial = SERIAL.lock().await;
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
    let server = PgConnectOptions::from_str(&url).unwrap();
    let mut conn = sqlx::PgConnection::connect_with(&server).await.unwrap();
    let database = format!("bastion_param_{}", random_hex(6));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {database}")))
        .execute(&mut conn)
        .await
        .unwrap();
    let dir = std::env::temp_dir().join(format!("bastion-mason-{}", random_hex(4)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let password = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .and_then(|(user, _)| user.split_once(':'))
        .map(|(_, password)| password.to_owned())
        .unwrap();
    let fresh = server.clone().database(&database);
    let plain = write_url(&dir, "plain", &fresh, &password);
    let with_parameter = dir.join("with-parameter");
    std::fs::write(
        &with_parameter,
        format!(
            "{}?application_name=x",
            std::fs::read_to_string(&plain).unwrap()
        ),
    )
    .unwrap();
    assert_eq!(
        execute(&["migrate", with_parameter.to_str().unwrap()]).await,
        Err(MasonError::Connect)
    );
    let mut check = sqlx::PgConnection::connect_with(&fresh).await.unwrap();
    let schema: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'bastion')",
    )
    .fetch_one(&mut check)
    .await
    .unwrap();
    assert!(!schema, "the migration must not have started");
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn tls_needs_a_machine_without_system_trust_store() {
    // P0-16: refused on this machine (it has a store) before anything is sent; the option
    // stands before the command and needs one after it
    let dir = std::env::temp_dir().join(format!("bastion-mason-tls-{}", random_hex(4)));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let remote = dir.join("remote");
    std::fs::write(&remote, "postgres://u:p@192.0.2.1/db").unwrap();
    let remote = remote.to_str().unwrap();
    assert_eq!(
        execute(&["--database-ca", "/nonexistent-ca.crt", "migrate", remote]).await,
        Err(MasonError::Connect)
    );
    assert_eq!(
        execute(&["--database-ca", "/nonexistent-ca.crt"]).await,
        Err(MasonError::Usage)
    );
    assert_eq!(
        execute(&["migrate", remote, "--database-ca", "/x"]).await,
        Err(MasonError::Usage)
    );
    drop(std::fs::remove_dir_all(&dir));
}
