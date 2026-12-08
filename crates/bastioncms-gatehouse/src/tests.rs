//! Tests of delivery (P0-13) with a fixed page source; the database path is covered by the
//! integration tests of Keep.

use super::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use axum::http::{Method, StatusCode, header};
use axum::response::Response;
use bastioncms_domain::{MAX_TREE_DEPTH, SiteId};
use bastioncms_keep_read::{PageReader, ReadError, StoredPage};
use bastioncms_render::Theme;
use bastioncms_render::ThemeLimits;
use tower::ServiceExt;

/// Writes a file that holds a password: created with 0600, never readable by others for a
/// moment (review P0-13, H7 and second re-review).
fn write_secret(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::OpenOptionsExt;
    drop(std::fs::remove_file(path));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
}

/// Serves the root, `/news` and `/news/artikel` of site 1; fails for site 9.
struct Fixed;

impl PageSource for Fixed {
    async fn page_at(
        &self,
        site: SiteId,
        segments: &[&str],
    ) -> Result<Option<StoredPage>, ReadError> {
        if site == SiteId::new(9) {
            return Err(ReadError::Database);
        }
        let title = match (site.get(), segments) {
            (1, []) => "Start",
            (1, ["news"]) => "<Nachrichten>",
            (1, ["news", "artikel"]) => "Artikel",
            _ => return Ok(None),
        };
        Ok(Some(StoredPage {
            title: title.to_owned(),
            slug: "x".to_owned(),
            teaser: (title == "Artikel").then(|| "Kurz & knapp".to_owned()),
            link: None,
            layout: "standard".to_owned(),
            revision: 1,
        }))
    }
}

fn theme(source: &str) -> Theme {
    Theme::new(
        vec![("page.html".to_owned(), source.to_owned())],
        ThemeLimits::default(),
    )
    .unwrap()
}

fn app_with(page: &str) -> (Arc<Gatehouse<Fixed>>, Router) {
    let hosts = HostTable(
        [
            ("example.local".to_owned(), 1),
            ("broken.local".to_owned(), 9),
        ]
        .into(),
    );
    let gatehouse = Arc::new(Gatehouse::new(&hosts, theme(page), Fixed));
    gatehouse.set_ready(true);
    let router = Arc::clone(&gatehouse).router();
    (gatehouse, router)
}

fn app() -> Router {
    app_with("<h1>{{ title }}</h1>{% if has_teaser %}<p>{{ teaser }}</p>{% endif %}").1
}

async fn get(router: Router, host: &str, uri: &str) -> Response {
    router
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn body(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

#[tokio::test]
async fn page_is_delivered_escaped_with_all_headers() {
    let response = get(app(), "example.local", "/news").await;
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    for (name, value) in SECURITY_HEADERS {
        assert_eq!(
            headers.get(name).and_then(|v| v.to_str().ok()),
            Some(value),
            "{name}"
        );
    }
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(body(response).await, "<h1>&lt;Nachrichten&gt;</h1>");

    let nested = get(app(), "example.local:8080", "/news/artikel").await;
    assert_eq!(nested.status(), StatusCode::OK);
    assert_eq!(
        body(nested).await,
        "<h1>Artikel</h1><p>Kurz &amp; knapp</p>"
    );
    let root = get(app(), "EXAMPLE.local", "/").await;
    assert_eq!(body(root).await, "<h1>Start</h1>");
}

#[test]
fn csp_has_no_inline_and_no_nonce() {
    assert!(!CSP.contains("unsafe-inline"));
    assert!(!CSP.contains("unsafe-eval"));
    assert!(!CSP.contains("nonce-"));
    assert!(CSP.contains("default-src 'none'"));
    assert!(CSP.contains("frame-ancestors 'none'"));
    assert!(CSP.contains("base-uri 'none'"));
}

#[tokio::test]
async fn unknown_hosts_get_a_bare_404() {
    for host in ["other.local", "", "example.local.evil", "example.local:x"] {
        let response = get(app(), host, "/news").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{host:?}");
        assert!(response.headers().get("content-security-policy").is_some());
        assert_eq!(body(response).await, "", "{host:?}");
    }
    let without_host = app()
        .oneshot(Request::builder().uri("/news").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(without_host.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn non_canonical_paths_are_refused() {
    for path in [
        "/news/../news",
        "/news/%2e%2e/x",
        "/%2E%2E/etc/passwd",
        "/news//artikel",
        "//news",
        "/news/",
        "/News",
        "/news/art%69kel",
        "/news/-x",
        "/news/x-",
        "/news/a--b",
        "/news/a_b",
        "/news/a.b",
        "/news/ä",
        "/news/a%00b",
        "/_health",
    ] {
        let response = get(app(), "example.local", path).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path:?}");
        assert_eq!(body(response).await, "", "{path:?}");
    }
    assert_eq!(path_segments("news"), None);
    assert_eq!(
        path_segments(&format!("/{}", "a".repeat(MAX_PATH_BYTES))),
        None
    );
    let deep = "/a".repeat(MAX_TREE_DEPTH + 1);
    assert_eq!(path_segments(&deep), None);
    assert_eq!(path_segments("/a/b-c/d1"), Some(vec!["a", "b-c", "d1"]));
}

#[tokio::test]
async fn query_parameters_never_reach_the_response() {
    let response = get(
        app(),
        "example.local",
        "/news?title=%3Cscript%3E&x=injected-marker",
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let text = body(response).await;
    assert!(!text.contains("injected-marker"));
    assert!(!text.contains("script"));
}

#[tokio::test]
async fn missing_pages_and_failures_are_generic() {
    let missing = get(app(), "example.local", "/nope").await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(body(missing).await, "");
    let failing = get(app(), "broken.local", "/").await;
    assert_eq!(failing.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body(failing).await, "");
    // a template that fails at runtime (undefined value) gives a bare 500
    let (_, broken_theme) = app_with("{{ missing_value }}");
    let failed = get(broken_theme, "example.local", "/").await;
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body(failed).await, "");
}

#[tokio::test]
async fn only_get_and_head_without_body() {
    for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
        let response = app()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri("/news")
                    .header(header::HOST, "example.local")
                    .body(Body::from("x".repeat(10_000)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
    let head = app()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/news")
                .header(header::HOST, "example.local")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
}

#[tokio::test]
async fn health_endpoints_report_startup_liveness_and_readiness() {
    let (gatehouse, router) = app_with("x");
    for path in ["/_health/startup", "/_health/live", "/_health/ready"] {
        let response = get(router.clone(), "any.host", path).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{path}");
    }
    gatehouse.set_ready(false);
    let response = get(router, "any.host", "/_health/ready").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(format!("{gatehouse:?}").contains("example.local"));
}

#[test]
fn configuration_is_strict() {
    let good = r#"{"listen": "127.0.0.1:8080", "database_url_file": "/run/secrets/db",
                   "theme_dir": "/theme", "hosts": {"example.local": 1}}"#;
    let config = Config::parse(good).unwrap();
    assert_eq!(config.hosts.0.get("example.local"), Some(&1));
    for bad in [
        r#"{"listen": "x", "database_url_file": "/x", "theme_dir": "/t", "hosts": {"a": 1}, "debug": true}"#,
        r#"{"listen": "x", "database_url_file": "/x", "theme_dir": "/t"}"#,
        "[1, 2]",
        "",
    ] {
        assert_eq!(
            Config::parse(bad).err(),
            Some(ConfigError::Invalid),
            "{bad}"
        );
    }
    // duplicate hosts are refused, not silently overwritten (review P0-13, L3)
    let duplicate = r#"{"listen": "x", "database_url_file": "/x", "theme_dir": "/t",
                       "hosts": {"a.local": 1, "a.local": 2}}"#;
    assert_eq!(Config::parse(duplicate).err(), Some(ConfigError::Invalid));
    for hosts in [
        r"{}",
        r#"{"Example.local": 1}"#,
        r#"{"a b": 1}"#,
        r#"{"": 1}"#,
        r#"{"a.local": 18446744073709551615}"#,
    ] {
        let text = format!(
            r#"{{"listen": "x", "database_url_file": "/x", "theme_dir": "/t", "hosts": {hosts}}}"#
        );
        assert_eq!(
            Config::parse(&text).err(),
            Some(ConfigError::Hosts),
            "{hosts}"
        );
    }
    assert_eq!(
        Config::load(std::path::Path::new("/nonexistent-bastion-config")).err(),
        Some(ConfigError::Io)
    );
    let path = std::env::temp_dir().join(format!("bastion-config-{}", std::process::id()));
    std::fs::write(&path, good).unwrap();
    assert!(Config::load(&path).is_ok());
    std::fs::write(
        &path,
        " ".repeat(usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1),
    )
    .unwrap();
    assert_eq!(Config::load(&path).err(), Some(ConfigError::Io));
    drop(std::fs::remove_file(&path));
    // special files are read only up to the limit (review P0-13, L4)
    assert_eq!(
        Config::load(std::path::Path::new("/dev/zero")).err(),
        Some(ConfigError::Io)
    );
    assert_eq!(ConfigError::Io.to_string(), "configuration refused");
}

#[tokio::test]
async fn serves_until_shutdown_and_reports_not_ready_while_stopping() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (gatehouse, _) = app_with("<p>{{ title }}</p>");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, Arc::clone(&gatehouse), async {
        drop(stopped.await);
    }));
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET /news HTTP/1.1\r\nHost: example.local\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("<p>&lt;Nachrichten&gt;</p>"));
    stop.send(()).unwrap();
    assert_eq!(server.await.unwrap(), Ok(()));
    assert!(!gatehouse.ready.load(Ordering::Relaxed));
}

#[tokio::test]
async fn startup_fails_closed() {
    let dir = std::env::temp_dir().join(format!("bastion-gatehouse-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(dir.join("theme")).unwrap();
    std::fs::write(dir.join("theme/page.html"), "<p>{{ title }}</p>").unwrap();
    let config = |theme: &str, secret: &str| Config {
        listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join(secret),
        theme_dir: dir.join(theme),
        hosts: HostTable([("example.local".to_owned(), 1)].into()),
    };
    let never = || std::future::pending::<()>();
    // theme missing
    assert_eq!(
        run(&config("nope", "db"), never()).await,
        Err(RunError::Theme)
    );
    // database URL file missing, not a URL, too large, or a remote host
    assert_eq!(
        run(&config("theme", "db"), never()).await,
        Err(RunError::Database)
    );
    std::fs::write(dir.join("db"), "not a url").unwrap();
    assert_eq!(
        run(&config("theme", "db"), never()).await,
        Err(RunError::Database)
    );
    std::fs::write(dir.join("db"), "x".repeat(5000)).unwrap();
    assert_eq!(
        run(&config("theme", "db"), never()).await,
        Err(RunError::Database)
    );
    std::fs::write(dir.join("db"), "postgres://u:p@10.0.0.5/db").unwrap();
    assert_eq!(
        run(&config("theme", "db"), never()).await,
        Err(RunError::Database)
    );
    drop(std::fs::remove_dir_all(&dir));
    assert_eq!(RunError::Serve.to_string(), "delivery could not run");
}

#[tokio::test]
async fn starts_with_a_local_database_and_stops_cleanly() {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
    let dir = std::env::temp_dir().join(format!("bastion-gatehouse-run-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(dir.join("theme")).unwrap();
    std::fs::write(dir.join("theme/page.html"), "<p>{{ title }}</p>").unwrap();
    write_secret(&dir.join("db"), &format!("{url}\n"));
    let mut config = Config {
        listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join("db"),
        theme_dir: dir.join("theme"),
        hosts: HostTable([("example.local".to_owned(), 1)].into()),
    };
    assert_eq!(run(&config, async {}).await, Ok(()));
    config.listen = "not an address".to_owned();
    assert_eq!(run(&config, async {}).await, Err(RunError::Serve));
    drop(std::fs::remove_dir_all(&dir));
}

#[tokio::test]
async fn ambiguous_hosts_are_refused() {
    // Review P0-13, M3: two Host headers, or an absolute URI naming another host
    let two = app()
        .oneshot(
            Request::builder()
                .uri("/news")
                .header(header::HOST, "example.local")
                .header(header::HOST, "other.local")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(two.status(), StatusCode::BAD_REQUEST);
    let absolute = get(app(), "example.local", "http://other.local/news").await;
    assert_eq!(absolute.status(), StatusCode::BAD_REQUEST);
    // an absolute URI for the same host is fine, also without a Host header
    let same = get(app(), "example.local", "http://example.local:8080/news").await;
    assert_eq!(same.status(), StatusCode::OK);
    let only_uri = app()
        .oneshot(
            Request::builder()
                .uri("http://example.local/news")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(only_uri.status(), StatusCode::OK);
}

/// Never answers.
struct Hanging;

impl PageSource for Hanging {
    async fn page_at(
        &self,
        _site: SiteId,
        _segments: &[&str],
    ) -> Result<Option<StoredPage>, ReadError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn slow_lookups_time_out_and_overload_is_shed() {
    // Review P0-13, M4
    let hosts = HostTable([("example.local".to_owned(), 1)].into());
    let gatehouse = Arc::new(
        Gatehouse::new(&hosts, theme("x"), Hanging)
            .with_limits(core::time::Duration::from_millis(50), 1),
    );
    let router = Arc::clone(&gatehouse).router();
    let started = std::time::Instant::now();
    let response = get(router.clone(), "example.local", "/").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < core::time::Duration::from_secs(2));
    // with the only permit taken, the next request is refused at once
    let held = gatehouse.permits.try_acquire().unwrap();
    let response = get(router, "example.local", "/").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(held);
}

#[tokio::test]
async fn every_response_carries_the_security_headers() {
    // Review P0-13, L2: also the 405 that axum makes for the health routes
    for method in [Method::POST, Method::PUT, Method::OPTIONS] {
        for path in ["/_health/startup", "/_health/live", "/_health/ready"] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(path)
                        .header(header::HOST, "example.local")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path}"
            );
            for (name, value) in SECURITY_HEADERS {
                assert_eq!(
                    response.headers().get(name).and_then(|v| v.to_str().ok()),
                    Some(value),
                    "{method} {path} {name}"
                );
            }
        }
    }
}

#[tokio::test]
async fn startup_refuses_a_page_template_that_cannot_render() {
    // Review P0-13, H1: a template needing values delivery does not provide
    let dir = std::env::temp_dir().join(format!("bastion-gatehouse-probe-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(dir.join("theme")).unwrap();
    let config = Config {
        listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join("db"),
        theme_dir: dir.join("theme"),
        hosts: HostTable([("example.local".to_owned(), 1)].into()),
    };
    // second re-review P0-13: also a template that only fails for pages with a teaser
    for source in [
        "<p>{{ author }}</p>",
        "{% if has_teaser %}<p>{{ teaser_text }}</p>{% endif %}",
    ] {
        std::fs::write(dir.join("theme/page.html"), source).unwrap();
        assert_eq!(
            run(&config, std::future::pending::<()>()).await,
            Err(RunError::Theme),
            "{source}"
        );
    }
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn host_tables_must_be_small_maps() {
    let not_a_map =
        r#"{"listen": "x", "database_url_file": "/x", "theme_dir": "/t", "hosts": [1]}"#;
    assert_eq!(Config::parse(not_a_map).err(), Some(ConfigError::Invalid));
    let many: Vec<String> = (0..=MAX_HOSTS)
        .map(|i| format!("\"h{i}.local\": 1"))
        .collect();
    let text = format!(
        r#"{{"listen": "x", "database_url_file": "/x", "theme_dir": "/t", "hosts": {{{}}}}}"#,
        many.join(", ")
    );
    assert_eq!(Config::parse(&text).err(), Some(ConfigError::Invalid));
}

#[tokio::test]
async fn the_database_reader_is_a_page_source() {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL missing; start the test database with scripts/test-db.sh");
    let options: bastioncms_keep_read::PgConnectOptions = url.parse().unwrap();
    let pool = bastioncms_keep_read::LocalPool::connect(options, 1)
        .await
        .unwrap();
    let reader = PageReader::new(pool);
    let found = PageSource::page_at(&reader, SiteId::new(987_654), &["nope"]).await;
    assert_eq!(found, Ok(None));
}
