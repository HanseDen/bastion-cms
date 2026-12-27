//! Tests of delivery (P0-13) with a fixed page source; the database path is covered by the
//! integration tests of Keep.

use super::*;
use crate::connection::ConnectionLimits;
use crate::server::serve_with;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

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
}

#[test]
fn csp_allows_no_scripts_and_no_form_targets() {
    // P0-22: delivery has neither scripts nor forms; every directive is checked on its own
    let directives: Vec<&str> = CSP.split(';').map(str::trim).collect();
    assert_eq!(
        directives,
        [
            "default-src 'none'",
            "img-src 'self'",
            "style-src 'self'",
            "font-src 'self'",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        ]
    );
    assert!(
        !CSP.contains("script-src"),
        "scripts fall back to default-src"
    );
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
    let (gatehouse, _) = app_with("x");
    let router = Arc::clone(&gatehouse).health_router();
    // the health port serves no pages and nothing else
    for path in ["/", "/news", "/_health", "/_health/other"] {
        let response = get(router.clone(), "example.local", path).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(body(response).await, "", "{path}");
    }
    for path in ["/_health/startup", "/_health/live", "/_health/ready"] {
        let response = get(router.clone(), "any.host", path).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{path}");
    }
    gatehouse.set_ready(false);
    let response = get(router, "any.host", "/_health/ready").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(format!("{gatehouse:?}").contains("example.local"));
}

#[tokio::test]
async fn health_paths_are_not_served_on_the_public_port() {
    // P0-22: the public port serves pages only; health paths are not canonical there
    for path in ["/_health/startup", "/_health/live", "/_health/ready"] {
        let response = get(app(), "example.local", path).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(body(response).await, "", "{path}");
    }
}

#[test]
fn the_database_ca_is_optional() {
    // P0-16: absent = only a local database; given = TLS against exactly that CA
    let good = r#"{"listen": "127.0.0.1:8080", "health_listen": "127.0.0.1:8081", "database_url_file": "/run/secrets/db",
                   "theme_dir": "/theme", "hosts": {"example.local": 1}}"#;
    assert_eq!(Config::parse(good).unwrap().database_ca_file, None);
    let with_ca = good.replace(
        r#""theme_dir""#,
        r#""database_ca_file": "/secrets/ca/ca.crt", "theme_dir""#,
    );
    assert_eq!(
        Config::parse(&with_ca).unwrap().database_ca_file,
        Some(std::path::PathBuf::from("/secrets/ca/ca.crt"))
    );
    let not_a_path = good.replace(r#""theme_dir""#, r#""database_ca_file": 7, "theme_dir""#);
    assert_eq!(Config::parse(&not_a_path).err(), Some(ConfigError::Invalid));
}

#[test]
fn configuration_is_strict() {
    let good = r#"{"listen": "127.0.0.1:8080", "health_listen": "127.0.0.1:8081", "database_url_file": "/run/secrets/db",
                   "theme_dir": "/theme", "hosts": {"example.local": 1}}"#;
    let config = Config::parse(good).unwrap();
    assert_eq!(config.hosts.0.get("example.local"), Some(&1));
    for bad in [
        r#"{"listen": "x", "health_listen": "y", "database_url_file": "/x", "theme_dir": "/t", "hosts": {"a": 1}, "debug": true}"#,
        r#"{"listen": "x", "health_listen": "y", "database_url_file": "/x", "theme_dir": "/t"}"#,
        "[1, 2]",
        "",
    ] {
        assert_eq!(
            Config::parse(bad).err(),
            Some(ConfigError::Invalid),
            "{bad}"
        );
    }
    // the health address is required and must not compete for the public port (P0-22)
    let pair = |listen: &str, health: &str| {
        format!(
            r#"{{"listen": "{listen}", "health_listen": "{health}", "database_url_file": "/x", "theme_dir": "/t", "hosts": {{"a": 1}}}}"#
        )
    };
    for (listen, health) in [
        ("127.0.0.1:8080", "127.0.0.1:8080"),
        ("0.0.0.0:8080", "127.0.0.1:8080"),
        ("127.0.0.1:8080", "[::]:8080"),
        ("localhost:8080", "localhost:8080"),
    ] {
        assert_eq!(
            Config::parse(&pair(listen, health)).err(),
            Some(ConfigError::Invalid),
            "{listen} {health}"
        );
    }
    for (listen, health) in [
        ("127.0.0.1:0", "127.0.0.1:0"),
        ("127.0.0.1:8080", "127.0.0.1:8081"),
        ("127.0.0.1:8080", "10.0.0.1:8080"),
        ("localhost:8080", "localhost:8081"),
    ] {
        assert!(
            Config::parse(&pair(listen, health)).is_ok(),
            "{listen} {health}"
        );
    }
    for bad in [
        r#"{"listen": "x", "database_url_file": "/x", "theme_dir": "/t", "hosts": {"a": 1}}"#,
        r#"{"listen": "x", "health_listen": "x", "database_url_file": "/x", "theme_dir": "/t", "hosts": {"a": 1}}"#,
    ] {
        assert_eq!(
            Config::parse(bad).err(),
            Some(ConfigError::Invalid),
            "{bad}"
        );
    }
    // duplicate hosts are refused, not silently overwritten (review P0-13, L3)
    let duplicate = r#"{"listen": "x", "health_listen": "y", "database_url_file": "/x", "theme_dir": "/t",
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
            r#"{{"listen": "x", "health_listen": "y", "database_url_file": "/x", "theme_dir": "/t", "hosts": {hosts}}}"#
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
    let health = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_address = health.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, health, Arc::clone(&gatehouse), async {
        drop(stopped.await);
    }));
    let mut probe = tokio::net::TcpStream::connect(health_address)
        .await
        .unwrap();
    probe
        .write_all(b"GET /_health/ready HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut ready = String::new();
    probe.read_to_string(&mut ready).await.unwrap();
    assert!(ready.starts_with("HTTP/1.1 204"), "{ready}");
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
        health_listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join(secret),
        database_ca_file: None,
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
    // with a CA, but on a machine with a system trust store (P0-16); refused before anything
    // is sent, the address is from TEST-NET-1 anyway (review P0-16, L2)
    std::fs::write(dir.join("db"), "postgres://u:p@192.0.2.1/db").unwrap();
    let mut with_ca = config("theme", "db");
    with_ca.database_ca_file = Some(dir.join("ca.crt"));
    assert_eq!(run(&with_ca, never()).await, Err(RunError::Database));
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
        health_listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join("db"),
        database_ca_file: None,
        theme_dir: dir.join("theme"),
        hosts: HostTable([("example.local".to_owned(), 1)].into()),
    };
    assert_eq!(run(&config, async {}).await, Ok(()));
    config.listen = "not an address".to_owned();
    assert_eq!(run(&config, async {}).await, Err(RunError::Serve));
    config.listen = "127.0.0.1:0".to_owned();
    config.health_listen = "not an address".to_owned();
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
    let (gatehouse, _) = app_with("x");
    let health = Arc::clone(&gatehouse).health_router();
    for method in [Method::POST, Method::PUT, Method::OPTIONS] {
        for path in ["/_health/startup", "/_health/live", "/_health/ready"] {
            let response = health
                .clone()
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
        health_listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join("db"),
        database_ca_file: None,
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

/// Log lines written while `body` runs on this thread.
#[derive(Clone, Default)]
struct CapturedLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compiles only for types without heap data (no template text in an error value).
fn carries_no_text<T: Copy + core::fmt::Debug>() {}

#[test]
fn a_refused_theme_names_the_rule_but_not_the_template() {
    // docs/anwender/themes.md: theme authors see which rule refused the theme
    let dir = std::env::temp_dir().join(format!("bastion-gatehouse-rule-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(dir.join("theme")).unwrap();
    let secret_looking = "<p title=\"a&nbsp;geheim-1234\">x</p>";
    let config = Config {
        listen: "127.0.0.1:0".to_owned(),
        health_listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join("db"),
        database_ca_file: None,
        theme_dir: dir.join("theme"),
        hosts: HostTable([("example.local".to_owned(), 1)].into()),
    };
    // the error types carry no data; a field with template text would need `Copy` dropped
    carries_no_text::<bastioncms_render::TemplateError>();
    carries_no_text::<bastioncms_render::TemplateRenderError>();
    for (source, rule) in [
        (secret_looking, "CharacterReference"),
        ("<p>{{ author }}</p>", "Failed"),
        // passes the linter, the engine refuses it: its message would quote the template
        ("{% if geheim %}<p>x</p>", "Syntax"),
    ] {
        std::fs::write(dir.join("theme/page.html"), source).unwrap();
        let log = CapturedLog::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let result = tracing::subscriber::with_default(subscriber, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(run(&config, std::future::pending::<()>()))
        });
        assert_eq!(result, Err(RunError::Theme));
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains(rule), "{text}");
        assert!(
            !text.contains("geheim") && !text.contains("author"),
            "{text}"
        );
        assert!(!text.contains("bastion-gatehouse-rule"), "{text}");
    }
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn a_database_url_with_another_parameter_is_refused_without_its_value() {
    // ADR 0012 (TLS review H4): refused before sqlx parses (and would log) the parameter
    let dir = std::env::temp_dir().join(format!("bastion-gatehouse-url-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(dir.join("theme")).unwrap();
    std::fs::copy("../../deploy/theme/page.html", dir.join("theme/page.html")).unwrap();
    std::fs::write(
        dir.join("db"),
        "postgres://u:p@127.0.0.1:1/db?pasword=geheim",
    )
    .unwrap();
    let config = Config {
        listen: "127.0.0.1:0".to_owned(),
        health_listen: "127.0.0.1:0".to_owned(),
        database_url_file: dir.join("db"),
        database_ca_file: None,
        theme_dir: dir.join("theme"),
        hosts: HostTable([("example.local".to_owned(), 1)].into()),
    };
    let log = CapturedLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(&config, std::future::pending::<()>()))
    });
    assert_eq!(result, Err(RunError::Database));
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("refused=Url"), "{text}");
    assert!(
        !text.contains("geheim") && !text.contains("pasword"),
        "{text}"
    );
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn host_tables_must_be_small_maps() {
    let not_a_map = r#"{"listen": "x", "health_listen": "y", "database_url_file": "/x", "theme_dir": "/t", "hosts": [1]}"#;
    assert_eq!(Config::parse(not_a_map).err(), Some(ConfigError::Invalid));
    let many: Vec<String> = (0..=MAX_HOSTS)
        .map(|i| format!("\"h{i}.local\": 1"))
        .collect();
    let text = format!(
        r#"{{"listen": "x", "health_listen": "y", "database_url_file": "/x", "theme_dir": "/t", "hosts": {{{}}}}}"#,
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
    // the health status probes the same reader (P0-26)
    assert!(PageSource::reachable(&reader).await);
}

// --- connections: deadline and limit (P0-16, Slowloris) -------------------------------------

/// Serves `gatehouse` with `limits` on a fresh local port; returns the address and a stop
/// switch.
async fn serve_limited(
    limits: ConnectionLimits,
) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let (gatehouse, _) = app_with("<p>{{ title }}</p>");
    serve_source(gatehouse, limits).await.0
}

/// Serves `gatehouse` with `limits`; returns the address, a stop switch and the server task.
async fn serve_source<S: PageSource>(
    gatehouse: Arc<Gatehouse<S>>,
    limits: ConnectionLimits,
) -> (
    (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>),
    tokio::task::JoinHandle<Result<(), RunError>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let health = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_with(
        listener,
        health,
        gatehouse,
        limits,
        ConnectionLimits::health(),
        async {
            drop(stopped.await);
        },
    ));
    ((address, stop), server)
}

/// Answers like [`Fixed`] after `delay`.
struct Slow(Duration);

impl PageSource for Slow {
    async fn page_at(
        &self,
        site: SiteId,
        segments: &[&str],
    ) -> Result<Option<StoredPage>, ReadError> {
        tokio::time::sleep(self.0).await;
        Fixed.page_at(site, segments).await
    }
}

fn gatehouse_with<S: PageSource>(source: S) -> Arc<Gatehouse<S>> {
    let hosts = HostTable([("example.local".to_owned(), 1)].into());
    Arc::new(Gatehouse::new(&hosts, theme("<p>{{ title }}</p>"), source))
}

const REQUEST: &[u8] = b"GET /news HTTP/1.1\r\nHost: example.local\r\n\r\n";

/// Reads one response head and body of a keep-alive connection (the body is short).
async fn read_response(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut buffer = vec![0_u8; 16 * 1024];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(buffer.get(..read).unwrap()).into_owned()
}

/// Whether the server closes `stream` within `within`, without sending a response.
async fn closed_without_answer(stream: &mut tokio::net::TcpStream, within: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buffer = [0_u8; 64];
    matches!(
        tokio::time::timeout(within, stream.read(&mut buffer)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn a_request_whose_headers_never_complete_is_cut_off() {
    use tokio::io::AsyncWriteExt;
    let deadline = Duration::from_millis(300);
    let (address, _stop) = serve_limited(ConnectionLimits::new(deadline, 8)).await;
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    // Slowloris: a byte now and then, the headers never end
    for chunk in [
        &b"GET /news HTTP/1.1\r\n"[..],
        b"Host: exa",
        b"mple.local\r\n",
        b"X-A: 1\r\n",
    ] {
        // the server may already have closed the connection (review P0-16, N3)
        if stream.write_all(chunk).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(closed_without_answer(&mut stream, Duration::from_secs(2)).await);
}

#[tokio::test]
async fn keep_alive_works_within_the_deadline_and_idle_connections_close() {
    use tokio::io::AsyncWriteExt;
    let deadline = Duration::from_millis(400);
    let (address, _stop) = serve_limited(ConnectionLimits::new(deadline, 8)).await;
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    for _ in 0..3 {
        stream.write_all(REQUEST).await.unwrap();
        let response = read_response(&mut stream).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        // each response starts a fresh deadline for the next request
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // an idle connection is closed after the deadline
    assert!(closed_without_answer(&mut stream, Duration::from_secs(2)).await);
}

#[tokio::test]
async fn connections_beyond_the_limit_wait_until_one_closes() {
    use tokio::io::AsyncWriteExt;
    let (address, _stop) = serve_limited(ConnectionLimits::new(Duration::from_secs(5), 1)).await;
    let first = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = tokio::net::TcpStream::connect(address).await.unwrap();
    second.write_all(REQUEST).await.unwrap();
    let mut buffer = [0_u8; 64];
    let waited = tokio::time::timeout(Duration::from_millis(300), async {
        use tokio::io::AsyncReadExt;
        second.read(&mut buffer).await
    })
    .await;
    assert!(waited.is_err(), "the second connection was served at once");
    drop(first);
    let response = read_response(&mut second).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[tokio::test]
async fn health_answers_while_the_public_port_is_saturated() {
    // P0-16, M1 / P0-22: probes must not fail (and restart the pod) under page load
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (gatehouse, _) = app_with("<p>{{ title }}</p>");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let health = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_address = health.local_addr().unwrap();
    let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_with(
        listener,
        health,
        gatehouse,
        ConnectionLimits::new(Duration::from_secs(5), 1),
        ConnectionLimits::health(),
        async {
            drop(stopped.await);
        },
    ));
    // the only public connection is taken and idle
    let _held = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut probe = tokio::net::TcpStream::connect(health_address)
        .await
        .unwrap();
    probe
        .write_all(b"GET /_health/live HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(2), probe.read_to_string(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert!(answer.starts_with("HTTP/1.1 204"), "{answer}");
}

#[test]
fn the_health_port_has_a_small_connection_limit() {
    const {
        assert!(MAX_HEALTH_CONNECTIONS < MAX_CONNECTIONS);
        assert!(HEALTH_DEADLINE.as_millis() < CONNECTION_DEADLINE.as_millis());
    };
    assert_eq!(
        ConnectionLimits::health().max_connections(),
        MAX_HEALTH_CONNECTIONS
    );
}

/// Serves `gatehouse` with the real health limits; returns page address, health address,
/// stop switch and server task.
async fn serve_with_health<S: PageSource>(
    gatehouse: Arc<Gatehouse<S>>,
    limits: ConnectionLimits,
) -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), RunError>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let health = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_address = health.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_with(
        listener,
        health,
        gatehouse,
        limits,
        ConnectionLimits::health(),
        async {
            drop(stopped.await);
        },
    ));
    (address, health_address, stop, server)
}

/// Sends one probe to `path` on `address` and returns the status line.
async fn probe(address: std::net::SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer.lines().next().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn slow_clients_on_the_health_port_give_up_their_slots_quickly() {
    // Review P0-22, M1: idle connections filling the health port must not hold back probes
    // for the full connection deadline (liveness failures would restart the pod)
    let (gatehouse, _) = app_with("<p>{{ title }}</p>");
    let (_, health, _stop, _server) =
        serve_with_health(gatehouse, ConnectionLimits::default()).await;
    let mut idle = Vec::new();
    for _ in 0..MAX_HEALTH_CONNECTIONS {
        idle.push(tokio::net::TcpStream::connect(health).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(
        HEALTH_DEADLINE + Duration::from_secs(1),
        probe(health, "/_health/live"),
    )
    .await
    .unwrap();
    assert_eq!(answer, "HTTP/1.1 204 No Content");
    assert!(started.elapsed() < HEALTH_DEADLINE + Duration::from_secs(1));
    drop(idle);
}

#[tokio::test]
async fn the_health_port_reports_not_ready_while_pages_drain() {
    // Review P0-22, L1: during the drain the probes keep answering, with 503 for readiness;
    // after it the health port closes too
    use tokio::io::AsyncWriteExt;
    let limits =
        ConnectionLimits::new(CONNECTION_DEADLINE, 8).with_drain(Duration::from_millis(500));
    let (address, health, stop, server) = serve_with_health(gatehouse_with(Hanging), limits).await;
    assert_eq!(
        probe(health, "/_health/ready").await,
        "HTTP/1.1 204 No Content"
    );
    let mut page = tokio::net::TcpStream::connect(address).await.unwrap();
    page.write_all(REQUEST).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        probe(health, "/_health/ready").await,
        "HTTP/1.1 503 Service Unavailable"
    );
    assert_eq!(
        probe(health, "/_health/live").await,
        "HTTP/1.1 204 No Content"
    );
    let stopped = tokio::time::timeout(Duration::from_secs(2), server).await;
    assert!(matches!(stopped, Ok(Ok(Ok(())))), "{stopped:?}");
    assert!(tokio::net::TcpStream::connect(health).await.is_err());
    drop(page);
}

#[test]
fn the_deadline_outlasts_the_request_timeout() {
    // a page may take up to REQUEST_TIMEOUT; the connection must not be cut off meanwhile
    const {
        assert!(CONNECTION_DEADLINE.as_millis() > REQUEST_TIMEOUT.as_millis());
        assert!(MAX_CONNECTIONS >= MAX_CONCURRENT_PAGES);
    }
}

#[test]
fn the_shipped_theme_loads_and_renders_escaped() {
    // deploy/theme goes into the image (P0-16); it must pass the linter and render the
    // values delivery provides, with and without teaser
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/theme");
    let theme = Theme::load_dir(&dir, ThemeLimits::default()).unwrap();
    for teaser in [None, Some("<b>&</b>")] {
        let html = theme
            .render("page.html", &delivery::page_context("<script>", teaser))
            .unwrap();
        assert!(
            html.as_str().contains("<h1>&lt;script&gt;</h1>"),
            "{}",
            html.as_str()
        );
        assert!(!html.as_str().contains("<script>"));
        assert_eq!(
            html.as_str()
                .contains("<p>&lt;b&gt;&amp;&lt;&#x2f;b&gt;</p>"),
            teaser.is_some(),
            "{}",
            html.as_str()
        );
    }
}

#[tokio::test]
async fn a_request_in_flight_is_not_cut_off_by_the_deadline() {
    // Review P0-16, H1: hyper keeps reading while the handler runs; the deadline for the
    // headers must not end a request whose headers are complete
    use tokio::io::AsyncWriteExt;
    let deadline = Duration::from_millis(400);
    let lookup = Duration::from_millis(300);
    let ((address, _stop), _) = serve_source(
        gatehouse_with(Slow(lookup)),
        ConnectionLimits::new(deadline, 8),
    )
    .await;
    // keep-alive: the second request comes late in the window of the first response
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(REQUEST).await.unwrap();
    assert!(read_response(&mut stream).await.starts_with("HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_millis(250)).await;
    stream.write_all(REQUEST).await.unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // a fresh connection whose headers take most of the window
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let (head, tail) = REQUEST.split_at(20);
    stream.write_all(head).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    stream.write_all(tail).await.unwrap();
    let response = read_response(&mut stream).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[tokio::test]
async fn shutdown_does_not_wait_for_hanging_requests() {
    // Review P0-16, L1: draining after the signal is bounded
    use tokio::io::AsyncWriteExt;
    let limits =
        ConnectionLimits::new(CONNECTION_DEADLINE, 8).with_drain(Duration::from_millis(200));
    let ((address, stop), server) = serve_source(gatehouse_with(Hanging), limits).await;
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream.write_all(REQUEST).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stop.send(()).unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(2), server).await;
    assert!(matches!(stopped, Ok(Ok(Ok(())))), "{stopped:?}");
}

#[tokio::test]
async fn leading_empty_lines_do_not_start_the_in_flight_window() {
    // Re-review P0-16, R1: hyper skips empty lines before the request line
    use tokio::io::AsyncWriteExt;
    let deadline = Duration::from_millis(300);
    let (address, _stop) = serve_limited(ConnectionLimits::new(deadline, 8)).await;
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for chunk in [
        &b"\r\n\r\n"[..],
        b"GET /news",
        b" HTTP/1.1\r\n",
        b"Host: exa",
    ] {
        if stream.write_all(chunk).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(closed_without_answer(&mut stream, Duration::from_secs(2)).await);
}

#[path = "tests_status.rs"]
mod status;
