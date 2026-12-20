//! Tests of the health status (P0-26): fixed fields without details, fail closed, no database
//! load per request, only on the health port.

use super::*;
use crate::status::{BUSY_PERCENT, MAX_STATUS_BYTES, Usage};
use std::sync::atomic::AtomicUsize;

/// Answers pages like [`Fixed`]; the database probe answers `reachable` after `delay` and
/// counts every probe.
struct Probed {
    reachable: bool,
    delay: Duration,
    probes: AtomicUsize,
}

impl Probed {
    fn new(reachable: bool, delay: Duration) -> Self {
        Self {
            reachable,
            delay,
            probes: AtomicUsize::new(0),
        }
    }
}

impl PageSource for Probed {
    async fn page_at(
        &self,
        site: SiteId,
        segments: &[&str],
    ) -> Result<Option<StoredPage>, ReadError> {
        Fixed.page_at(site, segments).await
    }

    async fn reachable(&self) -> bool {
        self.probes.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(self.delay).await;
        self.reachable
    }
}

async fn status_of<S: PageSource>(
    gatehouse: &Arc<Gatehouse<S>>,
) -> (StatusCode, serde_json::Value) {
    let response = get(
        Arc::clone(gatehouse).health_router(),
        "any.host",
        "/_health/status",
    )
    .await;
    let code = response.status();
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/health+json"
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(response.headers().contains_key("content-security-policy"));
    let text = body(response).await;
    assert!(text.len() <= MAX_STATUS_BYTES, "{} bytes", text.len());
    (code, serde_json::from_str(&text).unwrap())
}

fn check<'a>(status: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    let entries = status["checks"][name].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{name}");
    &entries[0]
}

/// Every string in the answer is one of the fixed words: no host names, addresses, error
/// texts, versions or configuration values can appear.
fn only_fixed_words(value: &serde_json::Value) {
    match value {
        serde_json::Value::String(text) => assert!(
            ["pass", "warn", "fail", "ms", "percent"].contains(&text.as_str()),
            "unexpected text {text:?}"
        ),
        serde_json::Value::Array(items) => items.iter().for_each(only_fixed_words),
        serde_json::Value::Object(map) => map.values().for_each(only_fixed_words),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => {}
        serde_json::Value::Null => panic!("null in the status"),
    }
}

const CHECKS: [&str; 5] = [
    "connections:utilization",
    "database:responseTime",
    "pages:utilization",
    "service:draining",
    "theme:loaded",
];

/// A gatehouse as `serve` leaves it: ready, with connection usage, database checked once.
async fn measured(gatehouse: &Arc<Gatehouse<Probed>>) {
    gatehouse.set_ready(true);
    gatehouse
        .status
        .watch_connections(Usage::new(Arc::new(AtomicUsize::new(0)), 4));
    gatehouse.check_database().await;
}

#[tokio::test]
async fn the_status_fails_without_connection_usage() {
    // review P0-26, N1: a check that is missing reports `fail`, not an empty `pass`
    let gatehouse = gatehouse_with(Probed::new(true, Duration::ZERO));
    gatehouse.set_ready(true);
    gatehouse.check_database().await;
    let (code, status) = status_of(&gatehouse).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    let connections = check(&status, "connections:utilization");
    assert_eq!(connections["status"], "fail");
    assert_eq!(connections["observedValue"], 100);
    assert_eq!(check(&status, "database:responseTime")["status"], "pass");
}

#[tokio::test]
async fn the_status_has_exactly_the_fixed_fields() {
    let gatehouse = gatehouse_with(Probed::new(true, Duration::ZERO));
    measured(&gatehouse).await;
    let (code, status) = status_of(&gatehouse).await;
    assert_eq!(code, StatusCode::OK);
    let top: Vec<&str> = status
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(top, ["checks", "status"]);
    let names: Vec<&str> = status["checks"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(names, CHECKS);
    assert_eq!(status["status"], "pass");
    let database = check(&status, "database:responseTime");
    let keys: Vec<&str> = database
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["observedUnit", "observedValue", "status"]);
    assert_eq!(database["observedUnit"], "ms");
    assert_eq!(check(&status, "pages:utilization")["observedValue"], 0);
    assert_eq!(check(&status, "service:draining")["observedValue"], false);
    assert_eq!(check(&status, "theme:loaded")["status"], "pass");
    only_fixed_words(&status);
}

#[tokio::test]
async fn without_a_database_check_the_status_fails() {
    // fail closed: before the first check, and with a source that cannot be probed at all
    let gatehouse = gatehouse_with(Probed::new(true, Duration::ZERO));
    gatehouse.set_ready(true);
    let (code, status) = status_of(&gatehouse).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(status["status"], "fail");
    assert_eq!(check(&status, "database:responseTime")["status"], "fail");
    only_fixed_words(&status);

    let unprobed = gatehouse_with(Fixed);
    unprobed.set_ready(true);
    unprobed.check_database().await;
    let (code, status) = status_of(&unprobed).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(check(&status, "database:responseTime")["status"], "fail");
}

#[tokio::test]
async fn an_unreachable_or_stale_database_check_fails_a_slow_one_warns() {
    let down = gatehouse_with(Probed::new(false, Duration::ZERO));
    measured(&down).await;
    let (code, status) = status_of(&down).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(check(&status, "database:responseTime")["status"], "fail");

    let slow = gatehouse_with(Probed::new(true, Duration::from_millis(600)));
    measured(&slow).await;
    let (code, status) = status_of(&slow).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["status"], "warn");
    let database = check(&status, "database:responseTime");
    assert_eq!(database["status"], "warn");
    assert!(database["observedValue"].as_u64().unwrap() >= 600);

    // a check that stopped coming is no longer trusted (three intervals)
    let stale = Arc::new(
        Arc::into_inner(gatehouse_with(Probed::new(true, Duration::ZERO)))
            .unwrap()
            .with_status_interval(Duration::from_millis(20)),
    );
    measured(&stale).await;
    assert_eq!(status_of(&stale).await.0, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (code, status) = status_of(&stale).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(check(&status, "database:responseTime")["status"], "fail");
}

#[tokio::test]
async fn a_hanging_database_probe_is_cut_off_and_fails() {
    let hanging = Arc::new(
        Arc::into_inner(gatehouse_with(Probed::new(true, Duration::from_hours(1))))
            .unwrap()
            .with_status_interval(Duration::from_millis(20)),
    );
    hanging.set_ready(true);
    let started = std::time::Instant::now();
    hanging.check_database().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    let (code, status) = status_of(&hanging).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(check(&status, "database:responseTime")["status"], "fail");
}

#[tokio::test]
async fn pages_come_from_the_same_source_the_status_probes() {
    let gatehouse = gatehouse_with(Probed::new(true, Duration::ZERO));
    gatehouse.set_ready(true);
    let response = get(Arc::clone(&gatehouse).router(), "example.local", "/news").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(gatehouse.source().probes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn requests_do_not_reach_the_database() {
    let gatehouse = gatehouse_with(Probed::new(true, Duration::ZERO));
    measured(&gatehouse).await;
    for _ in 0..200 {
        assert_eq!(status_of(&gatehouse).await.0, StatusCode::OK);
    }
    assert_eq!(gatehouse.source().probes.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn draining_and_busy_page_slots_show_in_the_status() {
    let gatehouse = Arc::new(
        Arc::into_inner(gatehouse_with(Probed::new(true, Duration::ZERO)))
            .unwrap()
            .with_limits(Duration::from_secs(5), 10),
    );
    measured(&gatehouse).await;
    let held: Vec<_> = (0..9)
        .map(|_| gatehouse.permits.try_acquire().unwrap())
        .collect();
    let (code, status) = status_of(&gatehouse).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["status"], "warn");
    let pages = check(&status, "pages:utilization");
    assert_eq!(pages["observedValue"], 90);
    assert_eq!(pages["status"], "warn");
    drop(held);

    gatehouse.set_ready(false);
    let (code, status) = status_of(&gatehouse).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    let draining = check(&status, "service:draining");
    assert_eq!(draining["observedValue"], true);
    assert_eq!(draining["status"], "fail");
}

#[test]
fn usage_is_a_bounded_percentage() {
    let used = Arc::new(AtomicUsize::new(0));
    let usage = Usage::new(Arc::clone(&used), 4);
    assert_eq!(usage.percent(), 0);
    let open: Vec<_> = (0..3)
        .map(|_| crate::connection::OpenConnection::new(&used))
        .collect();
    assert_eq!(usage.percent(), 75);
    drop(open);
    assert_eq!(usage.percent(), 0);
    // more in use than the stated maximum never shows above 100; no maximum shows as full
    used.store(10, Ordering::Relaxed);
    assert_eq!(usage.percent(), 100);
    let none = Usage::new(Arc::new(AtomicUsize::new(0)), 0);
    assert_eq!(none.percent(), 100);
    const { assert!(BUSY_PERCENT <= 100) };
}

#[tokio::test]
async fn the_status_is_not_served_on_the_public_port() {
    let (_, router) = app_with("x");
    let response = get(router, "example.local", "/_health/status").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body(response).await, "");
}

#[tokio::test]
async fn serving_checks_the_database_in_the_background_and_reports_connections() {
    let gatehouse = Arc::new(
        Arc::into_inner(gatehouse_with(Probed::new(true, Duration::ZERO)))
            .unwrap()
            .with_status_interval(Duration::from_millis(20)),
    );
    let (address, health, stop, server) = serve_with_health(
        Arc::clone(&gatehouse),
        ConnectionLimits::new(Duration::from_secs(5), 4),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(gatehouse.source().probes.load(Ordering::Relaxed) >= 2);
    // two idle page connections hold two of four slots
    let _first = tokio::net::TcpStream::connect(address).await.unwrap();
    let _second = tokio::net::TcpStream::connect(address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (code, status) = status_of(&gatehouse).await;
    assert_eq!(code, StatusCode::OK, "{status}");
    assert_eq!(
        check(&status, "connections:utilization")["observedValue"],
        50
    );
    assert!(probe(health, "/_health/status").await.contains("200"));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
