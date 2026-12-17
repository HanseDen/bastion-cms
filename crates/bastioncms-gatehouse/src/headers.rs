//! The security headers every response carries.

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;

/// Content Security Policy of delivered pages: images, styles and fonts from the same origin
/// only; no scripts at all (`script-src` falls back to `default-src 'none'`) and no form
/// targets, because delivery has neither (P0-22).
pub const CSP: &str = "default-src 'none'; img-src 'self'; style-src 'self'; \
                       font-src 'self'; base-uri 'none'; form-action 'none'; \
                       frame-ancestors 'none'";

/// Headers on every response.
pub const SECURITY_HEADERS: [(&str, &str); 8] = [
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    ),
    ("strict-transport-security", "max-age=31536000"),
];

/// Adds the security headers; as a layer on the whole router, so that also the responses
/// axum makes itself carry them.
pub(crate) async fn with_security_headers(response: Response) -> Response {
    add_security_headers(response)
}

/// Sets every header of [`SECURITY_HEADERS`] and `cache-control: no-store`.
pub(crate) fn add_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// An empty response with `code` and the security headers.
pub(crate) fn status(code: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = code;
    add_security_headers(response)
}
