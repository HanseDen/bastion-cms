//! From a request to a site and a slug path: only canonical paths, only unambiguous hosts.

use axum::http::{HeaderMap, Uri, header};
use bastioncms_domain::MAX_TREE_DEPTH;

/// Longest accepted request path in bytes.
pub const MAX_PATH_BYTES: usize = 1024;

/// The slugs of a canonical path, or `None` for anything else.
#[must_use]
pub fn path_segments(path: &str) -> Option<Vec<&str>> {
    if path.len() > MAX_PATH_BYTES {
        return None;
    }
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let segments: Vec<&str> = rest.split('/').collect();
    let valid = segments.len() <= MAX_TREE_DEPTH
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && segment.split('-').all(|word| {
                    !word.is_empty()
                        && word
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                })
        });
    valid.then_some(segments)
}

/// A host without its port, lower case.
fn host_name(host: &str) -> String {
    let name = host.rsplit_once(':').map_or(host, |(name, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            name
        } else {
            host
        }
    });
    name.to_ascii_lowercase()
}

/// The host a request is for, or `Err` if that is ambiguous: more than one `Host` header, or
/// an absolute URI whose authority names another host than the header (review P0-13, M3).
pub(crate) fn request_host(headers: &HeaderMap, uri: &Uri) -> Result<Option<String>, ()> {
    let mut values = headers.get_all(header::HOST).iter();
    let host = values.next().map(|value| value.to_str().map_err(|_| ()));
    if values.next().is_some() {
        return Err(());
    }
    let host = host.transpose()?.map(host_name);
    match (uri.authority(), &host) {
        (Some(authority), Some(host)) if host_name(authority.as_str()) != *host => Err(()),
        (Some(authority), None) => Ok(Some(host_name(authority.as_str()))),
        _ => Ok(host),
    }
}
