//! `path_segments`: a canonical path splits into slugs that join back to the same path.

use bastioncms_domain::MAX_TREE_DEPTH;
use bastioncms_gatehouse::{MAX_PATH_BYTES, path_segments};

/// Fuzz entry: the input is the request path.
///
/// # Panics
///
/// If an accepted path is not canonical.
pub fn check(data: &[u8]) {
    let path = String::from_utf8_lossy(data);
    let Some(segments) = path_segments(&path) else {
        return;
    };
    assert!(path.len() <= MAX_PATH_BYTES);
    assert!(segments.len() <= MAX_TREE_DEPTH);
    assert_eq!(format!("/{}", segments.join("/")), path, "not canonical");
    for segment in &segments {
        assert!(!segment.is_empty() && !segment.starts_with('-') && !segment.ends_with('-'));
        assert!(!segment.contains("--"), "{segment}");
        assert!(
            segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "{segment}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typical_paths_pass_the_oracle() {
        for path in [
            "/",
            "/presse/2026",
            "/a-b/c",
            "//x",
            "/../etc",
            "/A",
            "/a/",
            "",
            "/%2e",
        ] {
            check(path.as_bytes());
        }
    }
}
