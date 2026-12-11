//! `validate_link`: accepted links use an allowed scheme or point into the site's own tree,
//! carry no control characters or white space, and validate again to themselves.

use bastioncms_domain::{PageId, PageTree, SiteId, TreeVersion};
use bastioncms_portcullis::{LinkTarget, SafeLink, Untrusted, validate_link};

/// The site of the fuzzed links.
pub const SITE: SiteId = SiteId::new(1);

/// A small tree of [`SITE`]: root 1 with pages 2 and 3, page 4 below 3.
#[must_use]
pub fn tree() -> PageTree {
    let links =
        [(2, 1), (3, 1), (4, 3)].map(|(page, parent)| (PageId::new(page), PageId::new(parent)));
    PageTree::from_links(SITE, PageId::new(1), TreeVersion::new(1), links)
        .unwrap_or_else(|_| PageTree::new(SITE, PageId::new(1)))
}

/// Validates `raw` against [`tree`] and checks the oracle.
///
/// # Panics
///
/// If an accepted link breaks a guarantee of `validate_link`.
#[must_use]
pub fn validate(raw: String, max_bytes: usize, tree: &PageTree) -> Option<SafeLink> {
    let link = validate_link(Untrusted::new(raw), max_bytes, tree)
        .ok()?
        .into_inner();
    match link.target() {
        LinkTarget::Internal { site, page } => {
            assert_eq!(site, tree.site());
            assert!(tree.contains(page), "page outside the tree");
        }
        LinkTarget::External(url) => {
            let text = url.as_str();
            assert!(matches!(url.scheme(), "https" | "mailto" | "tel"), "{text}");
            assert!(text.len() <= max_bytes, "{text}");
            assert!(
                !text.chars().any(|c| c.is_control() || c.is_whitespace()),
                "{text}"
            );
            assert!(!text.starts_with("//"), "{text}");
            let again = validate_link(Untrusted::new(text.to_owned()), max_bytes, tree)
                .map(bastioncms_portcullis::Validated::into_inner);
            assert_eq!(again.as_ref(), Ok(&link), "not idempotent: {text}");
        }
    }
    Some(link)
}

/// Fuzz entry: the input is the link.
///
/// # Panics
///
/// See [`validate`].
pub fn check(data: &[u8]) {
    let _ = validate(String::from_utf8_lossy(data).into_owned(), 2048, &tree());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typical_links_pass_the_oracle() {
        let tree = tree();
        assert!(validate("https://example.org/a?b=c".to_owned(), 2048, &tree).is_some());
        assert!(validate("page:4".to_owned(), 2048, &tree).is_some());
        for raw in [
            "javascript:alert(1)",
            "java\tscript:x",
            "//evil.example",
            "page:99",
            "http://x",
        ] {
            assert!(validate(raw.to_owned(), 2048, &tree).is_none(), "{raw}");
        }
    }
}
