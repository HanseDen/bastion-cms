//! Validation of links: external URLs and internal page references.
//!
//! # Security
//!
//! - Allowed are only `https:`, `mailto:` and `tel:` URLs and internal references of the
//!   form `page:<id>` (invariant I5: everything else is rejected, including `http:`,
//!   `javascript:`, `data:`, `vbscript:`, `file:` and scheme-relative `//host` links).
//! - Every character is checked *before* the URL parser runs. The WHATWG parser silently
//!   removes tabs and line breaks and strips leading control characters, so without this
//!   check `java\tscript:` or `\u{1}javascript:` would turn into `javascript:`.
//! - The parsed URL is re-checked after parsing (scheme, host, user info), and only the
//!   parser's serialization is stored, so the stored value is exactly what was checked.
//! - Internal references must point to a page of the site's own tree; a page of another
//!   site is rejected.
//! - Internationalized domain names are accepted (they are legitimate), but reported via
//!   [`SafeLink::has_international_domain`] so that editors can be warned about homoglyphs.

use bastioncms_domain::{PageId, PageTree, SiteId};
use url::{Host, Url};

use crate::{Rejection, Untrusted, Validated};

/// Absolute upper bound for the length of a link in bytes.
pub const HARD_MAX_LINK_BYTES: usize = 2048;

/// A link that passed validation. Only this crate creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeLink(Target);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Internal(SiteId, PageId),
    External(ExternalUrl),
}

/// Where a [`SafeLink`] points to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkTarget<'a> {
    /// Reference to a page, robust against moving the page. The site is the one whose tree
    /// the reference was checked against; a renderer must refuse it for any other site.
    Internal {
        /// Site of the page.
        site: SiteId,
        /// The page.
        page: PageId,
    },
    /// External URL with an allowed scheme.
    External(&'a ExternalUrl),
}

impl SafeLink {
    /// Where the link points to.
    #[must_use]
    pub const fn target(&self) -> LinkTarget<'_> {
        match &self.0 {
            Target::Internal(site, page) => LinkTarget::Internal {
                site: *site,
                page: *page,
            },
            Target::External(url) => LinkTarget::External(url),
        }
    }

    /// Whether the link points to a host with an internationalized (punycode) domain name.
    #[must_use]
    pub fn has_international_domain(&self) -> bool {
        match &self.0 {
            Target::Internal(..) => false,
            Target::External(url) => url.has_international_domain(),
        }
    }
}

/// An external URL that passed validation. Only this module creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalUrl(Url);

impl ExternalUrl {
    /// The normalized URL as produced by the parser.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The scheme (`https`, `mailto` or `tel`).
    #[must_use]
    pub fn scheme(&self) -> &str {
        self.0.scheme()
    }

    fn has_international_domain(&self) -> bool {
        self.0
            .domain()
            .is_some_and(|domain| domain.split('.').any(|label| label.starts_with("xn--")))
    }
}

/// Characters that may appear in a `tel:` number.
fn is_phone_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | '(' | ')' | ' ')
}

/// Checks the raw input before parsing.
fn check_raw(raw: &str, max_bytes: usize) -> Result<(), Rejection> {
    if raw.is_empty() {
        return Err(Rejection::Empty);
    }
    if raw.len() > max_bytes.min(HARD_MAX_LINK_BYTES) {
        return Err(Rejection::TooLarge);
    }
    // Only printable ASCII is accepted in the raw form. International domain names and
    // paths must be given in their encoded form (punycode, percent-encoding); this avoids
    // any interaction between Unicode tricks and URL parsing.
    if raw.chars().any(|c| !c.is_ascii_graphic()) {
        return Err(Rejection::InvalidLink);
    }
    Ok(())
}

/// Parses `page:<id>` with a canonical decimal id (no sign, no leading zero).
fn parse_internal(rest: &str) -> Result<PageId, Rejection> {
    let canonical = !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
        && !(rest.len() > 1 && rest.starts_with('0'));
    if !canonical {
        return Err(Rejection::InvalidLink);
    }
    rest.parse::<u64>()
        .map(PageId::new)
        .map_err(|_| Rejection::InvalidLink)
}

/// A public host name: at least two labels of letters, digits and inner hyphens, no empty
/// label and no trailing dot (`intranet.` would resolve as the single-label `intranet`).
/// Internationalized names arrive here in their punycode form (`xn--…`).
fn is_public_hostname(host: &str) -> bool {
    let mut labels = 0_usize;
    for label in host.split('.') {
        let ldh = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !ldh {
            return false;
        }
        labels = labels.saturating_add(1);
    }
    labels >= 2 && host.len() <= 253
}

fn check_https(url: &Url) -> Result<(), Rejection> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Rejection::UserInfoInLink);
    }
    match url.host() {
        Some(Host::Domain(domain)) if is_public_hostname(domain) => Ok(()),
        // IP addresses and single-label hosts ("localhost", "intranet") are not accepted
        // as public link targets.
        _ => Err(Rejection::InvalidLink),
    }
}

/// Characters of an unquoted local part (RFC 5322 dot-atom), without characters that are
/// special in HTML, URLs or mail clients (`"<>'&;,%`).
fn is_local_part_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '.' | '!' | '#' | '$' | '*' | '+' | '/' | '=' | '^' | '_' | '{' | '|' | '}' | '~' | '-'
        )
}

fn check_mailto(url: &Url) -> Result<(), Rejection> {
    // Only a plain address: no host part, no query (no injected cc/bcc/body), no fragment.
    let path = url.path();
    let mut parts = path.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Rejection::InvalidLink);
    };
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.chars().all(is_local_part_char);
    let plain = url.host().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && local_ok
        && is_public_hostname(domain);
    if plain {
        Ok(())
    } else {
        Err(Rejection::InvalidLink)
    }
}

fn check_tel(url: &Url) -> Result<(), Rejection> {
    let path = url.path();
    let plain = url.host().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && path.chars().any(|c| c.is_ascii_digit())
        && path.chars().all(is_phone_char);
    if plain {
        Ok(())
    } else {
        Err(Rejection::InvalidLink)
    }
}

/// Validates a link. `tree` is the page tree of the site the link is stored in.
///
/// # Errors
///
/// [`Rejection::Empty`], [`Rejection::TooLarge`], [`Rejection::InvalidLink`],
/// [`Rejection::DisallowedScheme`], [`Rejection::UserInfoInLink`] or
/// [`Rejection::UnknownReference`].
pub fn validate_link(
    input: Untrusted<String>,
    max_bytes: usize,
    tree: &PageTree,
) -> Result<Validated<SafeLink>, Rejection> {
    check_link(&input.into_inner(), max_bytes, tree).map(Validated::new)
}

/// The checks of [`validate_link`] on a borrowed string.
pub(crate) fn check_link(
    raw: &str,
    max_bytes: usize,
    tree: &PageTree,
) -> Result<SafeLink, Rejection> {
    check_raw(raw, max_bytes)?;

    if let Some(rest) = raw.strip_prefix("page:") {
        let page = parse_internal(rest)?;
        if !tree.contains(page) {
            return Err(Rejection::UnknownReference);
        }
        return Ok(SafeLink(Target::Internal(tree.site(), page)));
    }

    let url = Url::parse(raw).map_err(|_| Rejection::InvalidLink)?;
    match url.scheme() {
        "https" => check_https(&url)?,
        "mailto" => check_mailto(&url)?,
        "tel" => check_tel(&url)?,
        _ => return Err(Rejection::DisallowedScheme),
    }
    // The serialization can be longer than the input (percent-encoding); the limit applies
    // to what is stored.
    if url.as_str().len() > max_bytes.min(HARD_MAX_LINK_BYTES) {
        return Err(Rejection::TooLarge);
    }
    // Defence in depth for every consumer of the stored form (HTML, JSON, headers, mail):
    // the serialization never contains characters that are special in markup. The parser
    // leaves for example `'` in paths unencoded; editors can write `%27` instead.
    if url.as_str().contains(['"', '<', '>', '\'', '`', ' ', '\\']) {
        return Err(Rejection::InvalidLink);
    }
    Ok(SafeLink(Target::External(ExternalUrl(url))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_domain::SiteId;

    fn tree() -> PageTree {
        let mut tree = PageTree::new(SiteId::new(1), PageId::new(1));
        tree.insert(PageId::new(42), PageId::new(1)).unwrap();
        tree
    }

    fn check(raw: &str) -> Result<SafeLink, Rejection> {
        check_link(raw, HARD_MAX_LINK_BYTES, &tree())
    }

    fn external(raw: &str) -> String {
        match check(raw).unwrap().target() {
            LinkTarget::External(url) => url.as_str().to_owned(),
            LinkTarget::Internal { page, .. } => panic!("unexpected internal link {page:?}"),
        }
    }

    #[test]
    fn accepts_allowed_schemes() {
        assert_eq!(
            external("https://example.org/a?b=c#d"),
            "https://example.org/a?b=c#d"
        );
        assert_eq!(
            external("mailto:redaktion@example.org"),
            "mailto:redaktion@example.org"
        );
        assert_eq!(external("tel:+49-30-123456"), "tel:+49-30-123456");
    }

    #[test]
    fn stores_the_normalized_form() {
        assert_eq!(external("HTTPS://Example.ORG"), "https://example.org/");
        assert_eq!(
            external("https://example.org/a/../b"),
            "https://example.org/b"
        );
    }

    #[test]
    fn rejects_script_and_data_schemes_in_all_spellings() {
        for bad in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "DATA:text/html;base64,PHNjcmlwdD4=",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "http://example.org",
            "ftp://example.org",
            "blob:https://example.org/uuid",
        ] {
            assert_eq!(
                check(bad).unwrap_err(),
                Rejection::DisallowedScheme,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_whitespace_and_control_tricks_before_parsing() {
        // The WHATWG parser would remove these characters and see "javascript:".
        for bad in [
            "java\tscript:alert(1)",
            "java\nscript:alert(1)",
            "java\rscript:alert(1)",
            "\u{1}javascript:alert(1)",
            " javascript:alert(1)",
            "javascript:alert(1) ",
            "https://example.org/\u{0}",
            "https://exa mple.org",
        ] {
            assert_eq!(check(bad).unwrap_err(), Rejection::InvalidLink, "{bad:?}");
        }
    }

    #[test]
    fn rejects_non_ascii_raw_input() {
        // Unicode must be given encoded, so no fullwidth or homoglyph tricks reach the parser.
        for bad in [
            "\u{FF4A}avascript:alert(1)", // fullwidth "j"
            "https://ex\u{430}mple.org",  // Cyrillic "а"
            "https://example.org/\u{202E}",
            "https://example.org\u{2024}evil.com", // one dot leader
        ] {
            assert_eq!(check(bad).unwrap_err(), Rejection::InvalidLink, "{bad:?}");
        }
    }

    #[test]
    fn rejects_relative_and_scheme_relative_links() {
        for bad in [
            "//evil.example",
            "/relative/path",
            "relative",
            "?q=1",
            "#top",
        ] {
            assert_eq!(check(bad).unwrap_err(), Rejection::InvalidLink, "{bad:?}");
        }
    }

    #[test]
    fn rejects_user_info() {
        for bad in [
            "https://user:pass@example.org",
            "https://user@example.org",
            "https://example.org@evil.example",
            "https://:pass@example.org",
        ] {
            assert_eq!(
                check(bad).unwrap_err(),
                Rejection::UserInfoInLink,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_ip_and_single_label_hosts() {
        for bad in [
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://localhost/",
            "https://intranet/",
            "https://localhost./",
            "https://intranet./",
            "https://example.org./",
            "https://%6c%6f%63%61%6c%68%6f%73%74./",
            "https://.example/",
            "https://a..b/",
            "https://-a.example/",
            "https://a_b.example/",
        ] {
            assert_eq!(check(bad).unwrap_err(), Rejection::InvalidLink, "{bad:?}");
        }
    }

    #[test]
    fn mailto_and_tel_must_be_plain() {
        for bad in [
            "mailto:a@example.org?bcc=victim@example.org",
            "mailto:a@example.org,b@example.org",
            "mailto:a@example.org#x",
            "mailto:not-an-address",
            "mailto:a%0Abcc@example.org",
            "mailto:@example.org",
            "mailto://example.org",
            "mailto:\"><svg/onload=x>@evil.example",
            "mailto:a@example.org;b",
            "mailto:a@example.org&bcc=x",
            "mailto:a@b.c/../x",
            "mailto:a'b@example.org",
            "mailto:.a@example.org",
            "mailto:a@localhost",
            "tel:",
            "tel:+49?x=1",
            "tel:call-me",
            "tel://123",
        ] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn internal_references_must_exist_in_the_own_tree() {
        assert_eq!(
            check("page:42").unwrap().target(),
            LinkTarget::Internal {
                site: SiteId::new(1),
                page: PageId::new(42)
            }
        );
        assert_eq!(
            check("page:1").unwrap().target(),
            LinkTarget::Internal {
                site: SiteId::new(1),
                page: PageId::new(1)
            }
        );
        // page of another site (not part of this tree)
        assert_eq!(check("page:999").unwrap_err(), Rejection::UnknownReference);
    }

    #[test]
    fn internal_references_must_be_canonical() {
        for bad in [
            "page:",
            "page:042",
            "page:+42",
            "page:-1",
            "page:4 2",
            "page:42/",
            "page:0x2a",
            "page:18446744073709551616",
            "PAGE:42",
            "page:42#x",
        ] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn length_limits_apply() {
        let long = format!("https://example.org/{}", "a".repeat(HARD_MAX_LINK_BYTES));
        assert_eq!(check(&long).unwrap_err(), Rejection::TooLarge);
        assert_eq!(
            check_link("https://example.org/abc", 10, &tree()).unwrap_err(),
            Rejection::TooLarge
        );
        assert_eq!(check("").unwrap_err(), Rejection::Empty);
    }

    #[test]
    fn stored_serialization_respects_the_limit() {
        // 30 raw bytes, but each quote becomes %22 when serialized
        let raw = format!("https://example.org/{}", "\"".repeat(10));
        assert_eq!(
            check_link(&raw, raw.len(), &tree()).unwrap_err(),
            Rejection::TooLarge
        );
    }

    #[test]
    fn apostrophe_must_be_percent_encoded() {
        assert_eq!(
            check("https://example.org/O'Brien").unwrap_err(),
            Rejection::InvalidLink
        );
        assert!(check("https://example.org/O%27Brien").is_ok());
    }

    #[test]
    fn serializations_contain_no_markup_characters() {
        for raw in [
            "https://example.org/<x>\"'",
            "mailto:a.b+c@example.org",
            "tel:+49 30 123",
        ] {
            if let Ok(link) = check(raw)
                && let LinkTarget::External(url) = link.target()
            {
                assert!(!url.as_str().contains(['"', '<', '>', '\'', ' ']), "{raw}");
            }
        }
    }

    #[test]
    fn international_domains_are_flagged() {
        let idn = check("https://xn--mnchen-3ya.example/").unwrap();
        assert!(idn.has_international_domain());
        assert!(
            !check("https://example.org/")
                .unwrap()
                .has_international_domain()
        );
        assert!(!check("page:42").unwrap().has_international_domain());
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use bastioncms_domain::SiteId;
    use proptest::prelude::*;

    proptest! {
        /// Whatever the input, an accepted external link has an allowed scheme and no user
        /// info, and its serialization is valid again.
        #[test]
        fn accepted_links_are_safe(raw in "[ -~]{0,80}|(java|JAVA|data|https|mailto|tel)[\t\n :/a-z@.]{0,30}") {
            let tree = PageTree::new(SiteId::new(1), PageId::new(1));
            if let Ok(link) = check_link(&raw, HARD_MAX_LINK_BYTES, &tree)
                && let LinkTarget::External(url) = link.target()
            {
                prop_assert!(matches!(url.scheme(), "https" | "mailto" | "tel"));
                prop_assert!(!url.as_str().to_ascii_lowercase().contains("javascript:"));
                prop_assert!(url.0.username().is_empty() && url.0.password().is_none());
                let again = check_link(url.as_str(), HARD_MAX_LINK_BYTES, &tree);
                prop_assert_eq!(again, Ok(link.clone()));
            }
        }

        #[test]
        fn never_panics(raw in any::<String>()) {
            let tree = PageTree::new(SiteId::new(1), PageId::new(1));
            let _ = check_link(&raw, HARD_MAX_LINK_BYTES, &tree);
        }
    }
}
