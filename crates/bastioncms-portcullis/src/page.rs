//! Schema validation for the content type "page" (title, slug, teaser, link, layout).
//!
//! # Security
//!
//! - Input arrives as a fixed DTO ([`PageInput`]) with `deny_unknown_fields`; there is no
//!   polymorphic deserialization (invariant I6). The transport layer must limit the body
//!   size before deserializing; every field is limited again here.
//! - Field limits are derived from a [`DeploymentBase`] and can only be tightened by the
//!   schema, never loosened (invariant I9). Hard upper bounds apply on top.
//! - The resulting [`PageRecord`] carries its site, schema version and a fingerprint of the
//!   effective schema (ADR 0007). These are claims made by whoever called
//!   [`validate_page`]: the store must compare them, and every internal link target, with
//!   its own authoritative state within the transaction.
//! - Rejections name the field and the rule, never the rejected value.

use bastioncms_domain::{PageTree, SiteId};
use serde::Deserialize;

use crate::link::{HARD_MAX_LINK_BYTES, SafeLink, check_link};
use crate::text::{PlainText, Policy, TextLimits, validate_plain_text};
use crate::{Rejection, Untrusted, Validated};

/// Absolute upper bound for any text field in bytes.
pub const HARD_MAX_TEXT_BYTES: usize = 64 * 1024;
/// Absolute upper bound for the length of a slug.
pub const HARD_MAX_SLUG_LEN: usize = 128;
/// Absolute upper bound for the number of options of a select field.
pub const HARD_MAX_OPTIONS: usize = 256;
/// Absolute upper bound for combining marks per base character.
pub const HARD_MAX_COMBINING_MARKS: usize = 8;

const fn stricter(a: Policy, b: Policy) -> Policy {
    match (a, b) {
        (Policy::Allow, Policy::Allow) => Policy::Allow,
        _ => Policy::Deny,
    }
}

impl TextLimits {
    /// The stricter combination of two limit sets (greatest lower bound): every number is
    /// the minimum, every policy is `Deny` unless both allow.
    ///
    /// # Security
    ///
    /// This is how every level (deployment, schema, field) combines its rules, so no level
    /// can loosen what another level restricts (invariant I9).
    #[must_use]
    pub fn tighten(&self, other: &Self) -> Self {
        Self {
            max_chars: self.max_chars.min(other.max_chars),
            max_bytes: self.max_bytes.min(other.max_bytes),
            newlines: stricter(self.newlines, other.newlines),
            tabs: stricter(self.tabs, other.tabs),
            empty: stricter(self.empty, other.empty),
            joiners: stricter(self.joiners, other.joiners),
            variation_selectors: stricter(self.variation_selectors, other.variation_selectors),
            max_combining_marks: self.max_combining_marks.min(other.max_combining_marks),
        }
    }

    /// The hard upper bounds that no configuration can exceed.
    #[must_use]
    pub const fn hard_maximum() -> Self {
        Self {
            max_chars: HARD_MAX_TEXT_BYTES,
            max_bytes: HARD_MAX_TEXT_BYTES,
            newlines: Policy::Allow,
            tabs: Policy::Allow,
            empty: Policy::Allow,
            joiners: Policy::Allow,
            variation_selectors: Policy::Allow,
            max_combining_marks: HARD_MAX_COMBINING_MARKS,
        }
    }
}

/// The loosest limits an installation allows, from the deployment configuration.
///
/// # Security
///
/// Values above the hard upper bounds are capped on construction. Everything that is
/// derived from a base ([`PageSchema::new`]) is at most as permissive as the base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentBase {
    text: TextLimits,
    max_link_bytes: usize,
    max_slug_len: usize,
}

impl DeploymentBase {
    /// Creates a base, capped by the hard upper bounds.
    #[must_use]
    pub fn new(text: TextLimits, max_link_bytes: usize, max_slug_len: usize) -> Self {
        Self {
            text: text.tighten(&TextLimits::hard_maximum()),
            max_link_bytes: max_link_bytes.min(HARD_MAX_LINK_BYTES),
            max_slug_len: max_slug_len.min(HARD_MAX_SLUG_LEN),
        }
    }

    /// The effective text limits of this base.
    #[must_use]
    pub const fn text(&self) -> &TextLimits {
        &self.text
    }
}

/// Version of a content type schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion(u32);

impl SchemaVersion {
    /// Creates a schema version.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Fingerprint of an effective schema: a stable hash (FNV-1a, 64 bit) of every limit and
/// option. Two schemas with the same version but different rules have different
/// fingerprints, so a store can detect a record validated against a made-up schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SchemaFingerprint(u64);

impl SchemaFingerprint {
    /// Returns the raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

struct Fnv(u64);

impl Fnv {
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn number(&mut self, value: usize) {
        self.bytes(&u64::try_from(value).unwrap_or(u64::MAX).to_le_bytes());
    }

    fn limits(&mut self, limits: &TextLimits) {
        self.number(limits.max_chars);
        self.number(limits.max_bytes);
        self.number(limits.max_combining_marks);
        for policy in [
            limits.newlines,
            limits.tabs,
            limits.empty,
            limits.joiners,
            limits.variation_selectors,
        ] {
            self.bytes(&[u8::from(policy == Policy::Allow)]);
        }
    }
}

/// Whether a layout name is usable (same rules as a slug), so that it can later be used to
/// select a template without path tricks.
fn is_valid_option(option: &str) -> bool {
    validate_slug(option, HARD_MAX_SLUG_LEN).is_ok()
}

/// What a schema requests for one page; combined with the base by [`PageSchema::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSchemaSpec {
    /// Requested limits for the title.
    pub title: TextLimits,
    /// Requested limits for the teaser.
    pub teaser: TextLimits,
    /// Requested maximum slug length.
    pub max_slug_len: usize,
    /// Requested maximum link length in bytes.
    pub max_link_bytes: usize,
    /// Allowed layouts. An empty list allows no layout, so no page can be saved (I5).
    /// Entries that do not follow the slug rules and duplicates are dropped.
    pub layouts: Vec<String>,
}

/// The effective schema of the content type "page".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSchema {
    version: SchemaVersion,
    fingerprint: SchemaFingerprint,
    title: TextLimits,
    teaser: TextLimits,
    max_slug_len: usize,
    max_link_bytes: usize,
    layouts: Vec<String>,
}

impl PageSchema {
    /// Derives the effective schema from the deployment base and the requested spec.
    ///
    /// # Security
    ///
    /// Every limit is the stricter of base and spec. Titles are always single-line, tabs
    /// are never allowed in titles, and only the first [`HARD_MAX_OPTIONS`] layouts count.
    #[must_use]
    pub fn new(base: &DeploymentBase, version: SchemaVersion, spec: PageSchemaSpec) -> Self {
        let single_line = TextLimits {
            newlines: Policy::Deny,
            tabs: Policy::Deny,
            empty: Policy::Deny,
            ..TextLimits::hard_maximum()
        };
        let mut layouts: Vec<String> = Vec::new();
        for option in spec.layouts {
            if layouts.len() < HARD_MAX_OPTIONS
                && is_valid_option(&option)
                && !layouts.contains(&option)
            {
                layouts.push(option);
            }
        }
        let title = base.text.tighten(&spec.title).tighten(&single_line);
        let teaser = base.text.tighten(&spec.teaser);
        let max_slug_len = base.max_slug_len.min(spec.max_slug_len);
        let max_link_bytes = base.max_link_bytes.min(spec.max_link_bytes);
        let mut hash = Fnv::new();
        hash.bytes(&version.0.to_le_bytes());
        hash.limits(&title);
        hash.limits(&teaser);
        hash.number(max_slug_len);
        hash.number(max_link_bytes);
        for layout in &layouts {
            hash.number(layout.len());
            hash.bytes(layout.as_bytes());
        }
        Self {
            version,
            fingerprint: SchemaFingerprint(hash.0),
            title,
            teaser,
            max_slug_len,
            max_link_bytes,
            layouts,
        }
    }

    /// Version of this schema.
    #[must_use]
    pub const fn version(&self) -> SchemaVersion {
        self.version
    }

    /// Fingerprint of the effective rules of this schema.
    #[must_use]
    pub const fn fingerprint(&self) -> SchemaFingerprint {
        self.fingerprint
    }

    /// Effective limits of the title.
    #[must_use]
    pub const fn title_limits(&self) -> &TextLimits {
        &self.title
    }

    /// Effective limits of the teaser.
    #[must_use]
    pub const fn teaser_limits(&self) -> &TextLimits {
        &self.teaser
    }
}

/// Raw page data as it arrives from a form, an API or an import.
///
/// # Security
///
/// Only the map form (named fields) is accepted. Unknown fields, duplicate fields and the
/// positional sequence form that derived `Deserialize` implementations accept by default
/// are rejected. The DTO is always wrapped in [`Untrusted`] before it reaches
/// [`validate_page`]. `Debug` shows no field values: they are unchecked input and must not
/// reach a log (final review P0-15, N2).
#[derive(Clone, PartialEq, Eq)]
pub struct PageInput {
    /// Page title.
    pub title: String,
    /// URL segment of the page.
    pub slug: String,
    /// Optional teaser text.
    pub teaser: Option<String>,
    /// Optional link (external URL or `page:<id>`).
    pub link: Option<String>,
    /// Layout, one of the schema's options.
    pub layout: String,
}

impl core::fmt::Debug for PageInput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PageInput").finish_non_exhaustive()
    }
}

/// Field list of [`PageInput`] for the derived, strict field handling.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageInputFields {
    title: String,
    slug: String,
    #[serde(default)]
    teaser: Option<String>,
    #[serde(default)]
    link: Option<String>,
    layout: String,
}

impl<'de> Deserialize<'de> for PageInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapOnly;

        impl<'de> serde::de::Visitor<'de> for MapOnly {
            type Value = PageInputFields;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a map of page fields")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                PageInputFields::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }

        let fields = deserializer.deserialize_map(MapOnly)?;
        Ok(Self {
            title: fields.title,
            slug: fields.slug,
            teaser: fields.teaser,
            link: fields.link,
            layout: fields.layout,
        })
    }
}

/// A URL segment: `[a-z0-9]` words separated by single hyphens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slug(String);

impl Slug {
    /// The slug as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A page that passed the firewall, bound to its site and schema version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRecord {
    site: SiteId,
    schema_version: SchemaVersion,
    schema_fingerprint: SchemaFingerprint,
    schema: PageSchema,
    title: PlainText,
    slug: Slug,
    teaser: Option<PlainText>,
    link: Option<SafeLink>,
    layout: String,
}

impl PageRecord {
    /// The site the record was validated for. A store must refuse it for any other site.
    #[must_use]
    pub const fn site(&self) -> SiteId {
        self.site
    }

    /// The schema version the record was validated against.
    #[must_use]
    pub const fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    /// Fingerprint of the schema the record was validated against.
    #[must_use]
    pub const fn schema_fingerprint(&self) -> SchemaFingerprint {
        self.schema_fingerprint
    }

    /// The effective schema the record was validated against.
    ///
    /// # Security
    ///
    /// A store compares this with its own schema for equality; the fingerprint alone is
    /// not collision resistant against a deliberately crafted schema.
    #[must_use]
    pub const fn schema(&self) -> &PageSchema {
        &self.schema
    }

    /// The title.
    #[must_use]
    pub const fn title(&self) -> &PlainText {
        &self.title
    }

    /// The slug.
    #[must_use]
    pub const fn slug(&self) -> &Slug {
        &self.slug
    }

    /// The teaser, if any.
    #[must_use]
    pub const fn teaser(&self) -> Option<&PlainText> {
        self.teaser.as_ref()
    }

    /// The link, if any.
    #[must_use]
    pub const fn link(&self) -> Option<&SafeLink> {
        self.link.as_ref()
    }

    /// The layout (one of the schema's options).
    #[must_use]
    pub fn layout(&self) -> &str {
        &self.layout
    }
}

/// Field of a page, used to report where a rejection happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageField {
    /// The title.
    Title,
    /// The slug.
    Slug,
    /// The teaser.
    Teaser,
    /// The link.
    Link,
    /// The layout.
    Layout,
}

/// Why a page was rejected: which field and which rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRejection {
    /// The rejected field.
    pub field: PageField,
    /// The rule it broke.
    pub reason: Rejection,
}

impl core::fmt::Display for PageRejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}: {}", self.field, self.reason)
    }
}

impl core::error::Error for PageRejection {}

fn validate_slug(raw: &str, max_len: usize) -> Result<Slug, Rejection> {
    if raw.is_empty() {
        return Err(Rejection::Empty);
    }
    if raw.len() > max_len {
        return Err(Rejection::TooLong);
    }
    let charset = raw
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let hyphens = !raw.starts_with('-') && !raw.ends_with('-') && !raw.contains("--");
    if charset && hyphens {
        Ok(Slug(raw.to_owned()))
    } else {
        Err(Rejection::InvalidSlug)
    }
}

fn validate_option(raw: &str, options: &[String]) -> Result<String, Rejection> {
    options
        .iter()
        .find(|option| option.as_str() == raw)
        .cloned()
        .ok_or(Rejection::NotAnOption)
}

fn field<T>(field: PageField, result: Result<T, Rejection>) -> Result<T, PageRejection> {
    result.map_err(|reason| PageRejection { field, reason })
}

/// Validates a page against its schema. `tree` is the page tree of the site the page
/// belongs to; internal links must point into it.
///
/// # Errors
///
/// A [`PageRejection`] for the first field that breaks a rule, in the order title, slug,
/// teaser, link, layout.
pub fn validate_page(
    input: Untrusted<PageInput>,
    schema: &PageSchema,
    tree: &PageTree,
) -> Result<Validated<PageRecord>, PageRejection> {
    let input = input.into_inner();
    let title = field(
        PageField::Title,
        validate_plain_text(Untrusted::new(input.title), &schema.title),
    )?
    .into_inner();
    let slug = field(
        PageField::Slug,
        validate_slug(&input.slug, schema.max_slug_len),
    )?;
    let teaser = match input.teaser {
        None => None,
        Some(raw) => Some(
            field(
                PageField::Teaser,
                validate_plain_text(Untrusted::new(raw), &schema.teaser),
            )?
            .into_inner(),
        ),
    };
    let link = match input.link {
        None => None,
        Some(raw) => Some(field(
            PageField::Link,
            check_link(&raw, schema.max_link_bytes, tree),
        )?),
    };
    let layout = field(
        PageField::Layout,
        validate_option(&input.layout, &schema.layouts),
    )?;
    Ok(Validated::new(PageRecord {
        site: tree.site(),
        schema_version: schema.version,
        schema_fingerprint: schema.fingerprint,
        schema: schema.clone(),
        title,
        slug,
        teaser,
        link,
        layout,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_shows_no_raw_input() {
        let input = PageInput {
            title: "<script>secret".to_owned(),
            slug: "x".to_owned(),
            teaser: Some("\u{202E}".to_owned()),
            link: None,
            layout: "standard".to_owned(),
        };
        let shown = format!("{input:?}");
        assert_eq!(shown, "PageInput { .. }");
    }
    use bastioncms_domain::PageId;

    const SITE: SiteId = SiteId::new(1);

    fn tree(site: SiteId) -> PageTree {
        let mut tree = PageTree::new(site, PageId::new(1));
        tree.insert(PageId::new(42), PageId::new(1)).unwrap();
        tree
    }

    fn base() -> DeploymentBase {
        DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64)
    }

    fn spec() -> PageSchemaSpec {
        PageSchemaSpec {
            title: TextLimits::default(),
            teaser: TextLimits {
                max_chars: 500,
                max_bytes: 2000,
                newlines: Policy::Allow,
                empty: Policy::Allow,
                ..TextLimits::default()
            },
            max_slug_len: 64,
            max_link_bytes: 2048,
            layouts: vec!["standard".to_owned(), "landing".to_owned()],
        }
    }

    fn schema() -> PageSchema {
        PageSchema::new(&base(), SchemaVersion::new(3), spec())
    }

    fn input() -> PageInput {
        PageInput {
            title: "Willkommen".to_owned(),
            slug: "willkommen".to_owned(),
            teaser: Some("Kurz\nund gut".to_owned()),
            link: Some("page:42".to_owned()),
            layout: "standard".to_owned(),
        }
    }

    fn check(input: PageInput) -> Result<Validated<PageRecord>, PageRejection> {
        validate_page(Untrusted::new(input), &schema(), &tree(SITE))
    }

    fn rejected(input: PageInput) -> PageRejection {
        check(input).unwrap_err()
    }

    #[test]
    fn valid_page_is_bound_to_site_and_schema_version() {
        let record = check(input()).unwrap().into_inner();
        assert_eq!(record.site(), SITE);
        assert_eq!(record.schema_version(), SchemaVersion::new(3));
        assert_eq!(record.title().as_str(), "Willkommen");
        assert_eq!(record.slug().as_str(), "willkommen");
        assert_eq!(record.teaser().unwrap().as_str(), "Kurz\nund gut");
        assert_eq!(
            record.link().map(SafeLink::target),
            Some(crate::LinkTarget::Internal {
                site: SITE,
                page: PageId::new(42)
            })
        );
        assert_eq!(record.layout(), "standard");
    }

    #[test]
    fn optional_fields_may_be_missing() {
        let record = check(PageInput {
            teaser: None,
            link: None,
            ..input()
        })
        .unwrap()
        .into_inner();
        assert!(record.teaser().is_none() && record.link().is_none());
    }

    #[test]
    fn rejections_name_the_field() {
        let cases = [
            (
                PageInput {
                    title: "a\u{202E}b".to_owned(),
                    ..input()
                },
                PageField::Title,
            ),
            (
                PageInput {
                    slug: "Bad Slug".to_owned(),
                    ..input()
                },
                PageField::Slug,
            ),
            (
                PageInput {
                    teaser: Some("x\u{200B}".to_owned()),
                    ..input()
                },
                PageField::Teaser,
            ),
            (
                PageInput {
                    link: Some("javascript:alert(1)".to_owned()),
                    ..input()
                },
                PageField::Link,
            ),
            (
                PageInput {
                    layout: "evil".to_owned(),
                    ..input()
                },
                PageField::Layout,
            ),
        ];
        for (bad, expected) in cases {
            assert_eq!(rejected(bad).field, expected);
        }
    }

    #[test]
    fn rejection_message_does_not_echo_the_value() {
        let err = rejected(PageInput {
            link: Some("javascript:steal()".to_owned()),
            ..input()
        });
        assert!(!err.to_string().contains("steal"));
    }

    #[test]
    fn title_is_always_single_line_even_if_the_spec_allows_newlines() {
        let lax = PageSchema::new(
            &base(),
            SchemaVersion::new(1),
            PageSchemaSpec {
                title: TextLimits {
                    newlines: Policy::Allow,
                    tabs: Policy::Allow,
                    empty: Policy::Allow,
                    ..TextLimits::default()
                },
                ..spec()
            },
        );
        for bad in ["a\nb", "a\tb", ""] {
            assert!(
                validate_page(
                    Untrusted::new(PageInput {
                        title: bad.to_owned(),
                        ..input()
                    }),
                    &lax,
                    &tree(SITE)
                )
                .is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn schema_cannot_loosen_the_deployment_base() {
        let strict_base = DeploymentBase::new(
            TextLimits {
                max_chars: 20,
                ..TextLimits::default()
            },
            100,
            10,
        );
        let greedy = PageSchemaSpec {
            title: TextLimits::hard_maximum(),
            teaser: TextLimits::hard_maximum(),
            max_slug_len: usize::MAX,
            max_link_bytes: usize::MAX,
            layouts: vec!["standard".to_owned()],
        };
        let schema = PageSchema::new(&strict_base, SchemaVersion::new(1), greedy);
        assert_eq!(schema.title_limits().max_chars, 20);
        assert_eq!(schema.teaser_limits().joiners, Policy::Deny);
        assert_eq!(schema.teaser_limits().newlines, Policy::Deny);
        let long_title = PageInput {
            title: "a".repeat(21),
            ..input()
        };
        let long_slug = PageInput {
            slug: "a".repeat(11),
            ..input()
        };
        for bad in [long_title, long_slug] {
            assert!(validate_page(Untrusted::new(bad), &schema, &tree(SITE)).is_err());
        }
    }

    #[test]
    fn deployment_base_is_capped_by_hard_limits() {
        let huge = TextLimits {
            max_chars: usize::MAX,
            max_bytes: usize::MAX,
            max_combining_marks: usize::MAX,
            ..TextLimits::hard_maximum()
        };
        let base = DeploymentBase::new(huge, usize::MAX, usize::MAX);
        assert_eq!(base.text().max_bytes, HARD_MAX_TEXT_BYTES);
        assert_eq!(base.text().max_combining_marks, HARD_MAX_COMBINING_MARKS);
        assert_eq!(base.max_link_bytes, HARD_MAX_LINK_BYTES);
        assert_eq!(base.max_slug_len, HARD_MAX_SLUG_LEN);
    }

    #[test]
    fn slugs_follow_the_rules() {
        for good in ["a", "presse", "presse-2026", "a-b-c", "123"] {
            assert!(validate_slug(good, 64).is_ok(), "{good:?}");
        }
        for bad in [
            "", "-a", "a-", "a--b", "A", "Presse", "a_b", "a b", "a/b", "..", "a.b", "ä", "a\u{0}",
            "%2e%2e",
        ] {
            assert!(validate_slug(bad, 64).is_err(), "{bad:?}");
        }
        assert_eq!(validate_slug(&"a".repeat(65), 64), Err(Rejection::TooLong));
        assert!(validate_slug(&"a".repeat(64), 64).is_ok());
    }

    #[test]
    fn select_accepts_only_exact_options() {
        let options = vec!["standard".to_owned()];
        assert!(validate_option("standard", &options).is_ok());
        for bad in [
            "Standard",
            "standard ",
            " standard",
            "standar",
            "",
            "standard\u{0}",
        ] {
            assert_eq!(
                validate_option(bad, &options),
                Err(Rejection::NotAnOption),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn invalid_and_duplicate_layout_options_are_dropped() {
        let schema = PageSchema::new(
            &base(),
            SchemaVersion::new(1),
            PageSchemaSpec {
                layouts: vec![
                    String::new(),
                    "../admin".to_owned(),
                    "A".to_owned(),
                    "<x>".to_owned(),
                    "standard".to_owned(),
                    "standard".to_owned(),
                ],
                ..spec()
            },
        );
        for bad in ["", "../admin", "A", "<x>"] {
            let page = PageInput {
                layout: bad.to_owned(),
                ..input()
            };
            assert!(
                validate_page(Untrusted::new(page), &schema, &tree(SITE)).is_err(),
                "{bad:?}"
            );
        }
        assert!(validate_page(Untrusted::new(input()), &schema, &tree(SITE)).is_ok());
    }

    #[test]
    fn fingerprint_changes_with_the_rules_not_only_the_version() {
        let a = schema();
        let looser = PageSchema::new(
            &base(),
            SchemaVersion::new(3),
            PageSchemaSpec {
                max_slug_len: 63,
                ..spec()
            },
        );
        assert_eq!(a.version(), looser.version());
        assert_ne!(a.fingerprint(), looser.fingerprint());
        assert_eq!(a.fingerprint(), schema().fingerprint());
        let record = check(input()).unwrap().into_inner();
        assert_eq!(record.schema_fingerprint(), a.fingerprint());
    }

    #[test]
    fn empty_option_list_allows_nothing() {
        let schema = PageSchema::new(
            &base(),
            SchemaVersion::new(1),
            PageSchemaSpec {
                layouts: vec![],
                ..spec()
            },
        );
        assert_eq!(
            validate_page(Untrusted::new(input()), &schema, &tree(SITE))
                .unwrap_err()
                .reason,
            Rejection::NotAnOption
        );
    }

    #[test]
    fn internal_link_to_a_page_of_another_site_is_rejected() {
        // page 42 exists on site 1, but the record is validated for site 2, whose tree
        // does not contain it
        let mut other = PageTree::new(SiteId::new(2), PageId::new(100));
        other.insert(PageId::new(101), PageId::new(100)).unwrap();
        let err = validate_page(Untrusted::new(input()), &schema(), &other).unwrap_err();
        assert_eq!(err.field, PageField::Link);
        assert_eq!(err.reason, Rejection::UnknownReference);
    }

    #[test]
    fn record_reports_the_site_of_the_tree() {
        let other = tree(SiteId::new(2));
        let record = validate_page(Untrusted::new(input()), &schema(), &other)
            .unwrap()
            .into_inner();
        assert_eq!(record.site(), SiteId::new(2));
    }

    // --- DTO deserialization (invariant I6) ----------------------------------------------

    #[test]
    fn dto_rejects_unknown_fields() {
        let json = r#"{"title":"a","slug":"a","layout":"standard","is_admin":true}"#;
        assert!(serde_json::from_str::<PageInput>(json).is_err());
    }

    #[test]
    fn dto_rejects_duplicate_fields() {
        let json = r#"{"title":"a","title":"b","slug":"a","layout":"standard"}"#;
        assert!(serde_json::from_str::<PageInput>(json).is_err());
    }

    #[test]
    fn dto_rejects_wrong_types_and_missing_fields() {
        for json in [
            r#"{"title":1,"slug":"a","layout":"standard"}"#,
            r#"{"title":["a"],"slug":"a","layout":"standard"}"#,
            r#"{"title":{"$type":"x"},"slug":"a","layout":"standard"}"#,
            r#"{"slug":"a","layout":"standard"}"#,
            r#"["a","a",null,null,"standard"]"#,
        ] {
            assert!(serde_json::from_str::<PageInput>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn dto_accepts_a_valid_payload() {
        let json = r#"{"title":"a","slug":"a","layout":"standard","link":null}"#;
        let dto = serde_json::from_str::<PageInput>(json).unwrap();
        assert_eq!(dto.title, "a");
        assert!(dto.link.is_none());
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use crate::text::Policy;
    use proptest::prelude::*;

    fn any_policy() -> impl Strategy<Value = Policy> {
        prop_oneof![Just(Policy::Deny), Just(Policy::Allow)]
    }

    fn any_limits() -> impl Strategy<Value = TextLimits> {
        (
            (0_usize..1000, 0_usize..5000, 0_usize..10),
            (
                any_policy(),
                any_policy(),
                any_policy(),
                any_policy(),
                any_policy(),
            ),
        )
            .prop_map(
                |((max_chars, max_bytes, marks), (n, t, e, j, v))| TextLimits {
                    max_chars,
                    max_bytes,
                    newlines: n,
                    tabs: t,
                    empty: e,
                    joiners: j,
                    variation_selectors: v,
                    max_combining_marks: marks,
                },
            )
    }

    fn at_most_as_permissive(a: &TextLimits, b: &TextLimits) -> bool {
        let p = |x: Policy, y: Policy| x == Policy::Deny || y == Policy::Allow;
        a.max_chars <= b.max_chars
            && a.max_bytes <= b.max_bytes
            && a.max_combining_marks <= b.max_combining_marks
            && p(a.newlines, b.newlines)
            && p(a.tabs, b.tabs)
            && p(a.empty, b.empty)
            && p(a.joiners, b.joiners)
            && p(a.variation_selectors, b.variation_selectors)
    }

    /// Characters the firewall normalises, refuses or keeps: decomposed accents, joiners,
    /// white space, bidi controls, letters of several scripts.
    fn tricky_text() -> impl Strategy<Value = String> {
        // mostly characters that pass (some only after normalisation), now and then one the
        // firewall refuses, so that both outcomes occur
        let passing = prop::sample::select(vec![
            "a",
            "Z",
            "e\u{301}",
            "\u{e9}",
            "\u{212b}",
            "A\u{30a}",
            " ",
            "  ",
            "\u{a0}",
            "-",
            "\u{df}",
            "\u{65e5}",
            "\u{1f600}",
            "<",
            "&",
            "\u{fb01}",
        ]);
        let refused = prop::sample::select(vec![
            "\t", "\n", "\r\n", "\u{200d}", "\u{fe0f}", "\u{202e}", "\u{3000}", "\u{0}",
        ]);
        let piece = prop_oneof![12 => passing, 1 => refused];
        prop::collection::vec(piece, 0..12).prop_map(|pieces| pieces.concat())
    }

    fn any_link() -> impl Strategy<Value = Option<String>> {
        prop::sample::select(vec![
            None,
            Some("page:42"),
            Some("page:042"),
            Some(" page:42 "),
            Some("https://example.org/a"),
            Some("HTTPS://Example.ORG/a?b=c#d"),
            Some("https://b\u{fc}cher.example/"),
            Some("https://example.org/e\u{301}"),
            Some("mailto:someone@example.org"),
            Some("javascript:alert(1)"),
        ])
        .prop_map(|link| link.map(str::to_owned))
    }

    /// The fields of a record as hooks see them and as they are stored, as raw input again
    /// (links as in Keep: the URL or `page:<id>`).
    fn as_input(record: &PageRecord) -> PageInput {
        PageInput {
            title: record.title().as_str().to_owned(),
            slug: record.slug().as_str().to_owned(),
            teaser: record.teaser().map(|teaser| teaser.as_str().to_owned()),
            link: record.link().map(|link| match link.target() {
                crate::LinkTarget::External(url) => url.as_str().to_owned(),
                crate::LinkTarget::Internal { page, .. } => format!("page:{}", page.get()),
            }),
            layout: record.layout().to_owned(),
        }
    }

    fn idempotence_schema() -> PageSchema {
        PageSchema::new(
            &DeploymentBase::new(TextLimits::hard_maximum(), 2048, 64),
            SchemaVersion::new(1),
            PageSchemaSpec {
                title: TextLimits::default(),
                teaser: TextLimits {
                    newlines: Policy::Allow,
                    empty: Policy::Allow,
                    ..TextLimits::default()
                },
                max_slug_len: 64,
                max_link_bytes: 2048,
                layouts: vec!["standard".to_owned()],
            },
        )
    }

    proptest! {
        /// The firewall is idempotent on the fields of a record (ADR 0014): hooks judge the
        /// checked fields, and step 3 checks input plus patches again; a field that passed
        /// once passes again unchanged, so what a hook judged is what is stored.
        #[test]
        fn validation_is_idempotent_on_the_fields_of_a_record(
            title in tricky_text(),
            slug in prop_oneof![tricky_text(), Just("ein-slug".to_owned())],
            teaser in prop::option::of(tricky_text()),
            link in any_link(),
        ) {
            let mut tree = bastioncms_domain::PageTree::new(SiteId::new(1), bastioncms_domain::PageId::new(1));
            tree.insert(bastioncms_domain::PageId::new(42), bastioncms_domain::PageId::new(1)).unwrap();
            let schema = idempotence_schema();
            let input = PageInput { title, slug, teaser, link, layout: "standard".to_owned() };
            if let Ok(first) = validate_page(Untrusted::new(input), &schema, &tree) {
                let first = first.into_inner();
                let again = validate_page(Untrusted::new(as_input(&first)), &schema, &tree);
                prop_assert!(again.is_ok(), "a checked record must pass again");
                let again = again.unwrap().into_inner();
                prop_assert_eq!(as_input(&again), as_input(&first));
            }
        }

        /// Enough generated inputs pass for the property above to mean something.
        #[test]
        fn ordinary_records_pass(title in "[a-z]{1,12}", slug in "[a-z]{1,12}") {
            let tree = bastioncms_domain::PageTree::new(SiteId::new(1), bastioncms_domain::PageId::new(1));
            let input = PageInput { title, slug, teaser: None, link: None, layout: "standard".to_owned() };
            prop_assert!(validate_page(Untrusted::new(input), &idempotence_schema(), &tree).is_ok());
        }

        /// `tighten` is the greatest lower bound: never looser than either side,
        /// commutative and idempotent.
        #[test]
        fn tighten_is_monotone(a in any_limits(), b in any_limits()) {
            let t = a.tighten(&b);
            prop_assert!(at_most_as_permissive(&t, &a));
            prop_assert!(at_most_as_permissive(&t, &b));
            prop_assert_eq!(t, b.tighten(&a));
            prop_assert_eq!(t.tighten(&t), t);
        }
    }
}
