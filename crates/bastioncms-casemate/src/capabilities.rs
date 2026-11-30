//! Capabilities of an extension: which content types it may read and which fields it may
//! patch (P0-10).
//!
//! # Security
//!
//! - Deny by default (invariant I5): [`Capabilities::none`] allows nothing, and only what is
//!   listed is allowed.
//! - The capabilities are part of the signed message ([`crate::signing_message`]), so a
//!   manifest cannot claim more than the publisher signed.
//! - They are an upper bound only. Every use is intersected with the rights of the user the
//!   hook runs for (protection against the confused deputy problem).

use std::collections::BTreeSet;

use crate::manifest::{IdError, check_id};

/// Name of a content type, e.g. `page` or `event`. Same rules as [`crate::ExtensionId`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentKind(String);

impl ContentKind {
    /// Checks and wraps a content type name.
    ///
    /// # Errors
    ///
    /// [`IdError::Invalid`] if the name does not follow the rules of [`crate::ExtensionId`].
    pub fn new(raw: &str) -> Result<Self, IdError> {
        check_id(raw).map(|()| Self(raw.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A page field an extension may propose a change for.
///
/// Core metadata (site, id, layout, revision, workflow state) is deliberately not a patch
/// field: no capability can reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatchField {
    /// The title.
    Title,
    /// The slug.
    Slug,
    /// The teaser.
    Teaser,
    /// The link.
    Link,
}

impl PatchField {
    /// Every patch field.
    pub const ALL: [Self; 4] = [Self::Title, Self::Slug, Self::Teaser, Self::Link];

    /// The field name as used in WIT (`add-patch`) and in the signed capabilities.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Slug => "slug",
            Self::Teaser => "teaser",
            Self::Link => "link",
        }
    }

    /// Parses an exact field name; anything else is `None`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|field| field.as_str() == name)
    }
}

/// What an extension may do at most.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    read: BTreeSet<ContentKind>,
    write: BTreeSet<PatchField>,
}

impl Capabilities {
    /// No capabilities: the extension may neither read content nor propose patches.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Adds `content.read:<kind>`.
    #[must_use]
    pub fn allow_read(mut self, kind: ContentKind) -> Self {
        self.read.insert(kind);
        self
    }

    /// Adds `content.write` for `field`.
    #[must_use]
    pub fn allow_write(mut self, field: PatchField) -> Self {
        self.write.insert(field);
        self
    }

    /// Whether content of `kind` may be read.
    #[must_use]
    pub fn may_read(&self, kind: &ContentKind) -> bool {
        self.read.contains(kind)
    }

    /// Whether a patch of `field` may be proposed.
    #[must_use]
    pub fn may_write(&self, field: PatchField) -> bool {
        self.write.contains(&field)
    }

    /// The canonical text form that is signed: one line per capability, sorted, without
    /// spaces. Content type names cannot contain `,`, `=` or a newline, so the form is
    /// unambiguous.
    pub(crate) fn canonical(&self) -> String {
        let read: Vec<&str> = self.read.iter().map(ContentKind::as_str).collect();
        let write: Vec<&str> = self.write.iter().map(|field| field.as_str()).collect();
        format!(
            "content.read={}\ncontent.write={}\n",
            read.join(","),
            write.join(",")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(name: &str) -> ContentKind {
        ContentKind::new(name).unwrap()
    }

    #[test]
    fn nothing_is_allowed_by_default() {
        let caps = Capabilities::none();
        assert!(!caps.may_read(&kind("page")));
        for field in PatchField::ALL {
            assert!(!caps.may_write(field));
        }
    }

    #[test]
    fn only_listed_capabilities_are_allowed() {
        let caps = Capabilities::none()
            .allow_read(kind("page"))
            .allow_write(PatchField::Slug);
        assert!(caps.may_read(&kind("page")));
        assert!(!caps.may_read(&kind("event")));
        assert!(caps.may_write(PatchField::Slug));
        assert!(!caps.may_write(PatchField::Title));
        assert!(!caps.may_write(PatchField::Link));
    }

    #[test]
    fn field_names_parse_exactly() {
        for field in PatchField::ALL {
            assert_eq!(PatchField::parse(field.as_str()), Some(field));
        }
        for bad in [
            "", "Title", "title ", "layout", "site", "id", "slug\0", "revision",
        ] {
            assert_eq!(PatchField::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn content_kinds_follow_the_id_rules() {
        assert_eq!(kind("event").as_str(), "event");
        for bad in ["", "Event", "a,b", "a=b", "a\nb", "-a"] {
            assert_eq!(ContentKind::new(bad), Err(IdError::Invalid), "{bad:?}");
        }
    }

    #[test]
    fn canonical_form_is_sorted_and_independent_of_order() {
        let a = Capabilities::none()
            .allow_read(kind("page"))
            .allow_read(kind("event"))
            .allow_write(PatchField::Slug)
            .allow_write(PatchField::Title);
        let b = Capabilities::none()
            .allow_write(PatchField::Title)
            .allow_read(kind("event"))
            .allow_write(PatchField::Slug)
            .allow_read(kind("page"));
        assert_eq!(a.canonical(), b.canonical());
        assert_eq!(
            a.canonical(),
            "content.read=event,page\ncontent.write=title,slug\n"
        );
        assert_eq!(
            Capabilities::none().canonical(),
            "content.read=\ncontent.write=\n"
        );
    }
}
