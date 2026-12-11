//! Portcullis: the content firewall of BastionCMS.
//!
//! Everything that enters the system is wrapped in [`Untrusted<T>`]. The only way to
//! get a [`Validated<T>`] is a validation function of this crate. Repositories accept
//! `Validated<T>` only (invariant I3), so unchecked data cannot be stored.
//!
//! # Security
//!
//! - `Validated<T>` has a private field and no public constructor. It does not implement
//!   `Default`, `Deserialize` or `From<T>`.
//! - Validation fails closed: anything unexpected is rejected, nothing is silently repaired.
//!
//! The following must not compile:
//!
//! ```compile_fail,E0451
//! use bastioncms_portcullis::Validated;
//! let forged = Validated { value: String::from("<script>alert(1)</script>") };
//! ```
//!
//! The internal constructor is not reachable from outside either:
//!
//! ```compile_fail,E0624
//! use bastioncms_portcullis::Validated;
//! let forged = Validated::new(String::from("<script>alert(1)</script>"));
//! ```
//!
//! A link can only come out of [`validate_link`] or [`validate_page`]:
//!
//! ```compile_fail,E0423
//! use bastioncms_portcullis::SafeLink;
//! let forged = SafeLink(todo!());
//! ```
//!
//! Validated types cannot be deserialized directly, bypassing the firewall. `String` is
//! deserializable, so this would compile if `Validated<T>` had a blanket `Deserialize`:
//!
//! ```compile_fail,E0277
//! use bastioncms_portcullis::Validated;
//! let forged: Validated<String> = serde_json::from_str("\"x\"").unwrap();
//! ```
//!
//! The renderer takes [`PlainText`] and [`SafeLink`] directly, so they must not be
//! deserializable either:
//!
//! ```compile_fail,E0277
//! let forged: bastioncms_portcullis::PlainText = serde_json::from_str("\"<script>\"").unwrap();
//! ```
//!
//! ```compile_fail,E0277
//! let forged: bastioncms_portcullis::SafeLink = serde_json::from_str("\"javascript:x\"").unwrap();
//! ```
//!
//! ```compile_fail,E0277
//! let forged: bastioncms_portcullis::Slug = serde_json::from_str("\"../x\"").unwrap();
//! ```
//!
//! Slugs and external URLs cannot be constructed outside the firewall:
//!
//! ```compile_fail,E0423
//! let forged = bastioncms_portcullis::Slug(String::from("../admin"));
//! ```
//!
//! ```compile_fail,E0423
//! let forged = bastioncms_portcullis::ExternalUrl(todo!());
//! ```
//!
//! A [`PlainText`] can only come out of [`validate_plain_text`]:
//!
//! ```compile_fail,E0423
//! use bastioncms_portcullis::PlainText;
//! let forged = PlainText(String::from("evil\u{202E}"));
//! ```
//!
//! Untrusted input cannot be unwrapped by code outside the firewall, neither through the
//! internal accessor:
//!
//! ```compile_fail,E0624
//! use bastioncms_portcullis::Untrusted;
//! let input = Untrusted::new(String::from("<script>"));
//! let raw: String = input.into_inner();
//! ```
//!
//! nor through the field:
//!
//! ```compile_fail,E0616
//! use bastioncms_portcullis::Untrusted;
//! let input = Untrusted::new(String::from("<script>"));
//! let raw: String = input.0;
//! ```

/// Data that has not passed the firewall yet.
///
/// # Security
///
/// There is deliberately no public accessor for the wrapped value. `Debug` prints only
/// the type name, never the content, so untrusted data (possibly secrets) does not end up
/// in logs by accident.
pub struct Untrusted<T>(T);

impl<T> core::fmt::Debug for Untrusted<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Untrusted(..)")
    }
}

impl<T> Untrusted<T> {
    /// Wraps data from an untrusted source (request, import, extension, external service).
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    fn into_inner(self) -> T {
        self.0
    }
}

/// Data that passed the firewall.
///
/// # Security
///
/// Only functions in this crate construct this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated<T> {
    value: T,
}

impl<T> Validated<T> {
    /// Borrows the validated value.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.value
    }

    /// Takes the validated value out of the wrapper.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.value
    }
}

impl<T> Validated<T> {
    /// Wraps a value that a validation function of this crate has checked.
    const fn new(value: T) -> Self {
        Self { value }
    }
}

/// Why the firewall rejected an input.
///
/// # Security
///
/// The variants are meant for logs and for messages to authenticated editors.
/// They never contain the rejected input itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// Input is larger than the byte limit (before or after normalization).
    TooLarge,
    /// Input has more characters than allowed.
    TooLong,
    /// Input is empty although empty values are not allowed.
    Empty,
    /// Input contains a control character that is not allowed.
    ControlCharacter,
    /// Input contains a bidirectional control character (Trojan Source).
    BidiControl,
    /// Input contains a line break where none is allowed, or a Unicode line separator.
    LineBreak,
    /// Input contains an invisible character (zero-width, tag or filler characters).
    InvisibleCharacter,
    /// Input contains a variation selector although they are not allowed.
    VariationSelector,
    /// Input contains an unassigned, private-use or noncharacter code point.
    UnassignedCharacter,
    /// Input contains more consecutive combining marks than allowed.
    TooManyCombiningMarks,
    /// Input contains a combining mark that would attach to preceding content.
    LeadingCombiningMark,
    /// Input contains a space character other than U+0020.
    UnusualWhitespace,
    /// A link is malformed, relative, or uses a form that is not accepted.
    InvalidLink,
    /// A link uses a scheme outside the allowlist.
    DisallowedScheme,
    /// A link contains a user name or password.
    UserInfoInLink,
    /// A reference points to a page that is not part of the site.
    UnknownReference,
    /// A slug contains characters or hyphens that are not allowed.
    InvalidSlug,
    /// A value is not one of the allowed options.
    NotAnOption,
}

impl core::fmt::Display for Rejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::TooLarge => "input too large",
            Self::TooLong => "input too long",
            Self::Empty => "input must not be empty",
            Self::ControlCharacter => "input contains control characters",
            Self::BidiControl => "input contains bidirectional control characters",
            Self::LineBreak => "input contains a line break that is not allowed",
            Self::InvisibleCharacter => "input contains invisible characters",
            Self::VariationSelector => "input contains variation selectors",
            Self::UnassignedCharacter => "input contains unassigned or private-use characters",
            Self::TooManyCombiningMarks => "input contains too many combining marks",
            Self::LeadingCombiningMark => "input contains a detached combining mark",
            Self::UnusualWhitespace => "input contains unusual space characters",
            Self::InvalidLink => "link is not valid",
            Self::DisallowedScheme => "link scheme is not allowed",
            Self::UserInfoInLink => "link must not contain user information",
            Self::UnknownReference => "referenced page does not exist on this site",
            Self::InvalidSlug => "slug may only contain a-z, 0-9 and single hyphens",
            Self::NotAnOption => "value is not one of the allowed options",
        };
        f.write_str(message)
    }
}

impl core::error::Error for Rejection {}

mod link;
mod page;
mod text;

pub use link::{ExternalUrl, HARD_MAX_LINK_BYTES, LinkTarget, SafeLink, validate_link};
pub use page::{
    DeploymentBase, HARD_MAX_COMBINING_MARKS, HARD_MAX_OPTIONS, HARD_MAX_SLUG_LEN,
    HARD_MAX_TEXT_BYTES, PageField, PageInput, PageRecord, PageRejection, PageSchema,
    PageSchemaSpec, SchemaFingerprint, SchemaVersion, Slug, validate_page,
};
pub use text::{PlainText, Policy, TextLimits, validate_plain_text};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_of_untrusted_data_hides_the_content() {
        let secret = Untrusted::new(String::from("hunter2-not-a-real-secret"));
        let printed = format!("{secret:?}");
        assert_eq!(printed, "Untrusted(..)");
    }
}
