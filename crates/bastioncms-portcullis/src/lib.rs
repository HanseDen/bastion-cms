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
//! Untrusted input cannot be unwrapped by code outside the firewall:
//!
//! ```compile_fail,E0616
//! use bastioncms_portcullis::Untrusted;
//! let input = Untrusted::new(String::from("<script>"));
//! let raw: String = input.0;
//! ```

/// Data that has not passed the firewall yet.
///
/// There is deliberately no public accessor for the wrapped value.
#[derive(Debug)]
pub struct Untrusted<T>(T);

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

/// A single-line or multi-line plain text value (no markup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainText(String);

impl PlainText {
    /// The text as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Limits for a plain text field. The defaults are strict on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextLimits {
    /// Maximum number of Unicode scalar values after trimming.
    pub max_chars: usize,
    /// Maximum input size in bytes, checked before any other processing.
    pub max_bytes: usize,
    /// Whether line breaks (`\n`) are allowed. `\r\n` is normalized to `\n` first.
    pub allow_newlines: bool,
    /// Whether an empty value (after trimming) is accepted.
    pub allow_empty: bool,
}

impl Default for TextLimits {
    fn default() -> Self {
        Self {
            max_chars: 255,
            max_bytes: 1024,
            allow_newlines: false,
            allow_empty: false,
        }
    }
}

/// Why the firewall rejected an input.
///
/// # Security
///
/// The variants are meant for logs and for messages to authenticated editors.
/// They never contain the rejected input itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Input is larger than `max_bytes`.
    TooLarge,
    /// Input has more characters than `max_chars`.
    TooLong,
    /// Input is empty although `allow_empty` is false.
    Empty,
    /// Input contains a control character that is not allowed.
    ControlCharacter,
    /// Input contains a bidirectional override or isolate (Trojan Source).
    BidiControl,
    /// Input contains a line break although `allow_newlines` is false.
    LineBreak,
}

impl core::fmt::Display for Rejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::TooLarge => "input too large",
            Self::TooLong => "input too long",
            Self::Empty => "input must not be empty",
            Self::ControlCharacter => "input contains control characters",
            Self::BidiControl => "input contains bidirectional control characters",
            Self::LineBreak => "input must be a single line",
        };
        f.write_str(message)
    }
}

impl core::error::Error for Rejection {}

/// Bidirectional formatting characters that can make text render differently from
/// how it is stored (CVE-2021-42574, "Trojan Source").
const BIDI_CONTROLS: [char; 9] = [
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

/// Validates a plain text field.
///
/// Steps, in this order: size limit in bytes, line ending normalization, rejection of
/// control and bidi characters, trimming, emptiness and length checks.
///
/// Unicode normalization (NFC) is not done yet; it needs an approved dependency
/// (see task P0-04 in `docs/plan/phase-0.md`).
///
/// # Errors
///
/// Returns a [`Rejection`] for the first rule the input breaks.
pub fn validate_plain_text(
    input: Untrusted<String>,
    limits: &TextLimits,
) -> Result<Validated<PlainText>, Rejection> {
    let raw = input.into_inner();
    if raw.len() > limits.max_bytes {
        return Err(Rejection::TooLarge);
    }

    let normalized = raw.replace("\r\n", "\n");
    for c in normalized.chars() {
        if BIDI_CONTROLS.contains(&c) {
            return Err(Rejection::BidiControl);
        }
        if c == '\n' {
            if !limits.allow_newlines {
                return Err(Rejection::LineBreak);
            }
        } else if c.is_control() && c != '\t' {
            return Err(Rejection::ControlCharacter);
        }
    }

    let trimmed = normalized.trim();
    if trimmed.is_empty() && !limits.allow_empty {
        return Err(Rejection::Empty);
    }
    if trimmed.chars().count() > limits.max_chars {
        return Err(Rejection::TooLong);
    }

    Ok(Validated {
        value: PlainText(trimmed.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(input: &str) -> Result<Validated<PlainText>, Rejection> {
        validate_plain_text(Untrusted::new(input.to_owned()), &TextLimits::default())
    }

    #[test]
    fn accepts_ordinary_text_and_trims_it() {
        let text = check("  Willkommen in Havena  ").unwrap();
        assert_eq!(text.get().as_str(), "Willkommen in Havena");
    }

    #[test]
    fn markup_is_kept_as_text_not_interpreted() {
        // Plain text may contain "<", it is escaped on output, never stripped here.
        let text = check("a < b && <script>").unwrap();
        assert_eq!(text.get().as_str(), "a < b && <script>");
    }

    #[test]
    fn rejects_oversized_input_before_processing() {
        let huge = "a".repeat(TextLimits::default().max_bytes + 1);
        assert_eq!(check(&huge).unwrap_err(), Rejection::TooLarge);
    }

    #[test]
    fn rejects_too_many_characters() {
        let long = "ä".repeat(256); // 512 bytes, fits max_bytes, but 256 chars
        assert_eq!(check(&long).unwrap_err(), Rejection::TooLong);
    }

    #[test]
    fn rejects_empty_and_whitespace_only() {
        assert_eq!(check("").unwrap_err(), Rejection::Empty);
        assert_eq!(check("   \t ").unwrap_err(), Rejection::Empty);
    }

    #[test]
    fn rejects_control_characters() {
        for bad in [
            "nul\0byte",
            "bell\u{7}",
            "esc\u{1b}[31m",
            "del\u{7f}",
            "c1\u{85}",
        ] {
            assert_eq!(
                check(bad).unwrap_err(),
                Rejection::ControlCharacter,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_bidi_controls() {
        assert_eq!(
            check("admin\u{202E}txt.exe").unwrap_err(),
            Rejection::BidiControl
        );
        assert_eq!(check("x\u{2066}y").unwrap_err(), Rejection::BidiControl);
    }

    #[test]
    fn line_breaks_follow_the_limits() {
        assert_eq!(check("a\nb").unwrap_err(), Rejection::LineBreak);
        assert_eq!(check("a\r\nb").unwrap_err(), Rejection::LineBreak);
        let multiline = TextLimits {
            allow_newlines: true,
            ..TextLimits::default()
        };
        let text = validate_plain_text(Untrusted::new("a\r\nb".to_owned()), &multiline).unwrap();
        assert_eq!(text.get().as_str(), "a\nb");
    }

    #[test]
    fn lone_carriage_return_is_a_control_character() {
        assert_eq!(check("a\rb").unwrap_err(), Rejection::ControlCharacter);
    }

    #[test]
    fn rejection_message_does_not_echo_input() {
        let err = check("evil\u{202E}").unwrap_err();
        assert!(!err.to_string().contains("evil"));
    }
}
