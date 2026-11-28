//! Validation of plain text fields (titles, teasers, labels).
//!
//! # Security
//!
//! The steps run in a fixed order, so that nothing dangerous can appear after a check:
//!
//! 1. byte limit on the raw input (before any allocation-heavy work),
//! 2. normalization: `\r\n` to `\n`, then Unicode NFC,
//! 3. byte limit again (NFC may grow the text by a bounded factor),
//! 4. checks of every character on its own: control characters, bidi controls, line
//!    breaks, tabs, every `Default_Ignorable_Code_Point` and other invisible characters,
//!    variation selectors, unassigned, private-use and noncharacter code points,
//! 5. trimming of surrounding white space,
//! 6. emptiness and length checks,
//! 7. checks of characters in their context: combining marks must follow a visible base
//!    character, joiners (ZWJ, ZWNJ) must stand between two visible characters, variation
//!    selectors must directly follow a suitable base character (at most one per base), and
//!    the number of marks and joiners attached to one base character is limited.
//!
//! Only two groups of invisible characters can be allowed at all, and only in the
//! positions where they have a legitimate use: the zero width joiner between two emoji or
//! after a virama, the zero width non-joiner between letters of Arabic-script or Indic
//! blocks or after a virama, U+FE0E and U+FE0F directly after an emoji-capable base, and
//! U+E0100 to U+E01EF directly after a CJK ideograph. Spaces other than U+0020 are always
//! rejected, because they look the same and would make look-alike values.
//!
//! The result is NFC, contains no rejected character and is idempotent: validating an
//! accepted value again yields the same value. Concatenating two accepted values is not
//! necessarily NFC.
//!
//! Homoglyphs (for example Cyrillic `а` instead of Latin `a`) are not rejected in plain
//! text: they are legitimate in multilingual content. NFC only unifies canonically
//! equivalent spellings (`e` + combining acute and `é`). Homoglyph warnings for domains
//! belong to link validation. Isolating right-to-left text when it is embedded in a page
//! (`<bdi>` or `dir="auto"`) is a task of the renderer.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::{
    canonical_combining_class, is_combining_mark, is_public_assigned,
};

use crate::{Rejection, Untrusted, Validated};

/// A single-line or multi-line plain text value (no markup).
///
/// # Security
///
/// Only [`validate_plain_text`] creates values of this type, so every `PlainText` satisfies
/// the guarantees listed in the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainText(String);

impl PlainText {
    /// The text as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a kind of content is permitted. The default is [`Policy::Deny`] (invariant I5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    /// The content is rejected.
    #[default]
    Deny,
    /// The content is accepted.
    Allow,
}

impl Policy {
    const fn allows(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Limits for a plain text field. The defaults are strict on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextLimits {
    /// Maximum number of Unicode scalar values after trimming.
    pub max_chars: usize,
    /// Maximum size in bytes, checked on the raw input and again after normalization.
    pub max_bytes: usize,
    /// Line breaks (`\n`). `\r\n` is normalized to `\n` first.
    /// Other line separators (`\r`, U+0085, U+2028, U+2029) are always rejected.
    pub newlines: Policy,
    /// Horizontal tabs (`\t`).
    pub tabs: Policy,
    /// Empty values (after trimming).
    pub empty: Policy,
    /// Zero width joiner (U+200D) and zero width non-joiner (U+200C), only between two
    /// visible characters. Other zero-width characters are always rejected.
    pub joiners: Policy,
    /// Variation selectors U+FE0E and U+FE0F (after a base character) and ideographic
    /// variation selectors U+E0100 to U+E01EF (after a CJK ideograph), at most one per base
    /// character. U+FE00 to U+FE0D are always rejected.
    pub variation_selectors: Policy,
    /// Maximum number of combining marks, variation selectors and joiners attached to one
    /// base character (protection against "Zalgo" text and hidden payloads).
    pub max_combining_marks: usize,
}

impl Default for TextLimits {
    fn default() -> Self {
        Self {
            max_chars: 255,
            max_bytes: 1024,
            newlines: Policy::Deny,
            tabs: Policy::Deny,
            empty: Policy::Deny,
            joiners: Policy::Deny,
            variation_selectors: Policy::Deny,
            max_combining_marks: 4,
        }
    }
}

/// Bidirectional formatting characters (property `Bidi_Control`) that can make text
/// render differently from how it is stored (CVE-2021-42574, "Trojan Source").
const BIDI_CONTROLS: [char; 12] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

const ZWNJ: char = '\u{200C}';
const ZWJ: char = '\u{200D}';

fn is_joiner(c: char) -> bool {
    c == ZWNJ || c == ZWJ
}

/// Variation selectors that may be allowed: text and emoji presentation selectors.
fn is_presentation_selector(c: char) -> bool {
    matches!(c, '\u{FE0E}' | '\u{FE0F}')
}

/// Ideographic variation selectors (only meaningful after CJK ideographs).
fn is_ideographic_selector(c: char) -> bool {
    matches!(c, '\u{E0100}'..='\u{E01EF}')
}

/// Property `Default_Ignorable_Code_Point` (Unicode `DerivedCoreProperties.txt`,
/// unchanged since Unicode 9.0). These characters are not displayed.
fn is_default_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Blank, placeholder and format characters that are not default ignorable but have no
/// use in plain text fields.
fn is_blank_or_format(c: char) -> bool {
    matches!(
        c,
        // Braille pattern blank
        '\u{2800}'
        // interlinear annotation characters and object replacement character
        | '\u{FFF9}'..='\u{FFFC}'
        // prepended concatenation marks and other format characters (category Cf) that
        // attach to whatever follows the value
        | '\u{0600}'..='\u{0605}'
        | '\u{06DD}'
        | '\u{070F}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08E2}'
        | '\u{110BD}'
        | '\u{110CD}'
        | '\u{13430}'..='\u{1345F}'
    )
}

/// Characters that can carry an emoji presentation selector (an approximation of
/// `Emoji` without the keycap bases, which are handled by [`is_keycap_base`]).
fn is_emoji_base(c: char) -> bool {
    is_pictographic(c)
        || matches!(
            c,
            '\u{00A9}'
                | '\u{00AE}'
                | '\u{203C}'
                | '\u{2049}'
                | '\u{2122}'
                | '\u{2139}'
                | '\u{2194}'..='\u{21AA}'
                | '\u{231A}'..='\u{23FF}'
                | '\u{24C2}'
                | '\u{25AA}'..='\u{25FE}'
                | '\u{2934}'..='\u{2935}'
                | '\u{2B05}'..='\u{2B55}'
                | '\u{3030}'
                | '\u{303D}'
                | '\u{3297}'
                | '\u{3299}'
        )
}

/// Pictographs that take part in emoji ZWJ sequences.
fn is_pictographic(c: char) -> bool {
    matches!(c, '\u{2600}'..='\u{27BF}' | '\u{1F000}'..='\u{1FAFF}')
}

/// Bases of keycap sequences (`1` + U+FE0F + U+20E3).
fn is_keycap_base(c: char) -> bool {
    matches!(c, '#' | '*' | '0'..='9')
}

const COMBINING_KEYCAP: char = '\u{20E3}';

/// Arabic-script and Indic blocks, where the zero width non-joiner is used.
fn uses_non_joiner(c: char) -> bool {
    matches!(
        c,
        '\u{0600}'..='\u{06FF}'
            | '\u{0750}'..='\u{077F}'
            | '\u{08A0}'..='\u{08FF}'
            | '\u{0900}'..='\u{0DFF}'
            | '\u{FB50}'..='\u{FDFF}'
            | '\u{FE70}'..='\u{FEFF}'
    )
}

/// Virama (canonical combining class 9), after which joiners shape Indic conjuncts.
fn is_virama(c: char) -> bool {
    canonical_combining_class(c) == 9
}

/// Whether a joiner between `previous`, `last_base` (the last non-attaching character
/// before it) and `next` is used the way it is meant to be.
fn joiner_is_legitimate(
    joiner: char,
    previous: Option<char>,
    last_base: Option<char>,
    next: Option<char>,
) -> bool {
    let Some(next) = next else {
        return false;
    };
    if attaches_to_base(next) || next.is_whitespace() {
        return false;
    }
    let letter = |c: char| c.is_alphabetic() && uses_non_joiner(c);
    let after_virama = previous.is_some_and(is_virama) && letter(next);
    if joiner == ZWJ {
        let emoji = last_base.is_some_and(is_pictographic)
            && previous.is_some_and(|p| !is_joiner(p))
            && is_pictographic(next);
        emoji || after_virama
    } else {
        let script = previous.is_some_and(letter) && letter(next);
        script || after_virama
    }
}

fn is_line_separator(c: char) -> bool {
    matches!(c, '\u{2028}' | '\u{2029}')
}

/// CJK unified and compatibility ideographs (bases for ideographic variation selectors).
fn is_cjk_ideograph(c: char) -> bool {
    matches!(
        c,
        '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{20000}'..='\u{3FFFF}'
    )
}

/// A mark or other character that attaches to the preceding base character.
fn attaches_to_base(c: char) -> bool {
    is_combining_mark(c) || is_joiner(c)
}

/// Checks one character of the normalized text on its own.
fn check_char(c: char, limits: &TextLimits) -> Result<(), Rejection> {
    if BIDI_CONTROLS.contains(&c) {
        return Err(Rejection::BidiControl);
    }
    if c == '\n' {
        return allow_or(limits.newlines, Rejection::LineBreak);
    }
    if is_line_separator(c) {
        return Err(Rejection::LineBreak);
    }
    if c == '\t' {
        return allow_or(limits.tabs, Rejection::ControlCharacter);
    }
    if c.is_control() {
        return Err(Rejection::ControlCharacter);
    }
    if is_joiner(c) {
        return allow_or(limits.joiners, Rejection::InvisibleCharacter);
    }
    if is_presentation_selector(c) || is_ideographic_selector(c) {
        return allow_or(limits.variation_selectors, Rejection::VariationSelector);
    }
    if matches!(c, '\u{FE00}'..='\u{FE0D}') {
        return Err(Rejection::VariationSelector);
    }
    if c.is_whitespace() && c != ' ' {
        // Other spaces look like U+0020 and would make look-alike values.
        return Err(Rejection::UnusualWhitespace);
    }
    if is_default_ignorable(c) || is_blank_or_format(c) {
        return Err(Rejection::InvisibleCharacter);
    }
    if !is_public_assigned(c) {
        return Err(Rejection::UnassignedCharacter);
    }
    Ok(())
}

fn allow_or(policy: Policy, rejection: Rejection) -> Result<(), Rejection> {
    if policy.allows() {
        Ok(())
    } else {
        Err(rejection)
    }
}

/// Checks characters in their context. `text` is already trimmed and every character
/// passed [`check_char`].
fn check_context(text: &str, limits: &TextLimits) -> Result<(), Rejection> {
    let mut previous: Option<char> = None;
    let mut last_base: Option<char> = None;
    let mut attached: usize = 0;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // The base character directly before `c`, if `c` follows it without anything in
        // between.
        let direct_base = previous.filter(|p| !attaches_to_base(*p) && !p.is_whitespace());
        if is_joiner(c) {
            if !joiner_is_legitimate(c, previous, last_base, chars.peek().copied()) {
                return Err(Rejection::InvisibleCharacter);
            }
        } else if is_presentation_selector(c) {
            let keycap =
                direct_base.is_some_and(is_keycap_base) && chars.peek() == Some(&COMBINING_KEYCAP);
            if !direct_base.is_some_and(is_emoji_base) && !keycap {
                return Err(Rejection::VariationSelector);
            }
        } else if is_ideographic_selector(c) {
            if !direct_base.is_some_and(is_cjk_ideograph) {
                return Err(Rejection::VariationSelector);
            }
        } else if is_combining_mark(c) {
            let detached = previous.is_none_or(|p| p.is_whitespace() || is_joiner(p));
            if detached {
                return Err(Rejection::LeadingCombiningMark);
            }
        }

        if attaches_to_base(c) {
            attached = attached.saturating_add(1);
            if attached > limits.max_combining_marks {
                return Err(Rejection::TooManyCombiningMarks);
            }
        } else {
            attached = 0;
            last_base = Some(c);
        }
        previous = Some(c);
    }
    Ok(())
}

/// Validates a plain text field.
///
/// See the module documentation for the order of the steps and the guarantees of the result.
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

    let normalized: String = raw.replace("\r\n", "\n").nfc().collect();
    if normalized.len() > limits.max_bytes {
        return Err(Rejection::TooLarge);
    }

    for c in normalized.chars() {
        check_char(c, limits)?;
    }

    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return if limits.empty.allows() {
            Ok(Validated::new(PlainText(String::new())))
        } else {
            Err(Rejection::Empty)
        };
    }
    if trimmed.chars().count() > limits.max_chars {
        return Err(Rejection::TooLong);
    }
    check_context(trimmed, limits)?;

    Ok(Validated::new(PlainText(trimmed.to_owned())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(input: &str) -> Result<Validated<PlainText>, Rejection> {
        validate_plain_text(Untrusted::new(input.to_owned()), &TextLimits::default())
    }

    fn check_with(input: &str, limits: &TextLimits) -> Result<Validated<PlainText>, Rejection> {
        validate_plain_text(Untrusted::new(input.to_owned()), limits)
    }

    fn accepted(input: &str) -> String {
        check(input).unwrap().get().as_str().to_owned()
    }

    /// Limits with every optional character group allowed.
    fn permissive() -> TextLimits {
        TextLimits {
            newlines: Policy::Allow,
            tabs: Policy::Allow,
            joiners: Policy::Allow,
            variation_selectors: Policy::Allow,
            ..TextLimits::default()
        }
    }

    #[test]
    fn accepts_ordinary_text_and_trims_it() {
        assert_eq!(accepted("  Willkommen in Havena  "), "Willkommen in Havena");
    }

    #[test]
    fn markup_is_kept_as_text_not_interpreted() {
        // Plain text may contain "<", it is escaped on output, never stripped here.
        assert_eq!(accepted("a < b && <script>"), "a < b && <script>");
    }

    #[test]
    fn accepts_multilingual_text() {
        for text in [
            "Größe",
            "Ελληνικά",
            "日本語のタイトル",
            "עברית",
            "العربية",
            "Tiếng Việt",
            "हिन्दी",
        ] {
            assert_eq!(accepted(text), text, "{text:?}");
        }
    }

    // --- size limits -------------------------------------------------------------------

    #[test]
    fn rejects_oversized_input_before_processing() {
        let huge = "a".repeat(TextLimits::default().max_bytes + 1);
        assert_eq!(check(&huge).unwrap_err(), Rejection::TooLarge);
    }

    #[test]
    fn byte_limit_is_inclusive() {
        let limits = TextLimits {
            max_chars: 10_000,
            ..TextLimits::default()
        };
        let exact = "a".repeat(limits.max_bytes);
        assert!(check_with(&exact, &limits).is_ok());
    }

    #[test]
    fn rejects_input_that_grows_beyond_the_byte_limit_during_normalization() {
        // U+FB2C (Hebrew shin with dagesh and shin dot) is 3 bytes and decomposes under NFC
        // into three characters of 2 bytes each (it is a composition exclusion).
        let one = "\u{FB2C}";
        let grown: String = one.nfc().collect();
        assert!(
            grown.len() > one.len(),
            "test assumption: NFC grows this character"
        );
        let limits = TextLimits {
            max_bytes: one.len(),
            ..TextLimits::default()
        };
        assert_eq!(check_with(one, &limits).unwrap_err(), Rejection::TooLarge);
    }

    #[test]
    fn rejects_too_many_characters() {
        let long = "ä".repeat(256); // 512 bytes, fits max_bytes, but 256 chars
        assert_eq!(check(&long).unwrap_err(), Rejection::TooLong);
    }

    #[test]
    fn char_limit_is_inclusive() {
        let exact = "ä".repeat(255);
        assert!(check(&exact).is_ok());
    }

    #[test]
    fn length_is_counted_after_normalization() {
        // 255 times "a" + combining ring above: 510 chars raw, 255 chars after NFC ("å").
        let decomposed = "a\u{30A}".repeat(255);
        assert_eq!(accepted(&decomposed), "å".repeat(255));
    }

    // --- empty values ------------------------------------------------------------------

    #[test]
    fn rejects_empty_and_whitespace_only() {
        assert_eq!(check("").unwrap_err(), Rejection::Empty);
        assert_eq!(check("    ").unwrap_err(), Rejection::Empty);
        assert_eq!(
            check("\u{3000}\u{A0}").unwrap_err(),
            Rejection::UnusualWhitespace
        );
    }

    #[test]
    fn empty_is_accepted_only_when_allowed() {
        let limits = TextLimits {
            empty: Policy::Allow,
            ..TextLimits::default()
        };
        assert_eq!(check_with("   ", &limits).unwrap().get().as_str(), "");
    }

    #[test]
    fn visually_empty_values_are_rejected_even_with_permissive_limits() {
        for bad in [
            "\u{200B}",
            "\u{200D}",
            "\u{200C}",
            "\u{2800}",
            " \u{2800} ",
            "\u{FE0F}",
            "\u{3164}",
            "\u{A0}",
        ] {
            assert!(check_with(bad, &permissive()).is_err(), "{bad:?}");
        }
    }

    // --- control, bidi, tab and line break characters ----------------------------------

    #[test]
    fn rejects_control_characters() {
        for bad in [
            "nul\0byte",
            "bell\u{7}",
            "esc\u{1b}[31m",
            "del\u{7f}",
            "c1\u{85}",
            "c1\u{9b}31m",
        ] {
            assert_eq!(
                check(bad).unwrap_err(),
                Rejection::ControlCharacter,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn tabs_follow_the_limits() {
        assert_eq!(check("a\tb").unwrap_err(), Rejection::ControlCharacter);
        let limits = TextLimits {
            tabs: Policy::Allow,
            ..TextLimits::default()
        };
        assert_eq!(check_with("a\tb", &limits).unwrap().get().as_str(), "a\tb");
    }

    #[test]
    fn rejects_bidi_controls_including_implicit_marks() {
        for bad in [
            "admin\u{202E}txt.exe",
            "x\u{2066}y",
            "x\u{2069}y",
            "x\u{200E}y",
            "x\u{200F}y",
            "x\u{061C}y",
        ] {
            assert_eq!(
                check_with(bad, &permissive()).unwrap_err(),
                Rejection::BidiControl,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn line_breaks_follow_the_limits() {
        assert_eq!(check("a\nb").unwrap_err(), Rejection::LineBreak);
        assert_eq!(check("a\r\nb").unwrap_err(), Rejection::LineBreak);
        let multiline = TextLimits {
            newlines: Policy::Allow,
            ..TextLimits::default()
        };
        assert_eq!(
            check_with("a\r\nb", &multiline).unwrap().get().as_str(),
            "a\nb"
        );
    }

    #[test]
    fn unicode_line_separators_are_always_rejected() {
        for bad in ["a\u{2028}b", "a\u{2029}b"] {
            assert_eq!(
                check_with(bad, &permissive()).unwrap_err(),
                Rejection::LineBreak
            );
        }
    }

    #[test]
    fn lone_carriage_return_is_a_control_character() {
        assert_eq!(check("a\rb").unwrap_err(), Rejection::ControlCharacter);
    }

    // --- invisible characters ----------------------------------------------------------

    #[test]
    fn rejects_joiners_by_default() {
        for bad in ["a\u{200C}b", "a\u{200D}b"] {
            assert_eq!(
                check(bad).unwrap_err(),
                Rejection::InvisibleCharacter,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn joiners_are_accepted_between_visible_characters_when_allowed() {
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let heart_on_fire = "\u{2764}\u{FE0F}\u{200D}\u{1F525}";
        let persian = "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}";
        for text in [family, heart_on_fire, persian] {
            assert_eq!(
                check_with(text, &permissive()).unwrap().get().as_str(),
                text,
                "{text:?}"
            );
        }
    }

    #[test]
    fn joiners_and_selectors_are_rejected_between_ordinary_letters() {
        for bad in [
            "ad\u{200D}min",
            "pay\u{200C}pal",
            "a\u{FE0F}dmin",
            "a\u{FE0E}",
            "\u{1F468}\u{200D}a",
            "a\u{200D}\u{1F468}",
            "\u{0645}\u{200C}a",
            // digits and symbols are no emoji bases outside keycap sequences
            "1\u{200D}2",
            "20\u{200D}26",
            "1\u{FE0F}",
            "2\u{FE0F}0\u{FE0E}2",
            "#\u{200D}1",
            "\u{A9}\u{200D}\u{A9}",
            // the non-joiner only between letters, not digits or punctuation
            "\u{661}\u{200C}\u{662}",
            "\u{645}\u{200C}\u{60C}",
        ] {
            assert!(check_with(bad, &permissive()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn indic_conjunct_with_joiner_is_accepted() {
        let conjunct = "\u{0915}\u{094D}\u{200D}\u{0937}";
        assert_eq!(
            check_with(conjunct, &permissive()).unwrap().get().as_str(),
            conjunct
        );
    }

    #[test]
    fn rejects_spaces_other_than_the_ascii_space() {
        for bad in [
            "Max\u{A0}Mustermann",
            "a\u{2009}b",
            "a\u{3000}b",
            "a\u{202F}b",
            "a\u{1680}b",
            "a\u{205F}b",
        ] {
            assert_eq!(
                check_with(bad, &permissive()).unwrap_err(),
                Rejection::UnusualWhitespace,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_prepended_concatenation_marks() {
        for bad in [
            "abc\u{0600}",
            "a\u{06DD}b",
            "a\u{070F}b",
            "a\u{110BD}",
            "a\u{13430}b",
        ] {
            assert_eq!(
                check_with(bad, &permissive()).unwrap_err(),
                Rejection::InvisibleCharacter,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn joiners_are_rejected_at_the_edges_and_next_to_marks_or_space() {
        for bad in [
            "\u{200D}admin",
            "admin\u{200D}",
            "\u{200C}admin",
            "a\u{200D}\u{200D}b",
            "a \u{200D}b",
            "a\u{200D} b",
            "\u{200D}\u{301}abc",
            "a\u{200D}\u{301}",
        ] {
            assert!(check_with(bad, &permissive()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn always_rejects_other_zero_width_and_invisible_characters() {
        // "hi" followed by the tag characters for "ignore" (ASCII smuggling).
        let smuggled = "hi\u{E0069}\u{E0067}\u{E006E}\u{E006F}\u{E0072}\u{E0065}";
        for bad in [
            smuggled,
            "pay\u{200B}pal",
            "admin\u{2060}",
            "\u{FEFF}admin",
            "pay\u{00AD}pal",
            "a\u{180E}b",
            "a\u{180B}b",
            "a\u{17B4}b",
            "a\u{034F}b",
            "a\u{2062}b",
            "a\u{3164}b",
            "a\u{FFFC}b",
            "a\u{206B}b",
            "a\u{1BCA0}b",
            "a\u{1D173}b",
            "a\u{2800}b",
        ] {
            assert_eq!(
                check_with(bad, &permissive()).unwrap_err(),
                Rejection::InvisibleCharacter,
                "{bad:?}"
            );
        }
    }

    // --- variation selectors -----------------------------------------------------------

    #[test]
    fn variation_selectors_follow_the_limits() {
        assert_eq!(
            check("\u{2764}\u{FE0F}").unwrap_err(),
            Rejection::VariationSelector
        );
        assert_eq!(
            check("\u{845B}\u{E0100}").unwrap_err(),
            Rejection::VariationSelector
        );
        assert!(check_with("\u{2764}\u{FE0F}", &permissive()).is_ok());
        assert!(check_with("\u{845B}\u{E0100}", &permissive()).is_ok());
        // keycap: digit, emoji presentation selector, combining enclosing keycap
        assert!(check_with("1\u{FE0F}\u{20E3}", &permissive()).is_ok());
        assert!(check_with("#\u{FE0F}\u{20E3}", &permissive()).is_ok());
        assert!(check_with("\u{A9}\u{FE0F}", &permissive()).is_ok());
    }

    #[test]
    fn variation_selectors_need_a_suitable_base_and_appear_once() {
        for bad in [
            "a\u{FE00}",         // standardized variation selectors are never needed
            "a\u{FE0E}\u{FE0F}", // two selectors on one base (hidden payload)
            "a\u{E0100}",        // ideographic selector after a Latin letter
            "\u{845B}\u{E0100}\u{E0101}",
            "a \u{FE0F}",         // selector after white space
            "a\u{200D}\u{FE0F}b", // selector after a joiner
        ] {
            assert!(check_with(bad, &permissive()).is_err(), "{bad:?}");
        }
    }

    // --- unassigned and private-use code points ----------------------------------------

    #[test]
    fn rejects_private_use_and_unassigned_code_points() {
        for bad in [
            "a\u{E000}b",   // private use area
            "a\u{F8FF}b",   // private use area (Apple logo on some systems)
            "a\u{10FFFD}b", // supplementary private use area
            "a\u{FFFF}b",   // noncharacter
            "a\u{FDD0}b",   // noncharacter
            "a\u{50000}b",  // unassigned plane
        ] {
            assert_eq!(
                check(bad).unwrap_err(),
                Rejection::UnassignedCharacter,
                "{bad:?}"
            );
        }
    }

    // --- combining marks ---------------------------------------------------------------

    #[test]
    fn rejects_runs_of_combining_marks() {
        let zalgo = format!("a{}", "\u{0336}".repeat(5));
        assert_eq!(check(&zalgo).unwrap_err(), Rejection::TooManyCombiningMarks);
        let allowed = format!("a{}", "\u{0336}".repeat(4));
        assert!(check(&allowed).is_ok());
    }

    #[test]
    fn combining_mark_runs_are_counted_after_composition() {
        // "a" + ring above composes to "å"; four further marks stay within the limit.
        let text = format!("a\u{30A}{}", "\u{0336}".repeat(4));
        assert!(check(&text).is_ok());
    }

    #[test]
    fn joiners_do_not_reset_the_combining_mark_limit() {
        let stacked = format!("a{}", "\u{0336}\u{0336}\u{200D}".repeat(50));
        assert!(check_with(&stacked, &permissive()).is_err());
        let selectors = format!("a{}", "\u{FE0F}\u{200D}".repeat(10));
        assert!(check_with(&selectors, &permissive()).is_err());
    }

    #[test]
    fn rejects_detached_combining_marks() {
        let multiline = permissive();
        for bad in [
            "\u{301}abc",
            " \u{301}abc",
            "ab \u{301}c",
            "abc\n\u{301}d",
            "a\t\u{301}b",
        ] {
            assert_eq!(
                check_with(bad, &multiline).unwrap_err(),
                Rejection::LeadingCombiningMark,
                "{bad:?}"
            );
        }
    }

    // --- normalization and homoglyphs --------------------------------------------------

    #[test]
    fn canonically_equivalent_spellings_become_identical() {
        assert_eq!(accepted("Cafe\u{301}"), accepted("Caf\u{E9}"));
        assert_eq!(accepted("\u{212B}ngstr\u{F6}m"), "\u{C5}ngstr\u{F6}m"); // Angstrom sign
        assert_eq!(accepted("\u{1100}\u{1161}"), "\u{AC00}"); // Hangul jamo compose
    }

    #[test]
    fn compatibility_characters_are_not_folded() {
        // NFC keeps ligatures and full-width letters; only canonical equivalence is unified.
        assert_eq!(accepted("\u{FB01}le"), "\u{FB01}le");
        assert_eq!(accepted("\u{FF21}dmin"), "\u{FF21}dmin");
    }

    #[test]
    fn homoglyphs_stay_distinguishable() {
        // Latin "paypal" and the same word with Cyrillic "а" (U+0430) are both valid text,
        // but they never become equal through validation.
        let latin = accepted("paypal");
        let mixed = accepted("p\u{430}yp\u{430}l");
        assert_ne!(latin, mixed);
    }

    #[test]
    fn homoglyph_combined_with_invisible_character_is_rejected() {
        assert_eq!(
            check("p\u{430}y\u{200B}pal").unwrap_err(),
            Rejection::InvisibleCharacter
        );
    }

    // --- error messages ----------------------------------------------------------------

    #[test]
    fn rejection_message_does_not_echo_input() {
        let err = check("evil\u{202E}").unwrap_err();
        assert!(!err.to_string().contains("evil"));
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use proptest::prelude::*;
    use unicode_normalization::is_nfc;

    /// Independent oracle: `Default_Ignorable_Code_Point` ranges copied separately from
    /// Unicode `DerivedCoreProperties.txt`, plus `Bidi_Control`. Deliberately not shared
    /// with the implementation, so that a gap in one list shows up as a test failure.
    const ORACLE_INVISIBLE: &[(u32, u32)] = &[
        (0x00AD, 0x00AD),
        (0x034F, 0x034F),
        (0x061C, 0x061C),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x206F),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1_BCA0, 0x1_BCA3),
        (0x1_D173, 0x1_D17A),
        (0xE_0000, 0xE_0FFF),
    ];

    fn oracle_invisible(c: char) -> bool {
        let v = u32::from(c);
        ORACLE_INVISIBLE.iter().any(|&(lo, hi)| lo <= v && v <= hi)
    }

    /// The only invisible characters that may ever appear in accepted output.
    fn oracle_permitted_invisible(c: char, limits: &TextLimits) -> bool {
        (limits.joiners == Policy::Allow && matches!(c, '\u{200C}' | '\u{200D}'))
            || (limits.variation_selectors == Policy::Allow
                && matches!(c, '\u{FE0E}' | '\u{FE0F}' | '\u{E0100}'..='\u{E01EF}'))
    }

    /// Characters that are likely to break naive validation.
    fn tricky_char() -> impl Strategy<Value = char> {
        prop_oneof![
            any::<char>(),
            prop::sample::select(vec![
                '\0',
                '\t',
                '\n',
                '\r',
                '\u{85}',
                '\u{AD}',
                '\u{202E}',
                '\u{2066}',
                '\u{200B}',
                '\u{200C}',
                '\u{200D}',
                '\u{FEFF}',
                '\u{FE00}',
                '\u{FE0F}',
                '\u{E0041}',
                '\u{E0100}',
                '\u{301}',
                '\u{30A}',
                '\u{336}',
                '\u{2028}',
                '\u{2800}',
                '\u{A0}',
                '\u{3000}',
                '\u{FB2C}',
                '1',
                '2',
                '#',
                '\u{20E3}',
                '\u{A9}',
                '\u{661}',
                '\u{645}',
                '\u{212B}',
                '\u{430}',
                '\u{845B}',
                '\u{1F468}',
                'a',
                'e',
                ' ',
            ]),
        ]
    }

    fn tricky_string() -> impl Strategy<Value = String> {
        prop::collection::vec(tricky_char(), 0..64).prop_map(|chars| chars.into_iter().collect())
    }

    /// Words made of ordinary letters of several scripts, separated by single spaces.
    fn ordinary_text() -> impl Strategy<Value = String> {
        let letter = prop::sample::select(vec![
            'a', 'z', 'ä', 'ß', 'é', 'ł', 'α', 'ω', 'ж', 'я', 'ש', 'ب', 'क', '日', '本', 'ア',
            '한', '1', '9', '-', '.', '!',
        ]);
        let word = prop::collection::vec(letter, 1..8)
            .prop_map(|chars| chars.into_iter().collect::<String>());
        prop::collection::vec(word, 1..10).prop_map(|words| words.join(" "))
    }

    fn any_policy() -> impl Strategy<Value = Policy> {
        prop_oneof![Just(Policy::Deny), Just(Policy::Allow)]
    }

    fn any_limits() -> impl Strategy<Value = TextLimits> {
        (
            (1_usize..80, 1_usize..300),
            (any_policy(), any_policy(), any_policy()),
            (any_policy(), any_policy()),
            0_usize..6,
        )
            .prop_map(
                |(
                    (max_chars, max_bytes),
                    (newlines, tabs, empty),
                    (joiners, variation_selectors),
                    marks,
                )| TextLimits {
                    max_chars,
                    max_bytes,
                    newlines,
                    tabs,
                    empty,
                    joiners,
                    variation_selectors,
                    max_combining_marks: marks,
                },
            )
    }

    proptest! {
        #[test]
        fn accepted_output_satisfies_all_guarantees(input in tricky_string(), limits in any_limits()) {
            if let Ok(text) = validate_plain_text(Untrusted::new(input), &limits) {
                let out = text.get().as_str();
                prop_assert!(is_nfc(out));
                prop_assert!(out.len() <= limits.max_bytes);
                prop_assert!(out.chars().count() <= limits.max_chars);
                prop_assert_eq!(out, out.trim());
                if limits.empty == Policy::Deny {
                    prop_assert!(!out.is_empty());
                }
                for c in out.chars() {
                    let allowed_control = (c == '\t' && limits.tabs == Policy::Allow)
                        || (c == '\n' && limits.newlines == Policy::Allow);
                    prop_assert!(!c.is_control() || allowed_control, "control {:?}", c);
                    prop_assert!(!matches!(c, '\u{2028}' | '\u{2029}'), "separator {:?}", c);
                    prop_assert!(
                        !oracle_invisible(c) || oracle_permitted_invisible(c, &limits),
                        "invisible {:?}", c
                    );
                    prop_assert!(is_public_assigned(c), "unassigned {:?}", c);
                }
                if let Some(first) = out.chars().next() {
                    prop_assert!(!is_combining_mark(first) && !oracle_invisible(first));
                }
                // context guarantees (independent of check_context)
                let chars: Vec<char> = out.chars().collect();
                let mut run = 0_usize;
                for (i, &c) in chars.iter().enumerate() {
                    let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
                    let next = chars.get(i.saturating_add(1)).copied();
                    if matches!(c, '\u{200C}' | '\u{200D}') {
                        prop_assert!(prev.is_some_and(|p| !p.is_whitespace()), "joiner after space");
                        prop_assert!(next.is_some_and(|n| !n.is_whitespace() && !is_combining_mark(n)), "joiner before mark");
                    }
                    if matches!(c, '\u{FE0E}' | '\u{FE0F}') {
                        prop_assert!(prev.is_some_and(|p| !is_combining_mark(p) && !p.is_whitespace() && !matches!(p, '\u{200C}' | '\u{200D}')), "selector without base");
                    }
                    if is_combining_mark(c) || matches!(c, '\u{200C}' | '\u{200D}') {
                        run = run.saturating_add(1);
                        prop_assert!(run <= limits.max_combining_marks, "too many attached");
                    } else {
                        run = 0;
                    }
                    prop_assert!(!c.is_whitespace() || matches!(c, ' ' | '\n' | '\t'), "unusual space");
                    // independent oracle: invisible joiners and selectors never sit between
                    // ASCII characters, except in a keycap sequence
                    if matches!(c, '\u{200C}' | '\u{200D}' | '\u{FE0E}' | '\u{FE0F}') {
                        let keycap = next == Some('\u{20E3}');
                        let ascii_before = prev.is_some_and(|p| p.is_ascii());
                        let ascii_after = next.is_none_or(|n| n.is_ascii());
                        prop_assert!(keycap || !(ascii_before && ascii_after), "between ASCII");
                    }
                    prop_assert!(!matches!(c, '\u{0600}'..='\u{0605}' | '\u{2800}'), "format or blank");
                }
                if let Some(last) = out.chars().last() {
                    prop_assert!(!is_joiner(last), "joiner at the end");
                }
            }
        }

        #[test]
        fn validation_is_idempotent(input in tricky_string(), limits in any_limits()) {
            if let Ok(first) = validate_plain_text(Untrusted::new(input), &limits) {
                let again = validate_plain_text(Untrusted::new(first.get().as_str().to_owned()), &limits);
                prop_assert_eq!(again.as_ref().map(Validated::get), Ok(first.get()));
            }
        }

        #[test]
        fn canonically_equivalent_inputs_give_the_same_result(input in tricky_string()) {
            let limits = TextLimits { max_bytes: 4096, ..permissive_limits() };
            let nfc: String = input.nfc().collect();
            let nfd: String = input.nfd().collect();
            let a = validate_plain_text(Untrusted::new(nfc), &limits);
            let b = validate_plain_text(Untrusted::new(nfd), &limits);
            prop_assert_eq!(a, b);
        }

        #[test]
        fn ordinary_text_is_always_accepted_unchanged(text in ordinary_text()) {
            let result = validate_plain_text(Untrusted::new(text.clone()), &TextLimits::default());
            prop_assert_eq!(result.as_ref().map(|v| v.get().as_str()), Ok(text.as_str()));
        }

        #[test]
        fn never_panics_on_arbitrary_input(input in any::<String>(), limits in any_limits()) {
            let _ = validate_plain_text(Untrusted::new(input), &limits);
        }
    }

    fn permissive_limits() -> TextLimits {
        TextLimits {
            newlines: Policy::Allow,
            tabs: Policy::Allow,
            joiners: Policy::Allow,
            variation_selectors: Policy::Allow,
            ..TextLimits::default()
        }
    }
}
