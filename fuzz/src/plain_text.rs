//! `validate_plain_text`: accepted values are idempotent, trimmed, within the limits and free
//! of control characters other than the allowed line break and tab.

use bastioncms_portcullis::{Policy, TextLimits, Untrusted, validate_plain_text};

use crate::Bytes;

/// The limits a field may use: the default and one with every optional character allowed.
fn limits(choice: u8) -> TextLimits {
    let mut limits = TextLimits::default();
    if choice % 2 == 1 {
        limits.newlines = Policy::Allow;
        limits.tabs = Policy::Allow;
        limits.joiners = Policy::Allow;
        limits.variation_selectors = Policy::Allow;
        limits.empty = Policy::Allow;
    }
    limits
}

/// Fuzz entry: first byte selects the limits, the rest is the input.
///
/// # Panics
///
/// If an accepted value breaks a guarantee of `validate_plain_text`.
pub fn check(data: &[u8]) {
    let mut bytes = Bytes::new(data);
    let limits = limits(bytes.byte());
    let raw = bytes.rest();
    let Ok(accepted) = validate_plain_text(Untrusted::new(raw), &limits) else {
        return;
    };
    let value = accepted.get().as_str();
    assert!(value.len() <= limits.max_bytes, "too large");
    assert!(value.chars().count() <= limits.max_chars, "too long");
    assert_eq!(value, value.trim(), "not trimmed");
    for c in value.chars() {
        let allowed = (c == '\n' && limits.newlines == Policy::Allow)
            || (c == '\t' && limits.tabs == Policy::Allow);
        assert!(!c.is_control() || allowed, "control character {c:?}");
        assert!(
            !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'),
            "bidi control {c:?}"
        );
    }
    let again = validate_plain_text(Untrusted::new(value.to_owned()), &limits);
    assert_eq!(
        again.as_ref().map(|v| v.get().as_str()),
        Ok(value),
        "not idempotent"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typical_inputs_pass_the_oracle() {
        for input in [
            &b"\x00Hallo Welt"[..],
            b"\x01 Zeile\r\nzwei\t ",
            b"\x00e\xcc\x81",
            b"\x00\xe2\x80\xaeevil",
            b"\x01\xf0\x9f\x91\xa9\xe2\x80\x8d\xf0\x9f\x92\xbb",
            b"",
        ] {
            check(input);
        }
        // the oracle must not run empty
        let accepted = validate_plain_text(Untrusted::new("Hallo".to_owned()), &limits(0));
        assert!(accepted.is_ok());
    }
}
