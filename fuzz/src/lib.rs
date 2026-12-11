//! Fuzz targets with oracles (P0-14): every target checks a property of the result, not only
//! that nothing panics. The inputs are decoded from raw bytes by [`Bytes`], so no further
//! dependency is needed.
//!
//! The oracles panic on a violation; this is test code, run only by `scripts/fuzz.sh`.

#![forbid(unsafe_code)]

pub mod html;
pub mod link;
pub mod path;
pub mod plain_text;
pub mod rich_text;
pub mod template;

/// A cursor over the fuzzer's bytes. Running out of bytes yields zeros and empty strings, so
/// every input decodes to something.
#[derive(Debug)]
pub struct Bytes<'a> {
    rest: &'a [u8],
}

impl<'a> Bytes<'a> {
    /// A cursor at the start of `data`.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// The next byte, or 0.
    pub fn byte(&mut self) -> u8 {
        match self.rest.split_first() {
            Some((first, rest)) => {
                self.rest = rest;
                *first
            }
            None => 0,
        }
    }

    /// Whether bytes are left.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// A string of up to `max` bytes (length from the next byte), lossily decoded.
    pub fn string(&mut self, max: usize) -> String {
        let len = usize::from(self.byte()).min(max).min(self.rest.len());
        let (head, rest) = self.rest.split_at(len);
        self.rest = rest;
        String::from_utf8_lossy(head).into_owned()
    }

    /// All remaining bytes, lossily decoded.
    pub fn rest(&mut self) -> String {
        let all = core::mem::take(&mut self.rest);
        String::from_utf8_lossy(all).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_never_run_out() {
        let mut bytes = Bytes::new(&[3, b'a', b'b']);
        assert_eq!(bytes.string(10), "ab");
        assert!(bytes.is_empty());
        assert_eq!(bytes.byte(), 0);
        assert_eq!(bytes.string(10), "");
        let mut bytes = Bytes::new(&[200, b'x', b'y', b'z']);
        assert_eq!(bytes.string(2), "xy");
        assert_eq!(bytes.rest(), "z");
    }
}
