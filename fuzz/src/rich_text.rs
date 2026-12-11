//! `render_rich_text`: whatever document comes in, the output passes [`crate::html::check`],
//! internal links resolve only for the rendered site and only to safe paths.

use bastioncms_domain::{PageId, SiteId};
use bastioncms_portcullis::{TextLimits, Untrusted, validate_plain_text};
use bastioncms_render::{Block, HeadingLevel, Inline, LinkResolver, RichText, render_rich_text};

use crate::Bytes;
use crate::link::{SITE, tree, validate};

/// Decoding stops nesting here, a little beyond the renderer's limit.
const DECODE_DEPTH: usize = bastioncms_render::MAX_DEPTH + 8;

/// Paths for the pages of the fuzz tree, including unsafe ones the renderer must drop.
struct Resolver {
    rendered: SiteId,
}

impl LinkResolver for Resolver {
    fn path(&self, site: SiteId, page: PageId) -> Option<String> {
        assert_eq!(site, self.rendered, "asked for a page of another site");
        match page.get() {
            1 => Some("/".to_owned()),
            2 => Some("/presse/2026".to_owned()),
            3 => Some("//evil.example".to_owned()),
            4 => Some("/a\" onmouseover=\"x".to_owned()),
            _ => None,
        }
    }
}

struct Decoder<'a> {
    bytes: Bytes<'a>,
    limits: TextLimits,
}

impl Decoder<'_> {
    fn blocks(&mut self, depth: usize) -> Vec<Block> {
        let count = self.bytes.byte() % 4;
        (0..count).map(|_| self.block(depth + 1)).collect()
    }

    fn block(&mut self, depth: usize) -> Block {
        if depth > DECODE_DEPTH {
            return Block::Paragraph(Vec::new());
        }
        match self.bytes.byte() % 5 {
            0 | 1 => Block::Paragraph(self.inlines(depth)),
            2 => Block::Heading(
                [HeadingLevel::H2, HeadingLevel::H3, HeadingLevel::H4]
                    [usize::from(self.bytes.byte() % 3)],
                self.inlines(depth),
            ),
            _ => {
                let ordered = self.bytes.byte().is_multiple_of(2);
                let count = self.bytes.byte() % 4;
                let items = (0..count).map(|_| self.blocks(depth + 1)).collect();
                Block::List { ordered, items }
            }
        }
    }

    fn inlines(&mut self, depth: usize) -> Vec<Inline> {
        let count = self.bytes.byte() % 4;
        (0..count).map(|_| self.inline(depth + 1)).collect()
    }

    fn inline(&mut self, depth: usize) -> Inline {
        if depth > DECODE_DEPTH {
            return self.text();
        }
        match self.bytes.byte() % 4 {
            0 => self.text(),
            1 => Inline::Bold(self.inlines(depth)),
            2 => Inline::Italic(self.inlines(depth)),
            _ => {
                let raw = if self.bytes.byte().is_multiple_of(2) {
                    format!("page:{}", self.bytes.byte() % 6)
                } else {
                    self.bytes.string(64)
                };
                match validate(raw, 2048, &tree()) {
                    Some(link) => Inline::Link(link, self.inlines(depth)),
                    None => self.text(),
                }
            }
        }
    }

    fn text(&mut self) -> Inline {
        let raw = self.bytes.string(48);
        let text = validate_plain_text(Untrusted::new(raw), &self.limits)
            .or_else(|_| validate_plain_text(Untrusted::new("x".to_owned()), &self.limits));
        match text {
            Ok(text) => Inline::Text(text.into_inner()),
            Err(_) => Inline::Bold(Vec::new()),
        }
    }
}

/// Fuzz entry: the first byte selects the rendered site, the rest is the document.
///
/// # Panics
///
/// If rendered output breaks the renderer's contract.
pub fn check(data: &[u8]) {
    let mut bytes = Bytes::new(data);
    let rendered = if bytes.byte().is_multiple_of(4) {
        SiteId::new(2)
    } else {
        SITE
    };
    let mut decoder = Decoder {
        bytes,
        limits: TextLimits::default(),
    };
    let doc = RichText(decoder.blocks(0));
    let Ok(html) = render_rich_text(&doc, rendered, &Resolver { rendered }) else {
        return;
    };
    let html = html.as_str();
    if let Err(violation) = crate::html::check(html) {
        panic!("{violation:?} in {html}");
    }
    // the unsafe paths of the resolver never get through (text may contain anything)
    assert!(
        !html.contains("href=\"//") && !html.contains("href=\"/a&quot;"),
        "{html}"
    );
    if rendered != SITE {
        assert!(
            !html.contains("href=\"/"),
            "internal link of another site: {html}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_documents_pass_the_oracle() {
        // paragraph with a link to page 2, a link to page 3 (unsafe path), and text
        check(&[1, 1, 0, 3, 3, 0, 2, 3, 0, 3, 0, 0, 1, b'a', 3, 0, 4]);
        check(&[0, 3, 3, 0, 3, 0, 2, 0, 5, b'<', b'b', b'>', b'&', b'"']);
        // deeply nested lists end at the decoder's limit
        let mut nested = vec![1];
        nested.extend([1, 3, 0, 1].repeat(40));
        check(&nested);
        check(&[]);
    }

    #[test]
    fn the_decoder_reaches_links_and_text() {
        // the oracle must not run empty: a decoded document renders a safe internal link
        let mut decoder = Decoder {
            bytes: Bytes::new(&[1, 1, 1, 3, 0, 2, 1, 0, 1, b'a']),
            limits: TextLimits::default(),
        };
        let doc = RichText(decoder.blocks(0));
        let html = render_rich_text(&doc, SITE, &Resolver { rendered: SITE }).unwrap();
        assert_eq!(
            html.as_str(),
            "<p dir=\"auto\"><a href=\"/presse/2026\">a</a></p>"
        );
    }
}
