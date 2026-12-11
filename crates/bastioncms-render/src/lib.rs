//! Template sandbox and context-aware output encoding of BastionCMS.
//!
//! This crate contains the [`Html`] type, the encoders, the renderer for the rich text AST
//! (task P0-06) and the template sandbox [`Theme`] (task P0-12).
//!
//! # Security
//!
//! This crate is a trust boundary (invariant I2).
//!
//! - [`Html`] can only be constructed in this crate. It has a private field, no public
//!   constructor and no `From`, `Default` or `Deserialize` implementation.
//! - Rich text is a tree of a fixed set of node kinds. Its leaves are already validated
//!   values ([`PlainText`], [`SafeLink`]), so there is no way to put markup into the AST.
//!   All text is escaped on output; the renderer writes only its own tags and attributes.
//! - Depth and number of nodes are limited; exceeding a limit is an error, not a
//!   truncated output (invariant I12).
//! - Every block and every embedded text value is bidi-isolated (`dir="auto"`, `<bdi>`), so
//!   right-to-left text cannot spill into the surrounding page.
//!
//! The following must not compile:
//!
//! ```compile_fail,E0423
//! use bastioncms_render::Html;
//! let forged = Html(String::from("<script>alert(1)</script>"));
//! ```
//!
//! ```compile_fail,E0277
//! use bastioncms_render::Html;
//! let forged: Html = String::from("<script>alert(1)</script>").into();
//! ```

mod template;

pub use template::{
    MAX_TEMPLATE_NAME, TemplateContext, TemplateError, TemplateRenderError, Theme, ThemeLimits,
    check_source,
};

use bastioncms_domain::{PageId, SiteId};
use bastioncms_portcullis::{LinkTarget, PlainText, SafeLink};

/// Maximum nesting depth of a rich text document.
pub const MAX_DEPTH: usize = 16;
/// Maximum number of nodes of a rich text document.
pub const MAX_NODES: usize = 10_000;
/// Maximum size of the rendered HTML of one document in bytes.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// HTML that is safe to embed into a page body.
///
/// # Security
///
/// Only this crate creates values of this type, from escaped text and its own markup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Html(String);

impl Html {
    /// The HTML source.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Escapes text for HTML text content and for quoted attribute values.
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

/// Renders a plain text value as isolated, escaped HTML (`<bdi>…</bdi>`).
#[must_use]
pub fn render_text(text: &PlainText) -> Html {
    let mut out = String::with_capacity(text.as_str().len().saturating_add(11));
    out.push_str("<bdi>");
    escape_into(&mut out, text.as_str());
    out.push_str("</bdi>");
    Html(out)
}

/// Heading levels that editors may use (the page title is the only `h1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadingLevel {
    /// `h2`
    H2,
    /// `h3`
    H3,
    /// `h4`
    H4,
}

impl HeadingLevel {
    const fn tag(self) -> &'static str {
        match self {
            Self::H2 => "h2",
            Self::H3 => "h3",
            Self::H4 => "h4",
        }
    }
}

/// A block of a rich text document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A paragraph.
    Paragraph(Vec<Inline>),
    /// A heading.
    Heading(HeadingLevel, Vec<Inline>),
    /// A list; each item is a sequence of blocks (lists may be nested).
    List {
        /// Numbered (`ol`) or bulleted (`ul`).
        ordered: bool,
        /// The list items.
        items: Vec<Vec<Block>>,
    },
}

/// Inline content of a rich text document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inline {
    /// Validated plain text.
    Text(PlainText),
    /// Strong emphasis.
    Bold(Vec<Inline>),
    /// Emphasis.
    Italic(Vec<Inline>),
    /// A validated link with its label.
    Link(SafeLink, Vec<Inline>),
}

/// A rich text document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RichText(pub Vec<Block>);

/// Resolves internal page references to paths.
///
/// # Security
///
/// Implementations must return paths only for pages of exactly `site` that the current
/// visitor may see (for public delivery: published pages only), and `None` otherwise.
/// The renderer additionally checks the syntax of the path and never asks for pages of
/// another site than the one being rendered.
pub trait LinkResolver {
    /// The path of a page of `site`, for example `/presse/2026`, or `None`.
    fn path(&self, site: SiteId, page: PageId) -> Option<String>;
}

/// Why a document could not be rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RenderError {
    /// The document is nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The document has more than [`MAX_NODES`] nodes.
    TooManyNodes,
    /// The output would be larger than [`MAX_OUTPUT_BYTES`].
    TooLarge,
}

impl core::fmt::Display for RenderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("document cannot be rendered")
    }
}

impl core::error::Error for RenderError {}

/// Whether a resolved internal path is safe to use as `href`: an absolute path of
/// lowercase slug segments, never `//host` or a scheme.
fn is_safe_internal_path(path: &str) -> bool {
    path == "/"
        || (path.starts_with('/')
            && !path.starts_with("//")
            && path.split('/').skip(1).all(|segment| {
                !segment.is_empty()
                    && segment
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            }))
}

struct Renderer<'a> {
    out: String,
    nodes: usize,
    site: SiteId,
    in_link: bool,
    links: &'a dyn LinkResolver,
}

impl Renderer<'_> {
    fn enter(&mut self, depth: usize) -> Result<usize, RenderError> {
        self.check_size()?;
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_NODES {
            return Err(RenderError::TooManyNodes);
        }
        let next = depth.saturating_add(1);
        if next > MAX_DEPTH {
            return Err(RenderError::TooDeep);
        }
        Ok(next)
    }

    fn check_size(&self) -> Result<(), RenderError> {
        if self.out.len() > MAX_OUTPUT_BYTES {
            Err(RenderError::TooLarge)
        } else {
            Ok(())
        }
    }

    fn blocks(&mut self, blocks: &[Block], depth: usize) -> Result<(), RenderError> {
        for block in blocks {
            self.block(block, depth)?;
        }
        Ok(())
    }

    fn block(&mut self, block: &Block, depth: usize) -> Result<(), RenderError> {
        let depth = self.enter(depth)?;
        match block {
            Block::Paragraph(inlines) => {
                self.out.push_str("<p dir=\"auto\">");
                self.inlines(inlines, depth)?;
                self.out.push_str("</p>");
            }
            Block::Heading(level, inlines) => {
                self.out.push('<');
                self.out.push_str(level.tag());
                self.out.push_str(" dir=\"auto\">");
                self.inlines(inlines, depth)?;
                self.out.push_str("</");
                self.out.push_str(level.tag());
                self.out.push('>');
            }
            Block::List { ordered, items } => {
                let tag = if *ordered { "ol" } else { "ul" };
                self.out.push('<');
                self.out.push_str(tag);
                self.out.push_str(" dir=\"auto\">");
                for item in items {
                    let item_depth = self.enter(depth)?;
                    self.out.push_str("<li>");
                    self.blocks(item, item_depth)?;
                    self.out.push_str("</li>");
                }
                self.out.push_str("</");
                self.out.push_str(tag);
                self.out.push('>');
            }
        }
        Ok(())
    }

    fn inlines(&mut self, inlines: &[Inline], depth: usize) -> Result<(), RenderError> {
        for inline in inlines {
            self.inline(inline, depth)?;
        }
        Ok(())
    }

    fn inline(&mut self, inline: &Inline, depth: usize) -> Result<(), RenderError> {
        let depth = self.enter(depth)?;
        match inline {
            Inline::Text(text) => {
                escape_into(&mut self.out, text.as_str());
                self.check_size()?;
            }
            Inline::Bold(children) => self.wrapped("strong", children, depth)?,
            Inline::Italic(children) => self.wrapped("em", children, depth)?,
            Inline::Link(link, children) => self.link(link, children, depth)?,
        }
        Ok(())
    }

    fn wrapped(&mut self, tag: &str, children: &[Inline], depth: usize) -> Result<(), RenderError> {
        self.out.push('<');
        self.out.push_str(tag);
        self.out.push('>');
        self.inlines(children, depth)?;
        self.out.push_str("</");
        self.out.push_str(tag);
        self.out.push('>');
        Ok(())
    }

    fn link(
        &mut self,
        link: &SafeLink,
        children: &[Inline],
        depth: usize,
    ) -> Result<(), RenderError> {
        // A link inside a link would be split up by the HTML parser, so that the DOM no
        // longer matches the document; the inner link is rendered as its label only.
        if self.in_link {
            return self.inlines(children, depth);
        }
        let (href, external) = match link.target() {
            LinkTarget::External(url) => (Some(url.as_str().to_owned()), true),
            LinkTarget::Internal { site, page } => (
                (site == self.site)
                    .then(|| self.links.path(site, page))
                    .flatten()
                    .filter(|path| is_safe_internal_path(path)),
                false,
            ),
        };
        // Fail closed: an internal link without a safe path is rendered as its label only.
        let Some(href) = href else {
            return self.inlines(children, depth);
        };
        self.out.push_str("<a href=\"");
        escape_into(&mut self.out, &href);
        self.out.push('"');
        if external {
            self.out.push_str(" rel=\"noopener noreferrer\"");
        }
        self.out.push('>');
        self.in_link = true;
        let result = self.inlines(children, depth);
        self.in_link = false;
        result?;
        self.out.push_str("</a>");
        Ok(())
    }
}

/// Renders a rich text document of `site` to HTML.
///
/// # Errors
///
/// [`RenderError::TooDeep`], [`RenderError::TooManyNodes`] or [`RenderError::TooLarge`] if
/// a limit is exceeded; no partial output is returned.
pub fn render_rich_text(
    doc: &RichText,
    site: SiteId,
    links: &dyn LinkResolver,
) -> Result<Html, RenderError> {
    let mut renderer = Renderer {
        out: String::new(),
        nodes: 0,
        site,
        in_link: false,
        links,
    };
    renderer.blocks(&doc.0, 0)?;
    renderer.check_size()?;
    Ok(Html(renderer.out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastioncms_domain::PageTree;
    use bastioncms_domain::SiteId;
    use bastioncms_portcullis::{TextLimits, Untrusted, validate_plain_text};

    struct Paths;

    const SITE: SiteId = SiteId::new(1);

    impl LinkResolver for Paths {
        fn path(&self, _site: SiteId, page: PageId) -> Option<String> {
            match page.get() {
                42 => Some("/presse/2026".to_owned()),
                66 => Some("javascript:alert(1)".to_owned()),
                67 => Some("//evil.example/x".to_owned()),
                68 => Some("/a\"onmouseover=\"x".to_owned()),
                _ => None,
            }
        }
    }

    fn text(raw: &str) -> PlainText {
        let limits = TextLimits {
            max_chars: 10_000,
            max_bytes: 10_000,
            ..TextLimits::default()
        };
        validate_plain_text(Untrusted::new(raw.to_owned()), &limits)
            .unwrap()
            .into_inner()
    }

    fn para(raw: &str) -> RichText {
        RichText(vec![Block::Paragraph(vec![Inline::Text(text(raw))])])
    }

    fn render(doc: &RichText) -> String {
        render_rich_text(doc, SITE, &Paths)
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn link(raw: &str) -> SafeLink {
        link_on(SITE, raw)
    }

    fn link_on(site: SiteId, raw: &str) -> SafeLink {
        let mut tree = PageTree::new(site, PageId::new(1));
        for id in [42, 66, 67, 68, 99] {
            tree.insert(PageId::new(id), PageId::new(1)).unwrap();
        }
        bastioncms_portcullis::validate_link(Untrusted::new(raw.to_owned()), 2048, &tree)
            .unwrap()
            .into_inner()
    }

    /// Every tag in the output is one the renderer is allowed to write, and attributes are
    /// limited to `dir`, `href` and `rel`.
    fn assert_only_own_markup(html: &str) {
        const TAGS: [&str; 11] = [
            "p", "h2", "h3", "h4", "ul", "ol", "li", "strong", "em", "a", "bdi",
        ];
        let mut rest = html;
        while let Some(start) = rest.find('<') {
            let after = rest.get(start.saturating_add(1)..).unwrap();
            let end = after.find('>').expect("unterminated tag");
            let tag = after.get(..end).unwrap();
            let tag = tag.strip_prefix('/').unwrap_or(tag);
            let (name, mut attrs) = tag.split_once(' ').unwrap_or((tag, ""));
            assert!(TAGS.contains(&name), "unexpected tag {name:?} in {html}");
            // attributes: key="value" pairs separated by single spaces, no quote in values
            while !attrs.is_empty() {
                let (key, value_and_rest) = attrs.split_once("=\"").expect("attribute syntax");
                assert!(
                    ["dir", "href", "rel"].contains(&key),
                    "attribute {key:?} in {html}"
                );
                let (_value, after_value) =
                    value_and_rest.split_once('"').expect("unterminated value");
                attrs = after_value.strip_prefix(' ').unwrap_or(after_value);
            }
            rest = after.get(end.saturating_add(1)..).unwrap();
        }
    }

    #[test]
    fn renders_blocks_and_inlines() {
        let doc = RichText(vec![
            Block::Heading(HeadingLevel::H2, vec![Inline::Text(text("Titel"))]),
            Block::Paragraph(vec![
                Inline::Text(text("Ein ")),
                Inline::Bold(vec![Inline::Text(text("fetter"))]),
                Inline::Text(text(" und ")),
                Inline::Italic(vec![Inline::Text(text("kursiver"))]),
                Inline::Text(text(" Text")),
            ]),
            Block::List {
                ordered: false,
                items: vec![vec![Block::Paragraph(vec![Inline::Text(text("eins"))])]],
            },
        ]);
        assert_eq!(
            render(&doc),
            "<h2 dir=\"auto\">Titel</h2><p dir=\"auto\">Ein<strong>fetter</strong>und<em>kursiver</em>Text</p>\
             <ul dir=\"auto\"><li><p dir=\"auto\">eins</p></li></ul>"
        );
    }

    #[test]
    fn xss_payloads_in_text_appear_only_escaped() {
        let corpus = [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "\"><svg onload=alert(1)>",
            "'><iframe src=javascript:alert(1)>",
            "&lt;script&gt; already escaped",
            "</p><script>x</script><p>",
            "<a href=\"javascript:alert(1)\">x</a>",
            "{{ 7*7 }} ${7*7} <%= 7*7 %>",
            "<!-- comment --><![CDATA[x]]>",
            "\u{FF1C}script\u{FF1E}",
        ];
        for payload in corpus {
            let html = render(&para(payload));
            assert_only_own_markup(&html);
            assert!(!html.contains("<script"), "{html}");
            assert!(!html.contains("<img"), "{html}");
            assert!(!html.contains("\"><"), "{html}");
        }
        assert_eq!(
            render(&para("<b>&\"'")),
            "<p dir=\"auto\">&lt;b&gt;&amp;&quot;&#39;</p>"
        );
    }

    #[test]
    fn external_links_are_escaped_and_marked() {
        let doc = RichText(vec![Block::Paragraph(vec![Inline::Link(
            link("https://example.org/?a=1&b=\"2\""),
            vec![Inline::Text(text("Beispiel"))],
        )])]);
        let html = render(&doc);
        assert_only_own_markup(&html);
        assert!(
            html.contains("href=\"https://example.org/?a=1&amp;b=%222%22\""),
            "{html}"
        );
        assert!(html.contains("rel=\"noopener noreferrer\""));
    }

    #[test]
    fn internal_links_use_resolved_safe_paths_only() {
        let ok = RichText(vec![Block::Paragraph(vec![Inline::Link(
            link("page:42"),
            vec![Inline::Text(text("Presse"))],
        )])]);
        assert_eq!(
            render(&ok),
            "<p dir=\"auto\"><a href=\"/presse/2026\">Presse</a></p>"
        );
        // resolver returns something dangerous or nothing: label only, no anchor
        for page in ["page:66", "page:67", "page:68", "page:99"] {
            let doc = RichText(vec![Block::Paragraph(vec![Inline::Link(
                link(page),
                vec![Inline::Text(text("Label"))],
            )])]);
            assert_eq!(render(&doc), "<p dir=\"auto\">Label</p>", "{page}");
        }
    }

    #[test]
    fn internal_link_of_another_site_is_rendered_as_label_only() {
        let doc = RichText(vec![Block::Paragraph(vec![Inline::Link(
            link_on(SiteId::new(2), "page:42"),
            vec![Inline::Text(text("Fremd"))],
        )])]);
        assert_eq!(render(&doc), "<p dir=\"auto\">Fremd</p>");
    }

    #[test]
    fn nested_links_produce_a_single_anchor() {
        let inner = Inline::Link(
            link("https://evil.example/"),
            vec![Inline::Text(text("innen"))],
        );
        let doc = RichText(vec![Block::Paragraph(vec![Inline::Link(
            link("https://example.org/"),
            vec![inner],
        )])]);
        let html = render(&doc);
        assert_eq!(html.matches("<a ").count(), 1, "{html}");
        assert!(!html.contains("evil.example"), "{html}");
    }

    #[test]
    fn output_size_is_limited() {
        let quotes = text(&"\"".repeat(10_000)); // 10 KB in, 60 KB out
        let doc = RichText(vec![Block::Paragraph(vec![Inline::Text(quotes); 20])]);
        assert_eq!(
            render_rich_text(&doc, SITE, &Paths),
            Err(RenderError::TooLarge)
        );
    }

    #[test]
    fn plain_text_is_isolated_and_escaped() {
        assert_eq!(
            render_text(&text("\u{5E2}\u{5D1} <b>")).as_str(),
            "<bdi>\u{5E2}\u{5D1} &lt;b&gt;</bdi>"
        );
    }

    #[test]
    fn too_deep_documents_are_rejected() {
        let mut inline = Inline::Text(text("x"));
        for _ in 0..MAX_DEPTH {
            inline = Inline::Bold(vec![inline]);
        }
        let doc = RichText(vec![Block::Paragraph(vec![inline])]);
        assert_eq!(
            render_rich_text(&doc, SITE, &Paths),
            Err(RenderError::TooDeep)
        );
    }

    #[test]
    fn depth_limit_is_inclusive() {
        let mut inline = Inline::Text(text("x"));
        // paragraph (1) + MAX_DEPTH - 2 wrappers + text (1) = MAX_DEPTH
        for _ in 0..MAX_DEPTH.saturating_sub(2) {
            inline = Inline::Bold(vec![inline]);
        }
        let doc = RichText(vec![Block::Paragraph(vec![inline])]);
        assert!(render_rich_text(&doc, SITE, &Paths).is_ok());
    }

    #[test]
    fn nested_lists_count_towards_depth() {
        let mut block = Block::Paragraph(vec![Inline::Text(text("x"))]);
        for _ in 0..MAX_DEPTH {
            block = Block::List {
                ordered: true,
                items: vec![vec![block]],
            };
        }
        assert_eq!(
            render_rich_text(&RichText(vec![block]), SITE, &Paths),
            Err(RenderError::TooDeep)
        );
    }

    #[test]
    fn too_many_nodes_are_rejected() {
        let word = Inline::Text(text("x"));
        let doc = RichText(vec![Block::Paragraph(vec![word; MAX_NODES])]);
        assert_eq!(
            render_rich_text(&doc, SITE, &Paths),
            Err(RenderError::TooManyNodes)
        );
    }

    #[test]
    fn internal_path_check() {
        for good in ["/", "/presse", "/presse/2026", "/a-b/c-1"] {
            assert!(is_safe_internal_path(good), "{good}");
        }
        for bad in [
            "",
            "presse",
            "//evil",
            "/presse/",
            "/a//b",
            "/a/../b",
            "/A",
            "/a b",
            "/a?x",
            "/a#x",
            "javascript:x",
            "/a\"b",
            "/\u{430}",
        ] {
            assert!(!is_safe_internal_path(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod properties {
    use super::*;
    use bastioncms_portcullis::{TextLimits, Untrusted, validate_plain_text};
    use proptest::prelude::*;

    struct NoPaths;

    impl LinkResolver for NoPaths {
        fn path(&self, _site: SiteId, _page: PageId) -> Option<String> {
            None
        }
    }

    fn unescape(html: &str) -> String {
        html.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&")
    }

    proptest! {
        /// Any accepted text renders to exactly one paragraph whose content contains no
        /// markup character and unescapes back to the text.
        #[test]
        fn text_never_becomes_markup(raw in "[<>&\"' a-z=/:;()!-]{1,40}|\\PC{1,40}") {
            if let Ok(text) = validate_plain_text(Untrusted::new(raw), &TextLimits::default()) {
                let text = text.into_inner();
                let doc = RichText(vec![Block::Paragraph(vec![Inline::Text(text.clone())])]);
                let html = render_rich_text(&doc, SiteId::new(1), &NoPaths).unwrap();
                let inner = html
                    .as_str()
                    .strip_prefix("<p dir=\"auto\">")
                    .and_then(|s| s.strip_suffix("</p>"))
                    .unwrap();
                prop_assert!(!inner.contains('<') && !inner.contains('>'));
                prop_assert!(!inner.contains('"') && !inner.contains('\''));
                prop_assert_eq!(unescape(inner), text.as_str());
            }
        }
    }
}
