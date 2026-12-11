//! Oracle for HTML produced by the rich text renderer: only allowlisted tags and attributes,
//! balanced, no nested links, every `&` an entity the encoder emits, every `href` safe.

/// Why rendered HTML breaks the renderer's contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A `<` without a closing `>`.
    UnclosedTag,
    /// A tag outside the allowlist.
    Tag(String),
    /// An attribute outside the allowlist, or with a wrong value.
    Attribute(String),
    /// A closing tag that does not match the open one, or tags left open.
    Unbalanced,
    /// A link inside a link.
    NestedLink,
    /// A `>` or quote in text, or an `&` that does not start an emitted entity.
    Text(String),
    /// An `href` that is neither an allowed scheme nor a safe internal path.
    Href(String),
}

const TAGS: [&str; 11] = [
    "p", "h2", "h3", "h4", "ul", "ol", "li", "strong", "em", "a", "bdi",
];
const ENTITIES: [&str; 5] = ["&amp;", "&lt;", "&gt;", "&quot;", "&#39;"];

/// Checks `html` against the contract of `render_rich_text`.
///
/// # Errors
///
/// The first [`Violation`].
pub fn check(html: &str) -> Result<(), Violation> {
    let mut open: Vec<&str> = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        text(rest.get(..start).unwrap_or_default())?;
        let after = rest.get(start + 1..).unwrap_or_default();
        let end = after.find('>').ok_or(Violation::UnclosedTag)?;
        let tag = after.get(..end).unwrap_or_default();
        rest = after.get(end + 1..).unwrap_or_default();
        if let Some(name) = tag.strip_prefix('/') {
            if open.pop() != Some(name) {
                return Err(Violation::Unbalanced);
            }
            continue;
        }
        let (name, attributes) = tag.split_once(' ').unwrap_or((tag, ""));
        if !TAGS.contains(&name) {
            return Err(Violation::Tag(name.to_owned()));
        }
        if name == "a" && open.contains(&"a") {
            return Err(Violation::NestedLink);
        }
        check_attributes(name, attributes)?;
        open.push(name);
    }
    text(rest)?;
    if open.is_empty() {
        Ok(())
    } else {
        Err(Violation::Unbalanced)
    }
}

fn text(text: &str) -> Result<(), Violation> {
    if text.contains(['>', '"', '\'']) {
        return Err(Violation::Text(text.to_owned()));
    }
    for (index, _) in text.match_indices('&') {
        let tail = text.get(index..).unwrap_or_default();
        if !ENTITIES.iter().any(|entity| tail.starts_with(entity)) {
            return Err(Violation::Text(text.to_owned()));
        }
    }
    Ok(())
}

fn check_attributes(name: &str, attributes: &str) -> Result<(), Violation> {
    let mut rest = attributes;
    while !rest.is_empty() {
        let (key, value_and_rest) = rest
            .split_once("=\"")
            .ok_or_else(|| Violation::Attribute(rest.to_owned()))?;
        let (value, after) = value_and_rest
            .split_once('"')
            .ok_or_else(|| Violation::Attribute(rest.to_owned()))?;
        text(value).map_err(|_| Violation::Attribute(value.to_owned()))?;
        match (name, key) {
            (_, "dir") if value == "auto" => {}
            ("a", "rel") if value == "noopener noreferrer" => {}
            ("a", "href") if safe_href(value) => {}
            ("a", "href") => return Err(Violation::Href(value.to_owned())),
            _ => return Err(Violation::Attribute(format!("{key}={value}"))),
        }
        rest = after.strip_prefix(' ').unwrap_or(after);
        if !after.is_empty() && !after.starts_with(' ') {
            return Err(Violation::Attribute(after.to_owned()));
        }
    }
    Ok(())
}

fn safe_href(href: &str) -> bool {
    let external = ["https://", "mailto:", "tel:"]
        .iter()
        .any(|scheme| href.starts_with(scheme));
    let internal = href == "/"
        || (href.starts_with('/')
            && href.split('/').skip(1).all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }));
    external || internal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_shapes_pass() {
        for html in [
            "",
            "<p dir=\"auto\">a &amp; b &lt;x&gt; &quot; &#39;</p>",
            "<ul dir=\"auto\"><li><p dir=\"auto\"><strong><em>x</em></strong></p></li></ul>",
            "<p dir=\"auto\"><a href=\"https://example.org/?a=1&amp;b=2\" rel=\"noopener noreferrer\">x</a></p>",
            "<h2 dir=\"auto\"><a href=\"/presse/2026\">P</a></h2>",
            "<bdi>t</bdi>",
        ] {
            assert_eq!(check(html), Ok(()), "{html}");
        }
    }

    #[test]
    fn violations_are_found() {
        for html in [
            "<script>x</script>",
            "<p onclick=\"x\">a</p>",
            "<p dir=\"rtl\">a</p>",
            "<p dir=\"auto\">a",
            "<p dir=\"auto\">a</em>",
            "a > b",
            "a & b",
            "<p dir=\"auto\">\"</p>",
            "<a href=\"javascript:alert(1)\">x</a>",
            "<a href=\"//evil.example\">x</a>",
            "<a href=\"/x\"><a href=\"/y\">x</a></a>",
            "<p dir=\"auto\"",
            "<p dir=\"auto\"x>a</p>",
            "<em rel=\"noopener noreferrer\">a</em>",
        ] {
            assert!(check(html).is_err(), "{html}");
        }
    }
}
