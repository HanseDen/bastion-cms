//! Template linter and sandbox: a theme the linter accepts never prints a value unescaped.
//!
//! The value carries a private-use marker (U+E000) before `<`. If the template source
//! contains no U+E000 and no escape that could produce it, the raw marker followed by `<`
//! can only come from an unescaped value.

use bastioncms_render::{TemplateContext, Theme, ThemeLimits, check_source};

use crate::Bytes;

const VALUE: &str = "\u{E000}<script>x</script>\"'&";
const RAW: &str = "\u{E000}<";

/// Renders `source` as the only template of a theme with a context holding [`VALUE`], or
/// `None` if the linter, the compiler or the sandbox refuses it.
#[must_use]
pub fn rendered(source: &str) -> Option<String> {
    check_source(source).ok()?;
    let theme = Theme::new(
        vec![("page.html".to_owned(), source.to_owned())],
        ThemeLimits::default(),
    )
    .ok()?;
    let item = TemplateContext::new().text("value", VALUE);
    let context = TemplateContext::new()
        .text("value", VALUE)
        .flag("flag", true)
        .list("items", vec![item.clone(), item]);
    let html = theme.render("page.html", &context).ok()?;
    Some(html.as_str().to_owned())
}

/// Fuzz entry: a template source; rendered with a context holding [`VALUE`].
///
/// # Panics
///
/// If an accepted template prints the value unescaped.
pub fn check(data: &[u8]) {
    let source = Bytes::new(data).rest();
    let Some(html) = rendered(&source) else {
        return;
    };
    let marker_in_source = source.contains('\u{E000}') || source.contains('\\');
    if !marker_in_source {
        assert!(!html.contains(RAW), "unescaped value: {source:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seeds_render_the_value_escaped() {
        // the oracle must not run empty: the seeds are accepted and print the value
        for seed in [
            "<p>{{ value }}</p>",
            "<a title=\"{{ value }}\">x</a>",
            "{% for item in items %}<li>{{ item.value }}</li>{% endfor %}",
            "{% if flag %}<em>{{ value }}</em>{% endif %}",
        ] {
            let html = rendered(seed).unwrap_or_default();
            assert!(html.contains("\u{E000}&lt;script&gt;"), "{seed}: {html}");
        }
    }

    #[test]
    fn typical_templates_pass_the_oracle() {
        for source in [
            "<p>{{ value }}</p>",
            "<a title=\"{{ value }}\">x</a>",
            "{% for item in items %}<li>{{ item.value }}</li>{% endfor %}",
            "{% if flag %}{{ value }}{% endif %}",
            "{{ value|safe }}",
            "<script>{{ value }}</script>",
            "{{",
        ] {
            check(source.as_bytes());
        }
    }
}
