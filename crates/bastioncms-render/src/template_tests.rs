//! Tests of the template sandbox (P0-12). Negative tests first: what a template must not do.

use super::*;

fn theme(templates: &[(&str, &str)]) -> Result<Theme, TemplateError> {
    Theme::new(
        templates
            .iter()
            .map(|(name, source)| ((*name).to_owned(), (*source).to_owned()))
            .collect(),
        ThemeLimits::default(),
    )
}

fn one(source: &str) -> Result<Theme, TemplateError> {
    theme(&[("page.html", source)])
}

fn render(theme: &Theme, context: &TemplateContext) -> Result<String, TemplateRenderError> {
    theme
        .render("page.html", context)
        .map(|html| html.as_str().to_owned())
}

// --- escaping cannot be switched off ------------------------------------------------------

#[test]
fn safe_filter_and_relatives_do_not_load() {
    for source in [
        "{{ value|safe }}",
        "{{ value | safe }}",
        "{{- value|safe -}}",
        "{{ value|e }}",
        "{{ value|escape }}",
        "{{ value|tojson }}",
        "{{ value|upper }}",
        "{% if value|safe %}x{% endif %}",
        "{% for x in items|reverse %}{% endfor %}",
        "{% filter safe %}{{ value }}{% endfilter %}",
        "{% autoescape false %}{{ value }}{% endautoescape %}",
        "{% raw %}<b>{% endraw %}",
        "{% set x = value %}{{ x }}",
        "{% set x %}{{ value }}{% endset %}",
        "{% macro m() %}{% endmacro %}",
        "{% import 'other.html' as o %}",
        "{% from 'other.html' import m %}",
        "{% with x = value %}{% endwith %}",
        "{% do value %}",
    ] {
        let refused = one(source).err();
        assert!(
            matches!(
                refused,
                Some(TemplateError::ForbiddenExpression | TemplateError::ForbiddenTag)
            ),
            "{source:?} -> {refused:?}"
        );
    }
}

#[test]
fn values_are_escaped_and_only_crate_html_is_inserted_as_is() {
    let theme = one("<p title=\"{{ value }}\">{{ value }}</p>{{ html_body }}").unwrap();
    let body = crate::render_text(
        &bastioncms_portcullis::validate_plain_text(
            bastioncms_portcullis::Untrusted::new("<i>kursiv</i>".to_owned()),
            &bastioncms_portcullis::TextLimits::default(),
        )
        .unwrap()
        .into_inner(),
    );
    let context = TemplateContext::new()
        .text("value", "<script>alert(\"x\")</script>")
        .html("body", &body);
    let output = render(&theme, &context).unwrap();
    assert!(!output.contains("<script>"), "{output}");
    assert!(output.contains("&lt;script&gt;"), "{output}");
    assert!(!output.contains("title=\"<"), "{output}");
    assert!(
        !output.contains("<i>"),
        "the Html value was escaped when it was made: {output}"
    );
}

#[test]
fn string_building_operators_are_refused() {
    for source in [
        "{{ a ~ b }}",
        "{{ a + b }}",
        "{{ 'x' * 100000000 }}",
        "{{ a - 1 }}",
        "{{ a / 2 }}",
        "{{ a % 2 }}",
        "{{ a ** 2 }}",
        "{{ range(10) }}",
        "{{ loop.cycle('a', 'b') }}",
        "{{ {'a': 1} }}",
        "{{ a[1:] }}",
        "{% if (a) %}{% endif %}",
    ] {
        assert_eq!(
            one(source).err(),
            Some(TemplateError::ForbiddenExpression),
            "{source:?}"
        );
    }
}

#[test]
fn allowed_expressions_work() {
    let theme = one(
        "{% for item in items %}<li class=\"{{ item.kind }}\">{{ item.title }}</li>{% else %}leer{% endfor %}\
         {% if flag and not other %}ja{% elif other %}nein{% endif %}\
         {% if items[0].title == 'A' %}erstes{% endif %}{# Kommentar mit |safe #}",
    )
    .unwrap();
    let context = TemplateContext::new()
        .list(
            "items",
            vec![
                TemplateContext::new().text("kind", "a").text("title", "A"),
                TemplateContext::new()
                    .text("kind", "b")
                    .text("title", "<B>"),
            ],
        )
        .flag("flag", true)
        .flag("other", false);
    assert_eq!(
        render(&theme, &context).unwrap(),
        "<li class=\"a\">A</li><li class=\"b\">&lt;B&gt;</li>jaerstes"
    );
}

#[test]
fn undefined_values_are_errors() {
    let theme = one("{{ missing }}").unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new()),
        Err(TemplateRenderError::Failed)
    );
}

// --- no files outside the theme ---------------------------------------------------------

#[test]
fn include_outside_the_theme_is_refused() {
    for source in [
        "{% include \"../../etc/passwd\" %}",
        "{% include '/etc/passwd' %}",
        "{% include \"partials/../../x.html\" %}",
        "{% include name %}",
        "{% include \"a.html\" ignore missing %}",
        "{% include [\"a.html\", \"b.html\"] %}",
        "{% extends \"../base.html\" %}",
        "{% include \"Head.html\" %}",
    ] {
        assert_eq!(
            one(source).err(),
            Some(TemplateError::ForbiddenTag),
            "{source:?}"
        );
    }
}

#[test]
fn include_of_a_template_of_the_theme_works() {
    let theme = theme(&[
        (
            "page.html",
            "<main>{% include \"partials/head.html\" %}</main>",
        ),
        ("partials/head.html", "<h1>{{ title }}</h1>"),
    ])
    .unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new().text("title", "Hallo")).unwrap(),
        "<main><h1>Hallo</h1></main>"
    );
    // a well-formed name of a template that does not exist fails when rendering
    let missing = one("{% include \"nope.html\" %}").unwrap();
    assert_eq!(
        render(&missing, &TemplateContext::new()),
        Err(TemplateRenderError::UnknownTemplate)
    );
    assert_eq!(
        theme.render("other.html", &TemplateContext::new()),
        Err(TemplateRenderError::UnknownTemplate)
    );
}

#[test]
fn extends_and_blocks_work() {
    let theme = theme(&[
        (
            "base.html",
            "<body>{% block content %}{% endblock %}</body>",
        ),
        (
            "page.html",
            "{% extends \"base.html\" %}{% block content %}{{ title }}{% endblock %}",
        ),
    ])
    .unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new().text("title", "T")).unwrap(),
        "<body>T</body>"
    );
}

#[test]
fn template_names_follow_the_rules() {
    for good in ["page.html", "partials/head.html", "a-b_c/d1.html"] {
        assert_eq!(check_name(good), Ok(()), "{good}");
    }
    for bad in [
        "",
        "page",
        ".html",
        "../page.html",
        "/page.html",
        "a//b.html",
        "A.html",
        "a b.html",
        "a\\b.html",
        "page.html.txt",
        "ä.html",
        &format!("{}.html", "a".repeat(MAX_TEMPLATE_NAME)),
    ] {
        assert_eq!(check_name(bad), Err(TemplateError::InvalidName), "{bad:?}");
    }
    assert_eq!(
        theme(&[("../x.html", "x")]).err(),
        Some(TemplateError::InvalidName)
    );
    assert_eq!(
        theme(&[("a.html", "x"), ("a.html", "y")]).err(),
        Some(TemplateError::Duplicate)
    );
}

// --- limits -------------------------------------------------------------------------------

#[test]
fn endless_recursion_is_stopped() {
    let theme = theme(&[
        ("page.html", "{% include \"loop.html\" %}"),
        ("loop.html", "x{% include \"loop.html\" %}"),
    ])
    .unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new()),
        Err(TemplateRenderError::Limit)
    );
}

#[test]
fn fuel_and_output_are_limited() {
    let items: Vec<TemplateContext> = (0..2000)
        .map(|_| TemplateContext::new().text("t", "abcdefghij"))
        .collect();
    let source = "{% for a in items %}{% for b in items %}{{ b.t }}{% endfor %}{% endfor %}";
    let theme = one(source).unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new().list("items", items.clone())),
        Err(TemplateRenderError::Limit)
    );

    let small_output = Theme::new(
        vec![(
            "page.html".to_owned(),
            "{% for b in items %}{{ b.t }}{% endfor %}".to_owned(),
        )],
        ThemeLimits::default().tighten_output_bytes(1000),
    )
    .unwrap();
    assert_eq!(
        render(&small_output, &TemplateContext::new().list("items", items)),
        Err(TemplateRenderError::OutputTooLarge)
    );
}

#[test]
fn theme_size_is_limited_and_limits_only_tighten() {
    let limits = ThemeLimits::default()
        .tighten_template_bytes(10)
        .tighten_templates(1)
        .tighten_fuel(10);
    assert_eq!(
        Theme::new(vec![("a.html".to_owned(), "x".repeat(11))], limits).err(),
        Some(TemplateError::TooLarge)
    );
    assert_eq!(
        Theme::new(
            vec![
                ("a.html".to_owned(), "x".to_owned()),
                ("b.html".to_owned(), "y".to_owned())
            ],
            limits
        )
        .err(),
        Some(TemplateError::TooMany)
    );
    // loosening is ignored
    let looser = limits
        .tighten_template_bytes(1_000_000)
        .tighten_templates(1000)
        .tighten_fuel(u64::MAX)
        .tighten_output_bytes(usize::MAX);
    assert_eq!(looser.max_template_bytes, 10);
    assert_eq!(looser.max_templates, 1);
    assert_eq!(looser.fuel, 10);
    assert_eq!(
        looser.max_output_bytes,
        ThemeLimits::default().max_output_bytes
    );
}

// --- the linter ---------------------------------------------------------------------------

#[test]
fn linter_finds_scripts_and_event_handlers() {
    let cases: &[(&str, TemplateError)] = &[
        ("<script>alert(1)</script>", TemplateError::ForbiddenElement),
        ("<SCRIPT src=x></SCRIPT>", TemplateError::ForbiddenElement),
        (
            "<svg><script>1</script></svg>",
            TemplateError::ForbiddenElement,
        ),
        ("<style>body{}</style>", TemplateError::ForbiddenElement),
        (
            "<iframe srcdoc=\"x\"></iframe>",
            TemplateError::ForbiddenElement,
        ),
        ("<object data=x></object>", TemplateError::ForbiddenElement),
        ("<base href=\"/\">", TemplateError::ForbiddenElement),
        (
            "<button onclick=\"go()\">",
            TemplateError::ForbiddenAttribute,
        ),
        (
            "<img src=\"a.png\" ONERROR=\"x\">",
            TemplateError::ForbiddenAttribute,
        ),
        ("<body onload>", TemplateError::ForbiddenAttribute),
        ("<a\nonmouseover='x'>", TemplateError::ForbiddenAttribute),
        ("<div srcdoc=\"x\">", TemplateError::ForbiddenAttribute),
        ("<a href=\"javascript:alert(1)\">", TemplateError::ScriptUrl),
        (
            "<a href=\"  JaVa\tScRiPt:alert(1)\">",
            TemplateError::ScriptUrl,
        ),
        (
            "<a href=\"javascript&#58;alert(1)\">",
            TemplateError::ScriptUrl,
        ),
        ("<a href=javascript:alert(1)>", TemplateError::ScriptUrl),
        ("<img src=\"data:text/html,x\">", TemplateError::ScriptUrl),
        ("<form action=\"vbscript:x\">", TemplateError::ScriptUrl),
        ("<div title=\"javascript:x\">", TemplateError::ScriptUrl),
        (
            "<meta http-equiv=\"refresh\" content=\"0;url=https://example.org/\">",
            TemplateError::ForbiddenAttribute,
        ),
    ];
    for (source, expected) in cases {
        assert_eq!(one(source).err(), Some(*expected), "{source:?}");
    }
}

#[test]
fn linter_refuses_expressions_where_escaping_does_not_help() {
    for source in [
        "<a {{ attr }}>",
        "<a {{ attr }}=\"x\">",
        "<img src={{ url }}>",
        "<a href=\"{{ url }}\">",
        "<img src=\"/img/{{ name }}.png\">",
        "<div style=\"color: {{ color }}\">",
        "<{{ tag }}>",
        "<{% if x %}script{% endif %}>",
        "<scr{{ part }}ipt>",
        "<scr{% if x %}{% endif %}ipt>",
        "<a on{% if x %}{% endif %}click=\"x\">",
        "<a hre{% if x %}{% endif %}f=\"javascript:x\">",
        "<a cla{% if x %}{% endif %}ss=\"a\">",
        "<a title={% if x %}a{% endif %}>",
        "<a {% include \"attrs.html\" %}>",
        "<a href=\"x\" title=\"y\"",
        "<div {% block attrs %}{% endblock %}>",
    ] {
        assert_eq!(
            one(source).err(),
            Some(TemplateError::UnsafePosition),
            "{source:?}"
        );
    }
}

/// Templates the check accepts; also the corpus of the round-trip test.
const HARMLESS: [&str; 10] = [
    "<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\"><title>{{ t }}</title></head></html>",
    "{% if active %}<a href=\"/impressum\" class=\"nav active\">I</a>{% else %}<a href=\"/impressum\" class=\"nav\">I</a>{% endif %}",
    "<img src=\"/logo.png\" alt=\"{{ alt }}\">",
    "<p data-kind='{{ kind }}' class=\"{{ kind }}\">{{ text }}</p>",
    "{# Hinweis für Theme-Autoren #}<p>a < b</p>",
    "<input type=checkbox checked>",
    "<button type=\"submit\" disabled>OK</button>",
    "<p>Ein Link zu https://example.org/ steht im Text</p>",
    "<a href=\"https://example.org/?a=b\">extern</a><br/><textarea>{{ text }} b</textarea>",
    "<ul>{% for item in items %}<li>{{ item.title }}</li>{% endfor %}</ul>{{ html_body }}",
];

#[test]
fn harmless_markup_passes_the_linter() {
    for source in HARMLESS {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
}

#[test]
fn rendered_output_passes_the_check_again() {
    // Review P0-12: what the browser gets must be what the check saw. For every accepted
    // template and every combination of flags, the output itself must pass the check.
    let body = crate::render_text(
        &bastioncms_portcullis::validate_plain_text(
            bastioncms_portcullis::Untrusted::new("Text".to_owned()),
            &bastioncms_portcullis::TextLimits::default(),
        )
        .unwrap()
        .into_inner(),
    );
    for source in HARMLESS {
        let theme = one(source).unwrap();
        for (active, other) in [(false, false), (false, true), (true, false), (true, true)] {
            let context = TemplateContext::new()
                .flag("active", active)
                .flag("other", other)
                .text("t", "<script>")
                .text("alt", "\" onerror=\"x")
                .text("kind", "' onclick='x")
                .text("text", "</textarea><script>")
                .list(
                    "items",
                    vec![TemplateContext::new().text("title", "<img src=x onerror=y>")],
                )
                .html("body", &body);
            let output = render(&theme, &context).unwrap();
            assert_eq!(check_source(&output), Ok(()), "{source:?} -> {output:?}");
        }
    }
}

#[test]
fn linter_sees_what_minijinja_outputs() {
    // Review P0-12, K1: comments, whitespace control and constructs after `<` or `<!`
    for source in [
        "<{# #}script>alert(1)<{# #}/script>",
        "<{# #}img src=x onerror=alert(1)>",
        "< {%- if true %}{% endif %}script>alert(1)",
        "<img src=x o{# -#} nerror=alert(1)>",
        "<a o {#- -#} nclick=\"alert(1)\">x</a>",
        "<!-- -{# #}-><script>alert(1)</script> -->",
        "<!{# #}-- <a title=\"--><script>\">",
        "{{- x }}",
        "{{ x -}}",
        "{%- if x %}{% endif %}",
        "{% if x +%}{% endif %}",
        "{#- c #}",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
}

#[test]
fn branches_must_start_and_end_in_text() {
    // Review P0-12, K2
    for source in [
        "{% if false %}<!--{% endif %}<script>alert(1)</script>{% if false %}-->{% endif %}",
        "<b {% if false %}title='{% endif %}><script>alert(1)</script><b x='>",
        "<a {% if false %}title='{% else %}onclick=\"alert(1)\"{% endif %}{% if false %}'{% endif %}>x</a>",
        "<a href=\"javascript{% if false %}x{% endif %}:alert(1)\">x</a>",
        "<a href {% if false %}x{% endif %}=\"{{ url }}\">x</a>",
        "<a class=\"nav {% if active %}active{% endif %}\">x</a>",
        "<input {% if x %}disabled{% endif %}>",
        "{% if x %}<b title='{% endif %}",
        "{% for x in items %}<a {% endfor %}>",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
}

#[test]
fn includes_and_blocks_must_end_in_text() {
    assert!(
        theme(&[
            ("open.html", "<!--"),
            ("page.html", "{% include \"open.html\" %}")
        ])
        .is_err()
    );
    assert!(theme(&[("open.html", "<b title=\""), ("page.html", "x")]).is_err());
    assert!(
        theme(&[
            (
                "base.html",
                "{% block a %}{% endblock %}' onclick=alert(1)>hi"
            ),
            (
                "page.html",
                "{% extends \"base.html\" %}{% block a %}<b x='{% endblock %}"
            ),
        ])
        .is_err()
    );
}

#[test]
fn linter_follows_the_browser_tokenizer() {
    // Review P0-12, K3
    for source in [
        "<!-- x --!><img src=x onerror=alert(1)> -->",
        "<!-- harmless comment -->",
        "<title><a title=\"</title><img src=x onerror=alert(1)>\"></title>",
        "<textarea><a title=\"</textarea><img src=x onerror=alert(1)>\">",
        "<TITLE>x</title ><img onerror=y>",
        "<xmp><a title=\"</xmp><img src=x onerror=alert(1)>\">",
        "<noembed>x</noembed>",
        "<noframes>x</noframes>",
        "<plaintext>",
        "<svg><![CDATA[<a title=\"]]><img src=x onerror=alert(1)>\"></svg>",
        "<![CDATA[x]]>",
        "<?xml version=\"1.0\"?>",
        "<math><mi>x</mi></math>",
        "<a<b>",
        "<a\"x>",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
    // the title ends at its end tag, whatever the case (no `<` inside since the second
    // re-review, see `second_re_review_bypasses_are_refused`)
    assert_eq!(check_source("<title>a {{ t }}</TITLE><p>x</p>"), Ok(()));
    assert_eq!(
        check_source("<title>{% if x %}a{% endif %}</title>"),
        Err(TemplateError::UnsafePosition)
    );
}

#[test]
fn svg_animation_and_entities_are_refused() {
    // Review P0-12, H1
    for source in [
        "<svg><a><animate attributeName=\"href\" values=\"{{ link }}\"/></a></svg>",
        "<a href=\"&#x6A;avascript:alert(1)\">x</a>",
        "<a href=\"javascript&colon;alert(1)\">x</a>",
        "<div id=\"{{ x }}\">",
        "<form name=\"{{ x }}\">",
        "<meta charset=\"{{ x }}\">",
        "<div tabindex=\"{{ x }}\">",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
}

#[test]
fn nested_list_literals_are_refused_and_lists_are_not_printed() {
    // Review P0-12, H2
    for source in [
        "{{ [a, a] }}",
        "{% for c in [[a, a]] %}{% endfor %}",
        "{% if [a] == [a] %}{% endif %}",
        "{{ x, y }}",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
    let theme = one("{% for a, b in pairs %}{{ a }}{% endfor %}{{ items }}").unwrap();
    let context = TemplateContext::new()
        .list("pairs", vec![])
        .list("items", vec![TemplateContext::new().text("t", "x")]);
    assert_eq!(render(&theme, &context), Err(TemplateRenderError::Failed));
    let index = one("{{ items[0].t }}").unwrap();
    assert_eq!(render(&index, &context).unwrap(), "x");
}

#[test]
fn html_values_only_in_text() {
    // Review P0-12, M1
    for source in [
        "<div title=\"{{ html_body }}\">",
        "<textarea>{{ html_body }}</textarea>",
        "<p class=\"{{ x.html_y }}\">",
    ] {
        assert_eq!(
            one(source).err(),
            Some(TemplateError::UnsafePosition),
            "{source:?}"
        );
    }
}

#[test]
fn unclosed_constructs_are_refused() {
    for source in [
        "{{ a",
        "{% if a",
        "{# comment",
        "{{ 'a }}",
        "{% include \"a.html %}",
    ] {
        assert_eq!(
            check_source(source),
            Err(TemplateError::Unclosed),
            "{source:?}"
        );
    }
    // a well-formed check but broken template syntax is refused by the engine
    assert_eq!(one("{% if a %}").err(), Some(TemplateError::Syntax));
}

// --- loading from a directory -------------------------------------------------------------

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("bastion-theme-{name}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn theme_is_loaded_from_its_directory_only() {
    let dir = temp_dir("ok");
    std::fs::create_dir_all(dir.join("partials")).unwrap();
    std::fs::write(
        dir.join("page.html"),
        "<main>{% include \"partials/head.html\" %}</main>",
    )
    .unwrap();
    std::fs::write(dir.join("partials/head.html"), "<h1>{{ title }}</h1>").unwrap();
    let theme = Theme::load_dir(&dir, ThemeLimits::default()).unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new().text("title", "T")).unwrap(),
        "<main><h1>T</h1></main>"
    );
    assert!(format!("{theme:?}").contains("Theme"));
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn links_and_foreign_files_in_the_theme_are_refused() {
    let dir = temp_dir("link");
    std::fs::write(dir.join("page.html"), "x").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", dir.join("leak.html")).unwrap();
    assert_eq!(
        Theme::load_dir(&dir, ThemeLimits::default()).err(),
        Some(TemplateError::Io)
    );
    drop(std::fs::remove_dir_all(&dir));

    let dir = temp_dir("dirlink");
    std::os::unix::fs::symlink("/etc", dir.join("etc")).unwrap();
    assert_eq!(
        Theme::load_dir(&dir, ThemeLimits::default()).err(),
        Some(TemplateError::Io)
    );
    drop(std::fs::remove_dir_all(&dir));

    let dir = temp_dir("names");
    std::fs::write(dir.join("README.md"), "x").unwrap();
    assert_eq!(
        Theme::load_dir(&dir, ThemeLimits::default()).err(),
        Some(TemplateError::InvalidName)
    );
    drop(std::fs::remove_dir_all(&dir));

    let dir = temp_dir("deep");
    std::fs::create_dir_all(dir.join("a/b/c/d/e")).unwrap();
    std::fs::write(dir.join("a/b/c/d/e/x.html"), "x").unwrap();
    assert_eq!(
        Theme::load_dir(&dir, ThemeLimits::default()).err(),
        Some(TemplateError::Io)
    );
    drop(std::fs::remove_dir_all(&dir));

    let dir = temp_dir("big");
    std::fs::write(dir.join("big.html"), "x".repeat(100)).unwrap();
    assert_eq!(
        Theme::load_dir(&dir, ThemeLimits::default().tighten_template_bytes(10)).err(),
        Some(TemplateError::TooLarge)
    );
    drop(std::fs::remove_dir_all(&dir));

    assert_eq!(
        Theme::load_dir(
            Path::new("/nonexistent-bastion-theme"),
            ThemeLimits::default()
        )
        .err(),
        Some(TemplateError::Io)
    );
}

#[test]
fn errors_show_only_generic_messages() {
    assert_eq!(TemplateError::Syntax.to_string(), "template refused");
    assert_eq!(
        TemplateRenderError::Failed.to_string(),
        "page could not be rendered"
    );
}

#[test]
fn string_literals_with_escapes_are_read_correctly() {
    let theme = one("{% if kind == 'it\\'s' %}a{% endif %}{{ \"q\\\"}}\" }}").unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new().text("kind", "it's")).unwrap(),
        "aq&quot;}}"
    );
    // a quote that never closes is refused by the expression check itself
    assert_eq!(
        check_expression("'abc", false),
        Err(TemplateError::Unclosed)
    );
    assert_eq!(
        check_expression("a | b", false),
        Err(TemplateError::ForbiddenExpression)
    );
}

#[test]
fn block_names_are_identifiers() {
    assert_eq!(
        one("{% block a-b %}{% endblock %}").err(),
        Some(TemplateError::ForbiddenTag)
    );
    assert_eq!(
        one("{% block %}{% endblock %}").err(),
        Some(TemplateError::ForbiddenTag)
    );
}

#[test]
fn attribute_syntax_variants_are_followed() {
    for source in [
        "<a title =\"y\">",
        "<a title  disabled>",
        "<a title= \"y\">",
        "<a title=>",
        "<a title>",
        "<br/>",
    ] {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
    // the value after `name =` is still checked
    assert_eq!(
        check_source("<a href = \"javascript:x\">"),
        Err(TemplateError::ScriptUrl)
    );
    assert_eq!(
        check_source("<a href= {{ x }}>"),
        Err(TemplateError::UnsafePosition)
    );
}

#[test]
fn theme_directory_with_too_many_templates_is_refused() {
    let dir = temp_dir("many");
    std::fs::write(dir.join("a.html"), "a").unwrap();
    std::fs::write(dir.join("b.html"), "b").unwrap();
    assert_eq!(
        Theme::load_dir(&dir, ThemeLimits::default().tighten_templates(1)).err(),
        Some(TemplateError::TooMany)
    );
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn capped_output_refuses_growth_beyond_the_limit() {
    use std::io::Write;
    let mut output = CappedOutput {
        bytes: Vec::new(),
        max: 3,
        exceeded: false,
    };
    assert_eq!(output.write(b"abc").unwrap(), 3);
    assert!(output.flush().is_ok());
    assert!(output.write(b"d").is_err());
    assert!(output.exceeded);
    assert_eq!(output.bytes, b"abc");
}

#[test]
fn re_review_bypasses_are_refused() {
    // Re-review P0-12: RCDATA end assembled by an expression, a partial ending in `<`, end
    // tags without a letter (bogus comments), a doctype with more than `html`, and elements
    // outside the allowlist.
    for source in [
        "<title></ti{{ 'tle' }}><img src=x onerror=alert(1)></title>",
        "<textarea></text{{ x }}area><img src=x onerror=y></textarea>",
        "<title><{{ x }}</title>",
        "x<",
        "x<\n",
        "x<\r\n",
        "x<!",
        "</1 x=\"><img src=x onerror=alert(1)>\">",
        "</ x>",
        "</_>",
        "<!doctype html x=\"><img src=x onerror=alert(1)>\">",
        "<!DOCTYPE html PUBLIC \"><img src=x onerror=y>\">",
        "<!doctype{{ x }}html>",
        "<!doctype html{# #}>",
        "</{{ tag }}>",
        "<a_b>",
        "<custom-element>",
        "<p:x>",
        "<marquee>",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
    let lt = theme(&[
        ("lt.html", "x<\n"),
        (
            "page.html",
            "{% include \"lt.html\" %}script>alert(1){% include \"lt.html\" %}/script>",
        ),
    ]);
    assert!(lt.is_err());
    // what stays allowed
    for source in [
        "<!DOCTYPE html><p>x</p>",
        "<title>{{ t }} &amp; mehr</title>",
        "<p>x < y</p>\n",
        "<p>a</p><h2>b</h2>",
    ] {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
}

#[test]
fn values_reached_through_loops_are_never_inserted_as_is() {
    // Re-review of the fixes: a loop over the characters of an `Html` value yields plain
    // strings (escaped), and loop helpers holding a map are not printable.
    let body = crate::render_text(
        &bastioncms_portcullis::validate_plain_text(
            bastioncms_portcullis::Untrusted::new("a\"b".to_owned()),
            &bastioncms_portcullis::TextLimits::default(),
        )
        .unwrap()
        .into_inner(),
    );
    let chars =
        one("{% for c in html_body %}<i title=\"{{ c }}\">{{ c }}</i>{% endfor %}").unwrap();
    let output = render(&chars, &TemplateContext::new().html("body", &body)).unwrap();
    assert!(!output.contains("<p"), "{output}");
    assert!(output.contains("&lt;"), "{output}");
    assert_eq!(check_source(&output), Ok(()), "{output}");
    let previous =
        one("{% for item in items %}<p title=\"{{ loop.previtem }}\">x</p>{% endfor %}").unwrap();
    let items = TemplateContext::new().list(
        "items",
        vec![
            TemplateContext::new().text("a", "1"),
            TemplateContext::new().text("a", "2"),
        ],
    );
    assert!(render(&previous, &items).is_err());
}

#[test]
fn second_re_review_bypasses_are_refused() {
    // Second re-review P0-12, H1: after `title/` the browser starts a new attribute named `=`,
    // so the value is no longer quoted and a title could add attributes. `/` inside a tag is
    // only allowed right before `>`.
    for source in [
        "<a title/=\"{{ t }}\">x</a>",
        "<p title /=\"{{ t }}\">x</p>",
        "<meta title/=\"{{ t }}\">",
        "<p / class=\"a\">x</p>",
        "<p class=\"a\"/ title=\"b\">x</p>",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
    // H2: minijinja drops a trailing `\n` and then a lone `\r`; a lone `\r` is refused anywhere.
    for source in ["x<\r", "a\rb", "<p>a</p>\r"] {
        assert!(one(source).is_err(), "{source:?}");
    }
    let lt = theme(&[
        ("lt.html", "x<\r"),
        ("page.html", "{% include \"lt.html\" %}{{ t }} x>"),
    ]);
    assert!(lt.is_err());
    // M1: an index computed at run time could name an `Html` value without saying `html_`;
    // outside text, expressions may not index.
    for source in [
        "{% for it in items %}{% for k in it %}<p title=\"{{ it[k] }}\">x</p>{% endfor %}{% endfor %}",
        "{% for it in items %}{% for k in it %}<title>{{ it[k] }}</title>{% endfor %}{% endfor %}",
        "<p class=\"{{ a['x'] }}\">x</p>",
    ] {
        assert_eq!(
            check_source(source),
            Err(TemplateError::UnsafePosition),
            "{source:?}"
        );
    }
    // M2: in `select`, older parsers ignore `<title>` and read its content as markup; RCDATA
    // may therefore hold no `<` but its own end tag.
    for source in [
        "<select><title><textarea></textarea><meta http-equiv=\"refresh\" content=\"0;url=https://evil.example/\"></title></select>",
        "<title>a <b> x</title>",
        "<textarea>a<p>b</textarea>",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
    // re-review of the fixes: `/` and RCDATA
    for source in [
        "<title/><img src=x onerror=alert(1)></title>",
        "<p/{{ t }}>x</p>",
        "<p/{% if a %}>x</p>{% endif %}",
    ] {
        assert!(one(source).is_err(), "{source:?}");
    }
    // what stays allowed
    for source in [
        "</p/>",
        "<p class=a/>x</p>",
        "<br/>",
        "<br />",
        "<p class=\"a\" />",
        "<title>a {{ t }}</TITLE><p>x</p>",
        "<p>a</p>\r\n",
        "{% for it in items %}{% for k in it %}<p>{{ it[k] }}</p>{% endfor %}{% endfor %}",
    ] {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
}

#[test]
fn character_references_cannot_hide_a_script_scheme_in_any_attribute() {
    // Differential test P0-24: the browser decodes character references in every attribute
    // value; the rule "no script scheme in any attribute value" was checked on the raw text, and
    // references were refused only in URL attributes.
    for source in [
        "<a h=ref=\"&#x6A;avascript:alert(1)\">x</a>",
        "<p title=\"&#106;avascript:x\">x</p>",
        "<p class=\"java&#x73;cript:x\">x</p>",
        "<p title=\"javascript&colon;x\">x</p>",
        "<p data-x=\"vbscript&#58;x\">x</p>",
        "<p title=&#x6A;avascript:x>x</p>",
        "<p title=\"&#X6a;\">x</p>",
        "<p title=\"&amp\">x</p>",
        "<p title=\"&#X27;\">x</p>",
        "<p title=\"&#39;\">x</p>",
        "<p title=\"Q&A\">x</p>",
        "<p alt=\"&copy; 2026\">x</p>",
    ] {
        assert_eq!(
            check_source(source),
            Err(TemplateError::CharacterReference),
            "{source:?}"
        );
    }
    assert_eq!(
        check_source("<p title='&Tab;javascript:x'>x</p>"),
        Err(TemplateError::ScriptUrl)
    );
    // the references the escaping writes, `&` that starts no reference, and the characters
    // themselves stay allowed
    for source in [
        "<p title=\"a &amp; b\">x</p>",
        "<p title=\"&quot;x&quot; &lt;y&gt;\">x</p>",
        "<p title=\"&#x27;a&#x2f;b\">x</p>",
        "<p title=\"a & b\">x</p>",
        "<p title=\"a &\">x</p>",
        "<p alt=\"© 2026 – Q & A …\">x</p>",
        "<p>&#106;avascript:x</p>",
    ] {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
}

#[test]
fn string_literals_count_as_text_of_the_attribute_value() {
    // Review P0-24, M1: a literal in an expression writes its text into the value; the check
    // of the value saw only the text outside `{{ }}`.
    for source in [
        "<p data-x=\"{{ 'javascript:alert(1)' }}\">x</p>",
        "<p title=\"{{ 'vbscript:x' }}\">x</p>",
        "<p title=\"j{{ 'ava' }}script:x\">x</p>",
        "<p title=\"{{ \"java\" }}{{ 'script:x' }}\">x</p>",
        "<p class=\"{{ 'javascript:' if a else 'b' }}\">x</p>",
        // re-review P0-24, M-A: an expression prints one of its literals, not all of them
        "<p class=\"java{{ 'x' if a else 'script' }}:alert(1)\">x</p>",
        "<p title=\"{{ 'x' and 'javascript:' }}\">x</p>",
        "<p title=\"{{ 'java' if a }}{{ 'x' if b else 'script:' }}\">x</p>",
    ] {
        assert_eq!(
            check_source(source),
            Err(TemplateError::ScriptUrl),
            "{source:?}"
        );
    }
    // escapes in a literal could spell anything; in attribute values they are refused
    assert_eq!(
        check_source("<p title=\"{{ '\\u006aavascript:x' }}\">x</p>"),
        Err(TemplateError::UnsafePosition)
    );
    // more combinations than are checked are refused
    let many = format!("<p title=\"{}\">x</p>", "{{ 'a' if x else 'b' }}".repeat(7));
    assert_eq!(check_source(&many), Err(TemplateError::UnsafePosition));
    for source in [
        "<p class=\"{{ 'active' if a else '' }}\">x</p>",
        "<p class=\"nav {{ 'a' if x else 'b' }} {{ 'c' if y else 'd' }}\">x</p>",
        "<p title=\"{{ 'Q&A' }}\">x</p>",
        "<p>{{ 'javascript:x' }}</p>",
    ] {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
}

#[test]
fn includes_after_a_reference_do_not_load() {
    // re-review P0-24, L-A: each template on its own passed; together `&` + `lt;` = `<`
    assert!(
        theme(&[
            ("v.html", "{{ v }}"),
            ("page.html", "<p>&{% include \"v.html\" %}</p>"),
        ])
        .is_err()
    );
    assert!(
        theme(&[
            ("amp.html", "x &"),
            ("page.html", "{% include \"amp.html\" %}{{ v }}")
        ])
        .is_err()
    );
}

#[test]
fn literal_options_are_escaped_like_the_engine_escapes() {
    // what the value check sees of a literal must be what the engine writes
    assert_eq!(
        literal_options("\"<a href='/x'>&\" if a else '\"'").unwrap(),
        ["", "&lt;a href=&#x27;&#x2f;x&#x27;&gt;&amp;", "&quot;"]
    );
    assert_eq!(literal_options("a.b == c").unwrap(), [""]);
    assert_eq!(literal_options("'x' if a else 'x'").unwrap(), ["", "x"]);
    assert_eq!(
        literal_options("'a\\'b'"),
        Err(TemplateError::UnsafePosition)
    );
    assert_eq!(
        check_source("<p title=\"{{ '<b> & \"x\" /' }}\">x</p>"),
        Ok(())
    );
    let two = combine(
        &["a".to_owned(), "b".to_owned()],
        &[String::new(), "c".to_owned()],
    );
    assert_eq!(two.unwrap(), ["a", "ac", "b", "bc"]);
    let options: Vec<String> = (0..8).map(|n| n.to_string()).collect();
    let values: Vec<String> = (0..8).map(|n| n.to_string()).collect();
    assert_eq!(combine(&values, &options).unwrap().len(), 64);
    assert_eq!(
        combine(&values, &[options, vec!["x".to_owned()]].concat()),
        Err(TemplateError::UnsafePosition)
    );
}

#[test]
fn an_expression_cannot_complete_a_character_reference() {
    // Review P0-24, L5: after a literal `&` the value would decide which character the browser
    // shows (`&{{ v }}` with `v = "lt;"`), escaping no longer reproduces it.
    for source in [
        "<p title=\"&{{ v }}\">x</p>",
        "<p>&{{ v }}</p>",
        "<title>&{{ v }}</title>",
        "<p>&{# c #}{{ v }}</p>",
        "<p>&{% if a %}{{ v }}{% endif %}</p>",
        // the differential test: an unfinished reference before the expression (`&#xarea`
        // with `v = "area"` reads as a line break and `rea`)
        "&#x{{ v }}",
        "<p>&#{{ v }}</p>",
        "<p>&am{{ v }}</p>",
        "<p title=\"&#x{{ v }}\">x</p>",
        "<title>&#X1{{ v }}</title>",
        // re-review P0-24, L-A: includes and blocks after or at the end of a reference
        "<p>&{% include \"v.html\" %}</p>",
        "&#x{% block b %}{% endblock %}",
        "<p>&{# c #}</p>",
        "x &am",
        "x &#x",
    ] {
        assert_eq!(
            check_source(source),
            Err(TemplateError::UnsafePosition),
            "{source:?}"
        );
    }
    for source in [
        "<p>& {{ v }}</p>",
        "<p>&amp;{{ v }}</p>",
        "<p>{{ v }}&</p>",
        "<p>&#38;{{ v }}</p>",
        "<p>a&-{{ v }}</p>",
    ] {
        assert_eq!(check_source(source), Ok(()), "{source:?}");
    }
}

#[test]
fn recursion_limit_only_tightens_and_applies() {
    let limits = ThemeLimits::default().tighten_recursion(5);
    assert_eq!(limits.tighten_recursion(1000).recursion, 5);
    let theme = Theme::new(
        vec![
            (
                "page.html".to_owned(),
                "{% include \"a.html\" %}".to_owned(),
            ),
            ("a.html".to_owned(), "{% include \"b.html\" %}".to_owned()),
            ("b.html".to_owned(), "{% include \"c.html\" %}".to_owned()),
            ("c.html".to_owned(), "x".to_owned()),
        ],
        limits.tighten_recursion(2),
    )
    .unwrap();
    assert_eq!(
        render(&theme, &TemplateContext::new()),
        Err(TemplateRenderError::Limit)
    );
    assert_eq!(check_source("<a title >x</a>"), Ok(()));
}

#[test]
fn the_examples_of_the_user_guide_hold() {
    // docs/anwender/themes.md: what the guide promises theme authors
    let layout = "{# layout.html #}\n<!DOCTYPE html>\n<html lang=\"de\">\n<head><meta charset=\"utf-8\"><title>{{ title }}</title></head>\n<body>\n<header>{% include \"partials/menu.html\" %}</header>\n<main>{% block content %}{% endblock %}</main>\n</body>\n</html>\n";
    let page = "{# page.html #}\n{% extends \"layout.html\" %}\n{% block content %}<h1>{{ title }}</h1>{% endblock %}\n";
    let menu = "<nav><a href=\"/impressum\">Impressum</a></nav>";
    let theme = theme(&[
        ("layout.html", layout),
        ("page.html", page),
        ("partials/menu.html", menu),
    ])
    .unwrap();
    let html = render(&theme, &TemplateContext::new().text("title", "A & B")).unwrap();
    assert!(html.contains("<title>A &amp; B</title>"), "{html}");
    assert!(html.contains("<h1>A &amp; B</h1>"), "{html}");
    assert!(
        html.contains("<a href=\"/impressum\">Impressum</a>"),
        "{html}"
    );

    // exactly the six references are allowed in attribute values
    for reference in ["&amp;", "&lt;", "&gt;", "&quot;", "&#x27;", "&#x2f;"] {
        assert!(
            one(&format!("<p title=\"a{reference}b\">x</p>")).is_ok(),
            "{reference}"
        );
    }
    for reference in ["&nbsp;", "&auml;", "&#228;", "&euro;", "&copy;"] {
        assert_eq!(
            one(&format!("<p title=\"a{reference}b\">x</p>")).err(),
            Some(TemplateError::CharacterReference),
            "{reference}"
        );
    }
    // the remedy: the character itself; and text between tags takes any reference
    assert!(one("<p title=\"Größe in €\u{a0}netto\">x</p>").is_ok());
    assert!(one("<p>a&nbsp;b &copy; &#228;</p>").is_ok());
    // comments only in text; values only in the listed attributes; no `on*`
    assert_eq!(
        one("<p class=\"{# x #}\">x</p>").err(),
        Some(TemplateError::UnsafePosition)
    );
    assert!(one("<p class=\"{{ title }}\">x</p>").is_ok());
    assert!(one("<p data-x=\"{{ title }}\">x</p>").is_ok());
    assert_eq!(
        one("<p style=\"{{ title }}\">x</p>").err(),
        Some(TemplateError::UnsafePosition)
    );
    assert_eq!(
        one("<p id=\"{{ title }}\">x</p>").err(),
        Some(TemplateError::UnsafePosition)
    );
    assert_eq!(
        one("<a href=\"{{ title }}\">x</a>").err(),
        Some(TemplateError::UnsafePosition)
    );
    assert_eq!(
        one("<button onclick=\"go()\">x</button>").err(),
        Some(TemplateError::ForbiddenAttribute)
    );
}
