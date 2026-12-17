//! Measures rendering a whole site, as a worker would to build a snapshot (P0-20): time, peak
//! memory (`VmHWM` from `/proc/self/status`, Linux) and size of the result, all pages held in
//! memory like a snapshot.
//!
//! ```text
//! cargo run --release -p bastioncms-render --example render_site -- <minimal|realistic> <pages> <threads> [theme dir]
//! ```
//!
//! - `minimal`: the theme of the deployment (`deploy/theme/page.html`: title and teaser).
//! - `realistic`: a page with a navigation of 40 internal links and a body of about 4 KB of
//!   rich text (paragraphs, emphasis, internal and external links). Both go through the rich
//!   text renderer for every page (the sandbox allows no output inside attributes, so links
//!   come only from the renderer), then through the template sandbox.
//!
//! Run each configuration in its own process: the peak memory is the process's high-water mark.

use std::error::Error;
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use bastioncms_domain::{PageId, PageTree, SiteId};
use bastioncms_portcullis::{
    PlainText, SafeLink, TextLimits, Untrusted, validate_link, validate_plain_text,
};
use bastioncms_render::{
    Block, Inline, LinkResolver, RichText, TemplateContext, Theme, ThemeLimits, render_rich_text,
};

const SITE: SiteId = SiteId::new(1);
const NAV_ENTRIES: usize = 40;

const REALISTIC: &str = r#"<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }}</title>
</head>
<body>
<header><nav>{{ html_nav }}</nav></header>
<main>
<h1>{{ title }}</h1>
{% if has_teaser %}<p class="teaser">{{ teaser }}</p>{% endif %}
{{ html_body }}
</main>
<footer><p>Impressum · Datenschutz · Kontakt</p></footer>
</body>
</html>
"#;

/// The navigation: a list of internal links to the first pages.
fn navigation(tree: &PageTree) -> Result<RichText, Box<dyn Error>> {
    let items = (2..)
        .take(NAV_ENTRIES)
        .map(|n: u64| {
            Ok(vec![Block::Paragraph(vec![Inline::Link(
                link(&format!("page:{n}"), tree)?,
                vec![Inline::Text(text(&format!("Bereich {n}"))?)],
            )])])
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    Ok(RichText(vec![Block::List {
        ordered: false,
        items,
    }]))
}

/// Paths for every page, as delivery would resolve them.
struct Paths;

impl LinkResolver for Paths {
    fn path(&self, site: SiteId, page: PageId) -> Option<String> {
        (site == SITE).then(|| format!("/seite-{}", page.get()))
    }
}

fn text(raw: &str) -> Result<PlainText, Box<dyn Error>> {
    validate_plain_text(Untrusted::new(raw.to_owned()), &TextLimits::default())
        .map(bastioncms_portcullis::Validated::into_inner)
        .map_err(|_| "invalid text".into())
}

fn link(raw: &str, tree: &PageTree) -> Result<SafeLink, Box<dyn Error>> {
    validate_link(Untrusted::new(raw.to_owned()), 2048, tree)
        .map(bastioncms_portcullis::Validated::into_inner)
        .map_err(|_| "invalid link".into())
}

/// About 4 KB of rich text: 12 paragraphs with emphasis and links, a heading and a list.
fn body(tree: &PageTree) -> Result<RichText, Box<dyn Error>> {
    let sentence = "Die Stadtbibliothek erweitert ihre Öffnungszeiten und lädt zu Lesungen, \
                    Workshops und einem Tag der offenen Tür ein.";
    let mut blocks = vec![Block::Heading(
        bastioncms_render::HeadingLevel::H2,
        vec![Inline::Text(text("Aktuelles")?)],
    )];
    for n in 2_u64..14 {
        blocks.push(Block::Paragraph(vec![
            Inline::Text(text(sentence)?),
            Inline::Bold(vec![Inline::Text(text("Wichtig:")?)]),
            Inline::Text(text(" Anmeldung erbeten, ")?),
            Inline::Link(
                link(&format!("page:{n}"), tree)?,
                vec![Inline::Italic(vec![Inline::Text(text("mehr dazu")?)])],
            ),
            Inline::Text(text(" oder ")?),
            Inline::Link(
                link("https://example.org/veranstaltungen?jahr=2026", tree)?,
                vec![Inline::Text(text("im Kalender")?)],
            ),
            Inline::Text(text(".")?),
        ]));
    }
    blocks.push(Block::List {
        ordered: false,
        items: (0..5)
            .map(|_| {
                text("Ein Punkt der Liste").map(|t| vec![Block::Paragraph(vec![Inline::Text(t)])])
            })
            .collect::<Result<_, _>>()?,
    });
    Ok(RichText(blocks))
}

fn tree(pages: u64) -> Result<PageTree, Box<dyn Error>> {
    let mut tree = PageTree::new(SITE, PageId::new(1));
    // a flat site below a few sections, so paths stay short
    // at least the pages the navigation links to
    for page in 2..=pages.max(50) {
        let parent = if page <= 11 {
            1
        } else {
            page.checked_rem(10).unwrap_or(0).saturating_add(2)
        };
        tree.insert(PageId::new(page), PageId::new(parent))
            .map_err(|_| "tree refused")?;
    }
    Ok(tree)
}

/// For printing only; saturates above `u32::MAX` (4 GiB of HTML is beyond any measured size).
fn float(n: u64) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

fn peak_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmHWM:")
                    .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
            })
        })
        .unwrap_or(0)
}

struct Site {
    theme: Theme,
    realistic: bool,
}

/// The rich text parts of a realistic page.
struct Parts {
    nav: bastioncms_render::Html,
    body: bastioncms_render::Html,
}

impl Site {
    fn page(&self, page: u64, parts: Option<&Parts>) -> Result<String, Box<dyn Error>> {
        let title = format!("Seite {page}: Neues aus der Stadtbibliothek");
        let mut context = TemplateContext::new()
            .text("title", &title)
            .text("teaser", "Lesungen, Workshops und ein Tag der offenen Tür.")
            .flag("has_teaser", !page.is_multiple_of(3));
        if let Some(parts) = parts {
            context = context.html("nav", &parts.nav).html("body", &parts.body);
        }
        Ok(self
            .theme
            .render("page.html", &context)
            .map_err(|e| format!("render failed: {e:?}"))?
            .as_str()
            .to_owned())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let kind = args.next().unwrap_or_else(|| "minimal".to_owned());
    let pages: u64 = args.next().map_or(Ok(1000), |n| n.parse())?;
    let threads: u64 = args.next().map_or(Ok(1), |n| n.parse())?;
    let dir = args.next().map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/theme"),
        PathBuf::from,
    );
    let realistic = kind == "realistic";
    let tree = tree(pages)?;
    let theme = if realistic {
        Theme::new(
            vec![("page.html".to_owned(), REALISTIC.to_owned())],
            ThemeLimits::default(),
        )?
    } else {
        Theme::load_dir(&dir, ThemeLimits::default())?
    };
    // The same document for every page; it is rendered for each page.
    let doc = body(&tree)?;
    let nav = navigation(&tree)?;
    let site = Site { theme, realistic };
    let before = peak_kib();

    let start = Instant::now();
    let threads = threads.max(1);
    let chunk = pages.div_ceil(threads).max(1);
    let results: Vec<Result<Vec<String>, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let site = &site;
                let doc = &doc;
                let nav = &nav;
                scope.spawn(move || {
                    let first = t.saturating_mul(chunk).saturating_add(1);
                    let last = t.saturating_add(1).saturating_mul(chunk).min(pages);
                    (first..=last)
                        .map(|page| {
                            let parts = if site.realistic {
                                Some(Parts {
                                    nav: render_rich_text(nav, SITE, &Paths)
                                        .map_err(|e| e.to_string())?,
                                    body: render_rich_text(doc, SITE, &Paths)
                                        .map_err(|e| e.to_string())?,
                                })
                            } else {
                                None
                            };
                            site.page(page, parts.as_ref()).map_err(|e| e.to_string())
                        })
                        .collect::<Result<Vec<String>, String>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().map_err(|_| "thread failed".to_owned())?)
            .collect()
    });
    let elapsed = start.elapsed();
    let mut bytes = 0_u64;
    let mut count = 0_u64;
    for result in results {
        for page in result? {
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(u64::try_from(page.len())?);
        }
    }
    let peak = peak_kib();
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "{kind:>9}, {count:>6} pages, {threads:>2} threads: {:>8.3} s, {:>7.1} µs/page, \
         {:>8.1} MiB html ({:>6} B/page), peak memory {:>7.1} MiB (before rendering {:.1} MiB)",
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1e6 / float(count.max(1)),
        float(bytes) / 1_048_576.0,
        bytes.checked_div(count).unwrap_or(0),
        float(peak) / 1024.0,
        float(before) / 1024.0,
    )?;
    Ok(())
}
