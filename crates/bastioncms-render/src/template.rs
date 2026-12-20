//! Template sandbox (P0-12).
//!
//! # Security
//!
//! Themes are untrusted in the sense that a mistake in a template must not turn into a
//! vulnerability. Every template is checked when it is loaded, before it is compiled:
//!
//! - **No way to switch off escaping.** The environment has no filters, tests or globals at
//!   all, output is always HTML-escaped, and the check refuses every filter (`|`) and the tags
//!   `autoescape`, `filter`, `raw`, `set`, `macro`, `call`, `import` and `from`, so `|safe` and
//!   its relatives cannot even be written. The only unescaped values are [`Html`] values the
//!   caller puts into the [`TemplateContext`]; [`Html`] is only made in this crate.
//! - **No string building.** Expressions may only read values, compare them and combine
//!   conditions. Operators such as `~`, `+` or `*` are refused, so a template cannot double a
//!   string until memory runs out with a handful of instructions (fuel counts instructions,
//!   not bytes).
//! - **Only named templates.** `include` and `extends` take a single literal name of a
//!   template of the same theme. There is no loader: nothing outside the theme can be read.
//! - **Linter.** Inline scripts and styles, embedded documents (`iframe`, `object`, ...), event
//!   handler attributes (`on*`), `srcdoc`, `http-equiv`, and script URLs are refused.
//!   Expressions are only allowed in text and in quoted values of harmless attributes, never
//!   inside a tag, in an event handler, in a URL attribute or in `style`; escaping cannot make
//!   those contexts safe. Includes and blocks may only stand in text, so an included template cannot inject
//!   attributes.
//! - **Limits.** Fuel (instructions), recursion depth (endless includes) and output size are
//!   limited; exceeding a limit is an error, not a truncated page (invariant I12).

use std::collections::BTreeMap;
use std::path::Path;

use minijinja::value::{Value, ValueKind};
use minijinja::{AutoEscape, Environment, ErrorKind, UndefinedBehavior};

use crate::Html;

/// Longest template name.
pub const MAX_TEMPLATE_NAME: usize = 128;

/// Limits of a theme.
///
/// # Security
///
/// The defaults are the upper bounds; the setters only tighten (invariant I9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeLimits {
    max_templates: usize,
    max_template_bytes: usize,
    fuel: u64,
    recursion: usize,
    max_output_bytes: usize,
}

impl Default for ThemeLimits {
    fn default() -> Self {
        Self {
            max_templates: 256,
            max_template_bytes: 256 * 1024,
            fuel: 200_000,
            recursion: 100,
            max_output_bytes: 2 * 1024 * 1024,
        }
    }
}

impl ThemeLimits {
    /// Allows at most `fuel` instructions per rendering (or fewer).
    #[must_use]
    pub fn tighten_fuel(mut self, fuel: u64) -> Self {
        self.fuel = self.fuel.min(fuel);
        self
    }

    /// Allows at most `depth` levels of recursion (includes, loops) or fewer.
    #[must_use]
    pub fn tighten_recursion(mut self, depth: usize) -> Self {
        self.recursion = self.recursion.min(depth);
        self
    }

    /// Allows at most `bytes` of output per rendering (or fewer).
    #[must_use]
    pub fn tighten_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = self.max_output_bytes.min(bytes);
        self
    }

    /// Allows at most `bytes` per template source (or fewer).
    #[must_use]
    pub fn tighten_template_bytes(mut self, bytes: usize) -> Self {
        self.max_template_bytes = self.max_template_bytes.min(bytes);
        self
    }

    /// Allows at most `count` templates per theme (or fewer).
    #[must_use]
    pub fn tighten_templates(mut self, count: usize) -> Self {
        self.max_templates = self.max_templates.min(count);
        self
    }
}

/// Why a template or theme was refused when loading. Details are for theme authors and logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TemplateError {
    /// A name is not `[a-z0-9_-]` segments separated by `/` ending in `.html`.
    InvalidName,
    /// A template is larger than allowed.
    TooLarge,
    /// The theme has more templates than allowed.
    TooMany,
    /// Two templates share a name.
    Duplicate,
    /// A `{{`, `{%` or `{#` is not closed.
    Unclosed,
    /// A filter, an operator or another construct outside the allowed expressions.
    ForbiddenExpression,
    /// A tag outside the allowed set, or an `include`/`extends` without a literal name.
    ForbiddenTag,
    /// `<script>`, `<style>` or an element that embeds another document.
    ForbiddenElement,
    /// An event handler attribute (`on*`) or `srcdoc`.
    ForbiddenAttribute,
    /// A script URL (`javascript:`, `vbscript:`, `data:`) or an encoded character in a URL
    /// attribute.
    ScriptUrl,
    /// A character reference in an attribute value other than those the escaping writes
    /// (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#x27;`, `&#x2f;`); write the character itself.
    CharacterReference,
    /// An expression or template construct where escaping does not protect: inside a tag,
    /// in an unquoted value, a URL attribute, an event handler or `style`.
    UnsafePosition,
    /// The template engine refused the syntax.
    Syntax,
    /// A file could not be read, or is a link or not a regular file.
    Io,
}

impl core::fmt::Display for TemplateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("template refused")
    }
}

impl core::error::Error for TemplateError {}

/// Why rendering failed. Nothing of the output is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TemplateRenderError {
    /// No template with this name.
    UnknownTemplate,
    /// Fuel or recursion limit exceeded.
    Limit,
    /// The output exceeds the limit.
    OutputTooLarge,
    /// Any other error (undefined value, type error, ...).
    Failed,
}

impl core::fmt::Display for TemplateRenderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("page could not be rendered")
    }
}

impl core::error::Error for TemplateRenderError {}

/// Values handed to a template. Text is escaped on output; only [`Html`] made by this crate is
/// inserted as is.
#[derive(Debug, Clone, Default)]
pub struct TemplateContext {
    values: BTreeMap<String, Value>,
}

impl TemplateContext {
    /// An empty context.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds text (escaped on output).
    #[must_use]
    pub fn text(mut self, key: &str, value: &str) -> Self {
        self.values.insert(key.to_owned(), Value::from(value));
        self
    }

    /// Adds already encoded HTML (inserted as is) under the name `html_<key>`. Templates may
    /// use such values only in text, never in an attribute (review P0-12, M1).
    #[must_use]
    pub fn html(mut self, key: &str, value: &Html) -> Self {
        self.values.insert(
            format!("{HTML_PREFIX}{key}"),
            Value::from_safe_string(value.0.clone()),
        );
        self
    }

    /// Adds a flag.
    #[must_use]
    pub fn flag(mut self, key: &str, value: bool) -> Self {
        self.values.insert(key.to_owned(), Value::from(value));
        self
    }

    /// Adds a list of nested contexts (for loops).
    #[must_use]
    pub fn list(mut self, key: &str, items: Vec<Self>) -> Self {
        let items: Vec<Value> = items.into_iter().map(Self::into_value).collect();
        self.values.insert(key.to_owned(), Value::from(items));
        self
    }

    fn into_value(self) -> Value {
        Value::from(self.values)
    }
}

/// A checked and compiled set of templates.
pub struct Theme {
    env: Environment<'static>,
    limits: ThemeLimits,
}

impl core::fmt::Debug for Theme {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Theme")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Theme {
    /// Checks and compiles `templates` (name, source).
    ///
    /// # Errors
    ///
    /// The first [`TemplateError`]; on error nothing is loaded.
    pub fn new(
        templates: Vec<(String, String)>,
        limits: ThemeLimits,
    ) -> Result<Self, TemplateError> {
        if templates.len() > limits.max_templates {
            return Err(TemplateError::TooMany);
        }
        let mut env = Environment::empty();
        env.set_auto_escape_callback(|_| AutoEscape::Html);
        env.set_undefined_behavior(UndefinedBehavior::Strict);
        env.set_fuel(Some(limits.fuel));
        env.set_recursion_limit(limits.recursion);
        // Only text, numbers and flags are printed; printing a list or map is an error, so a
        // template cannot turn a small structure into a huge string (review P0-12, H2).
        env.set_formatter(|out, state, value| match value.kind() {
            ValueKind::String | ValueKind::Number | ValueKind::Bool | ValueKind::None => {
                minijinja::escape_formatter(out, state, value)
            }
            _ => Err(minijinja::Error::new(
                ErrorKind::InvalidOperation,
                "only text can be printed",
            )),
        });
        let mut seen = std::collections::BTreeSet::new();
        for (name, source) in templates {
            check_name(&name)?;
            if source.len() > limits.max_template_bytes {
                return Err(TemplateError::TooLarge);
            }
            if !seen.insert(name.clone()) {
                return Err(TemplateError::Duplicate);
            }
            check_source(&source)?;
            env.add_template_owned(name, source)
                .map_err(|_| TemplateError::Syntax)?;
        }
        Ok(Self { env, limits })
    }

    /// Loads every file below `dir` as a template (names relative to `dir`, at most four
    /// directory levels). Every file must be a `.html` template with a valid name; any other
    /// file (`README`, `.css`) refuses the whole theme, it is not skipped. Links are refused, so
    /// nothing outside `dir` is read.
    ///
    /// # Errors
    ///
    /// [`TemplateError::Io`] for links, unreadable entries and anything but directories and
    /// regular files; otherwise as [`Theme::new`].
    pub fn load_dir(dir: &Path, limits: ThemeLimits) -> Result<Self, TemplateError> {
        let mut templates = Vec::new();
        collect(dir, "", 0, &limits, &mut templates, &mut 0)?;
        Self::new(templates, limits)
    }

    /// Renders the template `name` with `context`.
    ///
    /// # Errors
    ///
    /// [`TemplateRenderError`]; the partial output is discarded.
    pub fn render(
        &self,
        name: &str,
        context: &TemplateContext,
    ) -> Result<Html, TemplateRenderError> {
        let template = self
            .env
            .get_template(name)
            .map_err(|_| TemplateRenderError::UnknownTemplate)?;
        let mut output = CappedOutput {
            bytes: Vec::new(),
            max: self.limits.max_output_bytes,
            exceeded: false,
        };
        let result = template.render_captured_to(context.clone().into_value(), &mut output);
        if output.exceeded {
            return Err(TemplateRenderError::OutputTooLarge);
        }
        result.map_err(|error| classify(&error))?;
        String::from_utf8(output.bytes)
            .map(Html)
            .map_err(|_| TemplateRenderError::Failed)
    }
}

/// Maps an engine error to a render error. Errors in included templates arrive wrapped, so
/// the whole chain is searched for a limit.
fn classify(error: &minijinja::Error) -> TemplateRenderError {
    let mut current: Option<&(dyn core::error::Error + 'static)> = Some(error);
    let mut not_found = false;
    while let Some(cause) = current {
        if let Some(engine) = cause.downcast_ref::<minijinja::Error>() {
            let limit = engine.kind() == ErrorKind::OutOfFuel
                || (engine.kind() == ErrorKind::InvalidOperation
                    && engine.detail().is_some_and(|d| d.contains("recursion")));
            if limit {
                return TemplateRenderError::Limit;
            }
            not_found |= engine.kind() == ErrorKind::TemplateNotFound;
        }
        current = cause.source();
    }
    if not_found {
        TemplateRenderError::UnknownTemplate
    } else {
        TemplateRenderError::Failed
    }
}

/// Output buffer that refuses to grow beyond `max` bytes.
struct CappedOutput {
    bytes: Vec<u8>,
    max: usize,
    exceeded: bool,
}

impl std::io::Write for CappedOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let fits = self
            .bytes
            .len()
            .checked_add(buf.len())
            .is_some_and(|total| total <= self.max);
        if !fits {
            self.exceeded = true;
            return Err(std::io::Error::other("output limit"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Deepest directory level [`Theme::load_dir`] descends into.
const MAX_DIR_DEPTH: usize = 4;
/// Most directory entries [`Theme::load_dir`] looks at in total.
const MAX_DIR_ENTRIES: usize = 4096;

/// Reads a regular file that was checked by path before, through one handle: the handle must
/// be the same file (device and inode) that was checked, so swapping the path for a link in
/// between is noticed, and at most `max` bytes are read (review P0-12, M2).
fn read_checked(
    path: &Path,
    checked: &std::fs::Metadata,
    max: usize,
) -> Result<String, TemplateError> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::File::open(path).map_err(|_| TemplateError::Io)?;
    let opened = file.metadata().map_err(|_| TemplateError::Io)?;
    if !opened.is_file() || opened.dev() != checked.dev() || opened.ino() != checked.ino() {
        return Err(TemplateError::Io);
    }
    let limit = u64::try_from(max).map_err(|_| TemplateError::TooLarge)?;
    let mut source = String::new();
    file.take(limit.saturating_add(1))
        .read_to_string(&mut source)
        .map_err(|_| TemplateError::Io)?;
    if source.len() > max {
        return Err(TemplateError::TooLarge);
    }
    Ok(source)
}

fn collect(
    dir: &Path,
    prefix: &str,
    depth: usize,
    limits: &ThemeLimits,
    templates: &mut Vec<(String, String)>,
    seen: &mut usize,
) -> Result<(), TemplateError> {
    let entries = std::fs::read_dir(dir).map_err(|_| TemplateError::Io)?;
    for entry in entries {
        let entry = entry.map_err(|_| TemplateError::Io)?;
        *seen = seen.saturating_add(1);
        if *seen > MAX_DIR_ENTRIES {
            return Err(TemplateError::TooMany);
        }
        let file_name = entry.file_name();
        let file_name = file_name.to_str().ok_or(TemplateError::InvalidName)?;
        let name = if prefix.is_empty() {
            file_name.to_owned()
        } else {
            format!("{prefix}/{file_name}")
        };
        // symlink_metadata does not follow links: a link is refused, never followed.
        let checked = entry
            .path()
            .symlink_metadata()
            .map_err(|_| TemplateError::Io)?;
        let kind = checked.file_type();
        if kind.is_dir() {
            if depth >= MAX_DIR_DEPTH {
                return Err(TemplateError::Io);
            }
            check_segment(file_name)?;
            collect(
                &entry.path(),
                &name,
                depth.saturating_add(1),
                limits,
                templates,
                seen,
            )?;
        } else if kind.is_file() {
            check_name(&name)?;
            if templates.len() >= limits.max_templates {
                return Err(TemplateError::TooMany);
            }
            let size = checked.len();
            if usize::try_from(size).map_or(true, |size| size > limits.max_template_bytes) {
                return Err(TemplateError::TooLarge);
            }
            let source = read_checked(&entry.path(), &checked, limits.max_template_bytes)?;
            templates.push((name, source));
        } else {
            return Err(TemplateError::Io);
        }
    }
    Ok(())
}

fn check_segment(segment: &str) -> Result<(), TemplateError> {
    let valid = !segment.is_empty()
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(TemplateError::InvalidName)
    }
}

/// `[a-z0-9_-]` segments separated by `/`, the last one ending in `.html`.
fn check_name(name: &str) -> Result<(), TemplateError> {
    if name.len() > MAX_TEMPLATE_NAME {
        return Err(TemplateError::InvalidName);
    }
    let stem = name
        .strip_suffix(".html")
        .ok_or(TemplateError::InvalidName)?;
    stem.split('/').try_for_each(check_segment)
}

// --- the check of a template source ------------------------------------------------------
//
// Review P0-12: the check must see the same structure as the browser gets. Template
// constructs disappear from the output (comments, untaken branches), so they may only stand
// where removing them cannot join two pieces of markup: in text, not right after `<` or `<!`.
// Every branch of `if`/`for` therefore starts and ends in text, and the HTML state at each
// construct is the same in every rendering. Whitespace control is refused because it removes
// output the check would otherwise see.

/// Elements a template may use (allowlist, I5). Everything else is refused, in particular
/// scripts and styles, embedded documents, raw-text elements and foreign content (SVG, `MathML`),
/// whose content the browser parses differently.
const ALLOWED_ELEMENTS: [&str; 84] = [
    "html",
    "head",
    "body",
    "meta",
    "link",
    "title",
    "main",
    "header",
    "footer",
    "nav",
    "section",
    "article",
    "aside",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hgroup",
    "p",
    "a",
    "ul",
    "ol",
    "li",
    "dl",
    "dt",
    "dd",
    "div",
    "span",
    "img",
    "picture",
    "source",
    "figure",
    "figcaption",
    "table",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "th",
    "td",
    "caption",
    "colgroup",
    "col",
    "strong",
    "em",
    "b",
    "i",
    "u",
    "s",
    "small",
    "br",
    "hr",
    "wbr",
    "blockquote",
    "q",
    "pre",
    "code",
    "kbd",
    "samp",
    "var",
    "time",
    "address",
    "abbr",
    "mark",
    "sub",
    "sup",
    "details",
    "summary",
    "bdi",
    "bdo",
    "cite",
    "dfn",
    "data",
    "textarea",
    "input",
    "label",
    "button",
    "form",
    "select",
    "option",
    "fieldset",
    "legend",
];

/// Elements whose content is text up to their end tag (RCDATA); expressions are allowed
/// there, markup and template tags are not.
const RCDATA_ELEMENTS: [&str; 2] = ["title", "textarea"];

/// Attributes whose value is a URL: no expressions, no script URLs, no character references.
const URL_ATTRIBUTES: [&str; 12] = [
    "href",
    "src",
    "srcset",
    "action",
    "formaction",
    "poster",
    "data",
    "cite",
    "background",
    "xlink:href",
    "ping",
    "manifest",
];

/// Attributes whose quoted value may contain an expression (allowlist, I5).
const EXPRESSION_ATTRIBUTES: [&str; 8] = [
    "class",
    "title",
    "alt",
    "lang",
    "width",
    "height",
    "placeholder",
    "aria-label",
];

/// Tags a template may use.
const ALLOWED_TAGS: [&str; 10] = [
    "if", "elif", "else", "endif", "for", "endfor", "include", "extends", "block", "endblock",
];

/// Prefix of context keys that hold [`Html`]; such values may only stand in text.
const HTML_PREFIX: &str = "html_";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Html5 {
    /// Between tags.
    Text,
    /// Text content of `title` or `textarea` up to `</name`.
    Rcdata(&'static str),
    /// Inside `<!doctype html>`; the number of characters still to read.
    Doctype(usize),
    /// Reading the element name after `<` (or `</`, `<!`).
    TagName(String),
    /// Inside a tag, between attributes.
    InTag,
    /// Reading an attribute name.
    AttrName(String),
    /// After `name`, waiting for `=` or the next attribute.
    AfterAttrName(String),
    /// After `name=`, waiting for the value.
    BeforeValue(String),
    /// Inside a quoted value. `values` holds every text the value can print: the literal text
    /// with each combination of what the string literals of its expressions print (review
    /// P0-24, M-A); values from the context are no text of the template.
    Quoted {
        quote: char,
        attr: String,
        values: Vec<String>,
    },
    /// Inside an unquoted value.
    Unquoted { attr: String, value: String },
    /// After `/` in a tag: only `>` may follow. The browser would otherwise start a new
    /// attribute with what follows, `=` included, and the linter and the browser would see
    /// different attributes (second re-review P0-12, H1).
    SelfClosing,
}

/// What follows the element name once the tag is complete.
fn after_tag(element: &str) -> Html5 {
    RCDATA_ELEMENTS
        .iter()
        .find(|name| **name == element)
        .map_or(Html5::Text, |name| Html5::Rcdata(name))
}

/// Checks a template source: template syntax restrictions and the HTML linter.
///
/// # Errors
///
/// The first [`TemplateError`] found.
pub fn check_source(source: &str) -> Result<(), TemplateError> {
    // minijinja drops a trailing `\n` and then a lone `\r`, browsers read a lone `\r` as a line
    // break: neither may differ from what this check sees (second re-review P0-12, H2).
    if source.split("\r\n").any(|part| part.contains('\r')) {
        return Err(TemplateError::UnsafePosition);
    }
    let mut html = Html5::Text;
    // The literal text right before the current position, to refuse constructs that would
    // join `<` or `<!` with what follows them in the output.
    let mut recent = String::new();
    let mut element = String::new();
    // The literal text since the last whitespace or `>`, to keep expressions out of end tags
    // in RCDATA.
    let mut rcdata_word = String::new();
    // Whether the literal text ends in an unfinished character reference (`&`, `&#x`, `&am`):
    // an expression there would complete it, and the browser would show another character
    // than the value holds (review P0-24, L5, and the differential test).
    let mut open_reference = false;
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        let construct = ["{#", "{{", "{%"]
            .into_iter()
            .find(|open| rest.starts_with(open));
        if let Some(open) = construct {
            let close = match open {
                "{#" => "#}",
                "{{" => "}}",
                _ => "%}",
            };
            let after = rest.get(2..).unwrap_or("");
            let (inner, next) = if open == "{#" {
                let end = after.find(close).ok_or(TemplateError::Unclosed)?;
                (
                    after.get(..end).unwrap_or(""),
                    after.get(end.saturating_add(2)..).unwrap_or(""),
                )
            } else {
                split_block(after, close)?
            };
            check_no_whitespace_control(inner)?;
            let in_clean_text = html == Html5::Text && !joins_markup(&recent) && !open_reference;
            match open {
                "{#" if !in_clean_text => return Err(TemplateError::UnsafePosition),
                "{#" => {}
                "{{" => {
                    let expression = inner.trim();
                    check_expression(expression, false)?;
                    if open_reference {
                        return Err(TemplateError::UnsafePosition);
                    }
                    let allowed = match &html {
                        Html5::Text => in_clean_text,
                        // `</ti{{ 'tle' }}` would complete the end tag (review P0-12)
                        Html5::Rcdata(_) => {
                            !names_html_or_indexes(expression) && !rcdata_word.contains('<')
                        }
                        Html5::Quoted { attr, .. } => {
                            expression_attribute(attr) && !names_html_or_indexes(expression)
                        }
                        _ => false,
                    };
                    if !allowed {
                        return Err(TemplateError::UnsafePosition);
                    }
                    // What a literal prints is text of the value like the text around it; the
                    // value check at the closing quote sees every combination (review P0-24,
                    // M1 and M-A).
                    if let Html5::Quoted { values, .. } = &mut html {
                        *values = combine(values, &literal_options(expression)?)?;
                    }
                }
                _ => {
                    check_tag(inner.trim())?;
                    if !in_clean_text {
                        return Err(TemplateError::UnsafePosition);
                    }
                }
            }
            rest = next;
            continue;
        }
        if html == Html5::Text {
            recent.push(c);
            if recent.len() > 4 {
                recent.remove(0);
            }
        } else {
            recent.clear();
        }
        open_reference = c == '&' || (open_reference && (c == '#' || c.is_ascii_alphanumeric()));
        if c.is_ascii_whitespace() || c == '>' {
            rcdata_word.clear();
        } else {
            rcdata_word.push(c);
        }
        html = step(html, c, rest, &mut element)?;
        rest = rest.get(c.len_utf8()..).unwrap_or("");
    }
    // A template that ends anywhere but in text could be completed by whatever includes or
    // extends it, and so could one that ends in `<` or `<!`; minijinja drops one trailing
    // newline, so that is ignored here (review P0-12).
    let tail = recent
        .strip_suffix("\r\n")
        .or_else(|| recent.strip_suffix('\n'))
        .unwrap_or(&recent);
    if html == Html5::Text && !joins_markup(tail) && !open_reference {
        Ok(())
    } else {
        Err(TemplateError::UnsafePosition)
    }
}

/// At most this many texts are checked for one attribute value; more are refused.
const MAX_VALUE_VARIANTS: usize = 64;

/// What an expression can print of template text: nothing (a value from the context, an empty
/// branch) or one of its string literals, each escaped as the engine escapes it. Escapes inside
/// a literal (`'\u006a'`) could spell anything and are refused.
fn literal_options(expression: &str) -> Result<Vec<String>, TemplateError> {
    let mut options = vec![String::new()];
    let mut quote: Option<char> = None;
    let mut text = String::new();
    for c in expression.chars() {
        match quote {
            Some(q) if c == q => {
                quote = None;
                if !options.contains(&text) {
                    options.push(core::mem::take(&mut text));
                }
                text.clear();
            }
            Some(_) if c == '\\' => return Err(TemplateError::UnsafePosition),
            Some(_) => match c {
                '<' => text.push_str("&lt;"),
                '>' => text.push_str("&gt;"),
                '&' => text.push_str("&amp;"),
                '"' => text.push_str("&quot;"),
                '\'' => text.push_str("&#x27;"),
                '/' => text.push_str("&#x2f;"),
                other => text.push(other),
            },
            None if c == '"' || c == '\'' => quote = Some(c),
            None => {}
        }
    }
    Ok(options)
}

/// Every text so far followed by every option; refused above [`MAX_VALUE_VARIANTS`].
fn combine(values: &[String], options: &[String]) -> Result<Vec<String>, TemplateError> {
    let count = values
        .len()
        .checked_mul(options.len())
        .filter(|count| *count <= MAX_VALUE_VARIANTS)
        .ok_or(TemplateError::UnsafePosition)?;
    let mut combined = Vec::with_capacity(count);
    for value in values {
        for option in options {
            combined.push(format!("{value}{option}"));
        }
    }
    Ok(combined)
}

/// Whether the literal text before a construct ends in `<` or `<!`: the construct vanishes
/// from the output and the following text would complete a tag or comment opener.
fn joins_markup(recent: &str) -> bool {
    recent.ends_with('<') || recent.ends_with("<!") || recent.ends_with("<!-")
}

fn check_no_whitespace_control(inner: &str) -> Result<(), TemplateError> {
    let controls = |c: char| c == '-' || c == '+';
    if inner.starts_with(controls) || inner.ends_with(controls) {
        Err(TemplateError::ForbiddenTag)
    } else {
        Ok(())
    }
}

/// Whether an expression could yield an [`Html`] value: it names one (fail closed: also
/// inside string literals), or it indexes, where the key is only known at run time
/// (`it[k]` with `k = "html_body"`, second re-review P0-12, M1).
fn names_html_or_indexes(expression: &str) -> bool {
    expression.contains(HTML_PREFIX) || expression.contains('[')
}

fn expression_attribute(attr: &str) -> bool {
    EXPRESSION_ATTRIBUTES.contains(&attr) || attr.starts_with("data-")
}

/// Splits `after` at the closing delimiter, skipping string literals.
fn split_block<'a>(after: &'a str, close: &str) -> Result<(&'a str, &'a str), TemplateError> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, c) in after.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else if after
                    .get(index..)
                    .is_some_and(|tail| tail.starts_with(close))
                {
                    let inner = after.get(..index).unwrap_or("");
                    let next = after.get(index.saturating_add(close.len())..).unwrap_or("");
                    return Ok((inner, next));
                }
            }
        }
    }
    Err(TemplateError::Unclosed)
}

/// Expressions may read values (names, `.attr`, `[index]` right after a name), use string and
/// number literals, compare them and combine conditions. Everything else is refused, in
/// particular `|` (filters), `(` (calls), list literals and the operators that build strings
/// or numbers (`~ + - * / % **`). Commas only where `allow_comma` (the target of `for`).
fn check_expression(expression: &str, allow_comma: bool) -> Result<(), TemplateError> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut previous: Option<char> = None;
    for c in expression.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            previous = Some(c);
            continue;
        }
        let allowed = c.is_ascii_alphanumeric()
            || c == '_'
            || c.is_ascii_whitespace()
            || matches!(c, '.' | ']' | '=' | '!' | '<' | '>')
            || (c == ',' && allow_comma)
            // an index, not a list literal: directly after a name or another index
            || (c == '['
                && previous.is_some_and(|p| p.is_ascii_alphanumeric() || p == '_' || p == ']'));
        if c == '"' || c == '\'' {
            quote = Some(c);
        } else if !allowed {
            return Err(TemplateError::ForbiddenExpression);
        }
        previous = Some(c);
    }
    if quote.is_some() {
        return Err(TemplateError::Unclosed);
    }
    Ok(())
}

fn check_tag(inner: &str) -> Result<(), TemplateError> {
    let (name, args) = inner
        .split_once(|c: char| c.is_ascii_whitespace())
        .unwrap_or((inner, ""));
    if !ALLOWED_TAGS.contains(&name) {
        return Err(TemplateError::ForbiddenTag);
    }
    let args = args.trim();
    match name {
        "include" | "extends" => {
            let literal = args
                .strip_prefix('"')
                .and_then(|a| a.strip_suffix('"'))
                .or_else(|| args.strip_prefix('\'').and_then(|a| a.strip_suffix('\'')))
                .ok_or(TemplateError::ForbiddenTag)?;
            check_name(literal).map_err(|_| TemplateError::ForbiddenTag)
        }
        "block" => check_identifier(args),
        "for" => {
            // `a, b in items`: commas only in the target list
            let (target, iterable) = args.split_once(" in ").ok_or(TemplateError::ForbiddenTag)?;
            check_expression(target, true)?;
            check_expression(iterable, false)
        }
        _ => check_expression(args, false),
    }
}

fn check_identifier(name: &str) -> Result<(), TemplateError> {
    let valid = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(TemplateError::ForbiddenTag)
    }
}

fn is_url_attribute(attr: &str) -> bool {
    URL_ATTRIBUTES.contains(&attr)
}

fn check_attribute_name(attr: &str) -> Result<(), TemplateError> {
    // `http-equiv` turns `content` into a redirect (`refresh`) or a policy.
    if attr.starts_with("on") || attr == "srcdoc" || attr == "http-equiv" {
        Err(TemplateError::ForbiddenAttribute)
    } else {
        Ok(())
    }
}

fn check_attribute_value(attr: &str, value: &str) -> Result<(), TemplateError> {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .flat_map(char::to_lowercase)
        .collect();
    // A script scheme has no business in any attribute value.
    if ["javascript:", "vbscript:"]
        .iter()
        .any(|scheme| compact.contains(scheme))
    {
        return Err(TemplateError::ScriptUrl);
    }
    if is_url_attribute(attr) {
        // Character references could hide a scheme (`javascript&colon;`, `&#58;`).
        return if compact.contains("data:") || compact.contains('&') {
            Err(TemplateError::ScriptUrl)
        } else {
            Ok(())
        };
    }
    // The browser decodes character references in every value before anything reads it, so
    // the check above only holds if no reference could spell a scheme (differential test
    // P0-24). Outside URLs only the references the engine's escaping writes stay allowed.
    if only_plain_references(value) {
        Ok(())
    } else {
        Err(TemplateError::CharacterReference)
    }
}

/// Whether every `&` in an attribute value either starts no character reference (it is not
/// followed by `#` or a letter or digit) or starts one of the references the escaping of the
/// engine writes (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#x27;`, `&#x2f;`, exactly so). None of
/// them decodes to a letter, `:` or whitespace. All other references are refused (allowlist,
/// I5).
fn only_plain_references(value: &str) -> bool {
    const ALLOWED: [&str; 6] = ["&amp;", "&lt;", "&gt;", "&quot;", "&#x27;", "&#x2f;"];
    value.match_indices('&').all(|(index, _)| {
        let tail = value.get(index..).unwrap_or("");
        let starts_reference = tail
            .chars()
            .nth(1)
            .is_some_and(|c| c == '#' || c.is_ascii_alphanumeric());
        !starts_reference || ALLOWED.iter().any(|allowed| tail.starts_with(allowed))
    })
}

fn is_attr_end(c: char) -> bool {
    c.is_ascii_whitespace() || c == '>' || c == '/'
}

/// One step of the HTML state machine for the literal character `c`; `rest` starts with `c`.
/// `element` holds the name of the element whose tag is being read.
fn step(state: Html5, c: char, rest: &str, element: &mut String) -> Result<Html5, TemplateError> {
    Ok(match state {
        Html5::Text => step_text(c, rest)?,
        Html5::Rcdata(name) => {
            let end = rest
                .get(2..)
                .is_some_and(|tail| rest.starts_with("</") && starts_with_ignore_case(tail, name));
            if end {
                Html5::TagName(String::new())
            } else if c == '<' {
                // Inside `select`, older parsers ignore `<title>` and read its content as
                // markup; without `<` it is text in every reading (second re-review P0-12, M2).
                return Err(TemplateError::ForbiddenElement);
            } else {
                Html5::Rcdata(name)
            }
        }
        Html5::Doctype(remaining) => match remaining.checked_sub(1) {
            Some(0) | None => Html5::Text,
            Some(left) => Html5::Doctype(left),
        },
        Html5::TagName(mut name) => {
            if is_attr_end(c) && !(c == '/' && name.is_empty()) {
                let lower = name.to_ascii_lowercase();
                let closing = lower.starts_with('/');
                let bare = lower.trim_start_matches('/').to_owned();
                if !ALLOWED_ELEMENTS.contains(&bare.as_str()) {
                    return Err(TemplateError::ForbiddenElement);
                }
                *element = if closing { String::new() } else { bare };
                match c {
                    '>' => after_tag(element),
                    '/' => Html5::SelfClosing,
                    _ => Html5::InTag,
                }
            } else if !(c.is_ascii_alphanumeric() || c == '-' || (c == '/' && name.is_empty())) {
                // Element names are `[a-z0-9-]`; anything else is not a tag the browser and
                // this check agree on.
                return Err(TemplateError::ForbiddenElement);
            } else {
                name.push(c);
                Html5::TagName(name)
            }
        }
        other => step_attribute(other, c, element)?,
    })
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn step_text(c: char, rest: &str) -> Result<Html5, TemplateError> {
    if c != '<' {
        return Ok(Html5::Text);
    }
    let tail = rest.get(1..).unwrap_or("");
    let next = tail.chars().next();
    if tail.starts_with('!') {
        // Only the doctype; HTML comments (with their many ways to end) are refused, theme
        // authors use `{# #}`.
        // Only exactly `<!doctype html>`: a doctype ends at the first `>`, even in quotes.
        const DOCTYPE: &str = "!doctype html>";
        if starts_with_ignore_case(tail, DOCTYPE) {
            return Ok(Html5::Doctype(DOCTYPE.len()));
        }
        return Err(TemplateError::ForbiddenElement);
    }
    if tail.starts_with('?') {
        return Err(TemplateError::ForbiddenElement);
    }
    if next.is_some_and(|n| n.is_ascii_alphabetic()) {
        Ok(Html5::TagName(String::new()))
    } else if next == Some('/') {
        // `</` must be followed by a letter; otherwise the browser reads a bogus comment up to
        // the next `>` (review P0-12).
        if tail.chars().nth(1).is_some_and(|n| n.is_ascii_alphabetic()) {
            Ok(Html5::TagName(String::new()))
        } else {
            Err(TemplateError::ForbiddenElement)
        }
    } else {
        Ok(Html5::Text)
    }
}

/// The part of [`step`] for the states inside a tag, after its name.
fn step_attribute(state: Html5, c: char, element: &str) -> Result<Html5, TemplateError> {
    let end_of_tag = || after_tag(element);
    Ok(match state {
        Html5::InTag => {
            if c == '>' {
                end_of_tag()
            } else if c == '/' {
                Html5::SelfClosing
            } else if c.is_ascii_whitespace() {
                Html5::InTag
            } else {
                Html5::AttrName(c.to_ascii_lowercase().to_string())
            }
        }
        Html5::AttrName(mut name) => {
            if c == '=' {
                check_attribute_name(&name)?;
                Html5::BeforeValue(name)
            } else if is_attr_end(c) {
                check_attribute_name(&name)?;
                match c {
                    '>' => end_of_tag(),
                    '/' => Html5::SelfClosing,
                    _ => Html5::AfterAttrName(name),
                }
            } else {
                name.push(c.to_ascii_lowercase());
                Html5::AttrName(name)
            }
        }
        Html5::AfterAttrName(name) => {
            if c == '=' {
                Html5::BeforeValue(name)
            } else if c == '>' {
                end_of_tag()
            } else if c == '/' {
                Html5::SelfClosing
            } else if c.is_ascii_whitespace() {
                Html5::AfterAttrName(name)
            } else {
                Html5::AttrName(c.to_ascii_lowercase().to_string())
            }
        }
        Html5::BeforeValue(attr) => {
            if c == '"' || c == '\'' {
                Html5::Quoted {
                    quote: c,
                    attr,
                    values: vec![String::new()],
                }
            } else if c.is_ascii_whitespace() {
                Html5::BeforeValue(attr)
            } else if c == '>' {
                end_of_tag()
            } else {
                Html5::Unquoted {
                    attr,
                    value: c.to_string(),
                }
            }
        }
        Html5::Quoted {
            quote,
            attr,
            mut values,
        } => {
            if c == quote {
                for value in &values {
                    check_attribute_value(&attr, value)?;
                }
                Html5::InTag
            } else {
                for value in &mut values {
                    value.push(c);
                }
                Html5::Quoted {
                    quote,
                    attr,
                    values,
                }
            }
        }
        Html5::Unquoted { attr, mut value } => {
            if c.is_ascii_whitespace() || c == '>' {
                check_attribute_value(&attr, &value)?;
                if c == '>' { end_of_tag() } else { Html5::InTag }
            } else {
                value.push(c);
                Html5::Unquoted { attr, value }
            }
        }
        Html5::SelfClosing => {
            if c == '>' {
                end_of_tag()
            } else {
                return Err(TemplateError::ForbiddenElement);
            }
        }
        other @ (Html5::Text | Html5::Rcdata(_) | Html5::Doctype(_) | Html5::TagName(_)) => other,
    })
}

#[cfg(test)]
#[path = "template_tests.rs"]
mod tests;
