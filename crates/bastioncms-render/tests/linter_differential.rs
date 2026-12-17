//! Differential test of the template linter (P0-24): what `check_source` accepts is parsed by a
//! real HTML5 parser (html5ever, tokenizer and tree builder), and the contexts the parser sees
//! must be the ones the linter allows. Any deviation is a finding.
//!
//! For every template the linter accepts, two renderings are parsed, each as a document and as
//! a fragment inside `table` and `select` (where an include may land):
//!
//! - **Markers:** every `{{ v }}` becomes a unique marker. The parser must see each marker only
//!   in text of an ordinary HTML element, in the text of `title`/`textarea` (RCDATA), or in the
//!   value of an attribute that may hold an expression. Never in a name, a comment, a doctype,
//!   raw text (`script`, `style`, ...) or foreign content.
//! - **Hostile values:** every `{{ v }}` gets a value from a list of hostile strings, escaped
//!   exactly as minijinja escapes. The tree must have the same shape (elements, attribute names,
//!   comments) as with the markers: no value may change the structure.
//!
//! Both renderings must also satisfy the policy of the linter in the parsed tree: only allowed
//! elements, no event handlers, `srcdoc` or `http-equiv`, no script schemes, no comments.
//!
//! The policy lists below are written down here on purpose and not taken from the linter: the
//! test states what must hold, independently of how the linter implements it.

#[cfg(test)]
mod differential {
    use std::borrow::Cow;
    use std::cell::{Ref, RefCell};
    use std::fmt::Write as _;

    use bastioncms_render::{TemplateContext, Theme, ThemeLimits, check_source};
    use html5ever::interface::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
    use html5ever::tendril::{StrTendril, TendrilSink};
    use html5ever::{Attribute, LocalName, ParseOpts, QualName, local_name, ns, parse_document};
    use proptest::prelude::*;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    // --- policy -------------------------------------------------------------------------------

    /// Elements a template may produce (including those the tree builder inserts itself).
    const ELEMENTS: &[&str] = &[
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

    /// Attributes whose value may hold an expression (besides `data-*`).
    const EXPRESSION_ATTRIBUTES: &[&str] = &[
        "class",
        "title",
        "alt",
        "lang",
        "width",
        "height",
        "placeholder",
        "aria-label",
    ];

    /// Attributes whose value is a URL.
    const URL_ATTRIBUTES: &[&str] = &[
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

    /// Values an expression gets in the second rendering: pieces that would complete an end
    /// tag, open markup or a script URL if escaping or the context were wrong.
    const HOSTILE: &[&str] = &[
        "",
        " ",
        "tle",
        "itle",
        "area",
        "script",
        "x y",
        "a=b",
        "javascript:alert(1)",
        "<script>",
        "\"><b>",
        "' onclick='x",
        "&amp;",
        "-->",
        "/",
        "</title><b>",
    ];

    const MARKER: &str = "zqm";

    // --- a minimal DOM for html5ever ----------------------------------------------------------

    #[derive(Debug)]
    enum Data {
        Document,
        Doctype(String),
        Text(String),
        Comment(String),
        Element {
            name: QualName,
            attrs: Vec<(QualName, String)>,
            template: Option<usize>,
        },
        ProcessingInstruction,
    }

    #[derive(Debug)]
    struct Node {
        parent: Option<usize>,
        children: Vec<usize>,
        data: Data,
    }

    struct Sink {
        nodes: RefCell<Vec<Node>>,
    }

    impl Sink {
        fn new() -> Self {
            Self {
                nodes: RefCell::new(vec![Node {
                    parent: None,
                    children: Vec::new(),
                    data: Data::Document,
                }]),
            }
        }

        fn add(&self, data: Data) -> usize {
            let mut nodes = self.nodes.borrow_mut();
            let index = nodes.len();
            nodes.push(Node {
                parent: None,
                children: Vec::new(),
                data,
            });
            index
        }

        fn detach(&self, node: usize) {
            let mut nodes = self.nodes.borrow_mut();
            if let Some(parent) = nodes[node].parent.take() {
                nodes[parent].children.retain(|child| *child != node);
            }
        }

        /// Inserts `child` into `parent` at `index`, merging adjacent text.
        fn insert(&self, parent: usize, index: usize, child: NodeOrText<usize>) {
            match child {
                NodeOrText::AppendText(text) => {
                    let mut nodes = self.nodes.borrow_mut();
                    if let Some(previous) = index.checked_sub(1).map(|i| nodes[parent].children[i])
                        && let Data::Text(existing) = &mut nodes[previous].data
                    {
                        existing.push_str(&text);
                        return;
                    }
                    drop(nodes);
                    let node = self.add(Data::Text(text.to_string()));
                    let mut nodes = self.nodes.borrow_mut();
                    nodes[node].parent = Some(parent);
                    nodes[parent].children.insert(index, node);
                }
                NodeOrText::AppendNode(node) => {
                    self.detach(node);
                    let mut nodes = self.nodes.borrow_mut();
                    nodes[node].parent = Some(parent);
                    let index = index.min(nodes[parent].children.len());
                    nodes[parent].children.insert(index, node);
                }
            }
        }
    }

    impl TreeSink for Sink {
        type Handle = usize;
        type Output = Vec<Node>;
        type ElemName<'a> = Ref<'a, QualName>;

        fn finish(self) -> Vec<Node> {
            self.nodes.into_inner()
        }

        fn parse_error(&self, _msg: Cow<'static, str>) {}

        fn get_document(&self) -> usize {
            0
        }

        fn elem_name<'a>(&'a self, target: &'a usize) -> Ref<'a, QualName> {
            Ref::map(self.nodes.borrow(), |nodes| match &nodes[*target].data {
                Data::Element { name, .. } => name,
                other => panic!("not an element: {other:?}"),
            })
        }

        fn create_element(
            &self,
            name: QualName,
            attrs: Vec<Attribute>,
            flags: ElementFlags,
        ) -> usize {
            let template = flags.template.then(|| self.add(Data::Document));
            self.add(Data::Element {
                name,
                attrs: attrs
                    .into_iter()
                    .map(|attr| (attr.name, attr.value.to_string()))
                    .collect(),
                template,
            })
        }

        fn create_comment(&self, text: StrTendril) -> usize {
            self.add(Data::Comment(text.to_string()))
        }

        fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> usize {
            self.add(Data::ProcessingInstruction)
        }

        fn append(&self, parent: &usize, child: NodeOrText<usize>) {
            let index = self.nodes.borrow()[*parent].children.len();
            self.insert(*parent, index, child);
        }

        fn append_based_on_parent_node(
            &self,
            element: &usize,
            prev_element: &usize,
            child: NodeOrText<usize>,
        ) {
            if self.nodes.borrow()[*element].parent.is_some() {
                self.append_before_sibling(element, child);
            } else {
                self.append(prev_element, child);
            }
        }

        fn append_doctype_to_document(
            &self,
            name: StrTendril,
            _public_id: StrTendril,
            _system_id: StrTendril,
        ) {
            let node = self.add(Data::Doctype(name.to_string()));
            self.append(&0, NodeOrText::AppendNode(node));
        }

        fn get_template_contents(&self, target: &usize) -> usize {
            match &self.nodes.borrow()[*target].data {
                Data::Element {
                    template: Some(contents),
                    ..
                } => *contents,
                other => panic!("not a template: {other:?}"),
            }
        }

        fn same_node(&self, x: &usize, y: &usize) -> bool {
            x == y
        }

        fn set_quirks_mode(&self, _mode: QuirksMode) {}

        fn append_before_sibling(&self, sibling: &usize, new_node: NodeOrText<usize>) {
            let (parent, index) = {
                let nodes = self.nodes.borrow();
                let parent = nodes[*sibling].parent.expect("sibling has a parent");
                let index = nodes[parent]
                    .children
                    .iter()
                    .position(|child| child == sibling)
                    .expect("sibling is a child of its parent");
                (parent, index)
            };
            self.insert(parent, index, new_node);
        }

        fn add_attrs_if_missing(&self, target: &usize, attrs: Vec<Attribute>) {
            let mut nodes = self.nodes.borrow_mut();
            if let Data::Element {
                attrs: existing, ..
            } = &mut nodes[*target].data
            {
                for attr in attrs {
                    if !existing.iter().any(|(name, _)| *name == attr.name) {
                        existing.push((attr.name, attr.value.to_string()));
                    }
                }
            }
        }

        fn remove_from_parent(&self, target: &usize) {
            self.detach(*target);
        }

        fn reparent_children(&self, node: &usize, new_parent: &usize) {
            let children = std::mem::take(&mut self.nodes.borrow_mut()[*node].children);
            for child in children {
                self.nodes.borrow_mut()[child].parent = None;
                self.append(new_parent, NodeOrText::AppendNode(child));
            }
        }
    }

    /// Where the rendered output is parsed: as a whole document, and as a fragment inside
    /// elements where an included template may land.
    #[derive(Debug, Clone, Copy)]
    enum Place {
        Document,
        InTable,
        InSelect,
    }

    const PLACES: [Place; 3] = [Place::Document, Place::InTable, Place::InSelect];

    fn parse(html: &str, place: Place) -> Vec<Node> {
        let context = |name: LocalName| QualName::new(None, ns!(html), name);
        match place {
            Place::Document => parse_document(Sink::new(), ParseOpts::default()).one(html),
            Place::InTable => html5ever::parse_fragment(
                Sink::new(),
                ParseOpts::default(),
                context(local_name!("table")),
                Vec::new(),
                true,
            )
            .one(html),
            Place::InSelect => html5ever::parse_fragment(
                Sink::new(),
                ParseOpts::default(),
                context(local_name!("select")),
                Vec::new(),
                true,
            )
            .one(html),
        }
    }

    // --- rendering ----------------------------------------------------------------------------

    /// A template split into what the engine treats differently; comments are dropped.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Token<'a> {
        Literal(&'a str),
        Expression(&'a str),
        Tag,
    }

    /// `None` for an unclosed construct.
    fn tokens(template: &str) -> Option<Vec<Token<'_>>> {
        let mut out = Vec::new();
        let mut rest = template;
        while let Some(start) = rest.find('{') {
            let (before, from) = rest.split_at(start);
            let close = if from.starts_with("{{") {
                "}}"
            } else if from.starts_with("{%") {
                "%}"
            } else if from.starts_with("{#") {
                "#}"
            } else {
                out.push(Token::Literal(rest.get(..start.checked_add(1)?)?));
                rest = from.get(1..)?;
                continue;
            };
            if !before.is_empty() {
                out.push(Token::Literal(before));
            }
            let body = from.get(2..)?;
            let end = block_end(body, close)?;
            match close {
                "}}" => out.push(Token::Expression(body.get(..end)?.trim())),
                "%}" => out.push(Token::Tag),
                _ => {}
            }
            rest = body.get(end.checked_add(2)?..)?;
        }
        if !rest.is_empty() {
            out.push(Token::Literal(rest));
        }
        Some(out)
    }

    /// Which sections between tags a rendering contains: the engine prints any selection of
    /// branches and repeats loop bodies, tags themselves print nothing. Since tags stand only
    /// in clean text, every section starts and ends there.
    #[derive(Debug, Clone, Copy)]
    enum Sections {
        All,
        Without(usize),
        Twice(usize),
    }

    /// At most this many sections are varied one by one; beyond that only `All`.
    const MAX_VARIED_SECTIONS: usize = 8;

    fn variants(tokens: &[Token<'_>]) -> Vec<Sections> {
        let tags = tokens.iter().filter(|token| **token == Token::Tag).count();
        let sections = tags.checked_add(1).unwrap();
        let mut out = vec![Sections::All];
        if tags > 0 && sections <= MAX_VARIED_SECTIONS {
            for index in 0..sections {
                out.push(Sections::Without(index));
                out.push(Sections::Twice(index));
            }
        }
        out
    }

    /// Renders `tokens`; `value(n, expression)` gives what the `n`-th expression prints.
    fn render(
        tokens: &[Token<'_>],
        sections: Sections,
        mut value: impl FnMut(usize, &str) -> String,
    ) -> String {
        let mut groups: Vec<Vec<Token<'_>>> = vec![Vec::new()];
        for token in tokens {
            if *token == Token::Tag {
                groups.push(Vec::new());
            } else {
                groups.last_mut().unwrap().push(*token);
            }
        }
        let mut out = String::new();
        let mut count = 0_usize;
        for (index, group) in groups.iter().enumerate() {
            let times = match sections {
                Sections::All => 1,
                Sections::Without(skip) => usize::from(index != skip),
                Sections::Twice(twice) => {
                    if index == twice {
                        2
                    } else {
                        1
                    }
                }
            };
            for _ in 0..times {
                for token in group {
                    match token {
                        Token::Literal(text) => out.push_str(text),
                        Token::Expression(expression) => {
                            out.push_str(&value(count, expression));
                            count = count.checked_add(1).unwrap();
                        }
                        Token::Tag => {}
                    }
                }
            }
        }
        out
    }

    /// What an expression that is a single string literal prints (unescaped); `None` for
    /// anything else.
    fn literal(expression: &str) -> Option<&str> {
        let quote = expression
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')?;
        let inner = expression.strip_prefix(quote)?.strip_suffix(quote)?;
        (!inner.contains(quote) && !inner.contains('\\')).then_some(inner)
    }

    /// Where `close` ends a block: string literals (with backslash escapes) are skipped in
    /// expressions and tags as minijinja's lexer does, comments end at the first `#}`.
    fn block_end(after: &str, close: &str) -> Option<usize> {
        if close == "#}" {
            return after.find(close);
        }
        let mut quote = None;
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
                None if c == '"' || c == '\'' => quote = Some(c),
                None if after
                    .get(index..)
                    .is_some_and(|tail| tail.starts_with(close)) =>
                {
                    return Some(index);
                }
                None => {}
            }
        }
        None
    }

    /// minijinja's HTML escaping (`AutoEscape::Html`).
    fn escape(value: &str) -> String {
        let mut out = String::new();
        for c in value.chars() {
            match c {
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '&' => out.push_str("&amp;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#x27;"),
                '/' => out.push_str("&#x2f;"),
                other => out.push(other),
            }
        }
        out
    }

    /// The `n`-th expression prints a marker; a literal prints its text.
    fn marker(n: usize, expression: &str) -> String {
        literal(expression).map_or_else(|| format!("{MARKER}{n}q"), escape)
    }

    /// What an expression can print: a value (`None`, the marker) or one of its literals. A
    /// single literal prints only itself. `'a' if x else 'b'` and `'a' and 'b'` print one
    /// literal each time, not all of them (re-review P0-24, M-A).
    fn options(expression: &str) -> Vec<Option<&str>> {
        if let Some(text) = literal(expression) {
            return vec![Some(text)];
        }
        let mut out = vec![None];
        let mut rest = expression;
        while let Some(start) = rest.find(['\'', '"']) {
            let quote = rest.get(start..).and_then(|r| r.chars().next()).unwrap();
            let after = rest.get(start.checked_add(1).unwrap()..).unwrap();
            let Some(end) = after.find(quote) else { break };
            let text = after.get(..end).unwrap();
            if !text.contains('\\') && !out.contains(&Some(text)) {
                out.push(Some(text));
            }
            rest = after.get(end.checked_add(1).unwrap()..).unwrap();
        }
        out
    }

    /// At most this many combinations of options are rendered per section variant.
    const MAX_CHOICES: usize = 64;

    /// How many combinations of options the expressions of `tokens` have, capped.
    fn choices(tokens: &[Token<'_>]) -> usize {
        tokens
            .iter()
            .filter_map(|token| match token {
                Token::Expression(expression) => Some(options(expression).len()),
                _ => None,
            })
            .fold(1_usize, usize::saturating_mul)
            .min(MAX_CHOICES)
    }

    /// Like [`marker`], but the expressions print the options numbered by `choice` (mixed
    /// radix over the printed expressions); choice 0 is [`marker`].
    fn chosen(mut choice: usize) -> impl FnMut(usize, &str) -> String {
        move |n, expression| {
            let options = options(expression);
            let digit = choice.checked_rem(options.len()).unwrap();
            choice = choice.checked_div(options.len()).unwrap();
            match options[digit] {
                Some(text) => escape(text),
                None => format!("{MARKER}{n}q"),
            }
        }
    }

    /// Every expression prints `value`; a literal prints its text.
    fn hostile_value(value: &str) -> impl FnMut(usize, &str) -> String + '_ {
        move |_, expression| escape(literal(expression).unwrap_or(value))
    }

    /// The hostile values: the fixed list, every end of `</title` and `</textarea` in both
    /// cases, and characters the tokenizer treats specially.
    fn hostile() -> Vec<String> {
        let mut values: Vec<String> = HOSTILE.iter().map(|value| (*value).to_owned()).collect();
        for end in ["</title", "</textarea"] {
            for start in 0..end.len() {
                let suffix = end.get(start..).unwrap();
                values.push(suffix.to_owned());
                values.push(suffix.to_ascii_uppercase());
            }
        }
        values.extend(["\u{c}", "\0", "x\0y", "#x6A;avascript:alert(1)"].map(str::to_owned));
        values
    }

    // --- the oracle ---------------------------------------------------------------------------

    fn is_raw_text(name: &str) -> bool {
        [
            "script",
            "style",
            "xmp",
            "iframe",
            "noembed",
            "noframes",
            "noscript",
            "plaintext",
        ]
        .contains(&name)
    }

    /// What the URL parser ignores when it looks for a scheme: ASCII whitespace and C0
    /// controls (WHATWG URL); other Unicode spaces are part of the URL.
    fn compact(value: &str) -> String {
        value
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
            .flat_map(char::to_lowercase)
            .collect()
    }

    fn attr_name(name: &QualName) -> String {
        match &name.prefix {
            Some(prefix) => format!("{prefix}:{}", name.local),
            None => name.local.to_string(),
        }
    }

    /// The policy on a parsed tree; `markers` also checks where the markers are.
    fn check_tree(nodes: &[Node], markers: bool) -> Result<(), String> {
        for node in reachable(nodes).into_iter().map(|index| &nodes[index]) {
            match &node.data {
                Data::Document => {}
                Data::ProcessingInstruction => return Err("processing instruction".into()),
                Data::Comment(text) => return Err(format!("comment {text:?}")),
                Data::Doctype(name) => {
                    if name != "html" {
                        return Err(format!("doctype {name:?}"));
                    }
                }
                Data::Text(text) => {
                    if markers && text.contains(MARKER) {
                        let parent = node.parent.map(|p| &nodes[p].data);
                        match parent {
                            Some(Data::Element { name, .. })
                                if name.ns == ns!(html) && !is_raw_text(&name.local) => {}
                            other => {
                                return Err(format!("marker in text of {other:?}: {text:?}"));
                            }
                        }
                    }
                }
                Data::Element { name, attrs, .. } => {
                    if name.ns != ns!(html) || !ELEMENTS.contains(&&*name.local) {
                        return Err(format!("element {:?} {:?}", name.ns, name.local));
                    }
                    if markers && name.local.contains(MARKER) {
                        return Err(format!("marker in element name {:?}", name.local));
                    }
                    for (attr, value) in attrs {
                        check_attribute(&attr_name(attr), value, markers)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn check_attribute(name: &str, value: &str, markers: bool) -> Result<(), String> {
        if name.starts_with("on") || name == "srcdoc" || name == "http-equiv" {
            return Err(format!("attribute {name:?}"));
        }
        if markers && name.contains(MARKER) {
            return Err(format!("marker in attribute name {name:?}"));
        }
        let value_compact = compact(value);
        let scheme = ["javascript:", "vbscript:"]
            .iter()
            .any(|s| value_compact.contains(s));
        // the template may not write a script scheme into any attribute; a value from an
        // expression may, where it is no URL (only checked with markers, where no value
        // comes from outside)
        if scheme && (markers || URL_ATTRIBUTES.contains(&name)) {
            return Err(format!("script scheme in {name}={value:?}"));
        }
        if URL_ATTRIBUTES.contains(&name)
            && (value_compact.contains("data:") || value.contains(MARKER))
        {
            return Err(format!("URL attribute {name}={value:?}"));
        }
        if markers
            && value.contains(MARKER)
            && !(EXPRESSION_ATTRIBUTES.contains(&name) || name.starts_with("data-"))
        {
            return Err(format!("marker in attribute {name}={value:?}"));
        }
        Ok(())
    }

    /// Nodes detached by the tree builder (e.g. foster parenting, adoption agency) are left in
    /// the arena; only what hangs below the document, or below the contents of a template
    /// that does, counts.
    fn reachable(nodes: &[Node]) -> Vec<usize> {
        let mut found = Vec::new();
        let mut pending = vec![0];
        while let Some(index) = pending.pop() {
            found.push(index);
            let node = &nodes[index];
            pending.extend(node.children.iter().copied());
            if let Data::Element {
                template: Some(contents),
                ..
            } = node.data
            {
                pending.push(contents);
            }
        }
        found
    }

    /// The decoded text and attribute values of a tree, in a fixed order.
    fn texts(nodes: &[Node]) -> Vec<String> {
        let mut out = Vec::new();
        for index in reachable(nodes) {
            match &nodes[index].data {
                Data::Text(text) => out.push(text.clone()),
                Data::Element { attrs, .. } => {
                    out.extend(attrs.iter().map(|(_, value)| value.clone()));
                }
                _ => {}
            }
        }
        out
    }

    /// The structure of a tree without text and attribute values.
    fn shape(nodes: &[Node], node: usize, out: &mut String) {
        match &nodes[node].data {
            Data::Document => out.push('#'),
            Data::Doctype(name) => write!(out, "!{name}").unwrap(),
            Data::Text(_) => return,
            Data::Comment(_) => out.push_str("<!-->"),
            Data::ProcessingInstruction => out.push_str("<?>"),
            Data::Element {
                name,
                attrs,
                template,
            } => {
                write!(out, "<{:?}:{}", name.ns, name.local).unwrap();
                for (attr, _) in attrs {
                    out.push(' ');
                    out.push_str(&attr_name(attr));
                }
                out.push('>');
                if let Some(contents) = template {
                    shape(nodes, *contents, out);
                }
            }
        }
        out.push('(');
        for child in &nodes[node].children {
            shape(nodes, *child, out);
        }
        out.push(')');
    }

    fn shape_of(nodes: &[Node]) -> String {
        let mut out = String::new();
        shape(nodes, 0, &mut out);
        out
    }

    /// The oracle without the linter: the findings for a template as if it had been accepted.
    fn findings(template: &str) -> Result<(), String> {
        let tokens = tokens(template).ok_or("unclosed construct")?;
        let hostile = hostile();
        for sections in variants(&tokens) {
            for choice in 1..choices(&tokens) {
                let marked = render(&tokens, sections, chosen(choice));
                for place in PLACES {
                    check_tree(&parse(&marked, place), true).map_err(|e| {
                        format!("{place:?}, {sections:?}, choice {choice}: {e}: {marked:?}")
                    })?;
                }
            }
            let marked = render(&tokens, sections, marker);
            for place in PLACES {
                let tree = parse(&marked, place);
                check_tree(&tree, true)
                    .map_err(|e| format!("{place:?}, {sections:?}, markers: {e}"))?;
                // values cannot reach across a tag (tags stand in clean text): the hostile
                // values are rendered with all sections
                if !matches!(sections, Sections::All) {
                    continue;
                }
                let expected = shape_of(&tree);
                let marked_texts = texts(&tree);
                let expressions = tokens
                    .iter()
                    .filter(|token| matches!(token, Token::Expression(_)))
                    .count();
                for value in &hostile {
                    let rendered = render(&tokens, sections, hostile_value(value));
                    let tree = parse(&rendered, place);
                    check_tree(&tree, false)
                        .map_err(|e| format!("{place:?}, value {value:?}: {e}"))?;
                    // Whether text is empty or only whitespace steers the tree builder
                    // (`{{ v }}` before `<head>` opens `body` or not), not the tokenizer: the
                    // elements may differ, the contexts do not, and those the markers check.
                    // Every other value must leave the structure exactly as the marker does.
                    // NUL in body text is dropped by the tree builder, like blank text.
                    let blank = value.chars().all(|c| c.is_ascii_whitespace() || c == '\0');
                    if !blank && shape_of(&tree) != expected {
                        return Err(format!(
                            "{place:?}, value {value:?} changes the structure: {rendered:?}"
                        ));
                    }
                    // Data integrity: what the browser decodes is the value, exactly where the
                    // marker was (`&{{ v }}` with `v = "lt;"` would show `<`). NUL is replaced
                    // or dropped by the parser, so values with NUL are left out.
                    if !blank && !value.contains('\0') {
                        let wanted: Vec<String> = marked_texts
                            .iter()
                            .map(|text| {
                                (0..expressions).fold(text.clone(), |text, n| {
                                    text.replace(&format!("{MARKER}{n}q"), value)
                                })
                            })
                            .collect();
                        if texts(&tree) != wanted {
                            return Err(format!(
                                "{place:?}, value {value:?} is not read back as written: \
                                 {rendered:?}"
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// The property: what the linter accepts, the parser sees the same way.
    fn differential(template: &str) -> Result<(), String> {
        if check_source(template).is_err() {
            return Ok(());
        }
        findings(template)?;
        engine_matches(template).map(|_| ())
    }

    /// The hostile rendering above must be what the engine outputs, or the test would check
    /// something else than what the browser gets. Returns whether a comparison took place.
    fn engine_matches(template: &str) -> Result<bool, String> {
        // Tags select one combination of sections, the model renders many; names other than
        // `v` print something else. Both are checked through the markers only.
        let parts = tokens(template).ok_or("unclosed")?;
        let comparable = parts.iter().all(|token| match token {
            Token::Tag => false,
            Token::Expression(expression) => *expression == "v" || literal(expression).is_some(),
            Token::Literal(_) => true,
        });
        if !comparable {
            return Ok(false);
        }
        let Ok(theme) = Theme::new(
            vec![("t.html".to_owned(), template.to_owned())],
            ThemeLimits::default(),
        ) else {
            return Ok(false); // template syntax the engine refuses: nothing is ever rendered
        };
        // minijinja drops a trailing `\n` of the source, and then a `\r` before it
        let source = template
            .strip_suffix('\n')
            .map_or(template, |rest| rest.strip_suffix('\r').unwrap_or(rest));
        let source_tokens = tokens(source).ok_or("unclosed")?;
        let mut compared = false;
        for value in hostile() {
            let context = TemplateContext::new().text("v", &value);
            let Ok(html) = theme.render("t.html", &context) else {
                continue;
            };
            let ours = render(&source_tokens, Sections::All, hostile_value(&value));
            if html.as_str() != ours {
                return Err(format!(
                    "engine output differs: {:?} vs {ours:?}",
                    html.as_str()
                ));
            }
            compared = true;
        }
        Ok(compared)
    }

    // --- generators ---------------------------------------------------------------------------

    /// Pieces that matter to a tokenizer or tree builder.
    const FRAGMENTS: &[&str] = &[
        "<",
        ">",
        "</",
        "/",
        "/>",
        "=",
        "\"",
        "'",
        " ",
        "\n",
        "\t",
        "\r\n",
        "\u{a0}",
        "a",
        "p",
        "b",
        "i",
        "div",
        "title",
        "textarea",
        "select",
        "option",
        "table",
        "td",
        "tr",
        "form",
        "input",
        "button",
        "svg",
        "math",
        "script",
        "style",
        "noscript",
        "xmp",
        "template",
        "plaintext",
        "iframe",
        "class",
        "alt",
        "href",
        "src",
        "data-x",
        "onclick",
        "srcdoc",
        "http-equiv",
        "id",
        "javascript:",
        "data:",
        "&",
        "&#58;",
        "&colon;",
        "&lt;",
        "<!--",
        "-->",
        "--!>",
        "<!doctype html>",
        "<!",
        "<?",
        "]]>",
        "<![CDATA[",
        "x",
        "-",
        ":",
        "`",
        "\\",
        "</ti",
        "tle",
        "</text",
        "area",
        "{{ v }}",
        "{# c #}",
        "{{ v }}",
        "{{ v }}",
        "{% if a %}",
        "{% else %}",
        "{% endif %}",
        "{% for it in items %}",
        "{% endfor %}",
        "{{ 'x' }}",
        "{{ 'javascript:' }}",
        "{{ 'java' }}",
        "{{ '}}' }}",
        "{{ 'a\\'b' }}",
        "{{ 'x' if a else 'script' }}",
        "{{ 'java' if a }}",
        "{{ v if a else ':' }}",
        "{{ 'x' and 'script:' }}",
        "TITLE",
        "TEXTAREA",
        "Title",
        "HREF",
        "ONCLICK",
        "\u{c}",
        "\0",
        "&#",
        "&#x",
        "&#x6A;",
        "&amp;",
    ];

    /// Templates and bypasses from the tests and reviews of P0-12 (`template_tests.rs`).
    const SEEDS: &[&str] = &[
        "<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\"><title>{{ v }}</title></head></html>",
        "<img src=\"/logo.png\" alt=\"{{ v }}\">",
        "<p data-kind='{{ v }}' class=\"{{ v }}\">{{ v }}</p>",
        "{# Hinweis #}<p>a < b</p>",
        "<input type=checkbox checked>",
        "<a href=\"https://example.org/?a=b\">extern</a><br/><textarea>{{ v }} b</textarea>",
        "<title>a {{ v }}</TITLE><p>x</p>",
        "<p class=a/>x</p>",
        "<a title =\"y\">",
        "<a title= \"y\">",
        "<a title=>",
        "<table><tr><td class=\"{{ v }}\">{{ v }}</td></tr></table>",
        "<select><option title=\"{{ v }}\">{{ v }}</option></select>",
        "<{# #}script>alert(1)<{# #}/script>",
        "<{# #}img src=x onerror=alert(1)>",
        "<img src=x o{# #}nerror=alert(1)>",
        "<!-- -{# #}-><script>alert(1)</script> -->",
        "<!{# #}-- <a title=\"--><script>\">",
        "<!-- x --!><img src=x onerror=alert(1)> -->",
        "<title><a title=\"</title><img src=x onerror=alert(1)>\"></title>",
        "<textarea><a title=\"</textarea><img src=x onerror=alert(1)>\">",
        "<TITLE>x</title ><img onerror=y>",
        "<xmp><a title=\"</xmp><img src=x onerror=alert(1)>\">",
        "<svg><![CDATA[<a title=\"]]><img src=x onerror=alert(1)>\"></svg>",
        "<a<b>",
        "<a\"x>",
        "<a href=\"&#x6A;avascript:alert(1)\">x</a>",
        "<a href=\"javascript&colon;alert(1)\">x</a>",
        "<title></ti{{ v }}><img src=x onerror=alert(1)></title>",
        "<textarea></text{{ v }}><img src=x onerror=y></textarea>",
        "<title><{{ v }}</title>",
        "</1 x=\"><img src=x onerror=alert(1)>\">",
        "</ x>",
        "<!doctype html x=\"><img src=x onerror=alert(1)>\">",
        "<a title/=\"{{ v }}\">x</a>",
        "<p title /=\"{{ v }}\">x</p>",
        "<p / class=\"a\">x</p>",
        "<select><title><textarea></textarea><meta http-equiv=\"refresh\" content=\"0\"></title></select>",
        "<title>a <b> x</title>",
        "<title/><img src=x onerror=alert(1)></title>",
        "<p/{{ v }}>x</p>",
        "<a href= {{ v }}>",
        "<a {{ v }}>",
        "<div style=\"color: {{ v }}\">",
        "<div id=\"{{ v }}\">",
    ];

    /// Bypasses from P0-12 that the oracle itself must flag, linter or not: proof that the
    /// oracle sees what it is meant to see.
    const ORACLE_MUST_FLAG: &[&str] = &[
        "<{# #}script>alert(1)<{# #}/script>",
        "<img src=x o{# #}nerror=alert(1)>",
        "<!-- -{# #}-><script>alert(1)</script> -->",
        "<!-- x --!><img src=x onerror=alert(1)> -->",
        "<title><a title=\"</title><img src=x onerror=alert(1)>\"></title>",
        "<TITLE>x</title ><img onerror=y>",
        "<xmp><a title=\"</xmp><img src=x onerror=alert(1)>\">",
        "<a href=\"&#x6A;avascript:alert(1)\">x</a>",
        "<a href=\"javascript&colon;alert(1)\">x</a>",
        "<title></ti{{ v }}><img src=x onerror=alert(1)></title>",
        "</1 x=\"><img src=x onerror=alert(1)>\">",
        "<!doctype html x=\"><img src=x onerror=alert(1)>\">",
        "<a title/=\"{{ v }}\">x</a>",
        "<p/{{ v }}>x</p>",
        "<a {{ v }}>",
        "<div style=\"color: {{ v }}\">",
        "<div id=\"{{ v }}\">",
        "<a href= {{ v }}>",
        // not here: `<select><title>...` (second re-review P0-12, M2) targets older parsers
        // that ignore `<title>` in `select`; html5ever follows the current standard, where it
        // is RCDATA. The linter's rule (no `<` in RCDATA) stays covered by its own tests.
        "<svg><a title=\"{{ v }}\">x</a></svg>",
        "<noscript><p title=\"</noscript><img src=x onerror=y>\"></p></noscript>",
        // review P0-24: literals print their text, sections model branches
        "<p data-x=\"{{ 'javascript:alert(1)' }}\">x</p>",
        "<p title=\"j{{ 'ava' }}script:x\">x</p>",
        "<b {% if a %}title='{% endif %}><img src=x onerror=y><b x='>",
        "{% if a %}<b title='{% endif %}><img src=x onerror=y>",
        "<p title=\"&{{ v }}\">x</p>",
        "<p>&{{ v }}</p>",
        // re-review P0-24, M-A: an expression prints one of its literals
        "<p class=\"java{{ 'x' if a else 'script' }}:alert(1)\">x</p>",
        "<p title=\"{{ 'x' and 'javascript:' }}\">x</p>",
        "<p title=\"{{ 'java' if a }}{{ 'x' if b else 'script:' }}\">x</p>",
    ];

    fn fragment() -> impl Strategy<Value = &'static str> {
        prop::sample::select(FRAGMENTS)
    }

    /// Random concatenations of fragments.
    fn soup() -> impl Strategy<Value = String> {
        prop::collection::vec(fragment(), 1..24).prop_map(|parts| parts.concat())
    }

    /// Text, expressions and character references that make up an attribute value.
    fn attribute_value() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop::sample::select(
                &[
                    "x",
                    " ",
                    "{{ v }}",
                    "/",
                    "&amp;",
                    "a b",
                    "&",
                    "=",
                    "{# c #}",
                    "java",
                    "script:",
                    ":",
                    "{{ 'java' }}",
                    "{{ 'x' if a else 'script' }}",
                    "{{ 'script:' if a }}",
                    "{{ 'a' and 'javascript:' }}",
                    "java{{ 'x' if a else 'script' }}:",
                    "&#x",
                    "&#",
                    "&am",
                    "&#x{{ v }}",
                    "&#x6A;avascript:x",
                ][..],
            ),
            0..4,
        )
        .prop_map(|parts| parts.concat())
    }

    /// Attribute values of attributes that take expressions, in both quotes: the value check
    /// of the linter is its finest part and gets templates of its own.
    fn attribute_values() -> impl Strategy<Value = String> {
        (
            prop::sample::select(EXPRESSION_ATTRIBUTES),
            prop::sample::select(&["\"", "'"][..]),
            attribute_value(),
        )
            .prop_map(|(name, q, value)| format!("<p {name}={q}{value}{q}>x</p>"))
    }

    fn attribute() -> impl Strategy<Value = String> {
        let names = prop::sample::select(
            &[
                "class",
                "title",
                "alt",
                "data-x",
                "lang",
                "href",
                "src",
                "id",
                "onclick",
                "srcdoc",
                "style",
                "type",
                "checked",
                "xlink:href",
                "aria-label",
            ][..],
        );
        let values = attribute_value();
        (
            names,
            prop::sample::select(&["\"", "'", "", "none"][..]),
            values,
        )
            .prop_map(|(name, quote, value)| match quote {
                "none" => format!(" {name}"),
                "" => format!(" {name}={}", if value.is_empty() { "x" } else { &value }),
                q => format!(" {name}={q}{value}{q}"),
            })
    }

    fn element_name() -> impl Strategy<Value = &'static str> {
        prop::sample::select(
            &[
                "p", "a", "b", "div", "span", "title", "textarea", "select", "option", "table",
                "tr", "td", "form", "input", "img", "br", "ul", "li", "head", "body", "svg",
                "script", "noscript", "template", "style",
            ][..],
        )
    }

    /// Mostly well-formed markup with expressions in many places.
    fn structured() -> impl Strategy<Value = String> {
        let piece = prop_oneof![
            (
                element_name(),
                prop::collection::vec(attribute(), 0..3),
                any::<bool>()
            )
                .prop_map(|(name, attrs, close)| format!(
                    "<{name}{}{}>",
                    attrs.concat(),
                    if close { "/" } else { "" }
                )),
            element_name().prop_map(|name| format!("</{name}>")),
            prop::sample::select(
                &[
                    "{{ v }}",
                    "text",
                    " ",
                    "{# c #}",
                    "a < b",
                    "&amp;",
                    "{% if a %}",
                    "{% else %}",
                    "{% endif %}",
                    "{% for it in items %}",
                    "{% endfor %}",
                    "{{ 'x' }}",
                    "&",
                ][..]
            )
            .prop_map(str::to_owned),
        ];
        prop::collection::vec(piece, 1..12).prop_map(|parts| parts.concat())
    }

    /// Inserts fragments at character positions of `base`.
    fn mutated(base: impl Strategy<Value = String>) -> impl Strategy<Value = String> {
        (
            base,
            prop::collection::vec((any::<prop::sample::Index>(), fragment()), 0..4),
        )
            .prop_map(|(mut text, inserts)| {
                for (at, piece) in inserts {
                    let boundaries: Vec<usize> = text
                        .char_indices()
                        .map(|(i, _)| i)
                        .chain(std::iter::once(text.len()))
                        .collect();
                    let index = boundaries[at.index(boundaries.len())];
                    text.insert_str(index, piece);
                }
                text
            })
    }

    fn templates() -> impl Strategy<Value = String> {
        prop_oneof![
            soup(),
            mutated(structured()),
            mutated(prop::sample::select(SEEDS).prop_map(str::to_owned)),
            attribute_values(),
        ]
    }

    // --- tests --------------------------------------------------------------------------------

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        #[test]
        fn what_the_linter_accepts_the_parser_reads_the_same_way(template in templates()) {
            prop_assert_eq!(differential(&template), Ok(()), "{:?}", template);
        }
    }

    #[test]
    fn seeds_from_the_reviews_hold() {
        for seed in SEEDS {
            assert_eq!(differential(seed), Ok(()), "{seed:?}");
        }
    }

    #[test]
    fn oracle_flags_known_bypasses() {
        // The linter refuses all of these; the oracle, asked directly, must find each one.
        for bypass in ORACLE_MUST_FLAG {
            assert!(check_source(bypass).is_err(), "linter accepts {bypass:?}");
            assert!(findings(bypass).is_err(), "oracle misses {bypass:?}");
        }
    }

    #[test]
    fn oracle_accepts_what_the_linter_rightly_accepts() {
        for seed in SEEDS.iter().filter(|seed| check_source(seed).is_ok()) {
            assert_eq!(findings(seed), Ok(()), "{seed:?}");
        }
        assert!(
            SEEDS
                .iter()
                .filter(|seed| check_source(seed).is_ok())
                .count()
                >= 10,
            "too few accepted seeds"
        );
    }

    #[test]
    fn generator_reaches_templates_the_linter_accepts() {
        // A differential test over templates the linter refuses would test nothing: a fixed
        // share of the generated templates must pass the linter.
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::deterministic_rng(RngAlgorithm::ChaCha),
        );
        let strategy = templates();
        let total = 3000;
        let accepted = (0..total)
            .filter(|_| {
                let template = strategy.new_tree(&mut runner).unwrap().current();
                check_source(&template).is_ok()
            })
            .count();
        assert!(
            accepted * 100 >= total * 15,
            "only {accepted} of {total} generated templates pass the linter"
        );
    }

    #[test]
    fn rendering_follows_the_template_syntax() {
        let all = |template: &str| render(&tokens(template).unwrap(), Sections::All, marker);
        assert_eq!(all("a{{ v }}b{# c #}d{% if x %}e{{ v }}"), "azqm0qbdezqm1q");
        assert_eq!(all("{{ '}}' }}x"), "}}x");
        assert_eq!(all("{{ 'a&b' }}"), "a&amp;b");
        assert_eq!(all("{{ \"a\\\"}}\" }}x"), "zqm0qx");
        assert_eq!(all("{# '#} x"), " x");
        assert_eq!(all("a{b"), "a{b");
        assert_eq!(tokens("{{ v"), None);
        let tokens = tokens("a{% if x %}b{% else %}c{% endif %}").unwrap();
        assert_eq!(variants(&tokens).len(), 9);
        let text = |sections| render(&tokens, sections, marker);
        assert_eq!(text(Sections::Without(1)), "ac");
        assert_eq!(text(Sections::Twice(2)), "abcc");
        assert_eq!(escape("<>&\"'/x"), "&lt;&gt;&amp;&quot;&#x27;&#x2f;x");
        let hostile = hostile();
        for value in ["e", "LE", "</TEXTAREA", "\u{c}", "\0"] {
            assert!(hostile.iter().any(|h| h == value), "{value:?}");
        }
    }

    #[test]
    fn engine_comparison_actually_runs() {
        // The comparison with the engine skips templates with tags and other names; it must
        // still run for a fixed share of the accepted templates, or it would check nothing.
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            TestRng::deterministic_rng(RngAlgorithm::ChaCha),
        );
        let strategy = templates();
        let (mut accepted, mut compared) = (0_usize, 0_usize);
        for _ in 0..3000 {
            let template = strategy.new_tree(&mut runner).unwrap().current();
            if check_source(&template).is_ok() {
                accepted += 1;
                if engine_matches(&template).unwrap() {
                    compared += 1;
                }
            }
        }
        assert!(
            compared * 100 >= accepted * 25,
            "the engine compared only {compared} of {accepted} accepted templates"
        );
    }
}
