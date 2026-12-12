//! A config file as an owned tree with byte spans (diagnostics and provenance carry a stable position,
//! file and byte range). The `toml` crate parses (no_std, `parse` feature);
//! the rest of the config model sees only this tree, so the
//! parser can change behind it.
use alloc::borrow::{Cow, ToOwned};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use toml::de::{DeTable, DeValue};
use toml_parser::decoder::Encoding;
use toml_parser::lexer::TokenKind;
use toml_parser::parser::{Event, EventKind, EventReceiver, RecursionGuard};
use toml_parser::{ErrorSink, Span as TokenSpan};

/// Per file.
pub const FILE_BYTES_MAX: usize = 256 * 1024;

/// Nesting of tables and arrays, counted together: a header `[a.b]` is two
/// levels, a dotted key `x.y = …` one per dot, each `[` or `{` of a value
/// one more. The parser caps each of these alone (80), not their sum, and
/// the sum is what the parser, this tree and every walk over it recurse on.
/// A hand-written config needs about five.
pub const NESTING_MAX: u32 = 32;

/// A byte range in one file, `start <= end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Span {
    pub start: u32,
    pub end: u32,
}

impl Span {
    fn of(r: core::ops::Range<usize>) -> Self {
        // FILE_BYTES_MAX keeps every offset far below u32::MAX.
        Self {
            start: r.start as u32,
            end: r.end as u32,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    /// A TOML date-time, as written (the model has no date-time key yet).
    DateTime(String),
    Array(Vec<Node>),
    Table(Table),
}

impl Value {
    /// The type name a diagnostic shows.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Str(_) => "string",
            Self::Int(_) => "integer",
            Self::Float(_) => "float",
            Self::Bool(_) => "boolean",
            Self::DateTime(_) => "date-time",
            Self::Array(_) => "array",
            Self::Table(_) => "table",
        }
    }
}

/// A value and where it is written. For a table opened by a header
/// (`[a.b]`), the span is the header; for a table only implied by a longer
/// key, it is that key.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub value: Value,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub key: String,
    pub key_span: Span,
    pub node: Node,
}

/// Keys in file order (where each key is first written), unique. The
/// parser's map sorts keys; diagnostics and edits follow the file.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Table {
    pub entries: Vec<Entry>,
}

impl Table {
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.key == key)
    }
}

/// Why a file did not parse, with where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntaxError {
    pub span: Span,
    pub kind: SyntaxErrorKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyntaxErrorKind {
    /// Over FILE_BYTES_MAX; the span is the first byte past the limit.
    TooLarge,
    /// Not UTF-8; the span is the first bad byte.
    NotUtf8,
    /// The parser's message, as it gave it.
    Toml(String),
    /// An integer outside i64.
    IntegerRange,
    /// A float the decimal parser refused.
    FloatSyntax,
    /// Nested deeper than `NESTING_MAX`; the span is where it went over.
    TooDeep,
    /// A JSON file's grammar or one of its rules (`config::json`).
    Json(String),
    /// A YAML file's grammar or one of its rules, as the reader that parsed
    /// it said (core keeps no YAML parser; see `check_parsed`).
    Yaml(String),
    /// A YAML feature bingsu does not read: an anchor, an alias, a tag, a
    /// second document or a key that is not a scalar. Its name.
    YamlUnsupported(String),
}

/// How a config file is written, from its name: `.json` is JSON, `.yaml`
/// and `.yml` YAML, anything else TOML (TOML is the source format; an
/// `extends` path without one of these suffixes stays TOML as before).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Toml,
    Json,
    Yaml,
}

/// The format of the file at `path` (its last name decides).
pub fn format_of(path: &[u8]) -> Format {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    // 이것을 실패시키는 것: `.yml`을 빼는 것, 이름 전체가 확장자뿐인 숨은 파일(`.yaml`)을 YAML로 보는 것.
    if name.len() > 5 && name.ends_with(b".json") {
        Format::Json
    } else if (name.len() > 5 && name.ends_with(b".yaml"))
        || (name.len() > 4 && name.ends_with(b".yml"))
    {
        Format::Yaml
    } else {
        Format::Toml
    }
}

/// `depth` is the nesting of `v` itself (a value at the top is 1). Past
/// `NESTING_MAX` the value is not copied and `TooDeep` is reported once:
/// this count is over the parser's own tree, so it holds whatever the text
/// scan does not represent (notably array-of-tables element nodes).
fn node(
    v: &toml::Spanned<DeValue<'_>>,
    text: &str,
    errors: &mut Vec<SyntaxError>,
    too_deep_reported: &mut bool,
    first_keys: &BTreeMap<usize, Span>,
    depth: u32,
) -> Node {
    let span = Span::of(v.span());
    let nested = matches!(v.get_ref(), DeValue::Array(_) | DeValue::Table(_));
    if nested && depth > NESTING_MAX {
        if !*too_deep_reported {
            *too_deep_reported = true;
            errors.push(SyntaxError {
                span,
                kind: SyntaxErrorKind::TooDeep,
            });
        }
        return Node {
            value: Value::Table(Table::default()),
            span,
        };
    }
    let value = match v.get_ref() {
        DeValue::String(s) => Value::Str(s.as_ref().to_owned()),
        DeValue::Integer(i) => match i64::from_str_radix(i.as_str(), i.radix()) {
            Ok(n) => Value::Int(n),
            Err(_) => {
                errors.push(SyntaxError {
                    span,
                    kind: SyntaxErrorKind::IntegerRange,
                });
                Value::Int(0)
            }
        },
        DeValue::Float(f) => match f.as_str().parse::<f64>() {
            Ok(x) => Value::Float(x),
            Err(_) => {
                errors.push(SyntaxError {
                    span,
                    kind: SyntaxErrorKind::FloatSyntax,
                });
                Value::Float(0.0)
            }
        },
        DeValue::Boolean(b) => Value::Bool(*b),
        DeValue::Datetime(_) => Value::DateTime(text[v.span()].to_owned()),
        DeValue::Array(a) => Value::Array(
            a.iter()
                .map(|e| node(e, text, errors, too_deep_reported, first_keys, depth + 1))
                .collect(),
        ),
        DeValue::Table(t) => {
            Value::Table(table(t, text, errors, too_deep_reported, first_keys, depth))
        }
    };
    Node { value, span }
}

fn table(
    t: &DeTable<'_>,
    text: &str,
    errors: &mut Vec<SyntaxError>,
    too_deep_reported: &mut bool,
    first_keys: &BTreeMap<usize, Span>,
    depth: u32,
) -> Table {
    let mut entries: Vec<Entry> = t
        .iter()
        .map(|(k, v)| Entry {
            key: k.get_ref().as_ref().to_owned(),
            key_span: first_keys
                .get(&k.span().start)
                .copied()
                .unwrap_or_else(|| Span::of(k.span())),
            node: node(v, text, errors, too_deep_reported, first_keys, depth + 1),
        })
        .collect();
    entries.sort_by_key(|e| e.key_span.start);
    Table { entries }
}

/// Inspect the same recovered events that build `DeTable`, without building
/// recursive values. The event parser's guard bounds its own call stack;
/// our combined count additionally includes dotted keys and table headers.
/// A malformed key/value separator therefore cannot hide an opening brace.
/// The events arrive through `Tap`, as the parser emits them.
#[derive(Default)]
struct Scan {
    too_deep: Option<usize>,
    header_depth: u32,
    key_dots: u32,
    depths: Vec<u32>,
    in_header: bool,
    header: Vec<Event>,
    headers: Vec<Vec<Event>>,
}

impl Scan {
    fn depth(&self) -> u32 {
        self.depths.last().copied().unwrap_or(self.header_depth) + self.key_dots
    }

    fn event(&mut self, event: Event) {
        match event.kind() {
            EventKind::StdTableOpen | EventKind::ArrayTableOpen => {
                self.header_depth = 1;
                self.key_dots = 0;
                self.in_header = true;
                self.header.clear();
            }
            EventKind::StdTableClose | EventKind::ArrayTableClose => {
                self.header_depth += self.key_dots;
                self.key_dots = 0;
                self.in_header = false;
                if self.too_deep.is_none() {
                    self.headers.push(core::mem::take(&mut self.header));
                }
            }
            EventKind::SimpleKey if self.in_header && self.too_deep.is_none() => {
                self.header.push(event);
            }
            EventKind::KeySep => self.key_dots += 1,
            EventKind::InlineTableOpen | EventKind::ArrayOpen => {
                self.depths.push(self.depth() + 1);
                self.key_dots = 0;
            }
            EventKind::InlineTableClose | EventKind::ArrayClose => {
                self.depths.pop();
                self.key_dots = 0;
            }
            EventKind::Scalar | EventKind::ValueSep => self.key_dots = 0,
            EventKind::Newline if self.depths.is_empty() && !self.in_header => {
                self.key_dots = 0;
            }
            _ => {}
        }
        if self.too_deep.is_none() && self.depth() > NESTING_MAX {
            self.too_deep = Some(event.span().start());
        }
    }
}

/// Hands `Scan` every event as the event parser emits it and lets the
/// parser's guard decide only whether an array or inline table may be
/// entered. The guard does not sit between the parser and the scan: it may
/// replace what it forwards (from toml_parser 1.1.7 it turns the keys and
/// key separators past its limit into error events and carries its key count
/// across a line that has no `=`), and the scan must count every key piece.
struct Tap<'a> {
    scan: &'a mut Scan,
    guard: RecursionGuard<'a>,
}

impl<'a> Tap<'a> {
    /// `sink` takes what the guard forwards; nothing reads it.
    fn new(scan: &'a mut Scan, sink: &'a mut ()) -> Self {
        Self {
            scan,
            guard: RecursionGuard::new(sink, NESTING_MAX),
        }
    }

    fn see(&mut self, kind: EventKind, encoding: Option<Encoding>, span: TokenSpan) {
        self.scan.event(Event::new_unchecked(kind, encoding, span));
    }
}

impl EventReceiver for Tap<'_> {
    fn std_table_open(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::StdTableOpen, None, span);
    }
    fn std_table_close(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::StdTableClose, None, span);
    }
    fn array_table_open(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::ArrayTableOpen, None, span);
    }
    fn array_table_close(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::ArrayTableClose, None, span);
    }
    // The guard counts depth on these four calls alone, so it gets each of
    // them (also the closes that recovery makes up) and nothing else.
    fn inline_table_open(&mut self, span: TokenSpan, error: &mut dyn ErrorSink) -> bool {
        self.see(EventKind::InlineTableOpen, None, span);
        self.guard.inline_table_open(span, error)
    }
    fn inline_table_close(&mut self, span: TokenSpan, error: &mut dyn ErrorSink) {
        self.see(EventKind::InlineTableClose, None, span);
        self.guard.inline_table_close(span, error);
    }
    fn array_open(&mut self, span: TokenSpan, error: &mut dyn ErrorSink) -> bool {
        self.see(EventKind::ArrayOpen, None, span);
        self.guard.array_open(span, error)
    }
    fn array_close(&mut self, span: TokenSpan, error: &mut dyn ErrorSink) {
        self.see(EventKind::ArrayClose, None, span);
        self.guard.array_close(span, error);
    }
    fn simple_key(
        &mut self,
        span: TokenSpan,
        encoding: Option<Encoding>,
        _error: &mut dyn ErrorSink,
    ) {
        self.see(EventKind::SimpleKey, encoding, span);
    }
    fn key_sep(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::KeySep, None, span);
    }
    fn key_val_sep(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::KeyValSep, None, span);
    }
    fn scalar(&mut self, span: TokenSpan, encoding: Option<Encoding>, _error: &mut dyn ErrorSink) {
        self.see(EventKind::Scalar, encoding, span);
    }
    fn value_sep(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::ValueSep, None, span);
    }
    fn whitespace(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::Whitespace, None, span);
    }
    fn comment(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::Comment, None, span);
    }
    fn newline(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::Newline, None, span);
    }
    fn error(&mut self, span: TokenSpan, _error: &mut dyn ErrorSink) {
        self.see(EventKind::Error, None, span);
    }
}

fn scan(text: &str) -> Scan {
    let tokens = toml_parser::Source::new(text).lex().into_vec();
    let mut scan = Scan::default();
    // Bound the event parser before calling it too. Recovery can emit a close
    // without an open; its event guard alone must not be trusted to measure
    // the actual call stack. The lexer never recurses and hides punctuation
    // inside strings/comments. Mismatched closers cannot subtract depth.
    let mut delimiters = Vec::new();
    for token in &tokens {
        match token.kind() {
            TokenKind::LeftSquareBracket | TokenKind::LeftCurlyBracket => {
                delimiters.push(token.kind());
                if delimiters.len() > NESTING_MAX as usize {
                    scan.too_deep = Some(token.span().start());
                    return scan;
                }
            }
            TokenKind::RightSquareBracket
                if delimiters.last() == Some(&TokenKind::LeftSquareBracket) =>
            {
                delimiters.pop();
            }
            TokenKind::RightCurlyBracket
                if delimiters.last() == Some(&TokenKind::LeftCurlyBracket) =>
            {
                delimiters.pop();
            }
            _ => {}
        }
    }
    let mut sink = ();
    let mut tap = Tap::new(&mut scan, &mut sink);
    toml_parser::parser::parse_document(&tokens, &mut tap, &mut ());
    scan
}

#[cfg(test)]
fn too_deep(text: &str) -> Option<usize> {
    scan(text).too_deep
}

/// Preserve the first spelling of every header path before a later explicit
/// parent can replace its key span. Resolve each path in the finished tree:
/// a parser key's offset identifies that particular entry, including entries
/// in different elements of an array of tables. No textual key matching or
/// global name-only map is used (quoted/escaped keys can name the same path).
fn first_key_spans(doc: &DeTable<'_>, text: &str, headers: &[Vec<Event>]) -> BTreeMap<usize, Span> {
    let source = toml_parser::Source::new(text);
    let mut first = BTreeMap::new();
    for header in headers {
        let mut table = doc;
        for event in header {
            let mut decoded = Cow::Borrowed("");
            source
                .get(*event)
                .expect("event span")
                .decode_key(&mut decoded, &mut ());
            let Some((key, value)) = table.get_key_value(decoded.as_ref()) else {
                break; // Invalid paths cannot produce a successful tree.
            };
            let span = event.span();
            first
                .entry(key.span().start)
                .or_insert_with(|| Span::of(key.span()).min(Span::of(span.start()..span.end())));
            table = match value.get_ref() {
                DeValue::Table(t) => t,
                DeValue::Array(a) => {
                    // A header belongs to the latest element opened before it.
                    let end = a.partition_point(|v| v.span().start <= span.start());
                    let Some(DeValue::Table(t)) = end.checked_sub(1).map(|i| a[i].get_ref()) else {
                        break;
                    };
                    t
                }
                _ => break,
            };
        }
    }
    first
}

/// Never run the parser tree's recursive drop glue, even for a rejected tree.
/// Move children onto a work list before dropping their now-empty container.
fn drop_parser_tree(doc: DeTable<'_>) {
    let mut pending = alloc::vec![DeValue::Table(doc)];
    while let Some(value) = pending.pop() {
        match value {
            DeValue::Table(t) => pending.extend(t.into_iter().map(|(_, v)| v.into_inner())),
            DeValue::Array(a) => pending.extend(a.into_iter().map(|v| v.into_inner())),
            _ => {}
        }
    }
}

/// Parses one file. Every error the parser recovers from is reported, in
/// byte order; any error means no tree. Nesting is capped twice: a text
/// event scan bounds recursion before constructing parser values, and the
/// copy counts actual nodes (including each array-of-tables element) so the
/// tree and every walk over it stay within `NESTING_MAX`. The parser tree is
/// then dismantled iteratively, including when the file has errors.
pub fn parse(bytes: &[u8]) -> Result<Table, Vec<SyntaxError>> {
    parse_inner(bytes, true)
}

/// Parses one file written in `format`, with the same size, encoding and
/// nesting limits for each (`config::json` for JSON). Core has no YAML
/// parser: YAML text goes to the reader that opened the file
/// (`source::Resolver::parse_yaml`), and here it is an error after the size
/// and encoding checks.
pub fn parse_as(format: Format, bytes: &[u8]) -> Result<Table, Vec<SyntaxError>> {
    match format {
        Format::Toml => parse(bytes),
        Format::Json => {
            let text = checked_text(bytes)?;
            crate::config::json::parse(text).map_err(|e| alloc::vec![e])
        }
        Format::Yaml => {
            checked_text(bytes)?;
            Err(alloc::vec![SyntaxError {
                span: Span::default(),
                kind: SyntaxErrorKind::Yaml(String::from(
                    "YAML is read by the bingsu command only"
                )),
            }])
        }
    }
}

/// What a YAML reader returned for `text`, checked against the rules every
/// tree keeps: spans inside the text on character boundaries, no nested
/// value deeper than `NESTING_MAX` (a value at the top is 1, as for TOML and
/// JSON), and keys that do not repeat in one table. A reader's error keeps
/// its kind; a span that breaks the first rule moves to the start of the
/// file. A tree that breaks a rule becomes one error, so a reader's mistake
/// cannot reach the merge.
pub fn check_parsed(
    text: &str,
    parsed: Result<Table, Vec<SyntaxError>>,
) -> Result<Table, Vec<SyntaxError>> {
    let fits = |s: Span| {
        s.start <= s.end
            && (s.end as usize) <= text.len()
            && text.is_char_boundary(s.start as usize)
            && text.is_char_boundary(s.end as usize)
    };
    match parsed {
        Err(mut errors) => {
            // 이것을 실패시키는 것: 읽는 쪽 오류의 범위를 검사하지 않는 것(글 밖이나 글자 가운데를 가리킴), 이유 없는
            // 실패를 빈 오류 목록 그대로 두는 것(파일이 오류 없이 빈 설정으로 읽힘).
            for e in &mut errors {
                if !fits(e.span) {
                    e.span = Span::default();
                }
            }
            if errors.is_empty() {
                errors.push(SyntaxError {
                    span: Span::default(),
                    kind: SyntaxErrorKind::Yaml(String::from("the reader failed without a reason")),
                });
            }
            Err(errors)
        }
        Ok(table) => match checked_table(&table, 1, &fits) {
            None => Ok(table),
            Some(e) => {
                dismantle(table);
                Err(alloc::vec![e])
            }
        },
    }
}

/// Drops `t` without recursing: a refused tree may be far deeper than
/// `NESTING_MAX`, and dropping it the usual way would recurse once per level.
// 이것을 실패시키는 것: 거부한 트리를 그냥 떨어뜨리는 것(10만 단이면 스택이 넘침).
fn dismantle(t: Table) {
    let mut values: Vec<Value> = t.entries.into_iter().map(|e| e.node.value).collect();
    while let Some(v) = values.pop() {
        match v {
            Value::Table(t) => values.extend(t.entries.into_iter().map(|e| e.node.value)),
            Value::Array(items) => values.extend(items.into_iter().map(|n| n.value)),
            _ => {}
        }
    }
}

/// The first rule `t` breaks; its values are at `depth`. Iterative over
/// nested tables and arrays, so a deep tree cannot exhaust the stack here.
fn checked_table(t: &Table, depth: u32, fits: &dyn Fn(Span) -> bool) -> Option<SyntaxError> {
    let bad = |span: Span, kind| {
        Some(SyntaxError {
            span: if fits(span) { span } else { Span::default() },
            kind,
        })
    };
    let mut tables: Vec<(&Table, u32)> = alloc::vec![(t, depth)];
    let mut arrays: Vec<(&[Node], u32)> = Vec::new();
    loop {
        let nodes: Vec<(&Node, u32)> = if let Some((t, depth)) = tables.pop() {
            // 이것을 실패시키는 것: 키 범위를 검사하지 않는 것, 한 표에서 겹치는 키를 받아들이는 것.
            if let Some(e) = t.entries.iter().find(|e| !fits(e.key_span)) {
                return bad(
                    e.key_span,
                    SyntaxErrorKind::Yaml(String::from("a key position is outside the text")),
                );
            }
            // Sorted, so a table of n keys costs n log n.
            let mut keys: Vec<(&str, Span)> = t
                .entries
                .iter()
                .map(|e| (e.key.as_str(), e.key_span))
                .collect();
            keys.sort_unstable();
            if let Some(w) = keys.windows(2).find(|w| w[0].0 == w[1].0) {
                return bad(
                    w[1].1,
                    SyntaxErrorKind::Yaml(alloc::format!("duplicate key `{}`", w[1].0)),
                );
            }
            t.entries.iter().map(|e| (&e.node, depth)).collect()
        } else if let Some((items, depth)) = arrays.pop() {
            items.iter().map(|n| (n, depth)).collect()
        } else {
            return None;
        };
        for (n, depth) in nodes {
            // 이것을 실패시키는 것: 값 범위를 검사하지 않는 것, 깊이를 세지 않거나 하나 어긋나게 세는 것.
            if !fits(n.span) {
                return bad(
                    n.span,
                    SyntaxErrorKind::Yaml(String::from("a value position is outside the text")),
                );
            }
            match &n.value {
                Value::Table(_) | Value::Array(_) if depth > NESTING_MAX => {
                    return bad(n.span, SyntaxErrorKind::TooDeep);
                }
                Value::Table(t) => tables.push((t, depth + 1)),
                Value::Array(items) => arrays.push((items, depth + 1)),
                _ => {}
            }
        }
    }
}

/// The file as text, if it fits FILE_BYTES_MAX and is UTF-8.
pub(crate) fn checked_text(bytes: &[u8]) -> Result<&str, Vec<SyntaxError>> {
    if bytes.len() > FILE_BYTES_MAX {
        let at = FILE_BYTES_MAX as u32;
        return Err(alloc::vec![SyntaxError {
            span: Span { start: at, end: at },
            kind: SyntaxErrorKind::TooLarge,
        }]);
    }
    core::str::from_utf8(bytes).map_err(|e| {
        let at = e.valid_up_to() as u32;
        alloc::vec![SyntaxError {
            span: Span {
                start: at,
                end: at + 1,
            },
            kind: SyntaxErrorKind::NotUtf8,
        }]
    })
}

fn parse_inner(bytes: &[u8], check_depth: bool) -> Result<Table, Vec<SyntaxError>> {
    let text = checked_text(bytes)?;
    let scanned = scan(text);
    if let Some(at) = scanned.too_deep.filter(|_| check_depth) {
        let at = at as u32;
        return Err(alloc::vec![SyntaxError {
            span: Span {
                start: at,
                end: (at + 1).min(bytes.len() as u32)
            },
            kind: SyntaxErrorKind::TooDeep,
        }]);
    }
    let (doc, parse_errors) = DeTable::parse_recoverable(text);
    let mut errors: Vec<SyntaxError> = parse_errors
        .iter()
        .map(|e| SyntaxError {
            span: match e.span() {
                Some(span) => Span::of(span),
                None => Span::default(),
            },
            kind: SyntaxErrorKind::Toml(e.message().to_owned()),
        })
        .collect();
    let first_keys = first_key_spans(doc.get_ref(), text, &scanned.headers);
    let mut too_deep_reported = false;
    let tree = table(
        doc.get_ref(),
        text,
        &mut errors,
        &mut too_deep_reported,
        &first_keys,
        0,
    );
    drop_parser_tree(doc.into_inner());
    if errors.is_empty() {
        Ok(tree)
    } else {
        errors.sort_by_key(|e| e.span);
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sp(src: &str, needle: &str) -> Span {
        let at = src.find(needle).expect("needle") as u32;
        Span {
            start: at,
            end: at + needle.len() as u32,
        }
    }

    // 이것을 실패시키는 것: 키·값·표 머리의 바이트 범위를 잘못 옮기는 것(진단과 출처가 틀린 줄을 가리킴).
    #[test]
    fn spans_point_at_the_written_text() {
        let src = "version = 1 # c\n[colors]\nmode = \"auto\"\n[segment.\"custom/kube\"]\nkind = \"command\"\n";
        let t = parse(src.as_bytes()).unwrap();
        let v = t.get("version").unwrap();
        assert_eq!(
            (v.key_span, v.node.span),
            (sp(src, "version"), sp(src, "1"))
        );
        assert_eq!(v.node.value, Value::Int(1));
        let colors = t.get("colors").unwrap();
        assert_eq!(colors.node.span, sp(src, "[colors]"));
        let Value::Table(c) = &colors.node.value else {
            panic!()
        };
        assert_eq!(c.get("mode").unwrap().node.span, sp(src, "\"auto\""));
        let Value::Table(seg) = &t.get("segment").unwrap().node.value else {
            panic!()
        };
        let kube = seg.get("custom/kube").unwrap();
        assert_eq!(kube.key_span, sp(src, "\"custom/kube\""));
        assert_eq!(kube.node.span, sp(src, "[segment.\"custom/kube\"]"));
    }

    // 이것을 실패시키는 것: 복구한 오류를 하나만 내거나, 오류가 있는데 트리를 내는 것, 정수 범위·크기·UTF-8 검사를 빠뜨리는 것.
    #[test]
    fn errors_are_all_reported_with_where() {
        let e = parse(b"a = \"x\nb = 1\nc = [\n").unwrap_err();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e.windows(2).all(|w| w[0].span <= w[1].span));
        let e = parse(b"a = 1\na = 2\n").unwrap_err();
        assert_eq!(e[0].span, Span { start: 6, end: 7 });
        let e = parse(b"n = 99999999999999999999\n").unwrap_err();
        assert_eq!(e[0].kind, SyntaxErrorKind::IntegerRange);
        let e = parse(b"a = \"\xff\"\n").unwrap_err();
        assert_eq!(
            (e[0].kind.clone(), e[0].span.start),
            (SyntaxErrorKind::NotUtf8, 5)
        );
        let big = vec![b'#'; FILE_BYTES_MAX + 1];
        assert_eq!(parse(&big).unwrap_err()[0].kind, SyntaxErrorKind::TooLarge);
        assert!(parse(&vec![b'#'; FILE_BYTES_MAX]).is_ok());
    }

    // 이것을 실패시키는 것: 파서의 정렬된 순서(키 이름순)를 그대로 두는 것.
    #[test]
    fn entries_follow_the_file() {
        let t = parse(b"zeta = 1\nalpha = 2\n[mid]\nb = 1\na = 2\n").unwrap();
        let keys = |t: &Table| t.entries.iter().map(|e| e.key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&t), ["zeta", "alpha", "mid"]);
        let Value::Table(mid) = &t.get("mid").unwrap().node.value else {
            panic!()
        };
        assert_eq!(keys(mid), ["b", "a"]);
    }

    // 이것을 실패시키는 것: 나중에 명시한 부모의 span으로 첫 위치와 순서를 덮어쓰는 것.
    #[test]
    fn implicit_parents_keep_the_first_key_span() {
        let src = "[a.b]\nx=1\n[c]\nx=2\n[a]\nx=3\n";
        let t = parse(src.as_bytes()).unwrap();
        assert_eq!(
            t.entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
            ["a", "c"]
        );
        assert_eq!(t.get("a").unwrap().key_span, Span { start: 1, end: 2 });
        assert_eq!(t.get("a").unwrap().node.span, sp(src, "[a]"));

        let src = "a.b=1\n[z]\nx=2\n[a.c]\nx=3\n";
        let t = parse(src.as_bytes()).unwrap();
        assert_eq!(t.entries[0].key, "a");
        assert_eq!(t.entries[0].key_span, Span { start: 0, end: 1 });

        // Decode equivalent quoted spellings, preserve nested parents, and keep
        // the two array elements' identical paths separate.
        let src = "[[items]]\n[items.'a.b'.child]\nx=1\n[items.c]\nx=2\n[items.\"a\\u002Eb\"]\nx=3\n\
                   [[items]]\n[items.c]\nx=4\n[items.\"a.b\".child]\nx=5\n[items.'a.b']\nx=6\n";
        let t = parse(src.as_bytes()).unwrap();
        let Value::Array(items) = &t.get("items").unwrap().node.value else {
            panic!()
        };
        for (i, expected) in [["a.b", "c"], ["c", "a.b"]].iter().enumerate() {
            let Value::Table(t) = &items[i].value else {
                panic!()
            };
            assert_eq!(
                t.entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
                *expected
            );
            let first = if i == 0 { "'a.b'" } else { "\"a.b\"" };
            assert_eq!(t.get("a.b").unwrap().key_span, sp(src, first));
        }
    }

    // 이것을 실패시키는 것: 원본 트리를 재귀 drop으로 해제하는 것(거부한 트리도 포함).
    #[test]
    fn parser_tree_drop_does_not_recurse() {
        let mut value = DeValue::Boolean(true);
        for i in 0..20_000 {
            let child = toml::Spanned::new(0..0, value);
            value = if i % 2 == 0 {
                DeValue::Array(core::iter::once(child).collect())
            } else {
                let mut t = DeTable::new();
                t.insert(toml::Spanned::new(0..0, Cow::Borrowed("a")), child);
                DeValue::Table(t)
            };
        }
        let mut doc = DeTable::new();
        doc.insert(
            toml::Spanned::new(0..0, Cow::Borrowed("root")),
            toml::Spanned::new(0..0, value),
        );
        drop_parser_tree(doc);
    }

    fn kind_of(src: &str) -> Option<SyntaxErrorKind> {
        parse(src.as_bytes()).err().map(|e| e[0].kind.clone())
    }

    // 깊은 중첩은 스택을 넘기지 않고 오류다. 표 머리·점 키·배열·인라인 표의 깊이를 합쳐 센다
    // (파서는 장치마다 따로 80까지라, 합치면 수천 단이 되어 스택이 넘쳤다).
    // 이것을 실패시키는 것: 합친 깊이를 세지 않는 것, 따옴표 안의 점·괄호나 값의 소수점을 깊이로 세는 것,
    // 따옴표 키의 점을 세지 않는 것(우회), 32를 하나 어긋나게 세는 것.
    #[test]
    fn deep_nesting_is_an_error_not_a_crash() {
        // Each case holds for the scan alone and for the whole parse.
        let deep = |src: &str| {
            assert!(too_deep(src).is_some(), "scan: {src:.60}");
            assert_eq!(kind_of(src), Some(SyntaxErrorKind::TooDeep), "{src:.60}");
        };
        let shallow = |src: &str| {
            assert!(too_deep(src).is_none(), "scan: {src:.60}");
            assert!(parse(src.as_bytes()).is_ok(), "{src:.60}");
        };
        let arrays = |n: usize| alloc::format!("a = {}{}\n", "[".repeat(n), "]".repeat(n));
        shallow(&arrays(32));
        deep(&arrays(33));
        // 31 dots in the header = 32 levels; one more value level is 33.
        let header = alloc::format!("[{}]\n", ["a"; 32].join("."));
        shallow(&alloc::format!("{header}k = 1\n"));
        deep(&alloc::format!("{header}k = []\n"));
        // Header, dotted key and inline tables add up.
        let twelve = ["a"; 12].join("."); // 12 + 12 + 12 levels
        let mixed = alloc::format!("[{twelve}]\n{twelve} = {{ {twelve} = {{ x = 1 }} }}\n");
        deep(&mixed);
        let (h, k1, k2) = (
            ["a"; 10].join("."),
            ["b"; 10].join("."),
            ["c"; 11].join("."),
        );
        let at_limit = alloc::format!("[{h}]\n{k1} = {{ {k2} = {{ x = [1] }} }}\n");
        shallow(&at_limit);
        // Quoted parts: dots inside quotes are not levels, dots between them are.
        let quoted = alloc::format!("[{}]\nk = []\n", ["\"a\""; 32].join("."));
        deep(&quoted);
        let src = "x = \"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"\n\"a.b.c\" = 1\nf = [1.5, 2.5] # [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\n";
        shallow(src);
        // A quoted header part with many dots is one level.
        let one = alloc::format!("[\"{}\"]\nk = 1\n", ["a"; 40].join("."));
        shallow(&one);
        // The parser's own caps stay behind ours.
        assert!(parse(arrays(100_000).as_bytes()).is_err());
        let dotted = alloc::format!("{} = 1\n", ["a"; 2000].join("."));
        deep(&dotted);
    }

    // 점 키의 깊이는 파서의 guard가 손대기 전의 키와 점으로 센다. toml_parser 1.1.7의 guard는 한도를 넘는
    // 키와 점을 오류 이벤트로 바꿔 넘기고, 키 개수를 `=`나 표 머리 끝에서만 0으로 돌린다. guard 뒤에서 세면
    // 뿌리의 34조각 이상 점 키와 `=` 없는 키 줄 뒤의 깊은 표 머리를 훑기가 놓친다.
    // 이것을 실패시키는 것: 훑기가 guard 뒤의 이벤트를 받는 것(뿌리 34·81·82·2000조각과 `=` 없는 줄 뒤의
    // 머리가 훑기를 통과), 점을 하나 덜 세거나 더 세는 것(33·32조각 경계와 위치가 어긋남), 표 머리나 인라인
    // 표의 단을 점 키에 더하지 않는 것, 깊이를 넘긴 점이 아닌 다른 곳을 위치로 내는 것.
    #[test]
    fn dotted_key_depth_is_counted_before_the_parser_guard() {
        let keys = |n: usize| vec!["a"; n].join(".");
        // The one error is `TooDeep` at the dot that goes over, for the scan alone and the whole parse.
        let deep = |src: &str, at: usize| {
            assert_eq!(too_deep(src), Some(at), "scan: {src:.60}");
            let at = at as u32;
            let expected = SyntaxError {
                span: Span {
                    start: at,
                    end: at + 1,
                },
                kind: SyntaxErrorKind::TooDeep,
            };
            assert_eq!(parse(src.as_bytes()), Err(vec![expected]), "{src:.60}");
            assert_eq!(&src[at as usize..at as usize + 1], ".", "{src:.60}");
        };
        let shallow = |src: &str| {
            assert!(too_deep(src).is_none(), "scan: {src:.60}");
            assert!(parse(src.as_bytes()).is_ok(), "{src:.60}");
        };
        // `above` levels are open where the key starts; piece k + 1 is level above + k,
        // so the dot after piece (33 - above) goes over.
        let over = |prefix: &str, above: usize| prefix.len() + 2 * (33 - above) - 1;
        // At the root: 33 pieces are 32 levels.
        shallow(&alloc::format!("{} = 1\n", keys(33)));
        for n in [34, 81, 82, 2000] {
            deep(&alloc::format!("{} = 1\n", keys(n)), over("", 0));
        }
        // Under a header and inside an inline table one level is already open.
        for (prefix, suffix) in [("[t]\n", " = 1\n"), ("x = { ", " = 1 }\n")] {
            shallow(&alloc::format!("{prefix}{}{suffix}", keys(32)));
            for n in [33, 34, 81, 82] {
                let src = alloc::format!("{prefix}{}{suffix}", keys(n));
                deep(&src, over(prefix, 1));
            }
        }
        // Quoted and multibyte pieces count the same; the position is in bytes.
        let odd = alloc::format!("\"a.b\".'c'.\"가\".{} = 1\n", keys(31));
        deep(&odd, odd.len() - " = 1\n".len() - 2);
        shallow(&alloc::format!("\"a.b\".'c'.\"가\".{} = 1\n", keys(30)));
        // Nor does it carry them into the next key.
        deep(
            &alloc::format!("{}\n{} = 1\n", keys(33), keys(34)),
            over(&keys(33), 0) + 1,
        );
        // A key line without `=` does not carry its pieces into the next header.
        for first in [3, 33] {
            let prefix = alloc::format!("{}\n[", keys(first));
            let at_limit = alloc::format!("{prefix}{}]\n", keys(32));
            assert!(too_deep(&at_limit).is_none(), "scan: {first}");
            assert!(
                matches!(kind_of(&at_limit), Some(SyntaxErrorKind::Toml(_))),
                "{first}"
            );
            for n in [33, 34, 81, 82] {
                let src = alloc::format!("{prefix}{}]\nk = 1\n", keys(n));
                deep(&src, over(&prefix, 1));
            }
        }
    }

    // 훑기 앞의 Tap은 배열과 인라인 표에 들어가도 되는지를 파서 guard의 답 그대로 돌려준다(토큰 훑기가
    // 먼저 막으므로 글로는 이 경계에 닿지 못해 직접 부른다).
    // 이것을 실패시키는 것: 열기에 늘 true를 돌려주는 것, 열기나 닫기를 guard에 넘기지 않는 것, 한도를
    // 하나 어긋나게 주는 것, 열기를 훑기에 넘기지 않는 것.
    #[test]
    fn the_tap_answers_container_opens_from_the_guard() {
        let at = |i: usize| TokenSpan::new_unchecked(i, i + 1);
        for inline in [false, true] {
            let mut scan = Scan::default();
            let mut sink = ();
            let mut tap = Tap::new(&mut scan, &mut sink);
            let open = |tap: &mut Tap<'_>, i: usize| {
                if inline {
                    tap.inline_table_open(at(i), &mut ())
                } else {
                    tap.array_open(at(i), &mut ())
                }
            };
            for i in 0..NESTING_MAX as usize {
                assert!(open(&mut tap, i), "{inline} {i}");
            }
            assert!(!open(&mut tap, 32), "{inline}");
            // Two closes leave one level free: one open fits, the next does not.
            for i in [33, 34] {
                if inline {
                    tap.inline_table_close(at(i), &mut ());
                } else {
                    tap.array_close(at(i), &mut ());
                }
            }
            assert!(open(&mut tap, 35), "{inline}");
            assert!(!open(&mut tap, 36), "{inline}");
            // The scan saw every open, the refused ones too.
            assert_eq!(scan.too_deep, Some(32), "{inline}");
        }
    }

    // 깊이는 파서가 만든 트리 노드로 센다(글 훑기가 파서와 다르게 읽어도 막힘).
    // 이것을 실패시키는 것: 트리로 옮길 때 깊이를 세지 않는 것, 다중 줄 문자열 끝의 덧붙은 따옴표를
    // 훑기가 새 문자열의 시작으로 읽는 것(그 줄의 괄호를 세지 않게 됨).
    #[test]
    fn depth_is_counted_on_the_parsed_tree() {
        let arrays = |n: usize| alloc::format!("a = {}{}\n", "[".repeat(n), "]".repeat(n));
        // The scan off: the parser accepts 40 (its cap is 80); the tree does not.
        assert!(parse_inner(arrays(32).as_bytes(), false).is_ok());
        assert_eq!(
            parse_inner(arrays(40).as_bytes(), false).unwrap_err()[0].kind,
            SyntaxErrorKind::TooDeep
        );
        let deep = alloc::format!(
            "{}{}",
            "{ a = ".repeat(33),
            "1".to_owned() + &" }".repeat(33)
        );
        for q in [
            "\"\"\"q\"\"\"\"",
            "\"\"\"q\"\"\"\"\"",
            "\'\'\'q\'\'\'\'",
            "\'\'\'q\'\'\'\'\'",
        ] {
            let src = alloc::format!("x = [ {q}, {deep} ]\n");
            assert_eq!(kind_of(&src), Some(SyntaxErrorKind::TooDeep), "{q}");
            // The scan alone sees it too, so the parser never recurses that deep.
            assert!(too_deep(&src).is_some(), "scan: {q}");
        }
    }

    // 이것을 실패시키는 것: 배열·인라인 표·점 키·표 배열을 다른 모양으로 옮기는 것.
    #[test]
    fn shapes_survive() {
        let src = "a.b = 1\nl = [1, \"x\", true]\ni = { k = 2.5 }\n[[x]]\ny = 2\n[[x]]\ny = 3\n";
        let t = parse(src.as_bytes()).unwrap();
        let Value::Table(a) = &t.get("a").unwrap().node.value else {
            panic!()
        };
        assert_eq!(a.get("b").unwrap().node.value, Value::Int(1));
        let Value::Array(l) = &t.get("l").unwrap().node.value else {
            panic!()
        };
        assert_eq!(
            l.iter().map(|n| n.value.kind()).collect::<Vec<_>>(),
            ["integer", "string", "boolean"]
        );
        let Value::Table(i) = &t.get("i").unwrap().node.value else {
            panic!()
        };
        assert_eq!(i.get("k").unwrap().node.value, Value::Float(2.5));
        let Value::Array(x) = &t.get("x").unwrap().node.value else {
            panic!()
        };
        assert_eq!(x.len(), 2);
        let second = src.rfind("[[x]]").unwrap() as u32;
        assert_eq!(
            x[1].span,
            Span {
                start: second,
                end: second + 5
            }
        );
    }
    // 이것을 실패시키는 것: 닫히지 않은 문자열의 마지막 역슬래시 뒤 바이트를 읽어 패닉하는 것.
    #[test]
    fn unfinished_escape_is_a_syntax_error() {
        for src in ["x = \"\\", "\"\\", "x = [\"\\", "x = \"\"\"\\", "[\"\\"] {
            let errors = parse(src.as_bytes()).unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|e| matches!(e.kind, SyntaxErrorKind::Toml(_))),
                "{src:?}: {errors:?}"
            );
            assert!(
                errors
                    .iter()
                    .all(|e| e.span.start <= e.span.end && e.span.end as usize <= src.len())
            );
        }
    }

    // 이것을 실패시키는 것: 날짜·시각을 다시 출력해 원본의 소문자·공백·소수 초를 바꾸는 것.
    #[test]
    fn datetime_keeps_the_written_spelling() {
        for spelling in [
            "1979-05-27t07:32:00z",
            "1979-05-27 07:32:00.1200",
            "07:32:00.000",
            "1979-05-27",
        ] {
            let src = alloc::format!("when = {spelling} # keep\n");
            let t = parse(src.as_bytes()).unwrap();
            let value = &t.get("when").unwrap().node;
            assert_eq!(value.value, Value::DateTime(spelling.to_owned()));
            assert_eq!(value.span, sp(&src, spelling));
            assert_eq!(value.value.kind(), "date-time");
        }
    }

    fn str_node(s: u32, e: u32) -> Node {
        Node {
            value: Value::Str(String::from("x")),
            span: Span { start: s, end: e },
        }
    }

    fn entry(key: &str, node: Node) -> Entry {
        Entry {
            key: String::from(key),
            key_span: Span { start: 0, end: 1 },
            node,
        }
    }

    /// `depth` nested tables under the key `a` (the first table is depth 1).
    fn nested_tables(depth: u32) -> Table {
        let mut inner = Table {
            entries: vec![entry("z", str_node(0, 1))],
        };
        for _ in 1..depth {
            inner = Table {
                entries: vec![entry(
                    "a",
                    Node {
                        value: Value::Table(inner),
                        span: Span::default(),
                    },
                )],
            };
        }
        Table {
            entries: vec![entry(
                "a",
                Node {
                    value: Value::Table(inner),
                    span: Span::default(),
                },
            )],
        }
    }

    // 읽는 쪽이 돌려준 트리를 core가 다시 본다. 이것을 실패시키는 것: 깊이를 세지 않거나 하나 어긋나게 세는 것, 한
    // 표의 겹치는 키를 받아들이는 것, 글 밖이나 글자 가운데를 가리키는 키·값 범위를 받아들이는 것, 배열 안을 보지 않는 것.
    #[test]
    fn a_parsed_tree_is_checked_again() {
        // "가" is bytes 2..5.
        let text = "ab가\n";
        let check = |t: Table| check_parsed(text, Ok(t)).map_err(|e| e[0].kind.clone());
        for depth in [31, 32] {
            assert!(check(nested_tables(depth)).is_ok(), "{depth}");
        }
        assert_eq!(check(nested_tables(33)), Err(SyntaxErrorKind::TooDeep));
        let in_array = |depth: u32| Table {
            entries: vec![entry(
                "l",
                Node {
                    value: Value::Array(vec![Node {
                        value: Value::Table(nested_tables(depth)),
                        span: Span::default(),
                    }]),
                    span: Span::default(),
                },
            )],
        };
        // The list is depth 1 and the table in it depth 2.
        assert!(check(in_array(30)).is_ok());
        assert_eq!(check(in_array(31)), Err(SyntaxErrorKind::TooDeep));
        let twice = Table {
            entries: vec![entry("k", str_node(0, 1)), entry("k", str_node(0, 1))],
        };
        assert!(
            matches!(check(twice), Err(SyntaxErrorKind::Yaml(m)) if m.contains("duplicate key `k`"))
        );
        let nested_twice = Table {
            entries: vec![entry(
                "t",
                Node {
                    value: Value::Table(Table {
                        entries: vec![entry("k", str_node(0, 1)), entry("k", str_node(0, 1))],
                    }),
                    span: Span::default(),
                },
            )],
        };
        assert!(check(nested_twice).is_err());
        // 3 and 4 are inside "가", 7 is past the end.
        for (s, e) in [(0, 7), (3, 5), (0, 4), (3, 2)] {
            let value = Table {
                entries: vec![entry("k", str_node(s, e))],
            };
            assert!(check(value).is_err(), "value {s}..{e}");
            let mut key = Table {
                entries: vec![entry("k", str_node(0, 1))],
            };
            key.entries[0].key_span = Span { start: s, end: e };
            assert!(check(key).is_err(), "key {s}..{e}");
        }
        assert!(
            check(Table {
                entries: vec![entry("k", str_node(2, 5))]
            })
            .is_ok()
        );
        let in_list = Table {
            entries: vec![entry(
                "l",
                Node {
                    value: Value::Array(vec![str_node(3, 5)]),
                    span: Span::default(),
                },
            )],
        };
        assert!(check(in_list).is_err());
        // Lists alone count too: 32 nested lists under a key are the limit.
        let lists = |depth: u32| {
            let mut n = str_node(0, 1);
            for _ in 0..depth {
                n = Node {
                    value: Value::Array(vec![n]),
                    span: Span::default(),
                };
            }
            Table {
                entries: vec![entry("l", n)],
            }
        };
        assert!(check(lists(32)).is_ok());
        assert_eq!(check(lists(33)), Err(SyntaxErrorKind::TooDeep));
        // A refused tree far deeper than the limit is taken apart without
        // recursing (dropping it the usual way would overflow the stack).
        assert_eq!(check(lists(100_000)), Err(SyntaxErrorKind::TooDeep));
    }

    // 이것을 실패시키는 것: 읽는 쪽 오류의 범위를 그대로 두는 것(글 밖이나 글자 가운데).
    #[test]
    fn a_reader_error_keeps_its_kind_and_a_safe_span() {
        let bad = SyntaxError {
            span: Span { start: 1, end: 9 },
            kind: SyntaxErrorKind::Yaml(String::from("m")),
        };
        let good = SyntaxError {
            span: Span { start: 2, end: 5 },
            kind: SyntaxErrorKind::TooDeep,
        };
        let inside = SyntaxError {
            span: Span { start: 3, end: 5 },
            kind: SyntaxErrorKind::TooDeep,
        };
        let got = check_parsed("ab가\n", Err(vec![bad.clone(), good.clone(), inside])).unwrap_err();
        assert_eq!(
            got,
            vec![
                SyntaxError {
                    span: Span::default(),
                    ..bad
                },
                good,
                SyntaxError {
                    span: Span::default(),
                    kind: SyntaxErrorKind::TooDeep
                }
            ]
        );
        // A failure without a reason is still a failure.
        let none = check_parsed("ab가\n", Err(vec![])).unwrap_err();
        assert!(matches!(
            &none[..],
            [SyntaxError {
                kind: SyntaxErrorKind::Yaml(_),
                ..
            }]
        ));
    }
}
