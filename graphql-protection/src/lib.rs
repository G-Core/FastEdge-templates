use std::collections::{HashMap, HashSet};
use std::env;
use std::str::from_utf8;
use proxy_wasm::traits::*;
use proxy_wasm::types::*;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::Value as JsonValue;
use anyhow::{anyhow, Error};
use graphql_query::ast::{
    ASTContext, Definition, Document, ParseNode, Selection, SelectionSet, Value as GqlValue,
};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Trace);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(HttpGraphQLRoot) });
}}

struct HttpGraphQLRoot;
impl Context for HttpGraphQLRoot {}
impl RootContext for HttpGraphQLRoot {
    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(HttpGraphQL {}))
    }
    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct Config {
    endpoint: String,
    max_body_size: Option<usize>,
    max_value_size: Option<usize>,
    max_query_depth: Option<usize>,
    max_batch_size: Option<usize>,
    blocked_fields: HashSet<String>,
    block_debug: bool,
    /// A limit is set but is not a non-negative integer. Treating it as "no
    /// limit" would silently disable the check, so requests to the endpoint are
    /// refused instead.
    invalid_limit: bool,
}

/// Blank means "not set"; anything else must parse, or the config is invalid.
fn parse_limit(name: &str, invalid: &mut bool) -> Option<usize> {
    let raw = match env::var(name) {
        Ok(v) => v,
        Err(env::VarError::NotPresent) => return None,
        Err(env::VarError::NotUnicode(_)) => {
            println!("Invalid {}: not valid UTF-8", name);
            *invalid = true;
            return None;
        }
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = raw.parse().ok();
    if parsed.is_none() {
        println!("Invalid {}: not a non-negative integer", name);
        *invalid = true;
    }
    parsed
}

impl Config {
    fn from_env() -> Self {
        let mut invalid_limit = false;
        Config {
            // An optional param left blank in the portal can arrive as "", which
            // would otherwise match no path and silently disable the filter.
            endpoint: env::var("ENDPOINT")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/graphql".to_string()),
            max_body_size: parse_limit("MAX_BODY_SIZE", &mut invalid_limit),
            max_value_size: parse_limit("MAX_VALUE_SIZE", &mut invalid_limit),
            max_query_depth: parse_limit("MAX_QUERY_DEPTH", &mut invalid_limit),
            max_batch_size: parse_limit("MAX_BATCH_SIZE", &mut invalid_limit),
            blocked_fields: env::var("BLOCKED_FIELDS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            block_debug: env::var("BLOCK_DEBUG").map(|s| s == "true").unwrap_or(false),
            invalid_limit,
        }
    }
}

struct GraphQLRequest<'a> {
    doc: &'a Document<'a>,
    variables: Option<JsonValue>,
}

enum RequestBody<'a> {
    Single(GraphQLRequest<'a>),
    Batch(Vec<GraphQLRequest<'a>>),
}

// --- Parsing ---

/// The media type of a `Content-Type` value, lower-cased, once its parameters are
/// known to be harmless. The body is always read as UTF-8 here, so a `charset` that
/// names anything else is refused: an origin that honours it reads different text
/// from the same bytes (`express.json()` decodes `charset=utf-7`, in which
/// `+AHE-uery` spells `query`). A repeated `charset`, or a variant of the name such
/// as `charset*`, is refused too, since origins differ on which one they take.
fn media_type(content_type: &str) -> Result<String, Error> {
    let mut parts = content_type.split(';');
    let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let mut charset_seen = false;
    for param in parts {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let key = key.trim().to_ascii_lowercase();
        if !key.starts_with("charset") {
            continue;
        }
        let value = value.trim().trim_matches('"');
        if key != "charset" || charset_seen || !value.eq_ignore_ascii_case("utf-8") {
            return Err(anyhow!("Unsupported charset in content type"));
        }
        charset_seen = true;
    }
    Ok(media)
}

/// Parses a GraphQL document, refusing input that makes the parser panic. A panic
/// traps the wasm module: the edge answers 531, or, on a CDN rule set not to
/// interrupt on error, forwards the request with every check skipped.
///
/// graphql-query 1.0.1 (the latest release) cuts each line of a block string at a
/// byte offset taken from another line's indentation, which panics when that offset
/// falls inside a multi-byte character. Only a block string reaches that code and
/// only a non-ASCII character can split, so a document with both is refused.
///
/// The parser is also recursive, one stack frame per `{` or `[` it is inside, and a
/// document nested some thousands deep overflows the stack, which traps the same
/// way. Nesting past `MAX_NESTING` is refused before the parser sees it.
fn parse_document<'a>(ctx: &'a ASTContext, query: &str) -> Result<&'a Document<'a>, Error> {
    if query.contains("\"\"\"") && !query.is_ascii() {
        return Err(anyhow!("Non-ASCII character in a document that has a block string"));
    }
    let nesting = nesting_depth(query)?;
    if nesting > MAX_NESTING {
        return Err(anyhow!("Document nesting {} exceeds {}", nesting, MAX_NESTING));
    }
    Document::parse(ctx, query).map_err(|e| anyhow!("{}", e))
}

/// The deepest `{` / `[` nesting a document may have. Far above any real query (the
/// full introspection query nests 13 deep) and far below the several thousand levels
/// at which the parser, or the checks that walk its result, run out of stack.
const MAX_NESTING: usize = 200;

/// The deepest nesting of `{` and `[` in a document, counted without recursion.
///
/// Only brackets the parser sees as tokens count, so strings and comments are skipped
/// by the parser's own rules (graphql-query's lexer). Where those rules are unclear
/// or the lexer would fail, the document is refused: a wrong guess about where a
/// string ends would hide brackets from the count. Every case refused here is one
/// the parser rejects as well, apart from a run of four or more quotes inside a
/// block string.
fn nesting_depth(doc: &str) -> Result<usize, Error> {
    let bytes = doc.as_bytes();
    let quotes_at = |at: usize| bytes[at..].iter().take_while(|b| **b == b'"').count();
    let (mut depth, mut deepest) = (0usize, 0usize);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                deepest = deepest.max(depth);
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            // A comment runs to the end of its line.
            b'#' => {
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'"' => match quotes_at(i) {
                1 => i = skip_string(bytes, i + 1)?,
                2 => i += 2, // an empty string
                _ => i = skip_block_string(bytes, i + 3)?,
            },
            _ => i += 1,
        }
    }
    Ok(deepest)
}

/// The index just past the closing quote of a string whose content starts at `i`.
fn skip_string(bytes: &[u8], mut i: usize) -> Result<usize, Error> {
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => return Ok(i + 1),
            b'\n' | b'\r' => break,
            b'\\' => match bytes.get(i + 1) {
                Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => i += 2,
                Some(b'u') if bytes.get(i + 2..i + 6).is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)) => i += 6,
                _ => break,
            },
            _ => i += 1,
        }
    }
    Err(anyhow!("Unterminated or malformed string"))
}

/// The index just past the closing `"""` of a block string whose content starts at
/// `i`. The document is ASCII here: `parse_document` refuses a block string next to
/// anything else.
fn skip_block_string(bytes: &[u8], mut i: usize) -> Result<usize, Error> {
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\\' => match bytes.get(i + 1) {
                // `\"""` is an escaped terminator; otherwise the backslash takes one character.
                Some(b'"') if bytes.get(i + 1..i + 4) == Some(b"\"\"\"".as_slice()) => i += 4,
                Some(b'\n') | None => break,
                Some(_) => i += 2,
            },
            b'"' => {
                let run = bytes[i..].iter().take_while(|b| **b == b'"').count();
                match run {
                    1 | 2 => i += run,
                    3 => return Ok(i + 3),
                    // The lexer reads a longer run as text; refuse instead of relying on that.
                    _ => break,
                }
            }
            _ => i += 1,
        }
    }
    Err(anyhow!("Unterminated or malformed block string"))
}

/// A JSON value in which no object, at any depth, repeats a key. `serde_json::Value`
/// keeps the last of a repeated key and drops the others without a word, while an
/// origin may keep the first, so the filter would check one value and the origin use
/// another.
struct Strict(JsonValue);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Strict;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(JsonValue::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(JsonValue::String(v.to_owned())))
            }
            fn visit_string<E>(self, v: String) -> Result<Strict, E> {
                Ok(Strict(JsonValue::String(v)))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(JsonValue::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut items = Vec::new();
                while let Some(Strict(item)) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Strict(JsonValue::Array(items)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    let Strict(value) = map.next_value()?;
                    if object.insert(key, value).is_some() {
                        return Err(A::Error::custom("a key is repeated in a JSON object"));
                    }
                }
                Ok(Strict(JsonValue::Object(object)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

fn parse_json(bytes: &[u8]) -> Result<JsonValue, Error> {
    serde_json::from_slice::<Strict>(bytes)
        .map(|Strict(value)| value)
        .map_err(|e| anyhow!("Invalid JSON: {}", e))
}

fn parse_body<'a>(ctx: &'a ASTContext, content_type: &str, body: &[u8]) -> Result<RequestBody<'a>, Error> {
    let ct = media_type(content_type)?;
    match ct.as_str() {
        "application/graphql" => {
            let query = from_utf8(body).map_err(|e| anyhow!("Invalid UTF-8: {}", e))?;
            let doc = parse_document(ctx, query)?;
            Ok(RequestBody::Single(GraphQLRequest { doc, variables: None }))
        }
        "application/json" => parse_json_body(ctx, parse_json(body)?),
        "application/x-www-form-urlencoded" => {
            let s = from_utf8(body).map_err(|e| anyhow!("Invalid UTF-8: {}", e))?;
            let query = form_get(s, "query")?
                .ok_or_else(|| anyhow!("Missing 'query' in form body"))?;
            // Unparseable variables must fail closed, not skip the variable checks.
            let variables = form_get(s, "variables")?
                .map(|v| parse_json(v.as_bytes()).map_err(|e| anyhow!("'variables': {}", e)))
                .transpose()?;
            let doc = parse_document(ctx, &query)?;
            Ok(RequestBody::Single(GraphQLRequest { doc, variables }))
        }
        other => Err(anyhow!("Unsupported content type: {}", other)),
    }
}

fn parse_json_body<'a>(ctx: &'a ASTContext, json: JsonValue) -> Result<RequestBody<'a>, Error> {
    match json {
        JsonValue::Array(items) => {
            let requests = items.into_iter()
                .map(|item| parse_json_request(ctx, item))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(RequestBody::Batch(requests))
        }
        obj @ JsonValue::Object(_) => Ok(RequestBody::Single(parse_json_request(ctx, obj)?)),
        _ => Err(anyhow!("JSON body must be an object or array")),
    }
}

/// The keys of a GraphQL-over-HTTP request object.
const REQUEST_KEYS: [&str; 4] = ["query", "variables", "operationName", "extensions"];

/// Whether a key of the request object could be read by an origin as one of
/// `REQUEST_KEYS` without being spelled exactly like it. Go's `encoding/json` matches
/// keys without regard to case and lets the last match win, so `{"query": ok, "Query":
/// blocked}` runs the blocked document; it also folds U+017F and U+212A to `s` and
/// `k`, so any non-ASCII key counts.
fn is_lookalike_key(key: &str) -> bool {
    !key.is_ascii()
        || REQUEST_KEYS
            .iter()
            .any(|known| *known != key && known.eq_ignore_ascii_case(key))
}

fn parse_json_request<'a>(ctx: &'a ASTContext, obj: JsonValue) -> Result<GraphQLRequest<'a>, Error> {
    let JsonValue::Object(obj) = obj else {
        return Err(anyhow!("JSON request must be an object"));
    };
    if obj.keys().any(|key| is_lookalike_key(key)) {
        return Err(anyhow!("A request key differs from a GraphQL one only by case, or is not ASCII"));
    }
    let query = obj.get("query").and_then(JsonValue::as_str)
        .ok_or_else(|| anyhow!("Missing 'query' field"))?;
    let variables = match obj.get("variables") {
        // Some servers accept variables as a JSON-encoded string: check what it decodes to.
        Some(JsonValue::String(s)) => Some(
            parse_json(s.as_bytes()).map_err(|e| anyhow!("'variables': {}", e))?,
        ),
        other => other.cloned(),
    };
    let doc = parse_document(ctx, query)?;
    Ok(GraphQLRequest { doc, variables })
}

fn form_get(body: &str, key: &str) -> Result<Option<String>, Error> {
    let mut found = None;
    for pair in body.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if url_decode(k) == key {
            // Origins differ on first-vs-last wins, so a repeated key could
            // smuggle an unchecked value past the filter.
            if found.is_some() {
                return Err(anyhow!("Duplicate '{}' in form body", key));
            }
            found = Some(url_decode(v));
        }
    }
    Ok(found)
}

fn url_decode(s: &str) -> String {
    percent_decode(&s.replace('+', " "))
}

/// Normalises a request path for endpoint matching. The CDN does not normalise
/// paths and `request.path` includes the query string, so a plain comparison is
/// bypassed by `/graphql?x`, `//graphql`, `/GraphQL`, `/%67raphql`, `/a/../graphql`
/// and similar. This deliberately matches more than any origin would: a false
/// match only means a body gets inspected, a missed one skips every check.
fn normalize_path(raw: &str) -> String {
    // Only a literal `?` starts the query. Decoded `?`/`#`/`;` are cut per
    // segment instead, so `/graphql%3Bx` and `/x%3F/../graphql` both resolve to
    // `/graphql`, and `/api;v=1/graphql` to `/api/graphql`.
    let path = raw.split(['?', '#']).next().unwrap_or("");
    normalize_decoded(&decode_stable(path))
}

/// The segment rules of `normalize_path`, on a path that is already decoded to
/// whatever depth the caller wants.
fn normalize_decoded(decoded: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split(['/', '\\']) {
        // `;`, `?`, `#` end the segment, and so does a NUL, space or control
        // character: an origin that truncates or trims there routes the request
        // to the endpoint, so it must be inspected as the endpoint.
        let seg = seg
            .split(|c: char| matches!(c, ';' | '?' | '#' | ' ') || c.is_control())
            .next()
            .unwrap_or("");
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    format!("/{}", segments.join("/")).to_ascii_lowercase()
}

/// Whether `raw` (the request path, query string attached) addresses `endpoint` or a
/// path below it. A false match only costs an extra inspection and a missed one skips
/// every check, so a path whose meaning depends on the origin is inspected, not
/// guessed at. Every reading an origin could make of the path (see `readings`) is
/// compared with the endpoint, and a reading that is itself ambiguous is inspected
/// outright.
fn is_endpoint(raw: &str, endpoint: &str) -> bool {
    let want = normalize_path(endpoint);
    let path_part = raw.split('?').next().unwrap_or("");
    if decodes_forever(path_part) {
        return true;
    }
    let path = raw.split(['?', '#']).next().unwrap_or("");
    readings(path)
        .iter()
        .any(|(r, _)| is_ambiguous(r) || at_or_below(&normalize_decoded(r), &want))
}

/// Whether a normalised path is the endpoint or lies below it. An origin that mounts
/// its GraphQL handler on a prefix (Express `app.use("/graphql", ...)`) serves
/// `/graphql/x` with the same handler, so that path is inspected as the endpoint.
/// Only whole segments count: `/graphql-v2` is another path.
fn at_or_below(path: &str, endpoint: &str) -> bool {
    path == endpoint
        || endpoint == "/"
        || path.strip_prefix(endpoint).is_some_and(|rest| rest.starts_with('/'))
}

/// How many times an origin is assumed to decode a path, at most.
const MAX_DECODES: usize = 8;

/// Every way an origin may read `path`: decode it some times, optionally resolve
/// its `.`/`..` segments, decode some more times. Each reading comes with the total
/// number of decodes behind it, because an origin that decodes the path before it
/// splits the query decodes the query that many times too.
fn readings(path: &str) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    let mut base = path.to_string();
    for before in 0..=MAX_DECODES {
        for start in [base.clone(), resolve_raw_dots(&base)] {
            let mut cur = start;
            for after in 0..=MAX_DECODES {
                let reading = (cur.clone(), before + after);
                if !out.contains(&reading) {
                    out.push(reading);
                }
                let next = percent_decode(&cur);
                if next == cur {
                    break;
                }
                cur = next;
            }
        }
        let next = percent_decode(&base);
        if next == base {
            break;
        }
        base = next;
    }
    out
}

/// A path that is still changing after more decodes than any origin performs.
/// A real client never sends one, and the readings above stop at MAX_DECODES, so
/// it is inspected as the endpoint rather than risked.
fn decodes_forever(path: &str) -> bool {
    let mut s = path.to_string();
    for _ in 0..=MAX_DECODES {
        let next = percent_decode(&s);
        if next == s {
            return false;
        }
        s = next;
    }
    true
}

/// The query strings an origin could act on. Normally the literal one. If any
/// reading of the path part holds a `?` (a real client never sends an encoded one),
/// an origin that decodes before it splits the query ends the path there, and
/// everything after that point, a later literal `?` included, is the query: each such
/// reading is returned as well. Only the path is decoded to look for that `?`; the
/// query is decoded only once one is found, so an ordinary request costs nothing extra.
fn query_candidates(raw: &str) -> Vec<String> {
    let cut = |q: &str| q.split('#').next().unwrap_or(q).to_string();
    let (path_part, rest) = match raw.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw, None),
    };
    let mut out: Vec<String> = Vec::new();
    let mut push = |q: String| {
        if !out.contains(&q) {
            out.push(q);
        }
    };
    if let Some(q) = rest {
        push(cut(q));
    }
    for (reading, decodes) in readings(path_part) {
        if !reading.contains('?') {
            continue;
        }
        let whole = match rest {
            Some(q) => format!("{reading}?{}", decode_times(q, decodes)),
            None => reading,
        };
        if let Some((_, q)) = whole.split_once('?') {
            push(cut(q));
        }
    }
    out
}

fn decode_times(s: &str, times: usize) -> String {
    let mut out = s.to_string();
    for _ in 0..times {
        let next = percent_decode(&out);
        if next == out {
            break;
        }
        out = next;
    }
    out
}

/// A decoded path that reads differently depending on the origin: it carries a
/// control character, or a `?` or `#` (the literal ones were cut off already, so
/// these were encoded: an origin that decodes first ends the path there), or a dot
/// segment next to a space, `;` or `\\`.
fn is_ambiguous(decoded: &str) -> bool {
    if decoded.chars().any(|c| c.is_control() || matches!(c, '?' | '#')) {
        return true;
    }
    let odd = decoded.contains([' ', ';', '\\']);
    odd && decoded.split(['/', '\\']).any(|seg| {
        matches!(
            seg.trim().split([';', ' ']).next().unwrap_or(""),
            "." | ".."
        )
    })
}

/// Resolve literal `.` and `..` segments before any decoding, for an origin that
/// does so (`/graphql/a/%00/../..` is then `/graphql`, with `%00` as a segment).
fn resolve_raw_dots(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    format!("/{}", segments.join("/"))
}

/// Percent-decode repeatedly until the string stops changing. A single pass
/// leaves a double-encoded sequence partly encoded (`%252e` → `%2e`, `%253f` →
/// `%3f`), but an origin that re-decodes would resolve it fully; decoding to a
/// fixed point here keeps endpoint matching and query extraction from being
/// bypassed by multi-encoded `..`, `?`, `&` or `=`. Bounded so malformed input
/// cannot loop forever.
fn decode_stable(s: &str) -> String {
    let mut out = percent_decode(s);
    for _ in 0..8 {
        let again = percent_decode(&out);
        if again == out {
            break;
        }
        out = again;
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// --- Checks ---

fn check_requests(body: &RequestBody, config: &Config) -> Result<(), Error> {
    match body {
        RequestBody::Batch(requests) => {
            if let Some(max) = config.max_batch_size {
                if requests.len() > max {
                    return Err(anyhow!("Batch size {} exceeds limit {}", requests.len(), max));
                }
            }
            for req in requests {
                check_single(req, config)?;
            }
        }
        RequestBody::Single(req) => check_single(req, config)?,
    }
    Ok(())
}

fn check_single(req: &GraphQLRequest, config: &Config) -> Result<(), Error> {
    if let Some(max_depth) = config.max_query_depth {
        let depth = doc_depth(req.doc);
        if depth > max_depth {
            return Err(anyhow!("Query depth {} exceeds limit {}", depth, max_depth));
        }
        check_field_repetitions(req.doc, max_depth)?;
    }
    if let Some(max_value) = config.max_value_size {
        check_doc_values(req.doc, max_value)?;
        if let Some(vars) = &req.variables {
            check_json_values(vars, max_value)?;
        }
    }
    check_blocked_fields(req.doc, &config.blocked_fields)?;
    if config.block_debug {
        if debug_in_doc(req.doc) || debug_in_variables(req.variables.as_ref()) {
            return Err(anyhow!("Debug mode is not allowed"));
        }
    }
    Ok(())
}

fn debug_in_doc(doc: &Document) -> bool {
    doc.definitions.iter().any(|def| {
        let sel_set = match def {
            Definition::Operation(op) => &op.selection_set,
            Definition::Fragment(frag) => &frag.selection_set,
        };
        debug_in_sel_set(sel_set)
    })
}

fn debug_in_sel_set(sel_set: &SelectionSet) -> bool {
    sel_set.selections.iter().any(|sel| match sel {
        Selection::Field(field) => {
            field.arguments.children.iter().any(|arg| {
                arg.name == "debug"
                    && matches!(arg.value, GqlValue::Boolean(ref b) if b.value)
            }) || debug_in_sel_set(&field.selection_set)
        }
        Selection::InlineFragment(frag) => debug_in_sel_set(&frag.selection_set),
        Selection::FragmentSpread(_) => false,
    })
}

fn debug_in_variables(variables: Option<&JsonValue>) -> bool {
    variables
        .and_then(|v| v.get("debug"))
        .map(|v| v == &JsonValue::Bool(true))
        .unwrap_or(false)
}

fn check_field_repetitions(doc: &Document, max: usize) -> Result<(), Error> {
    for def in doc.definitions.iter() {
        let sel_set = match def {
            Definition::Operation(op) => &op.selection_set,
            Definition::Fragment(frag) => &frag.selection_set,
        };
        check_sel_set_repetitions(sel_set, max)?;
    }
    Ok(())
}

fn check_sel_set_repetitions(sel_set: &SelectionSet, max: usize) -> Result<(), Error> {
    // Count field names on this level
    let mut field_counts: HashMap<&str, usize> = HashMap::new();
    
    for sel in sel_set.selections.iter() {
        if let Selection::Field(field) = sel {
            *field_counts.entry(field.name).or_insert(0) += 1;
        }
    }
    
    // Check if any field exceeds the limit
    for (field_name, count) in field_counts.iter() {
        if *count > max {
            return Err(anyhow!(
                "Field '{}' appears {} times on the same level, exceeds limit {}",
                field_name,
                count,
                max
            ));
        }
    }
    
    // Recursively check nested selection sets
    for sel in sel_set.selections.iter() {
        match sel {
            Selection::Field(field) => {
                check_sel_set_repetitions(&field.selection_set, max)?;
            }
            Selection::InlineFragment(frag) => {
                check_sel_set_repetitions(&frag.selection_set, max)?;
            }
            Selection::FragmentSpread(_) => {
                // Ignore fragment spreads for now
            }
        }
    }
    
    Ok(())
}

fn check_blocked_fields(doc: &Document, blocked: &HashSet<String>) -> Result<(), Error> {
    if blocked.is_empty() {
        return Ok(());
    }
    for def in doc.definitions.iter() {
        let sel_set = match def {
            Definition::Operation(op) => &op.selection_set,
            Definition::Fragment(frag) => &frag.selection_set,
        };
        check_sel_set_blocked(sel_set, blocked)?;
    }
    Ok(())
}

fn check_sel_set_blocked(sel_set: &SelectionSet, blocked: &HashSet<String>) -> Result<(), Error> {
    for sel in sel_set.selections.iter() {
        match sel {
            Selection::Field(field) => {
                if blocked.contains(field.name) {
                    return Err(anyhow!("Field '{}' is not allowed", field.name));
                }
                check_sel_set_blocked(&field.selection_set, blocked)?;
            }
            Selection::InlineFragment(frag) => check_sel_set_blocked(&frag.selection_set, blocked)?,
            Selection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

fn doc_depth(doc: &Document) -> usize {
    let mut fragments: HashMap<&str, &SelectionSet> = HashMap::new();
    for def in doc.definitions.iter() {
        if let Definition::Fragment(frag) = def {
            fragments.insert(frag.name.name, &frag.selection_set);
        }
    }
    let mut depths = HashMap::new();
    doc.definitions.iter()
        .filter_map(|def| def.operation())
        .map(|op| {
            resolve_fragment_depths(&op.selection_set, &fragments, &mut depths);
            sel_set_depth(&op.selection_set, &depths)
        })
        .max()
        .unwrap_or(0)
}

/// Works out the depth of every fragment that `root` reaches through fragment
/// spreads, into `depths`.
///
/// A fragment is followed with an explicit stack, not a function call per spread: a
/// chain of fragments that each spread the next can be tens of thousands long in one
/// body, and a call per link overflows the stack, which traps the module. Each
/// fragment's depth is worked out once: without that, a chain of fragments that each
/// spread the next one twice costs 2^n work from a tiny body.
///
/// A spread of a fragment that is still being worked out (a cycle) or that the
/// document does not define counts as depth 0.
fn resolve_fragment_depths<'a>(
    root: &SelectionSet<'a>,
    fragments: &HashMap<&'a str, &SelectionSet<'a>>,
    depths: &mut HashMap<&'a str, usize>,
) {
    // A fragment being worked out: its name, the fragments it spreads, and how many
    // of those have been looked at.
    struct Frame<'a> {
        name: &'a str,
        spreads: Vec<&'a str>,
        next: usize,
    }

    let mut visiting: HashSet<&str> = HashSet::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut roots = Vec::new();
    collect_spreads(root, &mut roots);

    for start in roots {
        let mut pending = Some(start);
        loop {
            // Start on a fragment that is defined, not finished and not already on the stack.
            if let Some(name) = pending.take() {
                if let Some(set) = fragments.get(name) {
                    if !depths.contains_key(name) && visiting.insert(name) {
                        let mut spreads = Vec::new();
                        collect_spreads(set, &mut spreads);
                        stack.push(Frame { name, spreads, next: 0 });
                    }
                }
            }
            let Some(frame) = stack.last_mut() else {
                break;
            };
            if let Some(&spread) = frame.spreads.get(frame.next) {
                frame.next += 1;
                pending = Some(spread);
            } else {
                // Everything this fragment spreads is finished, or is part of a cycle.
                let name = frame.name;
                depths.insert(name, sel_set_depth(fragments[name], depths));
                visiting.remove(name);
                stack.pop();
            }
        }
    }
}

/// The names of the fragments spread anywhere in a selection set, in document order.
/// Recursion here follows `{ }` nesting only, which `MAX_NESTING` bounds.
fn collect_spreads<'a>(sel_set: &SelectionSet<'a>, out: &mut Vec<&'a str>) {
    for sel in sel_set.selections.iter() {
        match sel {
            Selection::Field(field) => collect_spreads(&field.selection_set, out),
            Selection::InlineFragment(frag) => collect_spreads(&frag.selection_set, out),
            Selection::FragmentSpread(spread) => out.push(spread.name.name),
        }
    }
}

/// The depth of a selection set, given the depths of the fragments it spreads.
/// Recursion follows `{ }` nesting only, which `MAX_NESTING` bounds.
fn sel_set_depth(sel_set: &SelectionSet, fragment_depths: &HashMap<&str, usize>) -> usize {
    sel_set.selections.iter()
        .map(|sel| match sel {
            Selection::Field(field) => {
                if field.selection_set.is_empty() {
                    1
                } else {
                    1 + sel_set_depth(&field.selection_set, fragment_depths)
                }
            }
            Selection::InlineFragment(frag) => sel_set_depth(&frag.selection_set, fragment_depths),
            Selection::FragmentSpread(spread) => {
                fragment_depths.get(spread.name.name).copied().unwrap_or(0)
            }
        })
        .max()
        .unwrap_or(0)
}

fn check_doc_values(doc: &Document, max: usize) -> Result<(), Error> {
    for def in doc.definitions.iter() {
        let sel_set = match def {
            Definition::Operation(op) => {
                // A variable's default value is used when the client omits it.
                for var in op.variable_definitions.children.iter() {
                    check_gql_value(&var.default_value, max)?;
                }
                &op.selection_set
            }
            Definition::Fragment(frag) => &frag.selection_set,
        };
        check_sel_set_values(sel_set, max)?;
    }
    Ok(())
}

fn check_sel_set_values(sel_set: &SelectionSet, max: usize) -> Result<(), Error> {
    for sel in sel_set.selections.iter() {
        match sel {
            Selection::Field(field) => {
                for arg in field.arguments.children.iter() {
                    check_gql_value(&arg.value, max)?;
                }
                check_sel_set_values(&field.selection_set, max)?;
            }
            Selection::InlineFragment(frag) => check_sel_set_values(&frag.selection_set, max)?,
            Selection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

fn check_gql_value(value: &GqlValue, max: usize) -> Result<(), Error> {
    match value {
        GqlValue::String(s) if s.value.len() > max => {
            Err(anyhow!("String literal length {} exceeds limit {}", s.value.len(), max))
        }
        GqlValue::List(list) => {
            for v in list.children.iter() {
                check_gql_value(v, max)?;
            }
            Ok(())
        }
        GqlValue::Object(obj) => {
            for field in obj.children.iter() {
                check_gql_value(&field.value, max)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn check_json_values(value: &JsonValue, max: usize) -> Result<(), Error> {
    match value {
        JsonValue::String(s) if s.len() > max => {
            Err(anyhow!("Variable string length {} exceeds limit {}", s.len(), max))
        }
        JsonValue::Array(arr) => {
            for v in arr {
                check_json_values(v, max)?;
            }
            Ok(())
        }
        JsonValue::Object(obj) => {
            for v in obj.values() {
                check_json_values(v, max)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// --- Proxy WASM ---

struct HttpGraphQL {}
impl Context for HttpGraphQL {}

impl HttpContext for HttpGraphQL {
    fn on_http_request_headers(&mut self, _: usize, _: bool) -> Action {
        // GraphQL over GET carries the query in the URL query string, which the
        // body hook never sees. Without inspecting it here, GET
        // /graphql?query={...} skips every depth/batch/value/blocked-field/debug
        // check. The URL query is read for every method, not just GET: a bodyless
        // HEAD, or a POST with X-HTTP-Method-Override: GET, is run as a GET by an
        // origin that honours either. A body is inspected in on_http_request_body.
        let config = Config::from_env();

        let Some(path) = self.get_property(vec!["request.path"]) else {
            return Action::Continue;
        };
        let raw = String::from_utf8_lossy(&path);
        if !is_endpoint(&raw, &config.endpoint) {
            return Action::Continue;
        }
        if config.invalid_limit {
            self.send_http_response(500, vec![("X-Reject-Reason", "Server misconfigured")], None);
            return Action::Pause;
        }

        // A path that keeps decoding past any origin's depth hides what it addresses.
        if decodes_forever(raw.split('?').next().unwrap_or("")) {
            self.send_http_response(400, vec![("X-Reject-Reason", "Invalid GraphQL request")], None);
            return Action::Pause;
        }

        // The query string(s) to inspect: the literal one, parsed from the RAW
        // remainder so form_get decodes each value exactly once, plus the readings of
        // an origin that decodes the path before it splits the query (see
        // query_candidates). Each is inspected; one failing rejects the request.
        let candidates = query_candidates(&raw);
        if candidates.is_empty() {
            return Action::Continue; // no query string → nothing to inspect
        }

        // Only a GET's query is its request; on any other method MAX_BODY_SIZE
        // limits the body, not the URL.
        let is_get = self.get_property(vec!["request.method"]).as_deref() == Some(b"GET".as_slice());

        for qs in &candidates {
            // Size parity with the POST path: cap the query-string length before any
            // parsing (including form_get's scan), so an oversized GET query can't be
            // force-processed regardless of which params it carries.
            if let Some(limit) = config.max_body_size {
                if is_get && limit > 0 && qs.len() > limit {
                    self.send_http_response(403, vec![("X-Reject-Reason", "Request body size exceeds limit")], None);
                    return Action::Pause;
                }
            }

            // A bare GET to the endpoint (e.g. loading a GraphiQL IDE) carries no
            // `query` param and passes through untouched; a duplicated `query` key is
            // a smuggling attempt and is rejected.
            match form_get(qs, "query") {
                Ok(None) => continue,
                Ok(Some(_)) => {}
                Err(e) => {
                    println!("Failed to parse GET query string: {}", e);
                    self.send_http_response(400, vec![("X-Reject-Reason", "Invalid GraphQL request")], None);
                    return Action::Pause;
                }
            }

            let ctx = ASTContext::new();
            let body = match parse_body(&ctx, "application/x-www-form-urlencoded", qs.as_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    println!("Failed to parse GET query string: {}", e);
                    self.send_http_response(400, vec![("X-Reject-Reason", "Invalid GraphQL request")], None);
                    return Action::Pause;
                }
            };

            if let Err(e) = check_requests(&body, &config) {
                println!("Request check failed: {}", e);
                self.send_http_response(403, vec![("X-Reject-Reason", "GraphQL request blocked")], None);
                return Action::Pause;
            }
        }

        Action::Continue
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        // A GET's query rides in the URL and is inspected in
        // on_http_request_headers. Every method is still inspected here when it
        // carries a body — POST, PUT/PATCH, and a GET with a body that an origin
        // or a method-override header might act on. A bodyless request
        // (GET/OPTIONS/HEAD) is let through below.

        let config = Config::from_env();

        let Some(path) = self.get_property(vec!["request.path"]) else {
            return Action::Continue;
        };
        if !is_endpoint(&String::from_utf8_lossy(&path), &config.endpoint) {
            return Action::Continue;
        }
        if config.invalid_limit {
            self.send_http_response(500, vec![("X-Reject-Reason", "Server misconfigured")], None);
            return Action::Pause;
        }

        if let Some(limit) = config.max_body_size {
            if limit > 0 && body_size > limit {
                self.send_http_response(403, vec![("X-Reject-Reason", "Request body size exceeds limit")], None);
                return Action::Pause;
            }
        }

        // Buffer only matching requests within the size limit; everything else
        // streams through untouched above.
        if !end_of_stream {
            return Action::Pause;
        }

        // Bodyless request at the endpoint (e.g. an OPTIONS/HEAD probe or a CORS
        // preflight) — nothing to inspect, let it through rather than 400.
        if body_size == 0 {
            return Action::Continue;
        }

        let Some(body_bytes) = self.get_http_request_body(0, body_size) else {
            self.send_http_response(400, vec![("X-Reject-Reason", "Invalid GraphQL request")], None);
            return Action::Pause;
        };

        let content_type = self.get_http_request_header("Content-Type").unwrap_or_default();
        let ctx = ASTContext::new();

        let body = match parse_body(&ctx, &content_type, &body_bytes) {
            Ok(b) => b,
            Err(e) => {
                // Details go to the log only: echoing them would hand the client
                // the configured limits and risk invalid header characters.
                println!("Failed to parse body: {}", e);
                self.send_http_response(400, vec![("X-Reject-Reason", "Invalid GraphQL request")], None);
                return Action::Pause;
            }
        };

        if let Err(e) = check_requests(&body, &config) {
            println!("Request check failed: {}", e);
            self.send_http_response(403, vec![("X-Reject-Reason", "GraphQL request blocked")], None);
            return Action::Pause;
        }

        Action::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_dropped_by_the_origin_still_match() {
        assert!(is_endpoint("/gra%00phql", "/graphql"));
        assert!(is_endpoint("/gra%0aphql?x=1", "/graphql"));
    }

    #[test]
    fn dot_segments_resolved_before_decoding_still_match() {
        // %00 is a segment of its own that ".." removes, then ".." removes "a".
        assert!(is_endpoint("/graphql/a/%00/../..", "/graphql"));
        assert!(is_endpoint("/x/%00/../../graphql", "/graphql"));
    }

    #[test]
    fn any_control_character_in_the_decoded_path_is_inspected() {
        // No real request has one, and an origin may end the path there, drop it or
        // keep it as a segment: every reading is possible, so inspect.
        assert!(is_endpoint("/gra%09phql%00/other", "/graphql"));
        assert!(is_endpoint("/graphql/a/%09/%00/../..", "/graphql"));
        assert!(is_endpoint("/anything%00", "/graphql"));
        assert!(is_endpoint("/a%0d%0ab", "/graphql"));
    }

    #[test]
    fn a_dot_segment_next_to_something_an_origin_trims_is_inspected() {
        // Space, `;` params, `\\`, and a decoded `?` or `#` can be trimmed, stripped or
        // kept as a segment of their own, which changes what ".." removes.
        assert!(is_endpoint("/graphql/a/%20/%2e%2e/%2e%2e", "/graphql"));
        assert!(is_endpoint("/graphql/a/%20/%2e%2e;v=1/%2e%2e", "/graphql"));
        assert!(is_endpoint("/graphql/a/%3f/../..", "/graphql"));
        assert!(is_endpoint("/x/%20/%2e%2e/%2e%2e/graphql", "/graphql"));
    }

    #[test]
    fn a_decoded_query_or_fragment_delimiter_is_inspected() {
        // An origin that decodes before it splits the query ends the path at the
        // decoded `?` or `#`, whatever follows, slashes included.
        assert!(is_endpoint("/graphql%3Fquery=%7B__schema%7D&pad=/x", "/graphql"));
        assert!(is_endpoint("/graphql%23/other", "/graphql"));
        assert!(is_endpoint("/graphql%253F/x", "/graphql")); // encoded twice
        assert!(is_endpoint("/graphql%3f/a/b/c", "/graphql"));
    }

    #[test]
    fn the_path_is_read_at_every_decode_depth() {
        // An origin that decodes once keeps `a%2fb` as one segment, so the two ".."
        // remove it and `x`, leaving `/graphql`; decoding to a fixed point would split
        // it into two segments and leave `/x/graphql`.
        assert!(is_endpoint("/x/a%252fb/%2e%2e/%2e%2e/graphql", "/graphql"));
        assert!(is_endpoint("/x/a%25252fb/%252e%252e/%252e%252e/graphql", "/graphql"));
        assert!(!is_endpoint("/x/y/a%252fb/%2e%2e/graphql", "/graphql"));
        assert!(!is_endpoint("/other/a%252fb/%2e%2e", "/graphql"));
    }

    #[test]
    fn a_query_behind_an_encoded_delimiter_is_extracted_with_a_literal_one_after_it() {
        // An origin that decodes first sees `?query=...` as the query, and the later
        // literal `?unused=1` as part of it. The literal reading alone would skip it.
        let cands = query_candidates("/graphql%3Fquery=%7B__schema%7D&pad=x?unused=1");
        assert!(
            cands.iter().any(|q| form_get(q, "query").ok().flatten().as_deref() == Some("{__schema}")),
            "{cands:?}"
        );
        // An ordinary request has exactly its literal query, read once.
        assert_eq!(query_candidates("/graphql?query=a%2Bb&x=1#f"), vec!["query=a%2Bb&x=1".to_string()]);
        assert!(query_candidates("/graphql").is_empty());
    }

    #[test]
    fn a_path_that_keeps_decoding_is_inspected_and_flagged() {
        // No origin decodes this many times; do not let the cap hide an endpoint behind it.
        let layered = "/%252525252525252525252525252525252567raphql";
        assert!(is_endpoint(layered, "/graphql"));
        assert!(decodes_forever(layered));
        assert!(decodes_forever("/graphql%25252525252525253Fquery=%7B__schema%7D"));
        assert!(!decodes_forever("/graphql/a%252fb/%2e%2e"));
        assert!(!decodes_forever("/%67raphql"));
        // only the path counts, not a value in the query
        assert!(!is_endpoint("/other?x=%252525252525252525252525252525252567", "/graphql"));
        assert!(!is_endpoint("/other", "/graphql"));
    }

    #[test]
    fn a_query_behind_dots_resolved_before_decoding_is_extracted() {
        // An origin that resolves the literal dots first reads this as
        // `/graphql?query={__schema}`; the junk before the dots is not the query.
        let cands = query_candidates("/x%3Fjunk/../graphql%3Fquery=%7B__schema%7D");
        assert!(
            cands.iter().any(|q| form_get(q, "query").ok().flatten().as_deref() == Some("{__schema}")),
            "{cands:?}"
        );
    }

    #[test]
    fn a_query_behind_decode_resolve_decode_is_extracted() {
        // Decode once, resolve the dots (now literal), decode again: the origin sees
        // `/graphql?query={__schema{types{name}}}`.
        let raw = "/x%253Fjunk/%2e%2e/graphql%253Fquery=%257B__schema%257Btypes%257Bname%257D%257D%257D";
        let cands = query_candidates(raw);
        assert!(
            cands.iter().any(|q| form_get(q, "query").ok().flatten().as_deref() == Some("{__schema{types{name}}}")),
            "{cands:?}"
        );
        assert!(is_endpoint(raw, "/graphql"));
    }

    #[test]
    fn dots_resolved_between_decode_passes_still_match_the_endpoint() {
        assert!(is_endpoint("/x/%252e%252e/graphql", "/graphql"));
        assert!(!is_endpoint("/other/%252e%252e/x", "/graphql"));
        assert!(!is_endpoint("/other/a%252fb/%252e%252e", "/graphql"));
    }

    #[test]
    fn an_ordinary_query_is_returned_untouched() {
        // Only a path holding an encoded `?` yields more than the literal query.
        let q = format!("query={}", "%2525".repeat(2000));
        assert_eq!(query_candidates(&format!("/graphql?{q}")), vec![q]);
    }

    #[test]
    fn clean_paths_are_matched_by_whole_segments() {
        assert!(is_endpoint("/a/../graphql", "/graphql"));
        assert!(is_endpoint("/%67raphql", "/graphql"));
        assert!(!is_endpoint("/other", "/graphql"));
        assert!(!is_endpoint("/other/a/../b", "/graphql"));
        assert!(!is_endpoint("/graphql/../other", "/graphql"));
    }

    #[test]
    fn a_path_below_the_endpoint_is_inspected() {
        // An origin that mounts its handler on a prefix serves these with it.
        assert!(is_endpoint("/graphql/x", "/graphql"));
        assert!(is_endpoint("/graphql/x/y?z=1", "/graphql"));
        assert!(is_endpoint("/GraphQL/x", "/graphql"));
        assert!(is_endpoint("/graphql/a/b/..", "/graphql"));
        assert!(is_endpoint("/graphql/a%252fb", "/graphql"));
        assert!(is_endpoint("/api/gql/x", "/api/gql/"));
        // Only whole segments: a longer or shorter name is another path.
        assert!(!is_endpoint("/graphql-v2", "/graphql"));
        assert!(!is_endpoint("/graphqlx/y", "/graphql"));
        assert!(!is_endpoint("/graph/ql", "/graphql"));
        assert!(!is_endpoint("/api", "/api/gql"));
        assert!(!is_endpoint("/x/graphql", "/graphql"));
        // Everything is below the root.
        assert!(is_endpoint("/anything/at/all", "/"));
    }

    fn parses(content_type: &str, body: &str) -> bool {
        let ctx = ASTContext::new();
        parse_body(&ctx, content_type, body.as_bytes()).is_ok()
    }

    #[test]
    fn a_block_string_with_a_non_ascii_character_is_refused_without_a_panic() {
        // The second line starts with a two-byte character and the third is indented by
        // one byte: graphql-query cuts the second line at byte 1, inside the character.
        let query = "{ f(a: \"\"\"\n\u{e9}\u{e9}\n x\n\"\"\") }";
        let ctx = ASTContext::new();
        assert!(parse_document(&ctx, query).is_err());
        assert!(!parses("application/graphql", query));
        assert!(!parses("application/json", &serde_json::json!({ "query": query }).to_string()));
        assert!(!parses("application/json", &serde_json::json!([{ "query": query }]).to_string()));
        let form = format!("query={}", query.replace('\n', "%0A").replace(' ', "+"));
        assert!(!parses("application/x-www-form-urlencoded", &form));
        // Each alone is fine: an ASCII block string, and non-ASCII text in a plain string.
        assert!(parse_document(&ctx, "{ f(a: \"\"\"\n  a\n b\n\"\"\") }").is_ok());
        assert!(parse_document(&ctx, "{ f(a: \"\u{e9}\u{e9} \u{2713}\") }").is_ok());
    }

    #[test]
    fn nesting_is_counted_the_way_the_parser_reads_it() {
        assert_eq!(nesting_depth("{ a { b } c { d { e } } }").unwrap(), 3);
        assert_eq!(nesting_depth("{ f(a: [[1], {b: [2]}]) }").unwrap(), 4);
        assert_eq!(nesting_depth("query Q($v: [[Int!]!]) { a }").unwrap(), 2);
        // Parentheses do not nest the parser.
        assert_eq!(nesting_depth("{ a(x: 1) { b(y: 2) } }").unwrap(), 2);
        // Brackets inside strings and comments are not tokens.
        assert_eq!(nesting_depth(r#"{ f(a: "{{{[[[") }"#).unwrap(), 1);
        assert_eq!(nesting_depth(r#"{ f(a: "\"{{{", b: "\\") { c } }"#).unwrap(), 2);
        assert_eq!(nesting_depth("{ a # {{{{\n }").unwrap(), 1);
        assert_eq!(nesting_depth("{ f(a: \"\"\"\n {{{ \\\"\"\" {{ \"\" {\n\"\"\") { b } }").unwrap(), 2);
        assert_eq!(nesting_depth(r#"{ f(a: "", b: "") { c } }"#).unwrap(), 2);
        // A closing bracket inside a string or comment must not lower the count.
        assert_eq!(nesting_depth(r#"{ a { b(x: "}}}}") { c } } }"#).unwrap(), 3);
        assert_eq!(nesting_depth("{ a { # }}}}\n b { c } } }").unwrap(), 3);
        assert_eq!(nesting_depth("{ a { b(x: \"\"\"}}}}\"\"\") { c } } }").unwrap(), 3);
        // Where the lexer would fail, or its reading is unclear, the document is refused.
        for doc in [
            "{ f(a: \"unterminated) }",
            "{ f(a: \"line\nbreak\") }",
            r#"{ f(a: "\x") }"#,
            r#"{ f(a: "\u12") }"#,
            "{ f(a: \"\"\"unterminated) }",
            "{ f(a: \"\"\"a\"\"\"\") }",
        ] {
            assert!(nesting_depth(doc).is_err(), "{doc}");
        }
    }

    #[test]
    fn a_document_nested_too_deep_is_refused_before_it_is_parsed() {
        let ctx = ASTContext::new();
        let nested = |n: usize| format!("{}a{}", "{a".repeat(n - 1) + "{", "}".repeat(n));
        assert!(parse_document(&ctx, &nested(MAX_NESTING)).is_ok());
        assert!(parse_document(&ctx, &nested(MAX_NESTING + 1)).is_err());
        // Deep enough to overflow the parser's stack if it got that far.
        assert!(parse_document(&ctx, &nested(100_000)).is_err());
        let list = |n: usize| format!("{{ f(a: {}1{}) }}", "[".repeat(n), "]".repeat(n));
        assert!(parse_document(&ctx, &list(MAX_NESTING - 1)).is_ok());
        assert!(parse_document(&ctx, &list(100_000)).is_err());
        let list_type = format!("query Q($v: {}Int{}) {{ a }}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_document(&ctx, &list_type).is_err());
        // Closers hidden in a string do not buy extra depth.
        let hidden = format!("{}a(x: \"{}\") {}a{}", "{a".repeat(150), "}".repeat(150), "{a".repeat(100), "}".repeat(250));
        assert!(parse_document(&ctx, &hidden).is_err());
        // Brackets that are only text do not count against the limit.
        let text = format!("{{ f(a: \"{}\") }}", "{[".repeat(5_000));
        assert!(parse_document(&ctx, &text).is_ok());
        assert!(!parses("application/json", &serde_json::json!({ "query": nested(100_000) }).to_string()));
    }

    fn depth_of(doc: &str) -> usize {
        let ctx = ASTContext::new();
        doc_depth(parse_document(&ctx, doc).unwrap())
    }

    #[test]
    fn depth_follows_fragment_spreads() {
        assert_eq!(depth_of("{ a { b } }"), 2);
        assert_eq!(depth_of("{ a { ...F } } fragment F on A { b { c { d } } }"), 4);
        assert_eq!(depth_of("{ a { ... on A { b } } }"), 2);
        assert_eq!(depth_of("{ ...F ...G } fragment F on Q { a } fragment G on Q { a { b { ...F } } }"), 3);
        // The deepest operation counts; a fragment nothing spreads does not.
        assert_eq!(depth_of("query A { a } query B { a { b { c } } } fragment F on Q { a { b { c { d } } } }"), 3);
        // A fragment that is not defined, or that spreads itself, adds nothing.
        assert_eq!(depth_of("{ a { ...Missing } }"), 1);
        assert_eq!(depth_of("{ ...F } fragment F on Q { a { ...F } }"), 1);
        assert_eq!(depth_of("{ ...A } fragment A on Q { a { ...B } } fragment B on Q { b { ...A } }"), 2);
    }

    #[test]
    fn a_long_chain_of_fragments_does_not_use_the_call_stack() {
        // One function call per link overflowed the stack at some thousands of links.
        let n = 200_000;
        let chain: String = (0..n).map(|i| format!("fragment F{i} on Q{{...F{}}} ", i + 1)).collect();
        assert_eq!(depth_of(&format!("{{...F0}} {chain}fragment F{n} on Q{{a{{b{{c}}}}}}")), 3);
        // Each link nests one field deeper: the depth adds up along the chain.
        let n = 50_000;
        let chain: String = (0..n).map(|i| format!("fragment F{i} on Q{{a{{...F{}}}}} ", i + 1)).collect();
        assert_eq!(depth_of(&format!("{{...F0}} {chain}fragment F{n} on Q{{a}}")), n + 1);
    }

    #[test]
    fn a_repeated_json_key_is_refused_at_every_depth() {
        let ok = r#"{"query":"{ ok }","variables":{"a":{"b":1}},"operationName":null}"#;
        assert!(parses("application/json", ok));
        for body in [
            r#"{"query":"{ ok }","query":"{ blocked }"}"#,
            // The same key, spelled with an escape.
            r#"{"query":"{ ok }","\u0071uery":"{ blocked }"}"#,
            r#"{"query":"{ ok }","variables":{"debug":true,"debug":false}}"#,
            r#"{"query":"{ ok }","variables":{"a":[{"b":1,"b":2}]}}"#,
            r#"[{"query":"{ ok }"},{"query":"{ ok }","query":"{ blocked }"}]"#,
            // variables as a JSON-encoded string, and as a form field
            r#"{"query":"{ ok }","variables":"{\"debug\":true,\"debug\":false}"}"#,
        ] {
            assert!(!parses("application/json", body), "{body}");
        }
        assert!(!parses(
            "application/x-www-form-urlencoded",
            "query=%7Bok%7D&variables=%7B%22a%22%3A1%2C%22a%22%3A2%7D"
        ));
    }

    #[test]
    fn a_request_key_that_only_looks_like_a_graphql_one_is_refused() {
        for key in ["Query", "QUERY", "Variables", "operationname", "OperationName", "Extensions"] {
            let body = format!(r#"{{"query":"{{ ok }}","{key}":"{{ blocked }}"}}"#);
            assert!(!parses("application/json", &body), "{body}");
            assert!(!parses("application/json", &format!("[{body}]")), "{body}");
        }
        // Go folds U+017F to `s` and U+212A to `k`; any non-ASCII key is refused.
        assert!(!parses("application/json", "{\"query\":\"{ ok }\",\"variable\u{17f}\":{}}"));
        assert!(!parses("application/json", "{\"query\":\"{ ok }\",\"cl\u{e9}\":1}"));
        // An unrelated ASCII key, and non-ASCII keys inside variables, are left alone.
        assert!(parses("application/json", r#"{"query":"{ ok }","id":"abc"}"#));
        assert!(parses("application/json", "{\"query\":\"{ ok }\",\"variables\":{\"cl\u{e9}\":1}}"));
        // A request that is not an object has no query to check.
        assert!(!parses("application/json", r#"["{ ok }"]"#));
    }

    #[test]
    fn only_a_utf8_charset_is_accepted() {
        let body = r#"{"query":"{ ok }"}"#;
        for ct in [
            "application/json",
            "application/json; charset=utf-8",
            "Application/JSON;Charset=\"UTF-8\"",
            "application/json; boundary=x",
        ] {
            assert!(parses(ct, body), "{ct}");
        }
        for ct in [
            "application/json; charset=utf-7",
            "application/json;charset=UTF-16",
            "application/json; charset = utf-7",
            "application/json; charset=\"utf-7\"",
            "application/json; charset=utf-8; charset=utf-7",
            "application/json; charset=utf-7; charset=utf-8",
            "application/json; charset*=utf-8''utf-7",
            "application/json; charset",
            "application/json; charset=",
        ] {
            assert!(!parses(ct, body), "{ct}");
        }
        assert!(!parses("application/graphql; charset=utf-7", "{ ok }"));
        assert!(parses("application/graphql; charset=utf-8", "{ ok }"));
        assert!(!parses("application/x-www-form-urlencoded; charset=utf-7", "query=%7Bok%7D"));
        // The UTF-7 spelling of `query` is just another key once the charset is refused.
        assert!(!parses(
            "application/json; charset=utf-7",
            r#"{"query":"{ ok }","+AHE-uery":"{ blocked }"}"#
        ));
    }
}
