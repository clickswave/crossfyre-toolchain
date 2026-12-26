//! Parse an API description into a flat list of operations and their request shapes.
//!
//! Formats: OpenAPI 3.x and Swagger 2.0 (JSON or YAML), Postman collection v2.x, HAR, and
//! Insomnia v4. Each parser walks a `serde_json::Value`, YAML being deserialised into the
//! same representation, and produces operations; a malformed item is skipped rather than
//! failing the whole import, because one bad path in a two-hundred-path spec should not
//! cost the other hundred and ninety-nine.
//!
//! This is deliberately a parser and nothing else. It owns no storage, talks to no
//! database and knows nothing about what consumes it, which is what lets the desktop
//! application and the hosted platform share one implementation instead of two that
//! drift.
//!
//! ## Provenance is part of the output, not a detail
//!
//! A spec is a DECLARED contract and can disagree with the server that is actually
//! running. A HAR is CAPTURED traffic and is known to have worked. Treating those as the
//! same thing is how a tool ends up confidently reporting an endpoint that was removed
//! two releases ago, so the difference is carried on the result rather than inferred by
//! whoever reads it.

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::collections::HashSet;
use std::time::{Duration, Instant};

/// One parameter of a request, wherever it travels.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportedField {
    pub name: String,
    /// query | body | path | header | cookie
    pub location: String,
    pub ty: Option<String>,
    pub required: bool,
    pub enum_values: Vec<String>,
    pub format: Option<String>,
}

/// One operation, a method and a URL, plus whatever is known about its request shape.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportedOperation {
    pub method: String,
    pub url: String,
    pub content_type: Option<String>,
    pub auth_required: bool,
    pub summary: Option<String>,
    pub fields: Vec<ImportedField>,
}

pub struct ParseResult {
    pub operations: Vec<ImportedOperation>,
    /// "spec" (declared) or "observed" (captured concrete requests).
    pub source_label: &'static str,
    /// Whether the captured requests are known-good against the server.
    pub confirmed: bool,
    /// Human label of the detected format (for the UI).
    pub detected: String,
}

/// Parse `content` (JSON or YAML) as `format` ("auto" | "openapi" | "postman" | "har" |
/// "insomnia"). `base_url` supplies/overrides the target origin when the document's own servers are
/// relative or templated.
pub fn parse(content: &str, format: &str, base_url: Option<&str>) -> Result<ParseResult, String> {
    let doc = parse_doc(content)?;
    let base = base_url.map(|b| b.trim()).filter(|b| !b.is_empty());
    let fmt = if format.is_empty() || format == "auto" {
        detect(&doc).ok_or_else(|| {
            "could not detect the document format; pick one explicitly".to_string()
        })?
    } else {
        format.to_string()
    };
    let budget = Budget::new(MAX_READS, "schemas, properties and values");
    match fmt.as_str() {
        "openapi" | "swagger" => parse_openapi(&doc, base, budget),
        "postman" => parse_postman(&doc, base, budget),
        "har" => parse_har(&doc),
        "insomnia" => parse_insomnia(&doc, base, budget),
        other => Err(format!("unsupported format: {other}")),
    }
}

/// JSON first, then YAML (OpenAPI is frequently YAML). Both land in one `serde_json::Value`.
fn parse_doc(content: &str) -> Result<Value, String> {
    if let Ok(v) = serde_json::from_str::<Value>(content) {
        return Ok(v);
    }
    read_yaml(content, MAX_YAML_TIME).map_err(|e| format!("cannot be read as JSON or YAML: {e}"))
}

fn read_yaml(content: &str, time: Duration) -> Result<Value, serde_yaml::Error> {
    let mut limits = YamlLimits {
        budget: Budget::new(MAX_YAML_VALUES, "values"),
        time,
        until: None,
    };
    YamlValue(&mut limits).deserialize(serde_yaml::Deserializer::from_str(content))
}

struct YamlLimits {
    budget: Budget,
    /// How long after its first number the document may still hold one, and until when that is.
    time: Duration,
    until: Option<Instant>,
}

/// Reads one YAML value into the `Value` serde_json would make of it, within the limits. An alias
/// is read again at every place that names it.
struct YamlValue<'b>(&'b mut YamlLimits);

impl YamlValue<'_> {
    /// A number arrives without its text, so a long one that aliases repeat is held by the clock.
    /// The whole document is scanned before any value of it is read, so the clock starts here.
    fn number<E: Error>(self, v: impl Into<Value>) -> Result<Value, E> {
        let now = Instant::now();
        let time = self.0.time;
        if now > *self.0.until.get_or_insert_with(|| now + time) {
            return Err(E::custom("the numbers in it take too long to read"));
        }
        Ok(v.into())
    }
}

impl<'de> DeserializeSeed<'de> for YamlValue<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.0.budget.take(1, 0).map_err(D::Error::custom)?;
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for YamlValue<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        self.number(v)
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        self.number(v)
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        self.number(v)
    }

    fn visit_none<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        self.0.budget.take(0, v.len()).map_err(E::custom)?;
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = items.next_element_seed(YamlValue(self.0))? {
            out.push(v);
        }
        Ok(out.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(name) = entries.next_key::<String>()? {
            self.0
                .budget
                .take(0, name.len())
                .map_err(A::Error::custom)?;
            out.insert(name, entries.next_value_seed(YamlValue(self.0))?);
        }
        Ok(out.into())
    }
}

fn detect(doc: &Value) -> Option<String> {
    if doc.get("openapi").is_some() || doc.get("swagger").is_some() {
        return Some("openapi".into());
    }
    if doc.get("log").and_then(|l| l.get("entries")).is_some() {
        return Some("har".into());
    }
    // Postman collection: info + item[]
    if doc.get("info").is_some() && doc.get("item").is_some() {
        return Some("postman".into());
    }
    // Insomnia export: {_type: "export", resources: [...]}
    if doc.get("_type").and_then(|v| v.as_str()) == Some("export")
        || doc.get("__export_format").is_some()
    {
        return Some("insomnia".into());
    }
    None
}

// --------------------------------------------------------------------------- limits

/// How much one document may have read, following every reference: each schema, property, required
/// name, enum value, parameter and media type counts each time it is read. Four thousand operations
/// with a hundred properties each still fit.
const MAX_READS: usize = 500_000;

/// How many values a YAML document may hold, those an alias repeats counted at each place.
const MAX_YAML_VALUES: usize = 1_000_000;

/// How long after its first number a YAML document may still hold a number to read.
const MAX_YAML_TIME: Duration = Duration::from_secs(5);

/// How many bytes of text one document may have read, following every reference and alias.
const MAX_TEXT: usize = 64 << 20;

/// What a document may still have read. References, aliases and a base URL that every operation
/// carries let a small document ask for more than could be read or held, both in the number of
/// things and in the length of their text.
struct Budget {
    max: usize,
    counted: &'static str,
    left: usize,
    text_left: usize,
}

impl Budget {
    fn new(max: usize, counted: &'static str) -> Self {
        Budget {
            max,
            counted,
            left: max,
            text_left: MAX_TEXT,
        }
    }

    fn take(&mut self, things: usize, text: usize) -> Result<(), String> {
        let (Some(left), Some(text_left)) = (
            self.left.checked_sub(things),
            self.text_left.checked_sub(text),
        ) else {
            return Err(format!(
                "the document is too large to read: with everything it repeats written out it \
                 passes {} {} or {} MB of text",
                self.max,
                self.counted,
                MAX_TEXT >> 20
            ));
        };
        self.left = left;
        self.text_left = text_left;
        Ok(())
    }

    /// The text of a schema's `key`, when it has one.
    fn text(&mut self, schema: &Value, key: &str) -> Result<Option<String>, String> {
        let Some(text) = schema.get(key).and_then(|v| v.as_str()) else {
            return Ok(None);
        };
        self.take(0, text.len())?;
        Ok(Some(text.to_string()))
    }

    /// Join a base origin (`https://api.x.com` or with a base path) and a spec path
    /// (`/users/{id}`).
    fn join_url(&mut self, base: &str, path: &str) -> Result<String, String> {
        self.take(0, base.len() + path.len())?;
        if path.starts_with("http://") || path.starts_with("https://") {
            return Ok(path.to_string());
        }
        let b = base.trim_end_matches('/');
        Ok(if path.is_empty() {
            b.to_string()
        } else if path.starts_with('/') {
            format!("{b}{path}")
        } else {
            format!("{b}/{path}")
        })
    }
}

// --------------------------------------------------------------------------- shared helpers

/// Convert a JSON scalar to a display string for enum values.
fn val_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

const METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "trace",
];

// --------------------------------------------------------------------------- OpenAPI / Swagger

fn parse_openapi(
    doc: &Value,
    base_url: Option<&str>,
    mut budget: Budget,
) -> Result<ParseResult, String> {
    let base = openapi_base(doc, base_url, &mut budget)?;
    let paths = doc
        .get("paths")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "spec has no `paths`".to_string())?;

    let mut schemas = Schemas {
        doc,
        budget,
        open: Vec::new(),
    };
    let mut ops = Vec::new();
    for (path, item) in paths {
        // parameters declared at the path-item level apply to every operation.
        let shared: Vec<&Value> = item
            .get("parameters")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        for m in METHODS {
            let Some(op) = item.get(*m) else { continue };
            if !op.is_object() {
                continue;
            }
            let url = schemas.budget.join_url(&base, path)?;
            let mut fields: Vec<ImportedField> = Vec::new();
            let mut content_type: Option<String> = None;

            // path-item + operation parameters (query/path/header/cookie/body/formData)
            let mut param_list: Vec<&Value> = shared.clone();
            if let Some(arr) = op.get("parameters").and_then(|v| v.as_array()) {
                param_list.extend(arr.iter());
            }
            for p in param_list {
                schemas.budget.take(1, 0)?;
                let p = schemas.deref(p, 0)?;
                let loc = p.get("in").and_then(|v| v.as_str()).unwrap_or("");
                match loc {
                    // Swagger 2.0 body parameter: a schema of properties.
                    "body" => {
                        if let Some(schema) = p.get("schema") {
                            fields.extend(schemas.body_fields(schema, 0)?);
                            content_type.get_or_insert_with(|| "application/json".into());
                        }
                    }
                    "formData" => {
                        if let Some(f) = schemas.simple_param(p, "body")? {
                            fields.push(f);
                        }
                        content_type
                            .get_or_insert_with(|| "application/x-www-form-urlencoded".into());
                    }
                    "query" | "path" | "header" | "cookie" => {
                        if let Some(f) = schemas.simple_param(p, loc)? {
                            fields.push(f);
                        }
                    }
                    _ => {}
                }
            }

            // OpenAPI 3.x requestBody: content: { <media>: { schema } }
            if let Some(rb) = op.get("requestBody") {
                let rb = schemas.deref(rb, 0)?;
                if let Some(content) = rb.get("content").and_then(|v| v.as_object()) {
                    for mt in content.keys() {
                        schemas.budget.take(1, mt.len())?;
                    }
                    // prefer JSON, else the first declared media type
                    let media = content
                        .iter()
                        .find(|(mt, _)| mt.contains("json"))
                        .or_else(|| content.iter().next());
                    if let Some((mt, described)) = media {
                        content_type = Some(mt.clone());
                        if let Some(schema) = described.get("schema") {
                            fields.extend(schemas.body_fields(schema, 0)?);
                        }
                    }
                }
            }

            let auth_required = op
                .get("security")
                .and_then(|v| v.as_array())
                .map(|a| !a.is_empty())
                .unwrap_or_else(|| {
                    doc.get("security")
                        .and_then(|v| v.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false)
                });
            let summary = op
                .get("summary")
                .or_else(|| op.get("operationId"))
                .and_then(|v| v.as_str())
                .map(String::from);

            ops.push(ImportedOperation {
                method: m.to_uppercase(),
                url,
                content_type,
                auth_required,
                summary,
                fields,
            });
        }
    }
    if ops.is_empty() {
        return Err("no operations found in the spec".into());
    }
    Ok(ParseResult {
        operations: ops,
        source_label: "spec",
        confirmed: false,
        detected: "OpenAPI / Swagger".into(),
    })
}

/// Absolute base origin for a spec: explicit `base_url` wins; else OpenAPI 3.x `servers[0].url`
/// (with `{var}` defaults substituted); else Swagger 2.0 `schemes+host+basePath`.
fn openapi_base(
    doc: &Value,
    base_url: Option<&str>,
    budget: &mut Budget,
) -> Result<String, String> {
    if let Some(b) = base_url {
        return Ok(b.trim_end_matches('/').to_string());
    }
    if let Some(servers) = doc.get("servers").and_then(|v| v.as_array()) {
        if let Some(server) = servers.first() {
            if let Some(url) = server.get("url").and_then(|v| v.as_str()) {
                let resolved = subst_server_vars(url, server, budget)?;
                if resolved.starts_with("http://") || resolved.starts_with("https://") {
                    return Ok(resolved.trim_end_matches('/').to_string());
                }
            }
        }
    }
    if let Some(host) = doc.get("host").and_then(|v| v.as_str()) {
        let scheme = doc
            .get("schemes")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|s| s.as_str())
            .unwrap_or("https");
        let base_path = doc.get("basePath").and_then(|v| v.as_str()).unwrap_or("");
        return Ok(format!(
            "{scheme}://{host}{}",
            base_path.trim_end_matches('/')
        ));
    }
    Err("the spec's server URL is relative or templated; provide a base URL (e.g. https://api.example.com)".into())
}

/// `url` with each `{name}` replaced by that variable's default. A default is taken as it is
/// written: braces in it name nothing.
fn subst_server_vars(url: &str, server: &Value, budget: &mut Budget) -> Result<String, String> {
    let default_of = |name: &str| server.get("variables")?.get(name)?.get("default")?.as_str();
    let mut out = String::new();
    let mut rest = url;
    while let Some(close) = rest.find('}') {
        let named = rest[..close]
            .rfind('{')
            .and_then(|open| Some((open, default_of(&rest[open + 1..close])?)));
        if let Some((open, default)) = named {
            budget.take(0, default.len())?;
            out.push_str(&rest[..open]);
            out.push_str(default);
        } else {
            out.push_str(&rest[..=close]);
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Reads the schemas of one document, within one budget for all of its operations.
struct Schemas<'a> {
    doc: &'a Value,
    budget: Budget,
    /// The schemas being read, outermost first. One that refers back to any of them adds nothing.
    open: Vec<&'a Value>,
}

impl<'a> Schemas<'a> {
    /// Follow a `$ref` (`#/components/schemas/X`) to what it points at; a value without one, or
    /// with one that points nowhere, is returned unchanged. `depth` guards against ref cycles.
    fn deref(&mut self, mut v: &'a Value, depth: usize) -> Result<&'a Value, String> {
        for _ in depth..=8 {
            let Some(pointer) = v
                .get("$ref")
                .and_then(|r| r.as_str())
                .and_then(|r| r.strip_prefix('#'))
            else {
                break;
            };
            self.budget.take(0, pointer.len())?;
            let Some(target) = self.doc.pointer(pointer) else {
                break;
            };
            v = target;
        }
        Ok(v)
    }

    fn enum_of(&mut self, schema: &Value) -> Result<Vec<String>, String> {
        let Some(values) = schema.get("enum").and_then(|v| v.as_array()) else {
            return Ok(Vec::new());
        };
        self.budget.take(values.len(), 0)?;
        let mut out = Vec::new();
        for v in values {
            let v = val_str(v);
            self.budget.take(0, v.len())?;
            out.push(v);
        }
        Ok(out)
    }

    /// A query/path/header/cookie/formData parameter -> one field. 3.x carries type on `schema`;
    /// 2.0 carries it inline on the parameter.
    fn simple_param(&mut self, p: &Value, location: &str) -> Result<Option<ImportedField>, String> {
        let Some(name) = self.budget.text(p, "name")? else {
            return Ok(None);
        };
        let schema = p.get("schema");
        let on = |key: &str| schema.filter(|s| s.get(key).is_some()).unwrap_or(p);
        let ty = self.budget.text(on("type"), "type")?;
        let format = self.budget.text(on("format"), "format")?;
        let mut enum_values = match schema {
            Some(s) => self.enum_of(s)?,
            None => Vec::new(),
        };
        if enum_values.is_empty() {
            enum_values = self.enum_of(p)?;
        }
        let required = p
            .get("required")
            .and_then(|v| v.as_bool())
            .unwrap_or(location == "path");
        Ok(Some(ImportedField {
            name,
            location: location.to_string(),
            ty,
            required,
            enum_values,
            format,
        }))
    }

    /// Top-level properties of a (possibly `$ref`/`allOf`) object schema -> body fields.
    fn body_fields(
        &mut self,
        schema: &'a Value,
        depth: usize,
    ) -> Result<Vec<ImportedField>, String> {
        self.budget.take(1, 0)?;
        if depth > 8 {
            return Ok(Vec::new());
        }
        let schema = self.deref(schema, depth)?;
        if self.open.iter().any(|s| std::ptr::eq(*s, schema)) {
            return Ok(Vec::new());
        }
        self.open.push(schema);
        let mut out = Vec::new();
        // allOf composes several schemas; merge their fields.
        if let Some(all) = schema.get("allOf").and_then(|v| v.as_array()) {
            for s in all {
                out.extend(self.body_fields(s, depth + 1)?);
            }
        }
        // an array body: describe the element schema's fields.
        if schema.get("type").and_then(|v| v.as_str()) == Some("array") {
            if let Some(items) = schema.get("items") {
                out.extend(self.body_fields(items, depth + 1)?);
            }
        }
        self.open.pop();
        let mut required: HashSet<&str> = HashSet::new();
        if let Some(names) = schema.get("required").and_then(|v| v.as_array()) {
            for name in names {
                self.budget.take(1, name.as_str().map_or(0, str::len))?;
                required.extend(name.as_str());
            }
        }
        if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
            for (name, ps) in props {
                self.budget.take(1, name.len())?;
                let ps = self.deref(ps, depth)?;
                let ty = self.budget.text(ps, "type")?;
                let format = self.budget.text(ps, "format")?;
                out.push(ImportedField {
                    name: name.clone(),
                    location: "body".into(),
                    ty,
                    required: required.contains(name.as_str()),
                    enum_values: self.enum_of(ps)?,
                    format,
                });
            }
        }
        Ok(dedup_fields(out))
    }
}

fn dedup_fields(fields: Vec<ImportedField>) -> Vec<ImportedField> {
    let mut seen = HashSet::new();
    fields
        .into_iter()
        .filter(|f| seen.insert((f.location.clone(), f.name.clone())))
        .collect()
}

// --------------------------------------------------------------------------- Postman v2.x

fn parse_postman(
    doc: &Value,
    base_url: Option<&str>,
    mut budget: Budget,
) -> Result<ParseResult, String> {
    let items = doc
        .get("item")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "postman collection has no `item`".to_string())?;
    let mut ops = Vec::new();
    let mut stack: Vec<&Value> = items.iter().rev().collect();
    while let Some(it) = stack.pop() {
        // folder -> push children; request -> parse
        if let Some(children) = it.get("item").and_then(|v| v.as_array()) {
            for c in children.iter().rev() {
                stack.push(c);
            }
            continue;
        }
        if let Some(req) = it.get("request") {
            if let Some(op) = postman_request(req, base_url, &mut budget)? {
                ops.push(op);
            }
        }
    }
    if ops.is_empty() {
        return Err("no requests found in the collection".into());
    }
    Ok(ParseResult {
        operations: ops,
        source_label: "spec",
        confirmed: false,
        detected: "Postman collection".into(),
    })
}

fn postman_request(
    req: &Value,
    base_url: Option<&str>,
    budget: &mut Budget,
) -> Result<Option<ImportedOperation>, String> {
    let method = req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .to_uppercase();
    let (raw_url, query_keys) = postman_url(req.get("url"));
    let Some(url) = rebase(&raw_url, base_url, budget)? else {
        return Ok(None);
    };
    let mut fields: Vec<ImportedField> = query_keys
        .into_iter()
        .map(|k| ImportedField {
            name: k,
            location: "query".into(),
            ty: None,
            required: false,
            enum_values: vec![],
            format: None,
        })
        .collect();

    let mut content_type = header_value(req.get("header"), "content-type");
    if let Some(body) = req.get("body") {
        let (bf, ct) = postman_body(body);
        fields.extend(bf);
        if content_type.is_none() {
            content_type = ct;
        }
    }
    let auth_required =
        req.get("auth").is_some() || header_value(req.get("header"), "authorization").is_some();
    Ok(Some(ImportedOperation {
        method,
        url,
        content_type,
        auth_required,
        summary: None,
        fields: dedup_fields(fields),
    }))
}

/// Postman url is a string or `{raw, host[], path[], query:[{key}]}`. Returns (raw_url, query_keys).
fn postman_url(u: Option<&Value>) -> (String, Vec<String>) {
    match u {
        Some(Value::String(s)) => (s.clone(), Vec::new()),
        Some(Value::Object(o)) => {
            let raw = o
                .get("raw")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| {
                    let host = o
                        .get("host")
                        .and_then(|v| v.as_array())
                        .map(|a| join_parts(a, "."))
                        .unwrap_or_default();
                    let path = o
                        .get("path")
                        .and_then(|v| v.as_array())
                        .map(|a| join_parts(a, "/"))
                        .unwrap_or_default();
                    format!("{host}/{path}")
                });
            let query = o
                .get("query")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|q| q.get("key").and_then(|k| k.as_str()).map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            (raw, query)
        }
        _ => (String::new(), Vec::new()),
    }
}

fn join_parts(a: &[Value], sep: &str) -> String {
    a.iter()
        .filter_map(|x| x.as_str())
        .collect::<Vec<_>>()
        .join(sep)
}

fn postman_body(body: &Value) -> (Vec<ImportedField>, Option<String>) {
    let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("");
    match mode {
        "urlencoded" | "formdata" => {
            let key = mode;
            let fields = body
                .get(key)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|kv| kv.get("key").and_then(|k| k.as_str()).map(String::from))
                        .map(|k| ImportedField {
                            name: k,
                            location: "body".into(),
                            ty: None,
                            required: false,
                            enum_values: vec![],
                            format: None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let ct = if mode == "urlencoded" {
                "application/x-www-form-urlencoded"
            } else {
                "multipart/form-data"
            };
            (fields, Some(ct.to_string()))
        }
        "raw" => {
            let text = body.get("raw").and_then(|v| v.as_str()).unwrap_or("");
            let fields = json_body_fields(text);
            let ct = if fields.is_empty() {
                None
            } else {
                Some("application/json".to_string())
            };
            (fields, ct)
        }
        _ => (Vec::new(), None),
    }
}

/// Best-effort: parse a raw request body as JSON and take its top-level keys as body fields.
fn json_body_fields(text: &str) -> Vec<ImportedField> {
    let v: Value = match serde_json::from_str(text.trim()) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let obj = match &v {
        Value::Object(_) => Some(&v),
        Value::Array(a) => a.iter().find(|x| x.is_object()),
        _ => None,
    };
    let Some(Value::Object(map)) = obj else {
        return Vec::new();
    };
    map.iter()
        .map(|(k, val)| ImportedField {
            name: k.clone(),
            location: "body".into(),
            ty: json_type(val),
            required: false,
            enum_values: vec![],
            format: None,
        })
        .collect()
}

fn json_type(v: &Value) -> Option<String> {
    Some(
        match v {
            Value::String(_) => "string",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_f64() => "number",
            Value::Number(_) => "integer",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
            Value::Null => return None,
        }
        .to_string(),
    )
}

fn header_value(headers: Option<&Value>, name: &str) -> Option<String> {
    let arr = headers?.as_array()?;
    for h in arr {
        if h.get("key")
            .and_then(|k| k.as_str())
            .map(|k| k.eq_ignore_ascii_case(name))
            .unwrap_or(false)
        {
            return h
                .get("value")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or(Some(String::new()));
        }
    }
    None
}

/// Replace the origin of a captured/declared URL with the user-supplied base, when given. Also
/// resolves `{{var}}`-style hosts to the base. Returns None for an unusable URL.
/// Extract query-parameter names from the `?a=1&b=2` portion of a plain URL string. Used for
/// sources (Insomnia) that carry the query only inline in the URL, not as a structured field list.
fn query_keys_from_url(url: &str) -> Vec<String> {
    let Some((_, q)) = url.split_once('?') else {
        return Vec::new();
    };
    q.split('&')
        .filter_map(|pair| {
            let key = pair.split(['=', '#']).next().unwrap_or("").trim();
            (!key.is_empty()).then(|| key.to_string())
        })
        .collect()
}

fn rebase(
    raw: &str,
    base_url: Option<&str>,
    budget: &mut Budget,
) -> Result<Option<String>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let Some(base) = base_url else {
        // no override: keep only if it has a real host
        return Ok(raw.starts_with("http").then(|| raw.to_string()));
    };
    // strip scheme+authority from raw, keep the path+query
    let path = if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
    } else if let Some(i) = raw.find("/") {
        // "{{base}}/api/x" or "host/api/x" -> take from first '/'
        &raw[i..]
    } else {
        "/"
    };
    budget.join_url(base, path).map(Some)
}

// --------------------------------------------------------------------------- HAR

fn parse_har(doc: &Value) -> Result<ParseResult, String> {
    let entries = doc
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| "HAR has no log.entries".to_string())?;
    let mut ops = Vec::new();
    for e in entries {
        let Some(req) = e.get("request") else {
            continue;
        };
        let method = req
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_uppercase();
        let Some(url) = req.get("url").and_then(|v| v.as_str()) else {
            continue;
        };
        if !url.starts_with("http") {
            continue;
        }
        let mut fields: Vec<ImportedField> = req
            .get("queryString")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|q| q.get("name").and_then(|n| n.as_str()).map(String::from))
                    .map(|k| ImportedField {
                        name: k,
                        location: "query".into(),
                        ty: None,
                        required: false,
                        enum_values: vec![],
                        format: None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut content_type = None;
        if let Some(pd) = req.get("postData") {
            content_type = pd
                .get("mimeType")
                .and_then(|v| v.as_str())
                .map(|s| s.split(';').next().unwrap_or(s).trim().to_string());
            if let Some(params) = pd.get("params").and_then(|v| v.as_array()) {
                for p in params {
                    if let Some(n) = p.get("name").and_then(|v| v.as_str()) {
                        fields.push(ImportedField {
                            name: n.to_string(),
                            location: "body".into(),
                            ty: None,
                            required: false,
                            enum_values: vec![],
                            format: None,
                        });
                    }
                }
            } else if let Some(text) = pd.get("text").and_then(|v| v.as_str()) {
                fields.extend(json_body_fields(text));
            }
        }
        let auth_required = req
            .get("headers")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter().any(|h| {
                    h.get("name")
                        .and_then(|n| n.as_str())
                        .map(|n| {
                            n.eq_ignore_ascii_case("authorization")
                                || n.eq_ignore_ascii_case("cookie")
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        ops.push(ImportedOperation {
            method,
            url: url.to_string(),
            content_type,
            auth_required,
            summary: None,
            fields: dedup_fields(fields),
        });
    }
    if ops.is_empty() {
        return Err("no requests found in the HAR".into());
    }
    Ok(ParseResult {
        operations: ops,
        source_label: "observed",
        confirmed: true,
        detected: "HAR capture".into(),
    })
}

// --------------------------------------------------------------------------- Insomnia v4

fn parse_insomnia(
    doc: &Value,
    base_url: Option<&str>,
    mut budget: Budget,
) -> Result<ParseResult, String> {
    let resources = doc
        .get("resources")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "insomnia export has no `resources`".to_string())?;
    let mut ops = Vec::new();
    for r in resources {
        if r.get("_type").and_then(|v| v.as_str()) != Some("request") {
            continue;
        }
        let method = r
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("GET")
            .to_uppercase();
        let Some(raw_url) = r.get("url").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(url) = rebase(raw_url, base_url, &mut budget)? else {
            continue;
        };
        let mut fields: Vec<ImportedField> = r
            .get("parameters")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(String::from))
                    .map(|k| ImportedField {
                        name: k,
                        location: "query".into(),
                        ty: None,
                        required: false,
                        enum_values: vec![],
                        format: None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Insomnia may carry query params inline in the URL rather than in `parameters`; capture
        // those too (dedup below drops any that appear in both).
        for k in query_keys_from_url(raw_url) {
            fields.push(ImportedField {
                name: k,
                location: "query".into(),
                ty: None,
                required: false,
                enum_values: vec![],
                format: None,
            });
        }
        let mut content_type = None;
        if let Some(body) = r.get("body") {
            content_type = body
                .get("mimeType")
                .and_then(|v| v.as_str())
                .map(String::from);
            if let Some(params) = body.get("params").and_then(|v| v.as_array()) {
                for p in params {
                    if let Some(n) = p.get("name").and_then(|v| v.as_str()) {
                        fields.push(ImportedField {
                            name: n.to_string(),
                            location: "body".into(),
                            ty: None,
                            required: false,
                            enum_values: vec![],
                            format: None,
                        });
                    }
                }
            } else if let Some(text) = body.get("text").and_then(|v| v.as_str()) {
                fields.extend(json_body_fields(text));
            }
        }
        let auth_required = r
            .get("authentication")
            .map(|a| a.is_object() && !a.as_object().map(|o| o.is_empty()).unwrap_or(true))
            .unwrap_or(false);
        ops.push(ImportedOperation {
            method,
            url,
            content_type,
            auth_required,
            summary: None,
            fields: dedup_fields(fields),
        });
    }
    if ops.is_empty() {
        return Err("no requests found in the insomnia export".into());
    }
    Ok(ParseResult {
        operations: ops,
        source_label: "spec",
        confirmed: false,
        detected: "Insomnia export".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insomnia_query_from_url() {
        assert_eq!(
            query_keys_from_url("http://x.test/a?q=1&page=2"),
            vec!["q", "page"]
        );
        assert!(query_keys_from_url("http://x.test/a").is_empty());
        let spec = r#"{"_type":"export","__export_format":4,"resources":[
            {"_type":"request","_id":"r1","method":"GET","url":"http://ins.test/things?q=x&limit=5"}]}"#;
        let r = parse(spec, "auto", None).expect("parse");
        let names: Vec<&str> = r.operations[0]
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert!(names.contains(&"q") && names.contains(&"limit"));
    }

    #[test]
    fn openapi3_json_extracts_operations_and_body_fields() {
        let spec = r#"{
          "openapi":"3.0.0",
          "servers":[{"url":"https://api.example.com/v1"}],
          "paths":{
            "/users/{id}":{
              "get":{"summary":"get user","parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}},{"name":"verbose","in":"query","schema":{"type":"boolean"}}],"security":[{"bearer":[]}]},
              "post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","required":["name"],"properties":{"name":{"type":"string"},"role":{"type":"string","enum":["admin","user"]}}}}}}}
            }
          }
        }"#;
        let r = parse(spec, "auto", None).expect("parse");
        assert_eq!(r.source_label, "spec");
        assert!(!r.confirmed);
        // GET + POST
        let get = r.operations.iter().find(|o| o.method == "GET").unwrap();
        assert_eq!(get.url, "https://api.example.com/v1/users/{id}");
        assert!(get.auth_required);
        assert!(
            get.fields
                .iter()
                .any(|f| f.name == "id" && f.location == "path" && f.required)
        );
        assert!(
            get.fields
                .iter()
                .any(|f| f.name == "verbose" && f.location == "query")
        );
        let post = r.operations.iter().find(|o| o.method == "POST").unwrap();
        assert_eq!(post.content_type.as_deref(), Some("application/json"));
        let role = post.fields.iter().find(|f| f.name == "role").unwrap();
        assert_eq!(role.location, "body");
        assert_eq!(role.enum_values, vec!["admin", "user"]);
        assert!(post.fields.iter().any(|f| f.name == "name" && f.required));
    }

    /// A spec whose POST /a and POST /b both take `body`, beside `components`.
    fn spec_with_bodies(body: Value, components: Value) -> String {
        let op = serde_json::json!({ "post": { "requestBody": body } });
        serde_json::json!({
            "openapi": "3.0.0",
            "servers": [{ "url": "https://api.example.com" }],
            "paths": { "/a": op, "/b": op },
            "components": components,
        })
        .to_string()
    }

    fn json_body(schema: Value) -> Value {
        serde_json::json!({ "content": { "application/json": { "schema": schema } } })
    }

    fn refs(name: &str, n: usize) -> Value {
        vec![serde_json::json!({ "$ref": format!("#/components/schemas/{name}") }); n].into()
    }

    /// `parse` on a thread of its own, so a document that never ends fails the test instead of
    /// holding it.
    fn parse_in_time(spec: String) -> Result<ParseResult, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(parse(&spec, "auto", None)));
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the document was not read in ten seconds")
    }

    fn field_names(op: &ImportedOperation) -> Vec<&str> {
        op.fields.iter().map(|f| f.name.as_str()).collect()
    }

    #[test]
    fn a_schema_that_refers_to_itself_is_read_once() {
        let spec = spec_with_bodies(
            json_body(refs("X", 1)[0].clone()),
            serde_json::json!({ "schemas": {
                "X": { "allOf": refs("X", 20), "properties": { "a": { "type": "string" } } },
            }}),
        );
        let r = parse_in_time(spec).expect("parse");
        assert_eq!(field_names(&r.operations[0]), ["a"]);
    }

    #[test]
    fn a_schema_that_refers_to_itself_through_its_items_is_read_once() {
        let spec = spec_with_bodies(
            json_body(refs("X", 1)[0].clone()),
            serde_json::json!({ "schemas": {
                "X": { "allOf": refs("Y", 200), "properties": { "a": {} } },
                "Y": { "type": "array", "items": refs("X", 1)[0], "properties": { "b": {} } },
            }}),
        );
        let r = parse_in_time(spec).expect("parse");
        assert_eq!(field_names(&r.operations[0]), ["b", "a"]);
    }

    #[test]
    fn schemas_that_multiply_without_a_cycle_are_refused_with_the_reason() {
        let mut schemas = serde_json::Map::new();
        for level in 0..8 {
            let next = refs(&format!("L{}", level + 1), 20);
            schemas.insert(format!("L{level}"), serde_json::json!({ "allOf": next }));
        }
        let spec = spec_with_bodies(
            json_body(refs("L0", 1)[0].clone()),
            serde_json::json!({ "schemas": schemas }),
        );
        let e = parse_in_time(spec).err().expect("refused");
        assert!(
            e.contains("too large to read") && e.contains("500000"),
            "{e}"
        );
    }

    #[test]
    fn everything_a_repeated_reference_reads_is_counted() {
        let many: Vec<String> = (0..1000).map(|i| format!("v{i}")).collect();
        let props: serde_json::Map<String, Value> =
            many.iter().map(|n| (n.clone(), Value::Null)).collect();
        let of_enum: serde_json::Map<String, Value> = many
            .iter()
            .map(|n| (n.clone(), refs("X", 1)[0].clone()))
            .collect();
        let all_of_x = json_body(serde_json::json!({ "allOf": refs("X", 1000) }));
        let mut read = Vec::new();
        for (what, body, x) in [
            (
                "properties",
                all_of_x.clone(),
                serde_json::json!({ "properties": props }),
            ),
            (
                "required names",
                all_of_x,
                serde_json::json!({ "required": many }),
            ),
            (
                "enum values",
                json_body(serde_json::json!({ "properties": of_enum })),
                serde_json::json!({ "enum": many }),
            ),
        ] {
            let spec = spec_with_bodies(body, serde_json::json!({ "schemas": { "X": x } }));
            if parse(&spec, "auto", None).is_ok() {
                read.push(what);
            }
        }

        let param = serde_json::json!({ "name": "p", "in": "query", "schema": { "enum": many } });
        let shared = vec![serde_json::json!({ "$ref": "#/components/parameters/P" }); 1000];
        let media: serde_json::Map<String, Value> =
            many.iter().map(|n| (n.clone(), Value::Null)).collect();
        let bodies: serde_json::Map<String, Value> = (0..1000)
            .map(|i| {
                let body = serde_json::json!({ "$ref": "#/components/requestBodies/B" });
                (
                    format!("/{i}"),
                    serde_json::json!({ "post": { "requestBody": body } }),
                )
            })
            .collect();
        let plain = serde_json::json!({ "name": "p", "in": "query" });
        let mut every_method = serde_json::json!({ "parameters": vec![plain; 70_000] });
        for m in METHODS {
            every_method[m] = serde_json::json!({});
        }
        for (what, paths) in [
            (
                "parameter enums",
                serde_json::json!({ "/": { "get": { "parameters": shared } } }),
            ),
            ("media types", Value::Object(bodies)),
            ("parameters", serde_json::json!({ "/": every_method })),
        ] {
            let spec = serde_json::json!({
                "openapi": "3.0.0",
                "servers": [{ "url": "https://api.example.com" }],
                "paths": paths,
                "components": {
                    "parameters": { "P": param },
                    "requestBodies": { "B": { "content": media } },
                },
            });
            if parse(&spec.to_string(), "auto", None).is_ok() {
                read.push(what);
            }
        }
        assert!(read.is_empty(), "not counted: {read:?}");
    }

    /// One small document for each text that repeating something repeats, with `text` as that text.
    fn documents_that_repeat(text: &str) -> Vec<(&'static str, String, Option<String>)> {
        const TIMES: usize = 100;
        let api = |servers: &str, paths: Value, components: Value| {
            serde_json::json!({
                "openapi": "3.0.0",
                "servers": [{ "url": servers }],
                "paths": paths,
                "components": components,
            })
            .to_string()
        };
        let site = "https://api.example.com";
        let mut docs = Vec::new();
        for (what, x) in [
            (
                "reference",
                serde_json::json!({ "$ref": format!("#/{text}") }),
            ),
            ("required name", serde_json::json!({ "required": [text] })),
            (
                "property name",
                serde_json::json!({ "properties": { text: {} } }),
            ),
            (
                "property reference",
                serde_json::json!({ "properties": { "p": { "$ref": format!("#/{text}") } } }),
            ),
            (
                "property type",
                serde_json::json!({ "properties": { "p": { "type": text } } }),
            ),
            (
                "property format",
                serde_json::json!({ "properties": { "p": { "format": text } } }),
            ),
            (
                "enum value",
                serde_json::json!({ "properties": { "p": { "enum": [text] } } }),
            ),
            (
                "enum object",
                serde_json::json!({ "properties": { "p": { "enum": [{ "k": text }] } } }),
            ),
        ] {
            let body = json_body(serde_json::json!({ "allOf": refs("X", TIMES) }));
            let spec = spec_with_bodies(body, serde_json::json!({ "schemas": { "X": x } }));
            docs.push((what, spec, None));
        }
        for (what, p) in [
            (
                "parameter reference",
                serde_json::json!({ "$ref": format!("#/{text}") }),
            ),
            (
                "parameter name",
                serde_json::json!({ "name": text, "in": "query" }),
            ),
            (
                "parameter type",
                serde_json::json!({ "name": "p", "in": "query", "type": text }),
            ),
            (
                "parameter schema's format",
                serde_json::json!({ "name": "p", "in": "query", "schema": { "format": text } }),
            ),
        ] {
            let shared = vec![serde_json::json!({ "$ref": "#/components/parameters/P" }); TIMES];
            let paths = serde_json::json!({ "/": { "get": { "parameters": shared } } });
            let spec = api(site, paths, serde_json::json!({ "parameters": { "P": p } }));
            docs.push((what, spec, None));
        }
        let every_path = |op: Value| -> Value {
            let paths = (0..TIMES).map(|i| (format!("/{i}"), serde_json::json!({ "post": op })));
            Value::Object(paths.collect())
        };
        for (what, b) in [
            (
                "request body reference",
                serde_json::json!({ "$ref": format!("#/{text}") }),
            ),
            ("media type", serde_json::json!({ "content": { text: {} } })),
        ] {
            let body = serde_json::json!({ "$ref": "#/components/requestBodies/B" });
            let paths = every_path(serde_json::json!({ "requestBody": body }));
            let spec = api(
                site,
                paths,
                serde_json::json!({ "requestBodies": { "B": b } }),
            );
            docs.push((what, spec, None));
        }
        let url = format!("{site}/{text}");
        let get = every_path(serde_json::json!({}));
        docs.push(("server URL", api(&url, get, Value::Null), None));
        let requests = vec![serde_json::json!({ "request": { "url": "{{base}}/a" } }); TIMES];
        let postman = serde_json::json!({ "info": {}, "item": requests }).to_string();
        docs.push(("base URL of a collection", postman, Some(url.clone())));
        let requests = vec![serde_json::json!({ "_type": "request", "url": "{{base}}/a" }); TIMES];
        let insomnia = serde_json::json!({ "_type": "export", "resources": requests }).to_string();
        docs.push(("base URL of an export", insomnia, Some(url)));
        docs
    }

    #[test]
    fn every_text_a_document_repeats_is_counted_by_its_length() {
        for (what, doc, base) in documents_that_repeat("short") {
            let read = parse(&doc, "auto", base.as_deref());
            assert!(read.is_ok(), "{what}: {:?}", read.err());
        }
        let mut read = Vec::new();
        for (what, doc, base) in documents_that_repeat(&"a".repeat(1 << 20)) {
            match parse(&doc, "auto", base.as_deref()) {
                Ok(_) => read.push(what),
                Err(e) => assert!(e.contains("or 64 MB of text"), "{what}: {e}"),
            }
        }
        assert!(read.is_empty(), "not counted: {read:?}");
    }

    #[test]
    fn a_long_reference_followed_many_times_is_refused_in_time() {
        let long = format!("#/{}", "a".repeat(4 << 20));
        let spec = spec_with_bodies(
            json_body(serde_json::json!({ "allOf": refs("L1", 700) })),
            serde_json::json!({ "schemas": {
                "L1": { "allOf": refs("X", 700) },
                "X": { "$ref": long },
            }}),
        );
        let e = parse_in_time(spec).err().expect("refused");
        assert!(e.contains("too large to read"), "{e}");
    }

    fn spec_on_server(server: Value) -> String {
        serde_json::json!({
            "openapi": "3.0.0",
            "servers": [server],
            "paths": { "/a": { "get": {} } },
        })
        .to_string()
    }

    #[test]
    fn a_server_variable_becomes_its_default_as_written() {
        let spec = spec_on_server(serde_json::json!({
            "url": "https://{region}.example.com/{{version}}/{missing}/{region}",
            "variables": {
                "region": { "default": "{version}" },
                "version": { "default": "v2" },
            },
        }));
        let r = parse(&spec, "auto", None).expect("parse");
        assert_eq!(
            r.operations[0].url,
            "https://{version}.example.com/{v2}/{missing}/{version}/a"
        );
    }

    #[test]
    fn server_variables_that_name_each_other_do_not_multiply() {
        let variables: serde_json::Map<String, Value> = (b'a'..=b'v')
            .map(|c| {
                let next = (c + 1) as char;
                let twice = format!("{{{next}}}{{{next}}}");
                (
                    (c as char).to_string(),
                    serde_json::json!({ "default": twice }),
                )
            })
            .collect();
        let spec = spec_on_server(serde_json::json!({
            "url": "https://{a}",
            "variables": variables,
        }));
        let r = parse(&spec, "auto", None).expect("parse");
        assert_eq!(r.operations[0].url, "https://{b}{b}/a");
    }

    #[test]
    fn a_long_default_named_many_times_is_refused() {
        let spec = spec_on_server(serde_json::json!({
            "url": format!("https://{}", "{a}".repeat(100)),
            "variables": { "a": { "default": "a".repeat(1 << 20) } },
        }));
        let e = parse(&spec, "auto", None).err().expect("refused");
        assert!(e.contains("too large to read"), "{e}");
    }

    #[test]
    fn a_yaml_alias_repeats_what_it_names() {
        let yaml = "a: &x {200: [1, -2, 1.5, true, ~, .inf, text, '7']}\nb: *x\nc:\n";
        let x = serde_json::json!({ "200": [1, -2, 1.5, true, null, null, "text", "7"] });
        assert_eq!(
            parse_doc(yaml).expect("parse"),
            serde_json::json!({ "a": x, "b": x, "c": null })
        );
    }

    #[test]
    fn yaml_aliases_that_multiply_are_refused() {
        let mb = "a".repeat(1 << 20);
        for (what, anchored, times) in [
            ("values", format!("[{}]", "1,".repeat(2000)), 2000),
            ("text", mb.clone(), 100),
            ("names", format!("{{? {mb} : 1}}"), 100),
        ] {
            let yaml = format!("a: &x {anchored}\nb: [{}]\n", "*x,".repeat(times));
            let e = parse(&yaml, "auto", None).err().expect(what);
            assert!(
                e.contains("too large to read: ") && e.contains("1000000 values"),
                "{what}: {e}"
            );
        }
    }

    #[test]
    fn a_long_number_that_yaml_aliases_repeat_is_stopped_by_the_clock() {
        let zeros = "0".repeat(4 << 20);
        let yaml = format!("a: &x 0.{zeros}1\nb: [{}]\n", "*x,".repeat(200_000));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(read_yaml(&yaml, Duration::from_millis(100))));
        let e = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the document was not read in ten seconds")
            .expect_err("refused");
        assert!(e.to_string().contains("take too long to read"), "{e}");
        // The first number is read however long the scan before it took.
        let one = read_yaml("a: 1\n", Duration::ZERO).expect("one number");
        assert_eq!(one, serde_json::json!({"a": 1}));
        assert!(read_yaml("a: 1\nb: 2\n", Duration::ZERO).is_err());
    }

    #[test]
    fn a_schema_used_again_keeps_its_fields() {
        let base = refs("Base", 1)[0].clone();
        let spec = spec_with_bodies(
            json_body(refs("Order", 1)[0].clone()),
            serde_json::json!({ "schemas": {
                "Base": { "required": ["id"], "properties": { "id": { "type": "integer" } } },
                "Left": { "allOf": [base], "properties": { "left": {} } },
                "Right": { "allOf": [base], "properties": { "right": {} } },
                "Order": { "allOf": [refs("Left", 1)[0], refs("Right", 1)[0]] },
            }}),
        );
        let r = parse(&spec, "auto", None).expect("parse");
        assert_eq!(r.operations.len(), 2);
        for op in &r.operations {
            assert_eq!(field_names(op), ["id", "left", "right"]);
            assert!(op.fields[0].required);
        }
    }

    #[test]
    fn swagger2_uses_host_basepath_and_body_param() {
        let spec = r#"{
          "swagger":"2.0","host":"api.example.com","basePath":"/v2","schemes":["https"],
          "paths":{"/login":{"post":{"parameters":[{"in":"body","name":"creds","schema":{"type":"object","properties":{"user":{"type":"string"},"pass":{"type":"string"}}}}]}}}
        }"#;
        let r = parse(spec, "openapi", None).expect("parse");
        let op = &r.operations[0];
        assert_eq!(op.url, "https://api.example.com/v2/login");
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "user" && f.location == "body")
        );
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "pass" && f.location == "body")
        );
    }

    #[test]
    fn har_is_observed_and_confirmed() {
        let har = r#"{"log":{"entries":[
          {"request":{"method":"POST","url":"https://api.example.com/orders?ref=abc","headers":[{"name":"Authorization","value":"x"}],"queryString":[{"name":"ref","value":"abc"}],"postData":{"mimeType":"application/json","text":"{\"item\":1,\"qty\":2}"}},"response":{"status":201}}
        ]}}"#;
        let r = parse(har, "auto", None).expect("parse");
        assert_eq!(r.source_label, "observed");
        assert!(r.confirmed);
        let op = &r.operations[0];
        assert!(op.auth_required);
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "ref" && f.location == "query")
        );
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "item" && f.location == "body")
        );
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "qty" && f.location == "body")
        );
    }

    #[test]
    fn postman_rebases_and_reads_body() {
        let coll = r#"{"info":{"name":"c"},"item":[
          {"name":"folder","item":[
            {"name":"create","request":{"method":"POST","url":{"raw":"{{base}}/api/widgets","host":["{{base}}"],"path":["api","widgets"]},"header":[{"key":"Content-Type","value":"application/json"}],"body":{"mode":"raw","raw":"{\"name\":\"x\",\"price\":5}"}}}
          ]}
        ]}"#;
        let r = parse(coll, "auto", Some("https://shop.example.com")).expect("parse");
        let op = &r.operations[0];
        assert_eq!(op.url, "https://shop.example.com/api/widgets");
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "name" && f.location == "body")
        );
        assert!(
            op.fields
                .iter()
                .any(|f| f.name == "price" && f.location == "body")
        );
    }

    #[test]
    fn detects_yaml_openapi() {
        let spec = "openapi: 3.0.0\nservers:\n  - url: https://api.example.com\npaths:\n  /ping:\n    get:\n      summary: ping\n";
        let r = parse(spec, "auto", None).expect("parse");
        assert_eq!(r.operations.len(), 1);
        assert_eq!(r.operations[0].url, "https://api.example.com/ping");
    }
}
