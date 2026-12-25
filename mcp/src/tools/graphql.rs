//! Whether a POST is a GraphQL read: queries only, sent where and how a GraphQL server
//! reads them, so no server can read the request as anything else.
//!
//! Most GraphQL APIs take only POST, and a query sent that way changes no more than a GET
//! would. A server picks its operation from more than the body, though: express-graphql
//! reads `query` from the URL's query string ahead of the body, a form body can carry a
//! second `query` inside a JSON string, and a persisted query names a stored document by
//! hash in place of the text. So the request is held to one shape, and anything outside
//! it is a write as before:
//!
//! - the path ends in `/graphql`, `/graphql.json` or `/gql`, every segment of it plain
//!   characters, and the URL has no query string;
//! - `Content-Type` is `application/json`, with no charset or UTF-8;
//! - the body is one JSON object of `query`, `operationName` and `variables`, or an array
//!   of them, with no member given twice;
//! - every `query` parses as GraphQL with no error, and holds only operations and
//!   fragments, every operation a query.
//!
//! A GET or HEAD is read the other way round: it is a read unless its query string
//! carries a GraphQL document a server could run as a write, since many servers run
//! `?query=mutation{...}` sent on a GET. See `in_query`.

use super::overrides;
use apollo_parser::{Parser, cst};
use serde::Deserialize;
use serde_json::{Map, Value};

/// How deep a document may nest, and how many tokens it may hold. A body is at most
/// 64 KiB, so the token limit is above anything one can carry; the recursion limit is
/// far below what overflows the stack.
const RECURSION_LIMIT: usize = 64;
const TOKEN_LIMIT: usize = 70_000;

/// The last path segment of a GraphQL endpoint, ignoring case.
const ENDPOINTS: [&str; 3] = ["graphql", "graphql.json", "gql"];

/// One GraphQL request, as the GraphQL over HTTP spec has it, without `extensions`: a
/// persisted query there names a stored document the server runs in place of `query`.
/// A member given twice is an error, since a server may take either one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    query: String,
    #[serde(default, rename = "operationName")]
    _operation_name: Option<String>,
    #[serde(default, rename = "variables")]
    _variables: Option<Map<String, Value>>,
}

/// Ok when a POST of `body` to `url` with `headers` is a GraphQL read, or what keeps it
/// from being one, to end a sentence that starts "this one is not:".
pub(crate) fn reads(
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> Result<(), &'static str> {
    endpoint(url)?;
    let json = headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .is_some_and(|(_, v)| is_json(v));
    if !json {
        return Err("Content-Type is not application/json");
    }
    let body = body
        .unwrap_or("")
        .trim_start_matches([' ', '\t', '\n', '\r']);
    let requests: Vec<Request> = if body.starts_with('[') {
        serde_json::from_str(body).map_err(|_| NOT_A_REQUEST)?
    } else {
        vec![serde_json::from_str(body).map_err(|_| NOT_A_REQUEST)?]
    };
    if requests.is_empty() {
        return Err(NOT_A_REQUEST);
    }
    requests.iter().try_for_each(|r| only_queries(&r.query))
}

const NOT_A_REQUEST: &str = "the body is not JSON of query, operationName and variables, or a \
                             list of them, each member given once";

fn endpoint(url: &str) -> Result<(), &'static str> {
    const NOT_AN_ENDPOINT: &str = "the path does not end in /graphql, /graphql.json or /gql";
    let u = transport::Url::parse(url).map_err(|_| NOT_AN_ENDPOINT)?;
    if u.query().is_some_and(|q| !q.is_empty()) {
        return Err("the URL has a query string, which some servers read the query from");
    }
    let segments: Vec<&str> = u.path_segments().ok_or(NOT_AN_ENDPOINT)?.collect();
    let plain = segments.iter().all(|s| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    });
    let last = segments.iter().rev().find(|s| !s.is_empty());
    match last {
        Some(l) if plain && ENDPOINTS.iter().any(|e| l.eq_ignore_ascii_case(e)) => Ok(()),
        _ => Err(NOT_AN_ENDPOINT),
    }
}

/// `application/json`, alone or with `charset=utf-8`. A server that honours another
/// charset decodes the body as other text than was checked.
fn is_json(content_type: &str) -> bool {
    let mut parts = content_type.split(';').map(str::trim);
    let media = parts.next().unwrap_or("");
    media.eq_ignore_ascii_case("application/json")
        && parts.all(|p| {
            let p = p.replace(' ', "");
            p.is_empty()
                || p.eq_ignore_ascii_case("charset=utf-8")
                || p.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
}

fn parse(doc: &str) -> apollo_parser::SyntaxTree {
    Parser::new(doc)
        .recursion_limit(RECURSION_LIMIT)
        .token_limit(TOKEN_LIMIT)
        .parse()
}

fn past_limits(tree: &apollo_parser::SyntaxTree) -> bool {
    let over = |l: apollo_parser::LimitTracker| l.high > l.limit;
    over(tree.recursion_limit()) || over(tree.token_limit())
}

/// Ok when `doc` parses, holds at least one operation, and holds nothing but query
/// operations and fragments. The `{ ... }` shorthand is a query.
fn only_queries(doc: &str) -> Result<(), &'static str> {
    let tree = parse(doc);
    if tree.errors().len() > 0 || past_limits(&tree) {
        return Err("a query does not parse as GraphQL");
    }
    let mut operations = 0;
    for d in tree.document().definitions() {
        match d {
            cst::Definition::OperationDefinition(op) => {
                operations += 1;
                if op
                    .operation_type()
                    .is_some_and(|t| t.query_token().is_none())
                {
                    return Err("it holds a mutation or a subscription");
                }
            }
            cst::Definition::FragmentDefinition(_) => {}
            _ => return Err("a query holds definitions other than operations and fragments"),
        }
    }
    if operations == 0 {
        return Err("a query holds no operation");
    }
    Ok(())
}

/// Why a GET or HEAD of `url` is a write for what its query string asks a GraphQL server
/// to run, to end a sentence that starts "its query string carries", or None when it
/// carries nothing a server could run as a write.
///
/// - On any path, a value that holds a mutation or a subscription with a selection set,
///   whether or not the rest of it parses, or a value too deep or long to parse whole.
///   A value that is JSON is read for such a document in its strings, as a batch would
///   carry one. A search for `shoes` or `subscription plans` holds neither.
/// - On a GraphQL endpoint, a path whose last segment is `graphql` or `gql` with any
///   extension or a query string with a `graphql` key as WordPress takes it, every
///   `query` or `queries` value must also parse as queries only, and a persisted query
///   (`extensions`, `documentId`, `queryId`, `doc_id` or `id`) is a write, since it
///   names a stored document that cannot be read here.
///
/// Keys are read as PHP and Rails read them. Values are taken split on `&` alone and on
/// `&` and `;`, since servers differ.
pub(crate) fn in_query(url: &str) -> Option<&'static str> {
    let query = overrides::query_of(url);
    if query.is_empty() {
        return None;
    }
    let amp = overrides::split_pairs(query, &['&']);
    let both = overrides::pairs(query);
    if amp.iter().chain(&both).any(|(_, v)| value_writes(v)) {
        return Some(MUTATION);
    }
    let keys: Vec<String> = amp
        .iter()
        .chain(&both)
        .map(|(k, _)| overrides::key_name(k))
        .collect();
    if !(graphql_path(url) || keys.iter().any(|k| k == "graphql")) {
        return None;
    }
    let persisted = ["extensions", "documentid", "queryid", "doc_id", "id"];
    if keys.iter().any(|k| persisted.contains(&k.as_str())) {
        return Some(PERSISTED);
    }
    let documents = amp
        .iter()
        .filter(|(k, _)| matches!(overrides::key_name(k).as_str(), "query" | "queries"));
    for (_, v) in documents {
        if only_queries(v).is_err() {
            return Some(NOT_QUERIES);
        }
    }
    None
}

const MUTATION: &str = "a GraphQL mutation or subscription";
const PERSISTED: &str = "a persisted GraphQL query, which names a stored document that cannot \
                         be checked";
const NOT_QUERIES: &str = "a GraphQL document, sent to a GraphQL endpoint, that does not parse \
                           as queries only";

/// Whether a query string value holds a mutation or a subscription a server could run,
/// as itself or in a string of the JSON it is.
fn value_writes(v: &str) -> bool {
    let v = v.trim_start_matches('\u{feff}').trim_start();
    if writes(v) {
        return true;
    }
    // A query that parses is GraphQL and not JSON, and its strings are only arguments.
    v.starts_with(['[', '{', '"'])
        && parse(v).errors().len() > 0
        && json_strings(v).iter().any(|s| writes(s))
}

/// Every string in JSON text, names included, with its escapes decoded. The text is not
/// parsed as JSON, so a member given twice, nesting past a parser's limit or a line of
/// JSON after another hides none of them.
fn json_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.chars();
    while chars.any(|c| c == '"') {
        let mut s = String::new();
        loop {
            match chars.next() {
                None => return out,
                Some('"') => break,
                Some('\\') => s.push(match chars.next() {
                    None => return out,
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some('b') => '\u{8}',
                    Some('f') => '\u{c}',
                    // Half of a surrogate pair is no character of its own.
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        u32::from_str_radix(&hex, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .unwrap_or('\u{fffd}')
                    }
                    Some(c) => c,
                }),
                Some(c) => s.push(c),
            }
        }
        out.push(s);
    }
    out
}

/// Whether `doc` holds a mutation or a subscription with a selection set, parsed or not,
/// or is past the limits, where what follows cannot be seen.
fn writes(doc: &str) -> bool {
    let tree = parse(doc);
    if past_limits(&tree) {
        return true;
    }
    tree.document().definitions().any(|d| match d {
        cst::Definition::OperationDefinition(op) => {
            op.operation_type()
                .is_some_and(|t| t.query_token().is_none())
                && op.selection_set().is_some()
        }
        _ => false,
    })
}

/// Whether the last segment of the path, decoded, is `graphql` or `gql`, with any
/// extension or `;` parameters after it.
fn graphql_path(url: &str) -> bool {
    let Ok(u) = transport::Url::parse(url) else {
        return false;
    };
    let path = overrides::decode(&u.path().replace('+', "%2B"));
    let last = path.split('/').rev().find(|s| !s.is_empty()).unwrap_or("");
    let stem = last.split([';', '.']).next().unwrap_or("");
    stem.eq_ignore_ascii_case("graphql") || stem.eq_ignore_ascii_case("gql")
}

#[cfg(test)]
mod unit {
    use super::*;

    const URL: &str = "https://api.example.test/v1/graphql";

    fn json() -> Vec<(String, String)> {
        vec![("content-type".into(), "application/json".into())]
    }

    fn body(query: &str) -> String {
        serde_json::json!({"query": query}).to_string()
    }

    fn get(path_and_query: &str) -> Option<&'static str> {
        in_query(&format!("https://a.test{path_and_query}"))
    }

    #[test]
    fn a_get_that_carries_a_mutation_is_a_write_on_any_path() {
        for q in [
            "/graphql?query=mutation%7BdeleteUser(id:1)%7D",
            "/graphql?query=mutation{deleteUser(id:1)}",
            "/graphql?query=mutation+D+%7B+deleteUser(id%3A+1)+%7D",
            "/api?query=mutation{deleteUser(id:1)}",
            "/?graphql&query=subscription{events}",
            "/v1/data?q=query+A{a}+mutation+B{b}",
            "/x?query[]=%7Ba%7D&query[]=mutation%7Bb%7D",
            "/x?Query=mutation{b}",
            "/graphql?query=%7Ba%7D&query=mutation%7Bb%7D",
            // Split on ';' by some servers, on '&' only by others.
            "/x?a=1;query=mutation{b}",
            "/x?query=mutation{b(note:\"a;b\")}",
            // Broken past the operation, or past the parser's limits.
            "/x?query=mutation{deleteUser(id:1)}}",
            "/x?query=mutation{deleteUser(id:1)",
            // A batch or a JSON wrapper carries the document in a string.
            "/x?queries=[%22%7Ba%7D%22,%22mutation%7Bb%7D%22]",
            "/x?batch=[{%22query%22:%22mutation{b}%22}]",
        ] {
            assert_eq!(get(q), Some(MUTATION), "{q}");
        }
        let deep = format!("/x?q=query{}{}", "{a".repeat(100), "}".repeat(100));
        assert_eq!(get(&deep), Some(MUTATION));
    }

    #[test]
    fn json_in_a_query_string_hides_no_mutation() {
        for q in [
            "/x?batch={%22query%22:%22mutation{b}%22,%22query%22:%22{a}%22}".to_string(),
            format!(
                "/x?batch={{%22v%22:{}1{},%22query%22:%22mutation{{b}}%22}}",
                "[".repeat(200),
                "]".repeat(200)
            ),
        ] {
            assert_eq!(get(&q), Some(MUTATION), "{q}");
        }
    }

    #[test]
    fn a_plain_search_stays_a_read() {
        for q in [
            "/search?query=shoes",
            "/search?query=red+shoes&page=2",
            "/search?query=subscription+plans",
            "/search?query=mutation+testing",
            "/search?query=query",
            "/search?query=%7Bshoes%7D",
            "/search?query=[%22a%22]",
            "/search?id=42&extensions=pdf",
            "/docs/graphql/intro?query=pagination",
            "/graphql",
            "/graphql?",
            "/graphql#query=mutation{b}",
            "/users/42",
        ] {
            assert_eq!(get(q), None, "{q}");
        }
    }

    #[test]
    fn on_a_graphql_endpoint_only_queries_are_read() {
        for q in [
            "/graphql?query=%7Bme%7Bid%7D%7D",
            "/api/GraphQL/?query=query+Q($id:ID!){node(id:$id){id}}&variables=%7B%22id%22:1%7D",
            "/graphql.php?query={a}&operationName=A",
            "/gql?query={a(x:\"1;2\")}",
            "/?graphql&query={a}",
        ] {
            assert_eq!(get(q), None, "{q}");
        }
        for q in [
            "/graphql?query=shoes",
            "/graphql?query=",
            "/graphql?query=fragment+F+on+Q{a}",
            "/graphql?queries=[%22{a}%22]",
            "/v1/graphql;x=1?query={a",
            "/index.php?graphql&query=type+Mutation{a:Int}",
        ] {
            assert_eq!(get(q), Some(NOT_QUERIES), "{q}");
        }
        for q in [
            "/graphql?extensions=%7B%22persistedQuery%22:%7B%22version%22:1,%22sha256Hash%22:%22ab%22%7D%7D",
            "/graphql?query={a}&extensions={}",
            "/graphql?documentId=abc",
            "/gql?queryId=abc",
            "/graphql?doc_id=1",
            "/graphql?id=deleteAll",
        ] {
            assert_eq!(get(q), Some(PERSISTED), "{q}");
        }
    }

    #[test]
    fn queries_and_fragments_are_reads() {
        for q in [
            "query GetOrgs { orgs { id name } }",
            "{ me { id } }",
            "query A { a } query B { b }",
            "query Q($id: ID!) { node(id: $id) { ...F } } fragment F on Node { id }",
            "query { __schema { types { name } } }",
            // A field named like a mutation is a field of the query type.
            "query { mutation subscription }",
            "# mutation { deleteAll }\nquery { a }",
            "query { a(note: \"mutation { deleteAll }\") }",
        ] {
            assert_eq!(reads(URL, &json(), Some(&body(q))), Ok(()), "{q}");
        }
        let full = r#"{"query": "query GetOrgs { orgs { id } }", "operationName": "GetOrgs",
                       "variables": {"first": 10}}"#;
        assert_eq!(reads(URL, &json(), Some(full)), Ok(()));
        let batch = format!("[{}, {}]", body("{ a }"), body("query B { b }"));
        assert_eq!(reads(URL, &json(), Some(&batch)), Ok(()));
        let nulls = r#"{"query": "{ a }", "operationName": null, "variables": null}"#;
        assert_eq!(reads(URL, &json(), Some(nulls)), Ok(()));
    }

    #[test]
    fn a_write_anywhere_makes_the_request_a_write() {
        for q in [
            "mutation { deleteAll }",
            "subscription { events }",
            "query A { a } mutation B { deleteAll }",
            "fragment F on Q { a } mutation { b }",
            "query { a } subscription S { b }",
        ] {
            assert_eq!(
                reads(URL, &json(), Some(&body(q))),
                Err("it holds a mutation or a subscription"),
                "{q}"
            );
        }
        let batch = format!("[{}, {}]", body("{ a }"), body("mutation { b }"));
        assert!(reads(URL, &json(), Some(&batch)).is_err());
        // Escaped in JSON, read as the server reads it.
        let escaped = r#"{"query": "mutation { deleteAll }"}"#;
        assert!(reads(URL, &json(), Some(escaped)).is_err());
    }

    #[test]
    fn what_does_not_parse_or_holds_no_operation_is_a_write() {
        for q in [
            "",
            "   ",
            "query {",
            "query { a } }",
            "fragment F on Q { a }",
            "type Mutation { deleteAll: Boolean }",
            "extend schema { query: Q }",
            "query { a } extend type Query { b: Int }",
            "query { a(x: \"unterminated) }",
            "mutaton { deleteAll }",
        ] {
            assert!(reads(URL, &json(), Some(&body(q))).is_err(), "{q:?}");
        }
    }

    #[test]
    fn a_document_nested_past_the_limit_is_refused_not_overflowed() {
        let deep = format!("query {}{}", "{ a ".repeat(5000), "}".repeat(5000));
        assert_eq!(
            reads(URL, &json(), Some(&body(&deep))),
            Err("a query does not parse as GraphQL")
        );
        let many = format!("query {{ {} }}", "a ".repeat(TOKEN_LIMIT));
        assert!(reads(URL, &json(), Some(&body(&many))).is_err());
    }

    #[test]
    fn only_the_plain_request_shape_is_read() {
        for b in [
            "",
            "query { a }",
            "[]",
            "{}",
            r#"{"query": {"a": 1}}"#,
            r#"{"query": "{ a }", "extensions": {"persistedQuery": {"sha256Hash": "ab"}}}"#,
            r#"{"extensions": {"persistedQuery": {"version": 1, "sha256Hash": "ab"}}}"#,
            r#"{"query": "{ a }", "_method": "DELETE"}"#,
            r#"{"query": "{ a }", "id": "deleteAll"}"#,
            r#"{"query": "{ a }", "query": "mutation { b }"}"#,
            r#"{"query": "mutation { b }", "query": "{ a }"}"#,
            r#"{"query": "{ a }", "operationName": 1}"#,
            r#"{"query": "{ a }", "variables": "x"}"#,
            r#"{"query": "{ a }"} {"query": "mutation { b }"}"#,
            r#"[{"query": "{ a }"}, 1]"#,
            "\u{feff}{\"query\": \"{ a }\"}",
        ] {
            assert_eq!(reads(URL, &json(), Some(b)), Err(NOT_A_REQUEST), "{b}");
        }
        assert_eq!(reads(URL, &json(), None), Err(NOT_A_REQUEST));
    }

    #[test]
    fn the_body_must_be_sent_as_json() {
        let b = body("{ a }");
        for ct in [
            None,
            Some("application/x-www-form-urlencoded"),
            Some("text/plain"),
            Some("application/graphql"),
            Some("multipart/form-data; boundary=x"),
            Some("application/json; charset=utf-16"),
            Some("application/json, text/plain"),
            Some("application/jsonx"),
        ] {
            let h: Vec<(String, String)> = ct
                .map(|c| ("content-type".to_string(), c.to_string()))
                .into_iter()
                .collect();
            assert_eq!(
                reads(URL, &h, Some(&b)),
                Err("Content-Type is not application/json"),
                "{ct:?}"
            );
        }
        for ct in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
            "application/json; charset=\"utf-8\"",
        ] {
            let h = vec![("content-type".to_string(), ct.to_string())];
            assert_eq!(reads(URL, &h, Some(&b)), Ok(()), "{ct}");
        }
    }

    #[test]
    fn only_a_graphql_endpoint_with_no_query_string_is_read() {
        let b = body("{ a }");
        for url in [
            "https://a.test/graphql",
            "https://a.test/graphql/",
            "https://a.test/api/GraphQL",
            "https://a.test/admin/api/2024-01/graphql.json",
            "https://a.test/gql",
            "https://a.test/graphql?",
            "https://a.test/x/../graphql",
        ] {
            assert_eq!(reads(url, &json(), Some(&b)), Ok(()), "{url}");
        }
        for url in [
            "https://a.test/",
            "https://a.test/api/users",
            "https://a.test/query",
            "https://a.test/graphql/users",
            "https://a.test/graphqlx",
            "https://a.test/graphql?query=mutation%7BdeleteAll%7D",
            "https://a.test/graphql?key=1",
            "https://a.test/graphql/..%2fapi%2fusers",
            "https://a.test/api%2fusers%2f..%2fgraphql",
            "https://a.test/api/users;x=/graphql",
            "https://a.test/graphql/%2e%2e/api/users",
            "not a url",
        ] {
            assert!(reads(url, &json(), Some(&b)).is_err(), "{url}");
        }
    }
}
