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

/// Ok when `doc` parses, holds at least one operation, and holds nothing but query
/// operations and fragments. The `{ ... }` shorthand is a query.
fn only_queries(doc: &str) -> Result<(), &'static str> {
    let tree = Parser::new(doc)
        .recursion_limit(RECURSION_LIMIT)
        .token_limit(TOKEN_LIMIT)
        .parse();
    let over = |l: apollo_parser::LimitTracker| l.high > l.limit;
    if tree.errors().len() > 0 || over(tree.recursion_limit()) || over(tree.token_limit()) {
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
