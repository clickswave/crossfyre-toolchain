//! Personal data returned to callers who never authenticated.
//!
//! The authz engine answers "can identity B read identity A's object". It works
//! by comparing identities, so it is structurally blind to the case where there
//! is no identity at all: an endpoint that answers everyone the same way, and
//! what it answers is somebody's record. VAmPI's `/users/v1/{username}` is the
//! textbook shape - it returns a named user's email to an unauthenticated
//! caller - and every authorization oracle correctly stays silent, because no
//! authorization boundary is being crossed. There isn't one.
//!
//! That is OWASP API3 (excessive data exposure) sitting underneath API1, and it
//! is a real and frequently paid bug: a public endpoint enumerable by id that
//! hands back user records.
//!
//! Two oracles here, both requiring proof rather than shape:
//!
//!   1. **Credentials in an unauthenticated response.** A `password`,
//!      `password_hash`, `ssn` or `credit_card` field in a body served to
//!      nobody in particular. The name alone says nothing: a translation file
//!      holds `{"password": "Password"}` and a list of rules `"min:8"`. So the
//!      value has to be a hash, a number of the right shape, or a plain
//!      password in the record of an account.
//!   2. **Two identifiers, two people.** Fetch the endpoint with the
//!      identifier it came with, then with a different identifier the crawl
//!      actually observed at the same position. If both answer with the same
//!      personal fields carrying *different* values, then the endpoint serves
//!      arbitrary users' records to an unauthenticated caller. One record could
//!      be the caller's own; two different ones cannot be. An address and a
//!      phone number are a shop's as often as a person's, so the record also
//!      has to say who.
//!
//! Either one is read a second time before it is reported, so an answer that
//! makes its values up for each request is not a record.
//!
//! Deliberately not flagged: a single record with no credential field (it could
//! be a public profile the site intends to publish), any response when the scan
//! is running with credentials (the claim is about unauthenticated access), and
//! anything that is not JSON.

use cfx_finding::Finding;
use serde_json::{Map, Value};
use transport::Client;

/// Fields that make a body somebody's personal record.
const PERSONAL: &[&str] = &[
    "email",
    "e_mail",
    "mail",
    "phone",
    "phone_number",
    "mobile",
    "address",
    "street",
    "postcode",
    "zip",
    "dob",
    "date_of_birth",
    "birthdate",
    "first_name",
    "last_name",
    "full_name",
    "given_name",
    "family_name",
];

/// The [`PERSONAL`] fields that say who a record is of. The others are a branch's or a
/// warehouse's as well.
const EMAIL: &[&str] = &["email", "e_mail", "mail"];
const BORN: &[&str] = &["dob", "date_of_birth", "birthdate"];
const PERSON_NAME: &[&str] = &[
    "first_name",
    "last_name",
    "full_name",
    "given_name",
    "family_name",
];
const PHONE: &[&str] = &["phone", "phone_number", "mobile"];

/// Fields whose value, when it is what the name says, is a finding on its own in any
/// unauthenticated response.
const PASSWORD: &[&str] = &[
    "password",
    "passwd",
    "password_hash",
    "pwd_hash",
    "hashed_password",
];
const CARD: &[&str] = &["credit_card", "card_number"];
const DOCUMENT: &[&str] = &["ssn", "social_security", "national_id", "passport_number"];

/// Fields that hold the name an account signs in with.
const LOGIN: &[&str] = &["username", "user_name", "user", "login"];

/// Fields that hold a record's key.
const RECORD_ID: &[&str] = &["id", "_id", "uuid", "guid", "uid", "user_id", "userid"];

/// Words that stand where a value would: a type, a label or a rule.
const NOT_A_VALUE: &[&str] = &[
    "password",
    "passwd",
    "string",
    "text",
    "required",
    "optional",
    "hidden",
    "protected",
    "redacted",
    "filtered",
    "removed",
    "null",
    "none",
    "undefined",
    "true",
    "false",
];

fn norm(k: &str) -> String {
    k.to_lowercase().replace(['-', ' '], "_")
}

/// Every (field, value) pair anywhere in the document whose name is in `names`.
/// Walks nested objects and arrays, because the interesting bodies are almost
/// always `{"users": [ ... ]}` rather than one flat record.
fn collect(v: &Value, names: &[&str], out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 6 || out.len() > 200 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let nk = norm(k);
                if names.iter().any(|n| nk == *n) {
                    if let Some(s) = scalar(val) {
                        if !s.is_empty() {
                            out.push((nk.clone(), s));
                        }
                    }
                }
                collect(val, names, out, depth + 1);
            }
        }
        Value::Array(items) => {
            for it in items.iter().take(50) {
                collect(it, names, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// One object of a document, and whether it or an object around it has a record's key. The
/// ancestors count because JSON:API writes `{"id": 1, "attributes": {...}}`.
struct Record<'a> {
    fields: &'a Map<String, Value>,
    keyed: bool,
}

impl Record<'_> {
    /// The values of the fields named in `names`.
    fn values(&self, names: &'static [&'static str]) -> impl Iterator<Item = (String, String)> {
        self.fields.iter().filter_map(move |(k, v)| {
            let k = norm(k);
            let v = scalar(v).filter(|v| !v.is_empty())?;
            names.contains(&k.as_str()).then_some((k, v))
        })
    }

    fn has(&self, names: &'static [&'static str], is: impl Fn(&str) -> bool) -> bool {
        self.values(names).any(|(_, v)| is(&v))
    }

    /// Whether `value`, under a password's name, is a password or the hash of one.
    fn holds_password(&self, value: &str) -> bool {
        if is_hash(value) {
            return true;
        }
        if value.chars().count() < 4 || value.contains(char::is_whitespace) || !is_filled(value) {
            return false;
        }
        // In plain text nothing tells `letmein` from a label in another language, except that
        // it stands in the record of an account. A sample address is what a form shows before
        // it is filled in, and the account of a test system when the record has a key or the
        // password a digit.
        if self.has(EMAIL, |v| is_email(v) && (self.keyed || !is_sample(v))) {
            return true;
        }
        let known_by = self.keyed
            || self.has(EMAIL, is_email)
            || self.has(LOGIN, |v| {
                is_filled(v) && !v.contains(|c: char| c.is_whitespace() || ":|".contains(c))
            });
        known_by && !value.contains([':', '|']) && value.contains(|c: char| c.is_ascii_digit())
    }

    /// Whether this is the record of a person.
    fn is_of_a_person(&self) -> bool {
        let phone = || self.has(PHONE, |v| digits(v) >= 7);
        self.has(EMAIL, is_email)
            || self.has(BORN, |v| digits(v) >= 6)
            || (self.has(PERSON_NAME, is_filled) && (self.keyed || phone()))
    }
}

/// Every object in the document. An `example` in an API description is nobody's record.
fn records(doc: &Value) -> Vec<Record<'_>> {
    fn walk<'a>(v: &'a Value, keyed: bool, depth: usize, out: &mut Vec<Record<'a>>) {
        if depth > 6 || out.len() > 500 {
            return;
        }
        match v {
            Value::Object(fields) => {
                let mut record = Record { fields, keyed };
                record.keyed |= record.has(RECORD_ID, is_record_id);
                let keyed = record.keyed;
                out.push(record);
                for (k, v) in fields {
                    if !matches!(norm(k).as_str(), "example" | "examples") {
                        walk(v, keyed, depth + 1, out);
                    }
                }
            }
            Value::Array(items) => {
                for it in items.iter().take(50) {
                    walk(it, keyed, depth + 1, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(doc, false, 0, &mut out);
    out
}

/// The name of every field in the document that holds a secret, once for each.
fn secrets_in(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for r in records(doc) {
        let passwords = r.values(PASSWORD).filter(|(_, v)| r.holds_password(v));
        let cards = r.values(CARD).filter(|(_, v)| is_card(v));
        let documents = r.values(DOCUMENT).filter(|(_, v)| is_document(v));
        // Three digits are a security code only beside a card or in a record.
        let codes = r.values(&["cvv"]).filter(|(_, v)| {
            matches!(v.len(), 3 | 4) && digits(v) == v.len() && (r.keyed || r.has(CARD, is_card))
        });
        out.extend(
            passwords
                .chain(cards)
                .chain(documents)
                .chain(codes)
                .map(|(k, _)| k),
        );
    }
    out
}

/// The personal fields, with their values, of every record in the document that is a
/// person's.
fn people_in(doc: &Value) -> Vec<(String, String)> {
    records(doc)
        .iter()
        .filter(|r| r.is_of_a_person())
        .flat_map(|r| r.values(PERSONAL))
        .collect()
}

fn digits(s: &str) -> usize {
    s.chars().filter(char::is_ascii_digit).count()
}

/// Whether `s` is a value, and not a mask or a word that stands where one would.
fn is_filled(s: &str) -> bool {
    let masked = s.contains("***")
        || s.contains("\u{2022}\u{2022}")
        || s.chars().all(|c| "*\u{2022}xX.-_# ".contains(c));
    let word = s
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase();
    !masked && !NOT_A_VALUE.contains(&word.as_str())
}

fn is_email(s: &str) -> bool {
    s.split_once('@').is_some_and(|(who, host)| {
        !who.is_empty()
            && !s.contains(char::is_whitespace)
            && host.contains('.')
            && host
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'))
    })
}

/// Whether an e-mail address is at one of the domains reserved for examples.
fn is_sample(email: &str) -> bool {
    let host = email.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
    let mut labels = host.rsplit('.');
    match labels.next() {
        Some("example" | "invalid") => true,
        Some("com" | "org" | "net") => labels.next() == Some("example"),
        _ => false,
    }
}

/// A number, or a long identifier in hexadecimal such as a UUID.
fn is_record_id(s: &str) -> bool {
    digits(s) == s.len() || (s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
}

/// The hash of a password, as the usual libraries write one, or a bare digest.
fn is_hash(s: &str) -> bool {
    const SCHEMES: &[&str] = &[
        "$2", "$1$", "$5$", "$6$", "$y$", "$p$", "$h$", "$argon2", "$pbkdf2", "$scrypt", "pbkdf2",
        "scrypt:", "argon2", "bcrypt", "{ssha", "{sha", "{bcrypt}", "{pbkdf2",
    ];
    if s.contains(char::is_whitespace) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    (s.len() >= 30 && digits(s) > 0 && SCHEMES.iter().any(|p| low.starts_with(p)))
        // A digest, alone or with its salt beside it.
        || s.split([':', '$', '*', '.'])
            .any(|p| p.len() >= 32 && p.chars().all(|c| c.is_ascii_hexdigit()))
        // The same in base64, whose padding tells it from a long name.
        || (s.len() >= 24
            && s.len() % 4 == 0
            && s.ends_with('=')
            && s.trim_end_matches('=')
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/')))
}

/// A payment card's number: its length, and the check digit every card has.
fn is_card(s: &str) -> bool {
    let bare: Vec<u32> = s
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .map(|c| c.to_digit(10).unwrap_or(10))
        .collect();
    let sum: u32 = bare
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| match i % 2 {
            0 => *d,
            _ => d * 2 / 10 + d * 2 % 10,
        })
        .sum();
    (13..=19).contains(&bare.len())
        && bare.iter().all(|d| *d < 10)
        && bare.iter().any(|d| *d > 0)
        && sum % 10 == 0
}

/// The number of an identity document: letters are allowed, and most of it is digits.
fn is_document(s: &str) -> bool {
    let bare: Vec<char> = s
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.' | '/'))
        .collect();
    (6..=20).contains(&bare.len())
        && bare.iter().all(char::is_ascii_alphanumeric)
        && digits(s) >= 5
        && bare.iter().any(|c| *c != bare[0])
}

fn parse(body: &str) -> Option<Value> {
    // A body big enough to be a data dump is still worth reading; one that is
    // not JSON at all is not our business.
    if body.len() > 2_000_000 {
        return None;
    }
    serde_json::from_str::<Value>(body).ok()
}

/// Fields shared by both bodies whose values differ, when one of them says who the record is
/// of: the same record shape filled in for two different people.
fn differing(a: &[(String, String)], b: &[(String, String)]) -> Vec<String> {
    let index = |pairs: &[(String, String)]| {
        let mut m: Map<String, Value> = Map::new();
        for (k, v) in pairs {
            m.entry(k.clone()).or_insert(Value::String(v.clone()));
        }
        m
    };
    let (ia, ib) = (index(a), index(b));
    let changed: Vec<String> = ia
        .iter()
        .filter(|(k, va)| ib.get(*k).map(|vb| vb != *va).unwrap_or(false))
        .map(|(k, _)| k.clone())
        .collect();
    if changed.iter().any(|k| {
        [EMAIL, BORN, PERSON_NAME]
            .iter()
            .any(|n| n.contains(&k.as_str()))
    }) {
        changed
    } else {
        Vec::new()
    }
}

/// The document `url` answers with, when it answers with one.
async fn read(client: &Client, url: &str) -> Option<Value> {
    let r = crate::probe::send(client, "GET", url, None).await?;
    if !(200..300).contains(&r.status) {
        return None;
    }
    parse(&r.body)
}

/// The fields that tell the people at `a` and `b` apart, given what each answered. Both are
/// read again, and only what each says a second time counts.
async fn two_people(
    client: &Client,
    a: (&str, &[(String, String)]),
    b: (&str, &[(String, String)]),
) -> Vec<String> {
    if differing(a.1, b.1).is_empty() {
        return Vec::new();
    }
    let mut kept = Vec::new();
    for (url, said) in [a, b] {
        let Some(doc) = read(client, url).await else {
            return Vec::new();
        };
        let again = people_in(&doc);
        kept.push(
            said.iter()
                .filter(|f| again.contains(f))
                .cloned()
                .collect::<Vec<_>>(),
        );
    }
    differing(&kept[0], &kept[1])
}

/// Replace path segment `idx` with `value`.
fn with_segment(url: &str, idx: usize, value: &str) -> Option<String> {
    let (scheme_host, rest) = url.split_once("://").map(|(s, r)| {
        let cut = r.find('/').unwrap_or(r.len());
        (format!("{s}://{}", &r[..cut]), r[cut..].to_string())
    })?;
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p.to_string(), format!("?{q}")),
        None => (rest, String::new()),
    };
    let mut segs: Vec<String> = path.split('/').map(|s| s.to_string()).collect();
    if idx >= segs.len() {
        return None;
    }
    segs[idx] = value.to_string();
    Some(format!("{scheme_host}{}{query}", segs.join("/")))
}

/// A neighbouring identifier to compare against, when the corpus offered none.
///
/// A declared path parameter tells us the position varies without telling us a
/// second value. For a numeric id the neighbour is obvious and is exactly how
/// this bug gets exploited - iterate the id - so `7` gets `8` and `6` tried
/// against it. For anything else we do not guess: inventing a username would
/// only produce a 404, and a 404 is not evidence of anything.
fn neighbours(value: &str) -> Vec<String> {
    match value.parse::<i64>() {
        Ok(n) => [n + 1, n - 1]
            .iter()
            .filter(|x| **x >= 0)
            .map(|x| x.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Field names whose values are identifiers a caller can put back in a path.
const ID_FIELDS: &[&str] = &[
    "id", "uuid", "guid", "slug", "username", "user", "name", "code", "key", "handle", "login",
];

/// Ask the collection endpoint which identifiers actually exist.
///
/// A path parameter declared by a spec arrives filled with a made-up sample:
/// VAmPI's `/users/v1/{username}` reaches us as `/users/v1/1`, which is nobody,
/// so the endpoint answers with no record and there is nothing to compare. That
/// is not the endpoint being safe, it is us asking for a user that does not
/// exist.
///
/// A human tests this by listing the collection first and then reading two of
/// the records it names, so that is what this does: drop the identifier segment,
/// GET the collection, and harvest the values of id-ish fields. A wrong guess
/// costs one request and proves nothing, which is why the oracle downstream
/// still requires two different people's data before it reports.
async fn learn_identifiers(client: &Client, url: &str, idx: usize) -> Vec<String> {
    let Some(head) = url.split_once("://") else {
        return Vec::new();
    };
    let (scheme, rest) = head;
    let path_and_q = rest;
    let path = path_and_q.split('?').next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').collect();
    if idx == 0 || idx >= segs.len() {
        return Vec::new();
    }
    let collection = format!("{scheme}://{}", segs[..idx].join("/"));
    let Some(doc) = read(client, &collection).await else {
        return Vec::new();
    };
    let mut found = Vec::new();
    collect(&doc, ID_FIELDS, &mut found, 0);
    let mut out: Vec<String> = Vec::new();
    for (_k, v) in found {
        // Only values that can sit in a path segment: no spaces, no slashes,
        // nothing long enough to be prose rather than a key.
        if v.is_empty() || v.len() > 64 || v.contains([' ', '/', '?', '#']) {
            continue;
        }
        if !out.contains(&v) {
            out.push(v);
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

/// `alternatives` is (segment index, other values observed at that position).
/// `declared` are positions the endpoint itself says are parameters, used when
/// the corpus has only ever seen one value there.
pub async fn probe(
    client: &Client,
    method: &str,
    url: &str,
    alternatives: &[(usize, Vec<String>)],
    declared: &[usize],
) -> Option<Value> {
    if !method.eq_ignore_ascii_case("GET") {
        return None; // reading somebody's record is a GET
    }
    // A 404 here is not an answer about the endpoint, it is an answer about the
    // identifier we were handed. A spec-declared path parameter arrives filled
    // with a made-up sample, so the common case is that we asked for a record
    // that does not exist. Fall through to the collection lookup rather than
    // treating "no such user" as "no such problem".
    let doc = read(client, url).await.unwrap_or(Value::Null);

    // --- 1. credentials in a response served to nobody in particular --------
    let mut secrets = secrets_in(&doc);
    if !secrets.is_empty() {
        let again = read(client, url)
            .await
            .map(|d| secrets_in(&d))
            .unwrap_or_default();
        secrets.retain(|k| again.contains(k));
    }
    if !secrets.is_empty() {
        let mut names = secrets.clone();
        names.sort();
        names.dedup();
        return Some(
            Finding::new(
                "plessor-exposure",
                "excessive_exposure",
                "Credentials returned to an unauthenticated request",
                "critical",
                url,
            )
            .method("GET")
            .location("endpoint")
            .describe(format!(
                "This endpoint answered a request carrying no credentials with a body containing \
                 {} ({} occurrence(s)). Whatever else is true of the authorization model, secrets \
                 of this kind must never appear in a response, and an endpoint that serves them to \
                 anonymous callers is a disclosure of every account it covers (OWASP API3: \
                 Excessive Data Exposure).",
                names.join(", "),
                secrets.len()
            ))
            .build(),
        );
    }

    // --- 2. two identifiers, two people -------------------------------------
    let personal = people_in(&doc);

    // Nothing personal came back. Before concluding the endpoint is safe, check
    // whether we simply asked for a record that does not exist: a spec-declared
    // path parameter arrives filled with a made-up sample. If the collection
    // names real identifiers, read two of them and compare those instead.
    if personal.is_empty() {
        let mut positions: Vec<usize> = declared.to_vec();
        positions.extend(alternatives.iter().map(|(i, _)| *i));
        positions.sort_unstable();
        positions.dedup();
        for idx in positions {
            let ids = learn_identifiers(client, url, idx).await;
            if ids.len() < 2 {
                continue;
            }
            for pair in ids.windows(2) {
                let (Some(ua), Some(ub)) = (
                    with_segment(url, idx, &pair[0]),
                    with_segment(url, idx, &pair[1]),
                ) else {
                    continue;
                };
                let (Some(da), Some(db)) = (read(client, &ua).await, read(client, &ub).await)
                else {
                    continue;
                };
                let (pa, pb) = (people_in(&da), people_in(&db));
                let mut fields = two_people(client, (&ua, &pa), (&ub, &pb)).await;
                if fields.is_empty() {
                    continue;
                }
                fields.sort();
                return Some(
                    Finding::new(
                        "plessor-exposure",
                        "excessive_exposure",
                        "Personal records readable without authentication, by identifier",
                        "high",
                        &ua,
                    )
                    .method("GET")
                    .location("path")
                    .describe(format!(
                        "The collection at this path names its own members, and reading two of \
                         them with no credentials returned two different people's records: {} \
                         differ between `{ua}` and `{ub}`. One record could belong to the caller; \
                         two cannot. Anyone who can list the collection can then read every \
                         record in it (OWASP API3: Excessive Data Exposure).",
                        fields.join(", ")
                    ))
                    .build(),
                );
            }
        }
        return None;
    }

    // Observed values first; a declared position with no observed alternative
    // falls back to numeric neighbours.
    let mut candidates: Vec<(usize, Vec<String>)> = alternatives.to_vec();
    let segs: Vec<&str> = url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url)
        .split('?')
        .next()
        .unwrap_or("")
        .split('/')
        .collect();
    for d in declared {
        if candidates.iter().any(|(i, _)| i == d) {
            continue;
        }
        // `segs` here counts the host as element 0, which is how the path
        // indices elsewhere are numbered.
        if let Some(cur) = segs.get(*d) {
            let n = neighbours(cur);
            if !n.is_empty() {
                candidates.push((*d, n));
            }
        }
    }

    for (idx, values) in &candidates {
        for alt in values {
            let Some(other) = with_segment(url, *idx, alt) else {
                continue;
            };
            if other == url {
                continue;
            }
            let Some(doc2) = read(client, &other).await else {
                continue;
            };
            let personal2 = people_in(&doc2);
            let mut fields = two_people(client, (url, &personal), (&other, &personal2)).await;
            if fields.is_empty() {
                continue;
            }
            fields.sort();
            return Some(
                Finding::new(
                    "plessor-exposure",
                    "excessive_exposure",
                    "Personal records readable without authentication, by identifier",
                    "high",
                    url,
                )
                .method("GET")
                .location("path")
                .describe(format!(
                    "Two different identifiers at the same position in this path returned two \
                     different people's records to requests carrying no credentials: {} differ \
                     between `{url}` and `{other}`. One record could belong to the caller; two \
                     cannot. The endpoint serves arbitrary users' data to anonymous callers, so \
                     the whole user table is enumerable by anyone who can guess or iterate the \
                     identifier (OWASP API3: Excessive Data Exposure, and API1 where the data is \
                     meant to be owner-scoped).",
                    fields.join(", ")
                ))
                .build(),
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn finds_personal_fields_inside_nested_documents() {
        let doc = json!({"users": [
            {"username": "a", "email": "a@x.test"},
            {"username": "b", "email": "b@x.test"}
        ]});
        assert_eq!(people_in(&doc).len(), 2);
    }

    #[test]
    fn a_config_document_is_not_personal_data() {
        // mirage's bait: config-shaped, fictional, and nobody's record.
        let doc = json!({"env": "production", "api_key": "not-a-real-key-0000",
                         "database_url": "postgres://user:pass@localhost/none",
                         "debug": false});
        assert!(people_in(&doc).is_empty());
        assert!(
            secrets_in(&doc).is_empty(),
            "api_key/database_url are not per-person secrets"
        );
    }

    #[test]
    fn the_same_record_twice_is_not_two_people() {
        let a = vec![("email".to_string(), "a@x.test".to_string())];
        let same = a.clone();
        assert!(differing(&a, &same).is_empty());
        let b = vec![("email".to_string(), "b@x.test".to_string())];
        assert_eq!(differing(&a, &b), vec!["email".to_string()]);
    }

    #[test]
    fn a_numeric_id_has_neighbours_and_a_username_does_not() {
        assert_eq!(neighbours("7"), vec!["8".to_string(), "6".to_string()]);
        assert_eq!(neighbours("0"), vec!["1".to_string()]);
        assert!(neighbours("alice").is_empty());
    }

    #[test]
    fn segment_substitution_keeps_the_query() {
        assert_eq!(
            with_segment("http://h/users/v1/name1?x=1", 3, "name2").unwrap(),
            "http://h/users/v1/name2?x=1"
        );
        assert!(with_segment("http://h/users", 9, "z").is_none());
    }

    #[test]
    fn a_secret_is_judged_by_its_value() {
        let bcrypt = "$2b$12$KIXQ4S9mZ1b2e5n0rXb1uO8m3Cq7l0hYw2Vd6fT5sR4pN1aB9cE8G";
        for doc in [
            json!({"password": bcrypt}),
            json!({"password_hash": "5f4dcc3b5aa765d61d8327deb882cf99"}),
            json!({"hashed_password": "pbkdf2_sha256$600000$c2FsdA$8b1a9953c4611296a827abf8c47804d7"}),
            json!({"password": "W6ph5Mm5Pz8GgiULbPgzG37mj9g="}),
            // VAmPI's debug endpoint, which keeps them in plain text.
            json!({"users": [{"username": "name1", "email": "mail1@mail.com", "password": "pass1"}]}),
            json!({"email": "ann@corp.test", "password": "letmein"}),
            json!({"id": 2, "email": "ann@example.com", "password": "letmein"}),
            json!({"username": "admin", "password": "admin123"}),
            json!({"users": [{"email": "ann@example.com", "password": "Summer24!"}]}),
            json!({"data": [{"id": "7", "attributes": {"passwd": "summer24"}}]}),
            json!({"ssn": "123-45-6780"}),
            json!({"passport_number": "K1234567"}),
            json!({"credit_card": "4539 1488 0343 6467"}),
            json!({"card_number": 4539148803436467u64, "cvv": "123"}),
            json!({"id": 3, "cvv": 123}),
        ] {
            assert!(!secrets_in(&doc).is_empty(), "{doc}");
        }
        for doc in [
            json!({"login": {"password": "Password"}}),
            json!({"login": {"username": "Benutzername", "email": "E-Mail", "password": "Passwort"}}),
            json!({"placeholder": {"email": "you@example.com", "password": "Passwort"}}),
            json!({"placeholder": {"email": "vous@mail.Example.org", "password": "motdepasse"}}),
            json!({"password": "Must be at least 8 characters"}),
            json!({"username": "required|min:3", "password": "required|min:8"}),
            json!({"id": 4, "password": "min:8"}),
            json!({"email": "ann@corp.test", "password": "********"}),
            json!({"email": "ann@corp.test", "password": "[FILTERED]"}),
            json!({"id": 4, "email": "ann@corp.test", "password": "string"}),
            json!({"id": 4, "password": 8}),
            json!({"password_hash": "Password hash"}),
            json!({"password": "auth.login.fields.password.placeholder1"}),
            json!({"components": {"schemas": {"Login": {"example":
                {"email": "ann@corp.test", "password": "hunter2"}}}}}),
            json!({"ssn": "XXX-XX-6789"}),
            json!({"ssn": "Social security number"}),
            json!({"card_number": "1234 5678 9012 3456", "cvv": "123"}),
            json!({"card_number": "Card number", "cvv": "CVV"}),
        ] {
            assert_eq!(secrets_in(&doc), Vec::<String>::new(), "{doc}");
        }
    }

    #[test]
    fn a_record_is_a_persons_only_when_it_says_who() {
        for doc in [
            json!({"username": "ann", "email": "ann@corp.test"}),
            json!({"id": 1, "first_name": "Ann", "address": "1 High St"}),
            json!({"data": {"id": "1", "attributes": {"last_name": "Lee"}}}),
            json!({"full_name": "Ann Lee", "phone": "+44 20 7946 0958"}),
            json!({"date_of_birth": "1990-04-01"}),
        ] {
            assert!(!people_in(&doc).is_empty(), "{doc}");
        }
        for doc in [
            json!({"id": 1, "name": "Riverside", "address": "1 High St", "phone": "020 7946 0958"}),
            json!({"first_name": "Vorname", "last_name": "Nachname", "email": "E-Mail"}),
            json!({"id": 1, "zip": "10115", "street": "Main St"}),
        ] {
            assert_eq!(people_in(&doc), Vec::new(), "{doc}");
        }
    }

    #[test]
    fn two_branches_of_one_mailbox_are_not_two_people() {
        let at = |street: &str| {
            people_in(&json!({"id": 1, "email": "info@shop.test", "address": street}))
        };
        assert!(differing(&at("1 High St"), &at("2 Low St")).is_empty());
    }

    /// A target that answers each path with what `answer` makes of it and of how many
    /// requests came before.
    async fn target(answer: fn(&str, usize) -> Value) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for n in 0.. {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 8192];
                let len = sock.read(&mut buf).await.unwrap_or(0);
                let said = String::from_utf8_lossy(&buf[..len]).into_owned();
                let body = answer(said.split(' ').nth(1).unwrap_or(""), n).to_string();
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            }
        });
        base
    }

    /// The severity `probe` reports for `path` on a target that answers with `answer`.
    async fn severity(answer: fn(&str, usize) -> Value, path: &str) -> Option<String> {
        let base = target(answer).await;
        let egress = transport::Egress::Inherit;
        let client = crate::probe::build_client(crate::probe::ClientOpts {
            evasive: false,
            identify: None,
            auth: None,
            target: &base,
            timeout_ms: 3000,
            min_timeout_ms: 0,
            block_internal: false,
            egress: &egress,
            verify_certs: false,
        })
        .expect("client");
        let last = path.split('/').count() - 1;
        probe(&client, "GET", &format!("{base}{path}"), &[], &[last])
            .await
            .map(|f| f["severity"].as_str().unwrap_or("").to_string())
    }

    #[tokio::test]
    async fn a_label_is_not_reported_and_a_hash_or_two_people_are() {
        let labels = |_: &str, _| json!({"login": {"password": "Password"}});
        assert_eq!(severity(labels, "/locales/en.json").await, None);

        let hash =
            |_: &str, _| json!({"login": {"password": "$2b$12$KIXQ4S9mZ1b2e5n0rXb1uO8m3Cq7l0hYw"}});
        assert_eq!(severity(hash, "/me").await.as_deref(), Some("critical"));

        let shops = |p: &str, _| json!({"id": 1, "address": format!("{p} High St"), "phone": p});
        assert_eq!(severity(shops, "/stores/7").await, None);

        let users = |p: &str, _| json!({"email": format!("u{}@corp.test", p.replace('/', ""))});
        assert_eq!(severity(users, "/users/7").await.as_deref(), Some("high"));
    }

    /// What is answered once and not again is not a record.
    #[tokio::test]
    async fn values_made_up_for_each_request_are_not_reported() {
        let once = |_: &str, n: usize| match n {
            0 => json!({"password": "$2b$12$KIXQ4S9mZ1b2e5n0rXb1uO8m3Cq7l0hYw"}),
            _ => json!({"password": "Password"}),
        };
        assert_eq!(severity(once, "/sample").await, None);

        let random = |_: &str, n: usize| json!({"email": format!("u{n}@corp.test")});
        assert_eq!(severity(random, "/fake/7").await, None);
    }
}
