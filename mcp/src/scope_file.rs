//! The scope file: the one place traffic permission comes from.
//!
//! A person writes it, the server reads it once at start, and nothing the server does
//! writes it back. A model can ask what is in it (`get_scope`, `check_scope`) and
//! nothing else. So an instruction smuggled into a scanned page can at most get the
//! model to ask for a destination the file does not list, which the guard refuses.
//!
//! Parsing is strict on purpose. An unknown key is an error rather than a key
//! ignored, because `allow_privte = true` silently doing nothing is how a person ends
//! up believing a setting is in force when it is not. An entry the scope crate does
//! not understand stops the server, because running with four of five rules is
//! running with a fence the person did not write.

use cfx_scope::{Guard, Policy, Scope};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Written into `get_scope` when there is no file yet, so the person reading the
/// model's answer has something to copy.
pub(crate) const EXAMPLE: &str = r#"# Written by a person. crossfyre mcp reads this file when it starts and never writes it.
entries = ["app.example.com", "api.example.com:8443", "*.staging.example.com", "10.20.0.0/24"]
exclude = ["admin.staging.example.com", "*.corp.staging.example.com"]   # wins over entries
allow_writes = false                  # test_writes, and send_http_request writes (GET/HEAD/OPTIONS and GraphQL query POSTs are reads, unless they carry a GraphQL mutation)
allow_private = false                 # names that resolve to private, loopback or link-local addresses
max_concurrent_scans = 3              # 1..=10
max_scan_starts_per_hour = 20         # 1..=200
requests_per_second_per_host = 2      # 1..=20, every tool's requests to one host, scans included
max_parallel_per_host = 2             # 1..=20, requests open at once to one host, in every scan
# Only when a program caps volume: requests to the hosts above, ever and in any hour.
# Each request this server sends or paces counts, and what each scan sent as its engine
# counted it; once either is spent every traffic tool refuses. Unset means none.
# max_requests_total = 5000           # 1..=10000000
# max_requests_per_hour = 500         # 1..=1000000

# Only for a client that does not show you the authorisation question: your answer, by
# hand, for this list. `crossfyre mcp scope status` prints the list's list_sha256;
# editing the entries, exclude, allow_writes or allow_private voids it. These two lines
# go above every [table] line, such as [request_headers], or that table takes them in.
# authorised_by = "Your Name, 2026-12-12"
# authorised_list_sha256 = "<list_sha256 from crossfyre mcp scope status>"

# Only when a program asks for one: headers every request to these hosts carries.
# [request_headers]
# "X-HackerOne-Research" = "your-username"
"#;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeFile {
    #[serde(default)]
    entries: Option<Vec<String>>,
    #[serde(default)]
    exclude: Option<Vec<String>>,
    #[serde(default)]
    allow_writes: bool,
    #[serde(default)]
    allow_private: bool,
    #[serde(default = "d_concurrent")]
    max_concurrent_scans: u32,
    #[serde(default = "d_starts")]
    max_scan_starts_per_hour: u32,
    #[serde(default)]
    requests_per_second_per_host: Option<u32>,
    #[serde(default)]
    max_parallel_per_host: Option<u32>,
    #[serde(default)]
    max_requests_total: Option<u32>,
    #[serde(default)]
    max_requests_per_hour: Option<u32>,
    #[serde(default)]
    request_headers: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    authorised_by: Option<String>,
    #[serde(default)]
    authorised_list_sha256: Option<String>,
}
fn d_concurrent() -> u32 {
    3
}
fn d_starts() -> u32 {
    20
}
fn d_rate() -> u32 {
    2
}
fn d_parallel() -> u32 {
    2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeState {
    /// No file at the path. The server runs, and every traffic tool refuses.
    Missing,
    /// A file with no entries, or only blank ones. Same as missing.
    Empty,
    /// At least one entry, every one of which parsed.
    Loaded,
}

impl ScopeState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ScopeState::Missing => "missing",
            ScopeState::Empty => "empty",
            ScopeState::Loaded => "loaded",
        }
    }
}

/// The authorisation answer a person wrote in the file, for a client that answers the
/// question without showing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Statement {
    None,
    /// Written for the list this file holds now. `by` is who and when, as written.
    InForce {
        by: String,
    },
    /// Written for another list: the entries, exclusions, `allow_writes` or
    /// `allow_private` changed after it, so it answers for none of this one.
    Stale {
        by: String,
    },
}

impl Statement {
    /// As `get_scope`, `status` and the audit's start line show it.
    pub(crate) fn to_json(&self) -> serde_json::Value {
        match self {
            Statement::None => serde_json::json!({"state": "none"}),
            Statement::InForce { by } => serde_json::json!({"state": "in_force", "by": by}),
            Statement::Stale { by } => serde_json::json!({"state": "stale", "by": by}),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedScope {
    pub path: PathBuf,
    pub state: ScopeState,
    /// Of the raw bytes. `None` when there was no file.
    pub sha256: Option<String>,
    /// The non-blank entries, trimmed, as the person wrote them.
    pub entries: Vec<String>,
    /// The non-blank exclusions, trimmed, as the person wrote them, without a `!`. Each
    /// wins over every entry.
    pub exclude: Vec<String>,
    pub scope: Scope,
    /// Each entry parsed on its own, with every exclusion, so `check_scope` can say
    /// which rule matched.
    pub per_entry: Vec<(String, Scope)>,
    pub allow_writes: bool,
    pub allow_private: bool,
    pub max_concurrent_scans: u32,
    pub max_scan_starts_per_hour: u32,
    pub requests_per_second_per_host: u32,
    pub max_parallel_per_host: u32,
    /// The person wrote one of those two limits, rather than leaving both to the defaults.
    pub rate_written: bool,
    /// Requests to the hosts the entries admit, ever and in any hour, after which every
    /// traffic tool refuses. None unless the person wrote one.
    pub max_requests_total: Option<u32>,
    pub max_requests_per_hour: Option<u32>,
    /// Headers every request to the hosts in `entries` carries, from every tool. None
    /// unless the person wrote them, which they do when a program asks for them.
    pub request_headers: Vec<(String, String)>,
    /// Of what decides where traffic may go and what it may do there, which is what an
    /// authorisation statement answers for. See [`list_sha256`].
    pub list_sha256: String,
    pub statement: Statement,
    pub loaded_at: String,
}

impl LoadedScope {
    pub(crate) fn has_entries(&self) -> bool {
        self.state == ScopeState::Loaded
    }

    /// The entries and then the exclusions, marked `!`, as an engine is handed them, so
    /// a fence an engine keeps itself has the same holes as this server's.
    pub(crate) fn fence(&self) -> Vec<String> {
        self.entries
            .iter()
            .cloned()
            .chain(self.exclude.iter().map(|e| format!("!{e}")))
            .collect()
    }

    /// The guard every traffic tool goes through.
    ///
    /// Always `Restricted`. `Policy::from_entries` turns an empty list into
    /// `Unrestricted`, which is right for a proxy nobody has fenced yet and exactly
    /// wrong here, so it is never called: no entries means a guard that admits
    /// nothing, behind the `no_scope` refusal that comes first anyway.
    pub(crate) fn guard(&self) -> Arc<Guard> {
        Guard::new(Policy::Restricted(self.scope.clone()))
    }

    /// The hash the file on disk has now, or `None` if it is gone.
    pub(crate) fn current_sha256(&self) -> Option<String> {
        std::fs::read(&self.path).ok().map(|b| sha256_hex(&b))
    }

    /// What every engine scan and check is held to, per host: the file's rate and
    /// parallel limits, for the hosts its entries admit. Sent with each operation, and
    /// asked of the engine as an option it honours, so no engine runs one unheld.
    pub(crate) fn rate_cap(&self) -> serde_json::Value {
        serde_json::json!({
            "per_second": self.requests_per_second_per_host,
            "parallel": self.max_parallel_per_host,
            "hosts": self.fence(),
            "headers": self
                .request_headers
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::from(v.as_str())))
                .collect::<serde_json::Map<_, _>>(),
        })
    }

    /// What a Cloud launch leaves out of the rate limits a person wrote, for the questions
    /// about one and its result: the platform's start takes none, so its nodes keep to
    /// their own pace. None with no limit written, or no entries for one to hold.
    pub(crate) fn cloud_rate_note(&self) -> Option<&'static str> {
        (self.has_entries() && self.rate_written).then_some(
            "The scope file's requests_per_second_per_host and max_parallel_per_host hold local \
             scans only: a Cloud scan runs at the platform's own pace.",
        )
    }

    pub(crate) fn short_sha(&self) -> String {
        self.sha256
            .as_deref()
            .map(|s| s[..12.min(s.len())].to_string())
            .unwrap_or_else(|| "none".into())
    }
}

/// The hash an `authorised_by` statement is tied to: the entries and exclusions, each
/// sorted, and `allow_writes` and `allow_private`. Any change to those voids a statement,
/// since it could reach a destination or do something there the person did not answer
/// for. The rates, caps and headers are left out, so tuning them keeps it.
///
/// Not the file's own hash, which a statement inside the file cannot name.
pub(crate) fn list_sha256(
    entries: &[String],
    exclude: &[String],
    allow_writes: bool,
    allow_private: bool,
) -> String {
    let sorted = |l: &[String]| {
        let mut v = l.to_vec();
        v.sort();
        v.dedup();
        v
    };
    // An array, not an object: the order of an object's keys would follow whatever
    // serde_json features the build unifies, and a person's written hash must not.
    let canon = serde_json::json!([
        "crossfyre scope list 1",
        sorted(entries),
        sorted(exclude),
        allow_writes,
        allow_private,
    ]);
    sha256_hex(canon.to_string().as_bytes())
}

/// The two `authorised_` keys, checked. One without the other, a name without a date,
/// or a hash that is not one is an error, so a person never believes an answer is in
/// force that the server could not read.
fn statement(by: Option<String>, sha: Option<String>, list: &str) -> Result<Statement, String> {
    let (by, sha) = match (by, sha) {
        (None, None) => return Ok(Statement::None),
        (Some(_), None) => {
            return Err(format!(
                "authorised_by needs authorised_list_sha256 next to it, the hash of the list \
                 it answers for, which for this file is {list}"
            ));
        }
        (None, Some(_)) => {
            return Err(
                "authorised_list_sha256 needs authorised_by next to it, saying who \
                        answered and when, as \"<your name>, <YYYY-MM-DD>\""
                    .into(),
            );
        }
        // Checked as written, before any trimming, since it is printed as written.
        (Some(b), _) if b.chars().any(cfx_untrusted::hidden) => {
            return Err(format!(
                "authorised_by = {b:?} has a character in it that does not print, such as a \
                 control, direction or zero-width one; write it as \"<your name>, <YYYY-MM-DD>\" \
                 in plain text"
            ));
        }
        (Some(b), Some(s)) => (b.trim().to_string(), s.trim().to_ascii_lowercase()),
    };
    let written = by.rsplit_once(',').is_some_and(|(name, date)| {
        let name = name.trim();
        !name.is_empty()
            && name.chars().count() <= 100
            && !name.contains(['<', '>'])
            && plain_date(date.trim())
    });
    if !written {
        return Err(format!(
            "authorised_by = {by:?} is not \"<your name>, <YYYY-MM-DD>\""
        ));
    }
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "authorised_list_sha256 is not a sha256 in hex; for this file it is {list}"
        ));
    }
    Ok(if sha == list {
        Statement::InForce { by }
    } else {
        Statement::Stale { by }
    })
}

/// `YYYY-MM-DD` and nothing else: four digits, two and two, that make a real date. chrono
/// on its own also takes a sign, a fifth digit and one-digit months and days.
fn plain_date(d: &str) -> bool {
    let b = d.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                *c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        && chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").is_ok()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn bounded(name: &str, v: u32, lo: u32, hi: u32) -> Result<u32, String> {
    if (lo..=hi).contains(&v) {
        Ok(v)
    } else {
        Err(format!("{name} = {v} is outside {lo}..={hi}"))
    }
}

/// Another local user able to write the file, or its directory, can widen the scope:
/// through the group or everyone write bit, or by owning it. Root is the one other
/// owner accepted, since root can write anything anyway.
#[cfg(unix)]
fn others_can_write(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    std::fs::metadata(path)
        .map(|m| m.mode() & 0o022 != 0 || (m.uid() != me && m.uid() != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn others_can_write(_: &Path) -> bool {
    false
}

/// Read and check the scope file. Every error names the file and what is wrong with
/// it, and is a reason not to start.
pub(crate) fn load(path: &Path) -> Result<LoadedScope, String> {
    let shown = path.display();
    // The directory the path is in, and the one the file really lives in when the
    // path is a link: whoever can write either can put another file in its place.
    let real = std::fs::canonicalize(path).ok();
    for dir in [path.parent(), real.as_deref().and_then(Path::parent)]
        .into_iter()
        .flatten()
    {
        if others_can_write(dir) {
            return Err(format!(
                "the directory holding the scope file, {}, is writable by other users or \
                 belongs to someone else, who could widen the scope; make it yours and remove \
                 that permission (chmod go-w)",
                dir.display()
            ));
        }
    }
    let loaded_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let base = |state| LoadedScope {
        path: path.to_path_buf(),
        state,
        sha256: None,
        entries: Vec::new(),
        exclude: Vec::new(),
        scope: Scope::default(),
        per_entry: Vec::new(),
        allow_writes: false,
        allow_private: false,
        max_concurrent_scans: d_concurrent(),
        max_scan_starts_per_hour: d_starts(),
        requests_per_second_per_host: d_rate(),
        max_parallel_per_host: d_parallel(),
        rate_written: false,
        max_requests_total: None,
        max_requests_per_hour: None,
        request_headers: Vec::new(),
        list_sha256: list_sha256(&[], &[], false, false),
        statement: Statement::None,
        loaded_at: loaded_at.clone(),
    };
    let raw = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(base(ScopeState::Missing));
        }
        Err(e) => return Err(format!("could not read the scope file {shown}: {e}")),
    };
    if others_can_write(path) {
        return Err(format!(
            "the scope file {shown} is writable by other users or belongs to someone else, who \
             could widen the scope; make it yours and remove that permission (chmod go-w)"
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| format!("the scope file {shown} is not UTF-8 text"))?;
    let file: ScopeFile =
        toml::from_str(text).map_err(|e| format!("the scope file {shown} is not valid: {e}"))?;

    let mut out = base(ScopeState::Empty);
    out.sha256 = Some(sha256_hex(&raw));
    out.allow_writes = file.allow_writes;
    out.allow_private = file.allow_private;
    let check = |r: Result<u32, String>| r.map_err(|e| format!("the scope file {shown}: {e}"));
    out.max_concurrent_scans = check(bounded(
        "max_concurrent_scans",
        file.max_concurrent_scans,
        1,
        10,
    ))?;
    out.max_scan_starts_per_hour = check(bounded(
        "max_scan_starts_per_hour",
        file.max_scan_starts_per_hour,
        1,
        200,
    ))?;
    out.requests_per_second_per_host = check(bounded(
        "requests_per_second_per_host",
        file.requests_per_second_per_host.unwrap_or_else(d_rate),
        1,
        20,
    ))?;
    out.max_parallel_per_host = check(bounded(
        "max_parallel_per_host",
        file.max_parallel_per_host.unwrap_or_else(d_parallel),
        1,
        20,
    ))?;
    out.rate_written =
        file.requests_per_second_per_host.is_some() || file.max_parallel_per_host.is_some();
    out.max_requests_total = file
        .max_requests_total
        .map(|v| check(bounded("max_requests_total", v, 1, 10_000_000)))
        .transpose()?;
    out.max_requests_per_hour = file
        .max_requests_per_hour
        .map(|v| check(bounded("max_requests_per_hour", v, 1, 1_000_000)))
        .transpose()?;
    out.request_headers = file
        .request_headers
        .unwrap_or_default()
        .into_iter()
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    // A key written after the `[request_headers]` line belongs to that table, so the
    // answer's two keys there would be no answer at all, and a header carrying the
    // person's name to every host.
    if let Some((k, _)) = out.request_headers.iter().find(|(k, _)| {
        let k = k.to_ascii_lowercase();
        k == "authorised_by" || k == "authorised_list_sha256"
    }) {
        return Err(format!(
            "the scope file {shown} has {k:?} under [request_headers], where it would be sent \
             to every host as a header and answer nothing; move the authorised_by and \
             authorised_list_sha256 lines above the first [table] line in the file"
        ));
    }
    transport::limit::check_headers(&out.request_headers)
        .map_err(|e| format!("the scope file {shown}: request_headers: {e}"))?;

    let listed = |list: Option<Vec<String>>| -> Vec<String> {
        list.unwrap_or_default()
            .iter()
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())
            .collect()
    };
    let entries = listed(file.entries);
    let exclude = listed(file.exclude);
    // `!` belongs to the engines' form of the list. In the file, `exclude` says it, and
    // an entry written with one would mean the opposite of where it sits.
    let marked: Vec<String> = entries
        .iter()
        .chain(&exclude)
        .filter(|e| e.starts_with('!'))
        .map(|e| format!("{e:?}"))
        .collect();
    if !marked.is_empty() {
        return Err(format!(
            "the scope file {shown} writes {} with a `!`; list a destination to keep out \
             under `exclude`, without one",
            marked.join(", ")
        ));
    }
    out.exclude = exclude;
    out.list_sha256 = list_sha256(&entries, &out.exclude, out.allow_writes, out.allow_private);
    out.statement = statement(
        file.authorised_by,
        file.authorised_list_sha256,
        &out.list_sha256,
    )
    .map_err(|e| format!("the scope file {shown}: {e}"))?;
    if entries.is_empty() {
        return Ok(out);
    }
    let all: Vec<String> = entries
        .iter()
        .cloned()
        .chain(out.exclude.iter().map(|e| format!("!{e}")))
        .collect();
    let (scope, refused) = cfx_scope::parse(&all);
    if !refused.is_empty() {
        let named: Vec<String> = refused.iter().map(|e| format!("{e:?}")).collect();
        return Err(format!(
            "the scope file {shown} has entries that are not destinations: {}. An entry is a \
             host, host:port, *.domain with no port or an address range such as 10.0.0.0/24, \
             an IPv4 address is written as four decimal numbers without leading zeros, and a \
             name with letters outside ASCII in its xn-- form; nothing was \
             started, so fix or remove these and start again",
            named.join(", ")
        ));
    }
    let exclusions: Vec<String> = out.exclude.iter().map(|e| format!("!{e}")).collect();
    out.per_entry = entries
        .iter()
        .map(|e| {
            let one: Vec<String> = std::iter::once(e.clone())
                .chain(exclusions.iter().cloned())
                .collect();
            (e.clone(), cfx_scope::parse(&one).0)
        })
        .collect();
    out.scope = scope;
    out.entries = entries;
    out.state = ScopeState::Loaded;
    Ok(out)
}

#[cfg(test)]
mod unit {
    use super::*;
    use crate::tests::support::TempDir;

    fn write(dir: &TempDir, text: &str) -> PathBuf {
        let p = dir.path().join("scope.toml");
        crate::tests::support::write_private(&p, text);
        p
    }

    #[test]
    fn a_full_file_parses() {
        let d = TempDir::new();
        let p = write(&d, EXAMPLE);
        let s = load(&p).unwrap();
        assert_eq!(s.state, ScopeState::Loaded);
        assert_eq!(s.entries.len(), 4);
        assert_eq!(s.per_entry.len(), 4);
        assert_eq!(s.max_concurrent_scans, 3);
        assert!(!s.allow_writes && !s.allow_private);
        assert_eq!(
            s.sha256.as_deref(),
            Some(sha256_hex(EXAMPLE.as_bytes()).as_str())
        );
        assert!(s.guard().is_restricted());
    }

    #[test]
    fn an_unknown_key_is_an_error() {
        let d = TempDir::new();
        let p = write(&d, "entries = [\"a.test\"]\nallow_privte = true\n");
        let e = load(&p).unwrap_err();
        assert!(e.contains("allow_privte"), "{e}");
    }

    #[test]
    fn an_entry_that_does_not_parse_is_named_and_stops_the_start() {
        let d = TempDir::new();
        let p = write(
            &d,
            "entries = [\"a.test\", \"not a host\", \"https://b.test/x\"]\n",
        );
        let e = load(&p).unwrap_err();
        assert!(e.contains("\"not a host\""), "{e}");
        assert!(e.contains("\"https://b.test/x\""), "{e}");
    }

    #[test]
    fn blank_or_absent_entries_are_empty_and_missing_is_missing() {
        let d = TempDir::new();
        let p = write(&d, "entries = [\"\", \"  \"]\n");
        let s = load(&p).unwrap();
        assert_eq!(s.state, ScopeState::Empty);
        assert!(s.guard().is_restricted());
        assert!(
            !s.guard()
                .admit("anything.test", 80, cfx_scope::Point::Request, None)
        );

        let p = write(&d, "allow_writes = true\n");
        assert_eq!(load(&p).unwrap().state, ScopeState::Empty);

        let s = load(&d.path().join("absent.toml")).unwrap();
        assert_eq!(s.state, ScopeState::Missing);
        assert!(s.guard().is_restricted());
        assert!(s.sha256.is_none());
    }

    #[test]
    fn exclusions_are_read_and_win_over_the_entries() {
        let d = TempDir::new();
        let p = write(
            &d,
            "entries = [\"*.a.test\"]\nexclude = [\" admin.a.test \", \"\", \"*.corp.a.test\"]\n",
        );
        let s = load(&p).unwrap();
        assert_eq!(s.exclude, ["admin.a.test", "*.corp.a.test"]);
        assert_eq!(s.fence(), ["*.a.test", "!admin.a.test", "!*.corp.a.test"]);
        assert!(s.scope.admits("api.a.test", Some(443)));
        assert!(!s.scope.admits("admin.a.test", Some(443)));
        assert!(!s.per_entry[0].1.admits("x.corp.a.test", Some(443)));
        // A name written with the dot that ends it is the same name.
        let s = load(&write(
            &d,
            "entries = [\"*.a.test\"]\nexclude = [\"admin.a.test.\"]\n",
        ))
        .unwrap();
        assert!(s.scope.admits("api.a.test", Some(443)));
        assert!(!s.scope.admits("admin.a.test", Some(443)));
    }

    #[test]
    fn an_exclusion_that_is_not_a_destination_or_a_bang_in_the_file_stops_the_server() {
        let d = TempDir::new();
        for (text, named) in [
            (
                "entries = [\"a.test\"]\nexclude = [\"https://b.test/\"]\n",
                "https://b.test/",
            ),
            (
                "entries = [\"*.a.test\"]\nexclude = [\"*.a.test:8443\"]\n",
                "*.a.test:8443",
            ),
            (
                "entries = [\"10.0.0.0/24\"]\nexclude = [\"010.0.0.5\"]\n",
                "010.0.0.5",
            ),
            (
                "entries = [\"10.0.0.0/24\"]\nexclude = [\"10.0.0.5-20\"]\n",
                "10.0.0.5-20",
            ),
            ("entries = [\"*.a.test\", \"!b.a.test\"]\n", "!b.a.test"),
            (
                "entries = [\"*.a.test\"]\nexclude = [\"!b.a.test\"]\n",
                "!b.a.test",
            ),
        ] {
            let e = load(&write(&d, text)).unwrap_err();
            assert!(e.contains(named), "{text}: {e}");
        }
    }

    #[test]
    fn request_headers_are_read_and_a_header_that_cannot_be_one_stops_the_server() {
        let d = TempDir::new();
        let p = write(
            &d,
            "entries = [\"a.test\"]\n[request_headers]\n\"X-HackerOne-Research\" = \" me \"\n",
        );
        let s = load(&p).unwrap();
        assert_eq!(
            s.request_headers,
            [("X-HackerOne-Research".to_string(), "me".to_string())]
        );
        assert!(
            load(&write(&d, "entries = [\"a.test\"]\n"))
                .unwrap()
                .request_headers
                .is_empty()
        );
        for bad in [
            "\"Authorization\" = \"Bearer x\"",
            "\"Cookie\" = \"a=b\"",
            "\"User-Agent\" = \"x\"",
            "\"Bad Name\" = \"x\"",
        ] {
            let p = write(
                &d,
                &format!("entries = [\"a.test\"]\n[request_headers]\n{bad}\n"),
            );
            assert!(load(&p).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn a_statement_answers_for_its_own_list_and_any_widening_voids_it() {
        let d = TempDir::new();
        let list = |e: &[&str], x: &[&str], w: bool, p: bool| {
            let s = |l: &[&str]| l.iter().map(|v| v.to_string()).collect::<Vec<_>>();
            list_sha256(&s(e), &s(x), w, p)
        };
        let sha = list(&["a.test", "*.b.test"], &["x.b.test"], false, false);
        // The keys first, since a `[request_headers]` table would take them in.
        let file = |body: &str| {
            format!(
                "authorised_by = \"Ann Example, 2026-12-12\"\n\
                 authorised_list_sha256 = \"{}\"\n{body}\n",
                sha.to_uppercase()
            )
        };
        let base = "entries = [\"a.test\", \"*.b.test\"]\nexclude = [\"x.b.test\"]";
        let s = load(&write(&d, &file(base))).unwrap();
        assert_eq!(s.list_sha256, sha);
        assert_eq!(
            s.statement,
            Statement::InForce {
                by: "Ann Example, 2026-12-12".into()
            }
        );

        // Order, blanks, rates, caps and headers are not what it answers for.
        for same in [
            "entries = [\"*.b.test\", \" a.test \", \"\"]\nexclude = [\"x.b.test\"]",
            &format!("{base}\nrequests_per_second_per_host = 5\nmax_parallel_per_host = 4"),
            &format!("{base}\n[request_headers]\n\"X-Research\" = \"me\""),
        ] {
            let st = load(&write(&d, &file(same))).unwrap().statement;
            assert!(matches!(st, Statement::InForce { .. }), "{same}: {st:?}");
        }
        for wider in [
            "entries = [\"a.test\", \"*.b.test\", \"c.test\"]\nexclude = [\"x.b.test\"]",
            "entries = [\"a.test\", \"*.b.test\"]",
            &format!("{base}\nallow_writes = true"),
            &format!("{base}\nallow_private = true"),
        ] {
            let st = load(&write(&d, &file(wider))).unwrap().statement;
            assert!(matches!(st, Statement::Stale { .. }), "{wider}: {st:?}");
        }
        assert_eq!(load(&write(&d, base)).unwrap().statement, Statement::None);
    }

    /// People write this hash into their files, so its form is a contract: a change
    /// voids every answer written.
    #[test]
    fn the_list_hash_has_one_form() {
        let s = |l: &[&str]| l.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let canon = r#"["crossfyre scope list 1",["*.b.test","a.test"],["x.b.test"],false,true]"#;
        assert_eq!(
            list_sha256(
                &s(&["a.test", "*.b.test", "a.test"]),
                &s(&["x.b.test"]),
                false,
                true
            ),
            sha256_hex(canon.as_bytes())
        );
    }

    #[test]
    fn a_statement_the_server_cannot_read_stops_it() {
        let d = TempDir::new();
        let sha = "0".repeat(64);
        for (keys, named) in [
            (
                "authorised_by = \"Ann, 2026-12-12\"".to_string(),
                "authorised_list_sha256",
            ),
            (
                format!("authorised_list_sha256 = \"{sha}\""),
                "authorised_by",
            ),
            (
                format!("authorised_by = \"Ann\"\nauthorised_list_sha256 = \"{sha}\""),
                "YYYY-MM-DD",
            ),
            (
                format!("authorised_by = \", 2026-12-12\"\nauthorised_list_sha256 = \"{sha}\""),
                "YYYY-MM-DD",
            ),
            (
                format!(
                    "authorised_by = \"<your name>, 2026-12-12\"\n\
                     authorised_list_sha256 = \"{sha}\""
                ),
                "YYYY-MM-DD",
            ),
            (
                format!("authorised_by = \"Ann, 2026-13-01\"\nauthorised_list_sha256 = \"{sha}\""),
                "YYYY-MM-DD",
            ),
            (
                "authorised_by = \"Ann, 2026-12-12\"\nauthorised_list_sha256 = \"abc123\"".into(),
                "not a sha256",
            ),
        ] {
            let e = load(&write(&d, &format!("entries = [\"a.test\"]\n{keys}\n"))).unwrap_err();
            assert!(e.contains(named), "{keys}: {e}");
        }
    }

    /// TOML puts a key written below `[request_headers]` into that table, where the
    /// answer would be a header naming the person on every request and no answer at all.
    #[test]
    fn the_answer_under_request_headers_stops_the_server_and_the_example_puts_it_above() {
        let d = TempDir::new();
        let sha = "0".repeat(64);
        for key in ["authorised_by", "Authorised_By", "AUTHORISED_LIST_SHA256"] {
            let text = format!(
                "entries = [\"a.test\"]\n[request_headers]\n\"X-HackerOne-Research\" = \"me\"\n\
                 {key} = \"Ann, 2026-12-12\"\n"
            );
            let e = load(&write(&d, &text)).unwrap_err();
            assert!(e.contains("above the first [table] line"), "{key}: {e}");
        }
        let both = format!(
            "entries = [\"a.test\"]\n[request_headers]\n\"X-HackerOne-Research\" = \"me\"\n\
             authorised_by = \"Ann, 2026-12-12\"\nauthorised_list_sha256 = \"{sha}\"\n"
        );
        assert!(load(&write(&d, &both)).is_err());

        // The example with every commented line written in, in the order it gives.
        let filled: String = EXAMPLE
            .lines()
            .map(|l| match l.strip_prefix("# ") {
                Some(rest)
                    if rest.starts_with("authorised_")
                        || rest.starts_with("[request_headers]")
                        || rest.starts_with("\"X-HackerOne") =>
                {
                    rest.replace("<list_sha256 from crossfyre mcp scope status>", &sha)
                }
                _ => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        let s = load(&write(&d, &filled)).unwrap();
        assert_eq!(
            s.statement,
            Statement::Stale {
                by: "Your Name, 2026-12-12".into()
            }
        );
        assert_eq!(
            s.request_headers,
            [(
                "X-HackerOne-Research".to_string(),
                "your-username".to_string()
            )]
        );
    }

    /// `authorised_by` is printed as written, by `crossfyre mcp scope status` and at
    /// start, so a character that hides or reorders text is refused wherever it is, and
    /// the date is the one form the instructions give.
    #[test]
    fn an_answer_with_a_hidden_character_or_a_loose_date_stops_the_server() {
        let d = TempDir::new();
        let sha = "0".repeat(64);
        let load_by = |by: &str| {
            load(&write(
                &d,
                &format!(
                    "entries = [\"a.test\"]\nauthorised_by = \"{by}\"\n\
                     authorised_list_sha256 = \"{sha}\"\n"
                ),
            ))
        };
        for by in [
            "Ann\\r, 2026-12-12",
            "Ann, 2026-12-12\\n",
            "\\tAnn, 2026-12-12",
            "Ann\\u061C, 2026-12-12",
            "Ann\\u200B, 2026-12-12",
            "Ann\\u200D, 2026-12-12",
            "Ann\\u200E, 2026-12-12",
            "Ann\\u200F, 2026-12-12",
            "Ann\\u202A, 2026-12-12",
            "Ann\\u202E, 2026-12-12",
            "\\u2066Ann, 2026-12-12",
            "Ann\\u2069, 2026-12-12",
            "Ann\\u2060, 2026-12-12",
            "\\uFEFFAnn, 2026-12-12",
            "Ann\\u2028, 2026-12-12",
            "Ann\\u2029, 2026-12-12",
            "An\\u00ADn, 2026-12-12",
            "Ann\\U000E0041, 2026-12-12",
            "Ann\\U000E007F, 2026-12-12",
            "Ann, +2026-12-12",
            "Ann, 2026-1-2",
            "Ann, -0001-01-01",
            "Ann, 12026-12-12",
            "Ann, 2026-12-1",
            "Ann, 2026/12/12",
        ] {
            let e = load_by(by).unwrap_err();
            assert!(e.contains("YYYY-MM-DD"), "{by}: {e}");
        }
        for by in [" Ann Example ,  2026-12-12 ", "Zoë Ångström, 2026-02-28"] {
            let st = load_by(by).unwrap().statement;
            assert!(matches!(st, Statement::Stale { .. }), "{by}: {st:?}");
        }
    }

    #[test]
    fn bounds_are_enforced() {
        let d = TempDir::new();
        for bad in [
            "max_concurrent_scans = 0",
            "max_concurrent_scans = 11",
            "max_scan_starts_per_hour = 201",
            "requests_per_second_per_host = 0",
            "requests_per_second_per_host = 21",
            "max_parallel_per_host = 0",
            "max_parallel_per_host = 21",
            "max_requests_total = 0",
            "max_requests_total = 10000001",
            "max_requests_total = -1",
            "max_requests_per_hour = 0",
            "max_requests_per_hour = 1000001",
        ] {
            let p = write(&d, &format!("entries = [\"a.test\"]\n{bad}\n"));
            assert!(load(&p).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn a_request_budget_is_read_and_none_is_set_unless_written() {
        let d = TempDir::new();
        let s = load(&write(&d, EXAMPLE)).unwrap();
        assert_eq!(
            (s.max_requests_total, s.max_requests_per_hour),
            (None, None)
        );
        let p = write(
            &d,
            "entries = [\"a.test\"]\nmax_requests_total = 5000\nmax_requests_per_hour = 300\n",
        );
        let s = load(&p).unwrap();
        assert_eq!(s.max_requests_total, Some(5000));
        assert_eq!(s.max_requests_per_hour, Some(300));
        let s = load(&write(
            &d,
            "entries = [\"a.test\"]\nmax_requests_per_hour = 9\n",
        ))
        .unwrap();
        assert_eq!(
            (s.max_requests_total, s.max_requests_per_hour),
            (None, Some(9))
        );
    }

    #[test]
    fn bad_toml_is_an_error() {
        let d = TempDir::new();
        let p = write(&d, "entries = [\"a.test\"\n");
        assert!(load(&p).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_or_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = TempDir::new();
        let p = write(&d, "entries = [\"a.test\"]\n");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load(&p).unwrap_err().contains("writable by other users"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&p).is_ok());
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = load(&p).unwrap_err();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(e.contains("directory"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_or_directory_the_group_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = TempDir::new();
        let p = write(&d, "entries = [\"a.test\"]\n");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load(&p).unwrap_err().contains("other users"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&p).is_ok());
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let e = load(&p).unwrap_err();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(e.contains("directory"), "{e}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_into_a_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let shared = TempDir::new();
        let real = write(&shared, "entries = [\"a.test\"]\n");
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let mine = TempDir::new();
        let link = mine.path().join("scope.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let r = load(&link);
        std::fs::set_permissions(shared.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(r.unwrap_err().contains("other users"));
        assert!(load(&link).is_ok());
    }
}
