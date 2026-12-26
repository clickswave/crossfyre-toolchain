//! Masking secrets before they leave the machine in a result, or land in the audit.
//!
//! A response from a target is full of credentials that belong to somebody: session
//! cookies, bearer tokens, keys pasted into a config page. Results go to whatever
//! model the client uses, so they are masked by default, and `--no-redact` is the
//! person's call to make in their client config. The audit log is always masked,
//! because it outlives the session and is the file most likely to be copied
//! somewhere.
//!
//! This matches names and known formats, not meaning. It misses a secret with an
//! unremarkable name in an unremarkable format, and that limit is stated in the docs
//! rather than papered over.

use regex::Regex;
use std::sync::LazyLock;

pub(crate) const MASK: &str = "[redacted]";

/// Credential formats known by sight, by the label a masked one is shown with:
/// `[redacted:aws-access-key]`. A value hidden for its name that has one of these formats
/// as a whole is shown with its label too, so a plain `[redacted]` is a value that has
/// none of them. Each matches a credential and not a name for one, as `sk_live_key` and
/// `xoxb-token` are: a name holds the word its value is masked for.
const FORMATS: [(&str, &str); 6] = [
    ("jwt", r"eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*"),
    ("aws-access-key", r"AKIA[0-9A-Z]{16}"),
    ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("slack-token", r"xox[baprs]-[0-9][\w-]{9,}"),
    ("google-api-key", r"AIza[\w-]{35}"),
    ("stripe-secret-key", r"sk_live_[0-9A-Za-z]{16,}"),
];

/// Each format, anchored to match a whole value.
static WHOLE: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    FORMATS
        .iter()
        .map(|(kind, re)| {
            (
                *kind,
                Regex::new(&format!("^(?:{re})$")).expect("redaction pattern"),
            )
        })
        .collect()
});

/// A value hidden for its name that has no known format but looks generated.
const RANDOM: &str = "[redacted:random]";

/// What a value hidden for its name or its place is shown as: the label of a known
/// format it has as a whole, `[redacted:random]` when it looks generated, or
/// `[redacted]`.
pub(crate) fn hidden(value: &str) -> String {
    hidden_as(value, true, "")
}

/// The schemes kept when an `Authorization` value is masked. Any other first word may be
/// the credential itself, so it is masked with the rest.
const AUTH_SCHEMES: [&str; 11] = [
    "Basic",
    "Bearer",
    "Digest",
    "DPoP",
    "Negotiate",
    "NTLM",
    "OAuth",
    "Token",
    "ApiKey",
    "Hawk",
    "AWS4-HMAC-SHA256",
];

/// As [`hidden`], for a value found under `name`: an `Authorization` value keeps its
/// scheme, `Basic [redacted]`, which says how a request signs in and nothing of what with.
pub(crate) fn hidden_under(name: &str, value: &str) -> String {
    let name = name.trim();
    if ["authorization", "proxy-authorization"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
        && let Some((first, rest)) = value.trim().split_once([' ', '\t'])
        && let Some(scheme) = AUTH_SCHEMES.iter().find(|s| s.eq_ignore_ascii_case(first))
    {
        let lead = format!("{scheme} ");
        return format!("{lead}{}", hidden_as(rest, *scheme != "Bearer", &lead));
    }
    hidden(value)
}

/// As [`hidden`], and with `shape` false never `[redacted:random]`: a bearer token is a
/// credential whatever it looks like. A value that is one of the masks in [`SHOWN_AS`]
/// already, or one after `Bearer`, written by an earlier pattern or by the target, hides
/// nothing: it is kept as it is and not counted. Any other is counted as made, `lead`
/// written before it.
fn hidden_as(value: &str, shape: bool, lead: &str) -> String {
    let v = value.trim();
    if is_mask(v) || v.strip_prefix("Bearer ").is_some_and(is_mask) {
        return v.to_string();
    }
    let out = match WHOLE.iter().find(|(_, re)| re.is_match(v)) {
        Some((kind, _)) => format!("[redacted:{kind}]"),
        None if shape && looks_generated(v) => RANDOM.to_string(),
        None => MASK.to_string(),
    };
    made(&format!("{lead}{out}"));
    out
}

/// A value that looks machine-made: 16 characters or more of those a key or a session id
/// is written in, all digits or with letters and digits changing places at least four
/// times. A label such as `onboarding_flow_v2` does not, nor does a timestamp. This one
/// fact stands in for the value: never its length, its characters or a hash of it.
fn looks_generated(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() < 16
        || !b
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=_-.~%".contains(c))
    {
        return false;
    }
    if b.iter().all(u8::is_ascii_digit) {
        return true;
    }
    let changes = b
        .windows(2)
        .filter(|w| w[0].is_ascii_alphabetic() != w[1].is_ascii_alphabetic())
        .filter(|w| w.iter().all(u8::is_ascii_alphanumeric))
        .count();
    changes >= 4
}

/// Names masked wherever they appear in them: `x-auth-token`, `client_secret`,
/// `session_id`, `api_key`, `PHPSESSID`, `X-Goog-Signature`.
const NAME_WORDS: [&str; 8] = [
    "token",
    "secret",
    "session",
    "sessid",
    "auth",
    "key",
    "passw",
    "signature",
];
/// Names masked only when they are the whole name. `code` is the OAuth authorization
/// code a login redirect carries, `sid` the session id phpBB and Engine.IO put in a
/// query, and `sig` an Azure shared access signature.
const NAMES: [&str; 8] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "code",
    "sid",
    "sig",
];

/// A header, query parameter or form field whose value should not be shown.
pub(crate) fn sensitive_name(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    NAMES.contains(&n.as_str()) || NAME_WORDS.iter().any(|k| n.contains(k))
}

/// Words that hold one of [`NAME_WORDS`] and name no secret: the keyboard and its events
/// in a handler (`onkeyup`, `@keydown.enter`, `event.keyCode`), what SVG animates by, and
/// an author. Only as whole words: `apiKeyUpstream` holds `KeyUp`, and `authorization` an
/// author.
static ORDINARY_WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:(?:^|[^a-z])(?:(?:on)?key(?:board|up|down|press|times|splines|points)|author)",
        r"|\.keycode)(?:[^a-z]|$)"
    ))
    .expect("redaction pattern")
});

/// Whether an attribute or a variable named `name` is a secret by [`sensitive_name`] only
/// for a word that names none: `onkeyup` and `data-author` are, `author_token` is not.
fn ordinary_name(name: &str) -> bool {
    let rest = ORDINARY_WORDS.replace_all(name, " ");
    rest != name && !sensitive_name(&rest)
}

/// A regex alternative matching the names [`sensitive_name`] passes, where a name is a
/// run of `chars` (a character class body), ignoring case.
fn sensitive_names(chars: &str) -> String {
    let words = NAME_WORDS.join("|");
    let exact: Vec<String> = NAMES.iter().map(|n| regex::escape(n)).collect();
    format!("(?:[{chars}]*(?:{words})[{chars}]*|{})", exact.join("|"))
}

struct Pattern {
    re: Regex,
    /// `Captures::expand` templates for what is written before and after the mask.
    pre: &'static str,
    post: &'static str,
    /// The mask, or None for [`hidden_under`] of the `name` and `val` groups.
    mask: Option<String>,
    /// With `mask` None, whether a value that looks generated is said to. False for a
    /// bearer token alone, whose `pre` is counted as part of its mask.
    shape: bool,
    /// Replace only when the `name` group passes [`sensitive_name`].
    named: bool,
    /// Leave an [`ordinary_name`] alone.
    ordinary: bool,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |re: &str, pre: &'static str, mask: Option<&str>, post: &'static str| Pattern {
        re: Regex::new(re).expect("redaction pattern"),
        pre,
        post,
        mask: mask.map(str::to_string),
        shape: true,
        named: false,
        ordinary: false,
    };
    // Header field name characters (RFC 9110 `tchar`).
    let header = sensitive_names(r"!#$%&'*+.^_`|~0-9A-Za-z-");
    let member = sensitive_names(r#"^"\\"#);
    let mut v = vec![
        // A raw request or response pasted as evidence keeps its header names. Every
        // header `sensitive_name` would mask is masked here too: `X-Auth-Token:` and
        // `Api-Key:` as well as `Authorization:`.
        p(
            &format!(r"(?im)^(?P<head>[ \t]*(?P<name>{header})[ \t]*:)(?P<val>[^\r\n]*)"),
            "${head} ",
            None,
            "",
        ),
        p(
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            "",
            Some("[redacted private key]"),
            "",
        ),
        Pattern {
            shape: false,
            ..p(
                r"(?i)\bbearer\s+(?P<val>[A-Za-z0-9\-._~+/]+=*)",
                "Bearer ",
                None,
                "",
            )
        },
    ];
    for (kind, re) in FORMATS {
        v.push(p(re, "", Some(&format!("[redacted:{kind}]")), ""));
    }
    v.extend([
        // A JSON member with one of those names and a string value: `"password":"x"`,
        // `"access_token": "..."`. Escapes inside the value are stepped over, so `\"`
        // does not end it early, and a value a body cap cut off before its closing
        // quote is masked to the end of what was captured.
        p(
            &format!(r#"(?i)"(?P<name>{member})"\s*:\s*"(?P<val>(?:[^"\\]|\\.)*)(?:"|\\?\z)"#),
            r#""$name":""#,
            None,
            r#"""#,
        ),
        // The same with a number for a value: `"session_id": 123456`.
        p(
            &format!(r#"(?i)"(?P<name>{member})"\s*:\s*(?P<val>-?[0-9][0-9.eE+-]*)"#),
            r#""$name":""#,
            None,
            r#"""#,
        ),
        // A multipart/form-data part with one of those names: its headers are kept and
        // its body, up to the next boundary or the end of what was captured, is masked.
        // `\bname` so a `filename=` is not read as the part's name.
        Pattern {
            re: Regex::new(
                r#"(?i)(?P<head>content-disposition:[^\r\n]*\bname="?(?P<name>[^"\r\n;]*)"?[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*?\r?\n)(?P<val>(?s:.*?))(?P<end>\r?\n--|\z)"#,
            )
            .expect("redaction pattern"),
            pre: "${head}",
            post: "${end}",
            mask: None,
            shape: true,
            named: true,
            ordinary: false,
        },
    ]);
    v
});

/// `name=value` with one of those names, prefixed or not: `access_token=`,
/// `client_secret=`, `api_key=`, `code=`. The character before the name is kept and is what
/// makes `code` a whole name. The backslashes before a quote belong to the quote, and a
/// value in quotes is [`QUOTED_VALUE`], masked before this one reads the letter in `b'...'`
/// as a value.
static UNQUOTED_VALUE: LazyLock<Pattern> = LazyLock::new(|| {
    let field = sensitive_names("A-Za-z0-9_.-");
    Pattern {
        re: Regex::new(&format!(
            r#"(?i)(?P<pre>^|[^A-Za-z0-9_.-])(?P<name>{field})=(?P<val>(?:\\*[^&\s#"'\\])+)"#
        ))
        .expect("redaction pattern"),
        pre: "${pre}${name}=",
        post: "",
        mask: None,
        shape: true,
        named: false,
        ordinary: true,
    }
});

/// Mask secrets recognised by name or format anywhere in free text.
pub(crate) fn redact_text(s: &str) -> String {
    let mut out = s.to_string();
    for p in PATTERNS.iter() {
        out = mask_pattern(out, p);
    }
    out = mask_quoted(&out, &QUOTED_VALUE);
    out = mask_pattern(out, &UNQUOTED_VALUE);
    out = mask_quoted(&out, &ESCAPED_MEMBER);
    mask_nested_members(&out)
}

/// Mask what `p` finds in `s`.
fn mask_pattern(s: String, p: &Pattern) -> String {
    if !p.re.is_match(&s) {
        return s;
    }
    let mut to = String::with_capacity(s.len());
    // How far `s` is written to `to`, and where the next match is looked for.
    let (mut written, mut from) = (0, 0);
    while let Some(c) = p.re.captures_at(&s, from) {
        let whole = c.get_match();
        let name = c.name("name").map_or("", |m| m.as_str());
        if (p.named && !sensitive_name(name))
            || (p.ordinary && ordinary_name(name))
            || named_by_mask(name)
        {
            // A JSON value that does not close where it should runs up to the quote
            // that opens the next name, so that name is looked for from this one on.
            from = match c.name("name") {
                Some(m) if !p.named => m.end(),
                _ => whole.end(),
            };
            continue;
        }
        to.push_str(&s[written..whole.start()]);
        c.expand(p.pre, &mut to);
        let val = c.name("val").map_or("", |m| m.as_str());
        match &p.mask {
            Some(m) => {
                made(m);
                to.push_str(m)
            }
            None if p.shape => to.push_str(&hidden_under(name, val)),
            None => to.push_str(&hidden_as(val, false, p.pre)),
        }
        c.expand(p.post, &mut to);
        written = whole.end();
        from = written;
    }
    to.push_str(&s[written..]);
    to
}

/// Whether `name` reads as a secret one only for the label of a mask an earlier pattern
/// wrote in it, as `token` is in `[redacted:github-token]`.
fn named_by_mask(name: &str) -> bool {
    let bare = SHOWN.replace_all(name, |c: &regex::Captures| {
        if shown_in(&c[0]).next().is_some() {
            String::new()
        } else {
            c[0].to_string()
        }
    });
    bare.len() < name.len() && !sensitive_name(&bare)
}

/// Whitespace in JSON, or its escapes in JSON held inside a string.
const JSON_SPACE: &str = r"(?:\s|\\+[nrt])*";

/// A member with one of those names in JSON held inside a JSON string, once or more times
/// over, with a string or a number for a value: `\"access_token\":\"...\"`. `level` is the
/// backslashes before each of its quotes.
static ESCAPED_MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    let member = sensitive_names(r#"^"\\"#);
    let sp = JSON_SPACE;
    Regex::new(&format!(
        r#"(?i)"(?P<name>{member})(?P<level>\\+)"{sp}:{sp}(?:(?P<open>\\+")|(?P<num>-?[0-9][0-9.eE+-]*))"#
    ))
    .expect("redaction pattern")
});

/// `name="value"` and `name='value'` with one of those names, as an environment or a config
/// file writes a value, or an attribute, the quotes escaped when the file is held inside a
/// string. `kind` is what some languages write before the quote, as in `b'...'`, `$'...'` and
/// the `N'...'` of SQL Server.
static QUOTED_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    let field = sensitive_names("A-Za-z0-9_.-");
    Regex::new(&format!(
        r#"(?i)(?:^|[^A-Za-z0-9_.-])(?P<name>{field})=(?P<kind>[$@]{{1,2}}|[brufnexl]{{1,2}})?(?P<open>\\*["'])"#
    ))
    .expect("redaction pattern")
});

/// `"name":` with one of those names, followed by the start of an object or an array,
/// `level` being the backslashes before its quotes when it is held inside a string.
static NESTED_MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    let member = sensitive_names(r#"^"\\"#);
    let sp = JSON_SPACE;
    Regex::new(&format!(
        r#"(?i)"(?P<name>{member})(?P<level>\\*)"{sp}:{sp}[\[{{]"#
    ))
    .expect("redaction pattern")
});

/// An apostrophe a shell value in single quotes holds: the quotes close, the apostrophe is
/// written by itself as `\'` or `"'"`, and they open again. The backslashes are doubled and
/// the double quotes escaped when the text is held inside a string.
static SHELL_APOSTROPHE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:\\+'|\\*"'\\*")'"#).expect("redaction pattern"));

/// Whether `level` backslashes are what a quote is written with in text held inside a
/// string some number of times: 0, 1, 3, 7.
fn is_level(level: usize) -> bool {
    (level + 1).is_power_of_two()
}

/// The characters of `s` from `at` as the text they are an escaped form of holds them, each
/// with where it ends in `s`: a `quote` there is written with `level` backslashes before
/// it, and a backslash as `level + 1`. An escape of the text around it, such as `\n`, is a
/// space. It stops where the string that holds the text ends.
fn unescaped(
    s: &str,
    mut at: usize,
    level: usize,
    quote: char,
) -> impl Iterator<Item = (usize, char)> + '_ {
    let step = level + 1;
    // Backslashes read and not yet given.
    let mut held = 0;
    std::iter::from_fn(move || {
        if held > 0 {
            held -= 1;
            at += step;
            return Some((at, '\\'));
        }
        let run = s[at..].bytes().take_while(|b| *b == b'\\').count();
        let c = s[at + run..].chars().next();
        let (slashes, rest) = (run / step, run % step);
        if c == Some(quote) && rest != level {
            return None;
        }
        if slashes > 0 {
            held = slashes - 1;
            at += step;
            return Some((at, '\\'));
        }
        let c = c?;
        at += rest + c.len_utf8();
        Some((at, if rest > 0 && c != quote { ' ' } else { c }))
    })
}

/// Where a string opened just before `from` ends, its closing quote left out and taken in.
/// The same place twice when it does not close, for a body cap cut it off or the string
/// that holds it ended.
fn string_end(s: &str, from: usize, level: usize, quote: char) -> (usize, usize) {
    let (mut end, mut esc) = (from, false);
    for (after, c) in unescaped(s, from, level, quote) {
        match c {
            _ if esc => esc = false,
            '\\' => esc = true,
            c if c == quote => return (end, after),
            _ => {}
        }
        end = after;
    }
    (end, end)
}

/// The level of a quote with `run` backslashes before it. They are its own and, two by two,
/// those the text before it ends in: one that `level` are written before has `level` of them
/// past a multiple of twice `level + 1`, and only one level has.
fn quote_level(run: usize) -> usize {
    (1 << run.trailing_ones()) - 1
}

/// The strings open at a place in the text, outermost first, each as its quote and the
/// level it is written at. A line closes what it opened.
#[derive(Default)]
struct Strings {
    read: usize,
    run: usize,
    open: Vec<(u8, usize)>,
    /// Whether a quote that is [`Quote::Unclear`] was met.
    unclear: bool,
    /// The places right after a name and a quote that was read as the end of a string.
    ended: Vec<usize>,
    /// Those of the reading that took an unclear quote for the start of a string, in the one
    /// that takes it for an apostrophe.
    ended_before: Option<Vec<usize>>,
}

impl Strings {
    /// Whether the `quote` at `at` closes a string opened before it on its line. Asked of
    /// places in order, so the text is read once.
    fn closes(&mut self, s: &str, at: usize, level: usize, quote: char) -> bool {
        for (i, b) in s.bytes().enumerate().take(at).skip(self.read) {
            let level = quote_level(self.run);
            match b {
                b'\n' => self.open.clear(),
                b'n' => {
                    if let Some(i) = self.broken_line(self.run) {
                        self.open.truncate(i + 1);
                    }
                }
                b'"' | b'\'' => match self.open.iter().rposition(|o| *o == (b, level)) {
                    Some(i) => self.open.truncate(i),
                    None => {
                        let opens = b == b'"'
                            || match single_quote(s, i) {
                                Quote::Opens => true,
                                Quote::Apostrophe => false,
                                Quote::Unclear => {
                                    self.unclear = true;
                                    self.ended_before.is_none()
                                }
                            };
                        if opens {
                            self.open.push((b, level));
                        }
                    }
                },
                _ => {}
            }
            self.run = if b == b'\\' { self.run + 1 } else { 0 };
        }
        self.read = at;
        self.open.contains(&(quote as u8, level))
    }

    /// Which open string holds a line break written as `\n`, `run` being the backslashes
    /// before its `n`: one more than the string's quotes have, past the doubled ones of a
    /// line that ends in a backslash.
    fn broken_line(&self, run: usize) -> Option<usize> {
        self.open
            .iter()
            .position(|(q, l)| *q == b'"' && run % (2 * (l + 1)) == l + 1)
    }

    /// Where the value from `start` to `end` ends, and where the text goes on, `after` being
    /// past its closing quote. `quote` is the place right after its opening one: when that one
    /// ended a string in the reading before, the value may be none, so it goes no further than
    /// its line and the double-quoted string it is in.
    fn bounded(
        &self,
        s: &str,
        quote: usize,
        (start, end, after): (usize, usize, usize),
    ) -> (usize, usize) {
        let ended = |places: &Vec<usize>| places.binary_search(&quote).is_ok();
        if !self.ended_before.as_ref().is_some_and(ended) {
            return (end, after);
        }
        let mut run = 0;
        for (i, b) in s.bytes().enumerate().take(end).skip(start) {
            let level = quote_level(run);
            let stop = match b {
                b'\n' => Some(i),
                b'n' => self.broken_line(run).map(|o| i - self.open[o].1 - 1),
                b'"' if self.open.contains(&(b, level)) => Some(i - level),
                _ => None,
            };
            if let Some(stop) = stop {
                return (stop, stop);
            }
            run = if b == b'\\' { run + 1 } else { 0 };
        }
        (end, after)
    }

    /// Go on from `at`, past a whole string, with the ones open before it.
    fn pass(&mut self, at: usize) {
        (self.read, self.run) = (at, 0);
    }
}

/// What a single quote that closes no string is.
enum Quote {
    /// The start of a string.
    Opens,
    /// The apostrophe of a word, as in `don't` and `the users' own`.
    Apostrophe,
    /// Either: `-e's/a/b/'` and `-don't` start alike.
    Unclear,
}

/// What the single quote at `at` is, which closes no string. Only a keyword or the letters of
/// `b'...'` stand right before a string, and `N'...'` and the like count as such where a value
/// goes, for `l'` and `n'` are words in French. Whether one after a shell option or a capital
/// letter of SQL starts a string is told by the text after it, where it can be told.
fn single_quote(s: &str, at: usize) -> Quote {
    const KEYWORDS: &[&str] = &[
        "return", "case", "throw", "typeof", "in", "of", "yield", "await", "echo", "print",
    ];
    let (rest, word) = last_word(&s[..at]);
    let of = |letters: &[u8]| {
        let mut bytes = word.bytes();
        word.len() <= 2 && bytes.all(|b| letters.contains(&b.to_ascii_lowercase()))
    };
    let kind = of(b"bruf") || (of(b"brufnexl") && rest.trim_end().ends_with(['=', '(']));
    if kind || KEYWORDS.contains(&word) {
        Quote::Opens
    } else if starts_option_or_sql(&s[..at]) {
        option_quote(word, &s[at + 1..])
    } else {
        Quote::Apostrophe
    }
}

/// The letters and digits `s` ends in, and what is before them.
fn last_word(s: &str) -> (&str, &str) {
    s.split_at(s.trim_end_matches(char::is_alphanumeric).len())
}

/// Whether `before` ends in the letters of a shell option, as `cut -d` does and `co-workers`
/// does not, or in the capital one SQL writes before a string.
fn starts_option_or_sql(before: &str) -> bool {
    let (rest, word) = last_word(before);
    let dash = rest.strip_suffix('-');
    dash.is_some_and(|r| !r.ends_with(char::is_alphanumeric)) || ["N", "E"].contains(&word)
}

/// What the quote right after a shell option or a capital letter of SQL is, `word` being the
/// letters before it and `s` the text after it. The next quote tells when a name and `=` stand
/// before it: that one ends a string, as in `grep -v'^USER='|sort`, or starts a value, as in
/// `-don't log PASSWORD='value'`. It ends one before whitespace, and before a sign that ends a
/// shell word if the quote after it stands where a string starts, for a value can start with
/// such a sign too. A quote there with whitespace or nothing after it can be the end of that
/// value, as in `PASSWORD=';value='`, or a string of its own. With no such name, a sign after
/// one letter and a quote is no word: `-d':'` is an option.
fn option_quote(word: &str, s: &str) -> Quote {
    let Some((held, after)) = s.split_once('\'') else {
        return Quote::Apostrophe;
    };
    let named = held
        .strip_suffix('=')
        .is_some_and(|n| n.ends_with(|c: char| c.is_alphanumeric() || c == '_'));
    if !named {
        let sign = !s.starts_with(|c: char| c.is_alphabetic() || c.is_whitespace());
        return if sign && word.chars().count() == 1 {
            Quote::Opens
        } else {
            Quote::Unclear
        };
    }
    if after.starts_with(char::is_whitespace) {
        return Quote::Opens;
    }
    if !after.starts_with([';', '|', ')', '&', '<', '>', '"', '`', '\\']) {
        return Quote::Apostrophe;
    }
    let Some((before, rest)) = after.split_once('\'') else {
        return Quote::Apostrophe;
    };
    let value = before.rsplit_once('=').is_some_and(|(_, kind)| {
        kind.len() <= 2 && kind.chars().all(|c| "$@brufnexlBRUFNEXL".contains(c))
    });
    let string_next = value
        || before.ends_with(|c: char| c.is_whitespace() || c == '(')
        || starts_option_or_sql(before);
    if !string_next {
        Quote::Apostrophe
    } else if rest.chars().next().is_none_or(char::is_whitespace) {
        Quote::Unclear
    } else {
        Quote::Opens
    }
}

/// The value of an assignment in a command that is itself in single quotes, given where the
/// assignment's quote ends: `sh -c 'KEY='\''value'\'' run'`, where each quote of the command
/// is written as [`SHELL_APOSTROPHE`] has it. Where the value starts and ends, and where the
/// command goes on after its closing quote. `inside` says that the command's quotes are known
/// to be open, and then a value cut off before its closing quote is one too.
fn value_in_a_command(s: &str, from: usize, inside: bool) -> Option<(usize, usize, usize)> {
    let start = from + SHELL_APOSTROPHE.find(&s[from..])?.end();
    let (end, after) = string_end(s, start, 0, '\'');
    match SHELL_APOSTROPHE.find(&s[after..]) {
        Some(m) if after > end => Some((start, end, after + m.end())),
        _ => inside.then_some((start, end, end)),
    }
}

/// A place [`quoted_values`] found to mask.
struct Value<'a> {
    /// The name it is under, or none for the letters before a quote, which are only left out.
    name: Option<&'a str>,
    start: usize,
    end: usize,
    /// What is written before and after its mask: the quotes a number gets, or the one a
    /// string that was cut off lacks.
    quote: (String, String),
}

/// Mask the values `re` finds, [`ESCAPED_MEMBER`] or [`QUOTED_VALUE`], up to the quote that
/// closes each, or to the end of what was captured. What is written before the quote to say
/// its kind goes with the value. The rest keeps its bytes, and the quotes stay escaped as
/// they were, so JSON that held the value still parses. Text with a quote that is
/// [`Quote::Unclear`] is read both ways, and what is a value in either is masked.
fn mask_quoted(s: &str, re: &Regex) -> String {
    let mut strings = Strings::default();
    let mut values = quoted_values(s, re, &mut strings);
    if strings.unclear {
        let mut strings = Strings {
            ended_before: Some(strings.ended),
            ..Strings::default()
        };
        values.extend(quoted_values(s, re, &mut strings));
        values.sort_by_key(|v| (v.start, v.end));
        values.dedup_by(|next, v| {
            let overlap = next.start < v.end;
            if overlap && next.end > v.end {
                v.name = v.name.or(next.name);
                (v.end, v.quote.1) = (next.end, std::mem::take(&mut next.quote.1));
            }
            overlap
        });
    }
    let mut out = String::with_capacity(s.len());
    let mut written = 0;
    for v in values {
        out.push_str(&s[written..v.start]);
        out.push_str(&v.quote.0);
        if let Some(name) = v.name {
            out.push_str(&hidden_under(name, &s[v.start..v.end]));
        }
        out.push_str(&v.quote.1);
        written = v.end;
    }
    out.push_str(&s[written..]);
    out
}

/// The values [`mask_quoted`] masks in one reading of the quotes, in order.
fn quoted_values<'a>(s: &'a str, re: &Regex, strings: &mut Strings) -> Vec<Value<'a>> {
    let mut values = Vec::new();
    let mut from = 0;
    while let Some(c) = re.captures_at(s, from) {
        let name = c.name("name").expect("in the pattern");
        from = name.end();
        if named_by_mask(name.as_str()) {
            continue;
        }
        let level = c.name("level").map(|l| l.len());
        if let Some(n) = c.name("num") {
            let quote = format!("{}\"", "\\".repeat(level.unwrap_or(0)));
            values.push(Value {
                name: Some(name.as_str()),
                start: n.start(),
                end: n.end(),
                quote: (quote.clone(), quote),
            });
            from = n.end();
            continue;
        }
        let open = c.name("open").expect("the other form of a value");
        // The one key an `accesskey` names is no secret, and an access key is longer.
        let one_key = || {
            let mut rest = s[open.end()..].chars();
            rest.next().is_some() && rest.as_str().starts_with(open.as_str())
        };
        if level.is_none()
            && (ordinary_name(name.as_str())
                || name.as_str().eq_ignore_ascii_case("accesskey") && one_key())
        {
            continue;
        }
        let slashes = open.len() - 1;
        if !is_level(slashes) || level.is_some_and(|l| l != slashes) {
            continue;
        }
        let quote = if open.as_str().ends_with('"') {
            '"'
        } else {
            '\''
        };
        let closes = level.is_none() && strings.closes(s, open.start() + slashes, slashes, quote);
        let kind = c.name("kind").map(|k| Value {
            name: None,
            start: k.start(),
            end: k.end(),
            quote: Default::default(),
        });
        if level.is_none()
            && open.as_str() == "'"
            && let Some((start, end, after)) = value_in_a_command(s, open.end(), closes)
        {
            let (end, after) = strings.bounded(s, open.end(), (start, end, after));
            if end > start {
                values.extend(kind);
                values.push(Value {
                    name: Some(name.as_str()),
                    start,
                    end,
                    quote: Default::default(),
                });
            }
            strings.pass(after);
            from = after;
            continue;
        }
        // `"/cb?token=" + t`: the quote closes the string the name is in, and no value
        // follows it. Read only before what can follow a string, so that text whose quotes
        // do not pair up still loses a value that starts with a letter or a digit.
        if closes {
            let rest = s[open.end()..].trim_start_matches('\\');
            let escape = rest.len() < s.len() - open.end() && rest.starts_with(['n', 'r', 't']);
            if escape
                || rest
                    .chars()
                    .next()
                    .is_none_or(|n| n.is_whitespace() || ",;:)]}>+&\"'./?|<!=".contains(n))
            {
                strings.ended.push(open.end());
                continue;
            }
        }
        let (mut end, mut after) = string_end(s, open.end(), slashes, quote);
        while level.is_none()
            && after > end
            && open.as_str() == "'"
            && let Some(m) = SHELL_APOSTROPHE.find(&s[after..])
        {
            (end, after) = string_end(s, after + m.end(), slashes, quote);
        }
        (end, after) = strings.bounded(s, open.end(), (open.end(), end, after));
        if level.is_none() && end == open.end() {
            continue;
        }
        let cut_off = if after == end { open.as_str() } else { "" };
        values.extend(kind);
        values.push(Value {
            name: Some(name.as_str()),
            start: open.end(),
            end,
            quote: (String::new(), cut_off.to_string()),
        });
        strings.pass(after);
        from = after;
    }
    values
}

/// A JSON member with one of those names whose value is an object or an array, which
/// the member patterns do not reach, loses the whole value: `"session":{"id":"..."}`
/// becomes `"session":"[redacted]"`, and the same inside a string. A value a body cap cut
/// off is masked to the end of what was captured. Brackets inside strings are stepped
/// over, single-quoted and backquoted ones as well, since script text holds those, and a
/// string that does not close is masked to the end.
fn mask_nested_members(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let (mut written, mut from) = (0, 0);
    while let Some(m) = NESTED_MEMBER.captures_at(s, from) {
        let level = m["level"].len();
        from = m.get_match().end();
        if named_by_mask(&m["name"]) || !is_level(level) {
            continue;
        }
        let open = from - 1;
        let (mut depth, mut in_str, mut esc, mut dollar) = (0usize, None, false, false);
        // For each template literal the scan is inside a `${` of, the depth at which that
        // `${` opened: its `}` goes back into the literal.
        let mut held: Vec<usize> = Vec::new();
        let mut end = open;
        for (after, c) in unescaped(s, open, level, '"') {
            end = after;
            if let Some(q) = in_str {
                let after_dollar = std::mem::take(&mut dollar);
                match (esc, c) {
                    (true, _) => esc = false,
                    (false, '\\') => esc = true,
                    (false, c) if c == q => in_str = None,
                    (false, '$') if q == '`' => dollar = true,
                    (false, '{') if q == '`' && after_dollar => {
                        held.push(depth);
                        depth += 1;
                        in_str = None;
                    }
                    _ => {}
                }
                continue;
            }
            match c {
                '"' | '\'' | '`' => in_str = Some(c),
                '{' | '[' => depth += 1,
                '}' | ']' => {
                    depth -= 1;
                    if c == '}' && held.last() == Some(&depth) {
                        held.pop();
                        in_str = Some('`');
                    } else if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        let quote = format!("{}\"", &m["level"]);
        out.push_str(&s[written..open]);
        out.push_str(&format!("{quote}{MASK}{quote}"));
        made(MASK);
        (written, from) = (end, end);
    }
    out.push_str(&s[written..]);
    out
}

/// Mask a URL and keep every byte it was written with outside what is masked, so the URL
/// as shown differs from the stored one only where a value was hidden: a search over the
/// shown URL finds what a search over the stored one would, short of the masked values.
///
/// Masked: a password in the authority, a user name standing alone (`https://<token>@`
/// is how a token rides in one) or holding a known format, the path a piece at a time
/// ([`redact_path`]), and query and fragment parameters by name. Text that does not parse
/// as a URL with an authority is masked as free text.
pub(crate) fn redact_url(s: &str) -> String {
    // A URL parser drops a tab or line break anywhere, so `tok\nen=` names `token`.
    let s = &s.replace(['\t', '\n', '\r'], "");
    let (Ok(_), Some(i)) = (transport::Url::parse(s), s.find("://")) else {
        return redact_text(s);
    };
    let scheme = &s[..i];
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return redact_text(s);
    }
    let from = i + 3;
    let to = s[from..]
        .find(['/', '\\', '?', '#'])
        .map_or(s.len(), |j| from + j);
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..from]);
    match s[from..to].rsplit_once('@') {
        Some((userinfo, host)) => {
            match userinfo.split_once(':') {
                Some((user, password)) => {
                    out.push_str(&redact_text(user));
                    out.push(':');
                    out.push_str(&hidden(password));
                }
                None if !userinfo.is_empty() => out.push_str(&hidden(userinfo)),
                None => {}
            }
            out.push('@');
            out.push_str(host);
        }
        None => out.push_str(&s[from..to]),
    }
    out.push_str(&redact_after_authority(&s[to..]));
    out
}

/// `(S(...))`, an ASP.NET cookieless session in a path segment, and the `(A(...)F(...))`
/// forms of the same.
static COOKIELESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\((?:[A-Za-z]\([^()]*\))+\)$").expect("redaction pattern"));
static COOKIELESS_PART: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([A-Za-z])\(([^()]*)\)").expect("redaction pattern"));

/// A path masked a piece at a time, a piece being what lies between `/` and `;`. A
/// `name=value` piece with a secret name loses its value (`;jsessionid=`), an ASP.NET
/// cookieless segment loses what its parentheses hold, and any other piece is masked as
/// free text. The separators and every other piece keep their bytes, so the path after
/// a masked value is still shown.
pub(crate) fn redact_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for part in path.split_inclusive(['/', ';']) {
        let (piece, sep) = match part.strip_suffix(['/', ';']) {
            Some(p) => (p, &part[p.len()..]),
            None => (part, ""),
        };
        match piece.split_once('=') {
            _ if piece.is_empty() => {}
            Some((k, v)) if !v.is_empty() && sensitive_name(&percent_decoded(k)) => {
                out.push_str(k);
                out.push('=');
                out.push_str(&hidden(v));
            }
            _ if COOKIELESS.is_match(piece) => {
                out.push_str(&COOKIELESS_PART.replace_all(piece, |c: &regex::Captures| {
                    format!("{}({})", &c[1], hidden(&c[2]))
                }));
            }
            _ => out.push_str(&redact_text(piece)),
        }
        out.push_str(sep);
    }
    out
}

/// What follows the authority of a URL, or a request target that starts with `/`:
/// `path?query#fragment`. The path is masked by [`redact_path`], query and fragment
/// parameters whose names [`sensitive_name`] passes lose their values, and everything
/// else keeps the bytes it was written with.
fn redact_after_authority(t: &str) -> String {
    let (rest, fragment) = match t.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (t, None),
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rest, None),
    };
    let pairs = |q: &str| -> String { q.split('&').map(redact_pair).collect::<Vec<_>>().join("&") };
    let mut out = redact_path(path);
    if let Some(q) = query {
        out.push('?');
        out.push_str(&pairs(q));
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(&pairs(f));
    }
    out
}

/// One `name=value` query or fragment parameter. A sensitive name loses its value, and
/// any other value is masked as free text. A value whose decoded form holds a secret,
/// such as a URL carried encoded in it (`next=https%3A%2F%2F...%3Ftoken%3D...`), is
/// shown decoded, masked and encoded again.
fn redact_pair(pair: &str) -> String {
    let Some((k, v)) = pair.split_once('=') else {
        return redact_text(pair);
    };
    if sensitive_name(&percent_decoded(k)) {
        return format!("{k}={}", hidden(v));
    }
    if v.contains(['%', '+']) {
        let decoded = percent_decoded(v);
        let masked = redact_text(&decoded);
        if masked != decoded {
            return format!("{}={}", redact_text(k), encoded(&masked));
        }
    }
    redact_text(pair)
}

/// A query value written back with `%XX` for the bytes that would end it or change what
/// it means, and everything else as it is, so it stays readable.
fn encoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:@,;=!$'()*[]?".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `%41` as `A` and `+` as a space, for reading a parameter's name. Bytes that do not
/// decode are kept as they are.
fn percent_decoded(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A request target as a request line carries it, `/path?query#fragment`, masked by
/// [`redact_after_authority`], so a path is shown as it was sent rather than as a URL
/// parser would tidy it. An absolute URL is masked as a URL.
pub(crate) fn redact_target(t: &str) -> String {
    if !t.starts_with('/') {
        return if t.contains("://") {
            redact_url(t)
        } else {
            redact_text(t)
        };
    }
    redact_after_authority(t)
}

/// `METHOD target [version]`, as a request line or a refusal's detail says it, with
/// the target masked by [`redact_target`]. Anything else is masked as free text.
pub(crate) fn redact_request_line(line: &str) -> String {
    let mut parts = line.splitn(3, ' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return redact_text(line);
    };
    if method.is_empty() || !(target.starts_with('/') || target.contains("://")) {
        return redact_text(line);
    }
    let mut out = format!("{} {}", redact_text(method), redact_target(target));
    if let Some(rest) = parts.next() {
        out.push(' ');
        out.push_str(&redact_text(rest));
    }
    out
}

/// Cookie attributes a server sets beside the cookie, which are kept as they are.
const COOKIE_ATTRIBUTES: [&str; 9] = [
    "path",
    "domain",
    "expires",
    "max-age",
    "samesite",
    "secure",
    "httponly",
    "partitioned",
    "priority",
];

/// `a=1; b=2` as `a=[redacted]; b=[redacted]`, so a reader can see which cookies a
/// request carried without seeing them. In a `Set-Cookie`, the attributes after the
/// first pair are kept unless they are not attributes at all.
fn mask_cookies(value: &str, set: bool) -> String {
    let mut out = Vec::new();
    for (i, part) in value.split(';').enumerate() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v)),
            None => (part, None),
        };
        let attribute =
            set && i > 0 && COOKIE_ATTRIBUTES.contains(&k.to_ascii_lowercase().as_str());
        out.push(if attribute {
            part.to_string()
        } else if let Some(v) = v.filter(|_| !k.is_empty()) {
            format!("{k}={}", hidden(v))
        } else if is_mask(part) {
            part.to_string()
        } else {
            made(MASK);
            MASK.to_string()
        });
    }
    if out.iter().all(|p| p == MASK) {
        return MASK.to_string();
    }
    out.join("; ")
}

/// One header value, masked by its name and then by format. A URL in a header is
/// masked as a URL, by parameter name. Cookies keep their names.
pub(crate) fn redact_header(name: &str, value: &str) -> String {
    let n = name.trim();
    if n.eq_ignore_ascii_case("cookie") {
        mask_cookies(value, false)
    } else if n.eq_ignore_ascii_case("set-cookie") {
        mask_cookies(value, true)
    } else if sensitive_name(name) {
        hidden_under(name, value)
    } else if name.eq_ignore_ascii_case("location") || name.eq_ignore_ascii_case("content-location")
    {
        redact_url(value)
    } else {
        redact_text(value)
    }
}

/// What each mask a result can hold stands for, in the order a note lists them.
const SHOWN_AS: [(&str, &str); 10] = [
    (
        MASK,
        "Hidden for its name, shown beside it, or its place. Not a known credential format \
         and not generated-looking, or a whole object or list under that name: it may be a label.",
    ),
    (
        RANDOM,
        "Hidden for its name, shown beside it, or its place. It looks generated, letters \
         and digits mixed like a key or a session id, so it is likely a credential.",
    ),
    ("Bearer [redacted]", "A bearer token."),
    ("[redacted private key]", "A private key in PEM form."),
    ("[redacted:jwt]", "A JSON Web Token."),
    ("[redacted:aws-access-key]", "An AWS access key ID."),
    ("[redacted:github-token]", "A GitHub token."),
    ("[redacted:slack-token]", "A Slack token."),
    ("[redacted:google-api-key]", "A Google API key."),
    ("[redacted:stripe-secret-key]", "A Stripe live secret key."),
];

/// Whether `s` is one of the masks in [`SHOWN_AS`] as a whole.
fn is_mask(s: &str) -> bool {
    SHOWN_AS.iter().any(|(m, _)| *m == s)
}

/// Any of the masks in [`SHOWN_AS`], and text a target wrote to look like one. A mask in
/// a query value that is shown encoded has `%20` for its space.
static SHOWN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?P<bearer>Bearer(?: |%20))?\[redacted(?::(?P<kind>[a-z-]{1,40})|(?P<pem>(?: |%20)private(?: |%20)key))?\]",
    )
    .expect("redaction pattern")
});

/// The index in [`SHOWN_AS`] of each mask in `s`, as a note reads them.
fn shown_in(s: &str) -> impl Iterator<Item = usize> + '_ {
    SHOWN.captures_iter(s).filter_map(|c| {
        let shown = if c.name("pem").is_some() {
            "[redacted private key]".to_string()
        } else if let Some(k) = c.name("kind") {
            format!("[redacted:{}]", k.as_str())
        } else if c.name("bearer").is_some() {
            "Bearer [redacted]".to_string()
        } else {
            MASK.to_string()
        };
        SHOWN_AS.iter().position(|(m, _)| *m == shown)
    })
}

/// How many masks of each kind in [`SHOWN_AS`] this server made in answering one call.
type Made = [usize; SHOWN_AS.len()];

tokio::task_local! {
    /// The masks made so far in the call being answered. A note counts no more of a kind
    /// than were made, so text a target wrote to look like a mask is not taken for one.
    static MADE: std::cell::RefCell<Made>;
}

/// `f`, with the masks made while it runs counted for [`note`].
pub(crate) async fn counting<F: std::future::Future>(f: F) -> F::Output {
    MADE.scope(std::cell::RefCell::new([0; SHOWN_AS.len()]), f)
        .await
}

/// `mask`, a mask this server wrote, counted as made.
fn made(mask: &str) {
    let _ = MADE.try_with(|m| {
        let mut m = m.borrow_mut();
        for i in shown_in(mask) {
            m[i] += 1;
        }
    });
}

/// The most places a note names.
const NOTE_AT_MAX: usize = 10;

/// What a result had hidden, for the field `redacted` beside it: how many values, of
/// which kinds, in which fields, and how the person can see them. None when nothing in
/// it is masked.
///
/// It is read off the result as shown, so it is right whichever tool masked what, and
/// counts no more of a kind than this server made in answering the call, so a target
/// that writes `[redacted:github-token]` itself is not said to have had one hidden. It
/// says nothing of a value beyond its kind. A place is named down to the `target_data`
/// (or `workspace_text`) that holds it, since names below that were written by the
/// target.
pub(crate) fn note(result: &serde_json::Value, redact_on: bool) -> Option<serde_json::Value> {
    use serde_json::{Value, json};

    fn walk(
        v: &Value,
        path: &str,
        held: bool,
        made: &Made,
        counts: &mut [usize],
        at: &mut Vec<String>,
    ) {
        match v {
            Value::String(s) => {
                let mut found = false;
                for i in shown_in(s).filter(|i| made[*i] > 0) {
                    counts[i] += 1;
                    found = true;
                }
                if found
                    && !path.is_empty()
                    && !at.iter().any(|a| a == path)
                    && at.len() <= NOTE_AT_MAX
                {
                    at.push(path.to_string());
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    let p = if held {
                        path.to_string()
                    } else {
                        format!("{path}[{i}]")
                    };
                    walk(x, &p, held, made, counts, at);
                }
            }
            Value::Object(o) => {
                for (k, x) in o.iter() {
                    let plain = !k.is_empty()
                        && k.len() <= 40
                        && k.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
                    let (p, h) = if held || !plain {
                        (path.to_string(), true)
                    } else {
                        let p = if path.is_empty() {
                            k.clone()
                        } else {
                            format!("{path}.{k}")
                        };
                        (p, k == "target_data" || k == "workspace_text")
                    };
                    walk(x, &p, h, made, counts, at);
                }
            }
            _ => {}
        }
    }

    let made = MADE.try_with(|m| *m.borrow()).unwrap_or_default();
    let mut counts = [0usize; SHOWN_AS.len()];
    let mut at = Vec::new();
    walk(result, "", false, &made, &mut counts, &mut at);
    for (n, m) in counts.iter_mut().zip(made) {
        *n = (*n).min(m);
    }
    let total: usize = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let kinds: Vec<Value> = SHOWN_AS
        .iter()
        .zip(counts)
        .filter(|(_, n)| *n > 0)
        .map(|((shown, what), n)| json!({"shown_as": shown, "count": n, "what": what}))
        .collect();
    // Each sentence is kept under 200 characters, as nothing outside `target_data` is
    // longer.
    let to_see = if redact_on {
        "Masked by this server. The person running crossfyre mcp can restart it with \
         --no-redact to see them. Findings from a Workbench capture and the audit log stay \
         masked."
    } else {
        "The server runs with --no-redact, so these stay masked for another reason: findings \
         from a Workbench capture are always masked."
    };
    // One place past the most is kept while walking, to say there are more.
    let more = at.len() > NOTE_AT_MAX;
    at.truncate(NOTE_AT_MAX);
    let mut n = json!({"count": total, "kinds": kinds, "at": at, "to_see": to_see});
    if more {
        n["more_places"] = json!(true);
    }
    Some(n)
}

/// Put [`note`]'s account of `result` in its field `redacted`. A tool that wrote masked
/// values to a file has said so there already, and keeps what it said.
pub(crate) fn add_note(result: &mut serde_json::Value, redact_on: bool) {
    if result.get("redacted").is_none()
        && let (Some(n), Some(o)) = (note(result, redact_on), result.as_object_mut())
    {
        o.insert("redacted".into(), n);
    }
}

/// Arguments as they are written to the audit log: URLs, headers and body fields
/// masked, a request body reduced to its size and hash, and the whole thing capped.
pub(crate) fn audit_args(tool: &str, args: &serde_json::Value) -> serde_json::Value {
    uncounted(|| audit_masked(tool, args))
}

/// A refusal's sentence as it is written to the audit log: masked, whatever the client
/// is shown.
pub(crate) fn audit_text(s: &str) -> String {
    uncounted(|| redact_text(s))
}

/// `f`, with the masks made while it runs left out of the count for [`note`]: masks made
/// for the log are not in a result.
fn uncounted<T>(f: impl FnOnce() -> T) -> T {
    MADE.sync_scope(std::cell::RefCell::new([0; SHOWN_AS.len()]), f)
}

fn audit_masked(tool: &str, args: &serde_json::Value) -> serde_json::Value {
    use serde_json::{Value, json};
    const ARGS_MAX: usize = 8 * 1024;

    fn url_in(v: &mut Value, key: &str) {
        if let Some(u) = v.get(key).and_then(|u| u.as_str()) {
            let r = redact_url(u);
            v[key] = json!(r);
        }
    }
    fn walk(v: &mut Value) {
        match v {
            Value::String(s) => *s = redact_text(s),
            Value::Array(a) => a.iter_mut().for_each(walk),
            Value::Object(o) => o.values_mut().for_each(walk),
            _ => {}
        }
    }
    /// Every member with a sensitive name, at any depth, loses its value.
    fn by_name(v: &mut Value) {
        match v {
            Value::Array(a) => a.iter_mut().for_each(by_name),
            Value::Object(o) => {
                for (k, x) in o.iter_mut() {
                    if sensitive_name(k) && !x.is_null() {
                        *x = json!(MASK);
                    } else {
                        by_name(x);
                    }
                }
            }
            _ => {}
        }
    }

    let mut v = args.clone();
    match tool {
        "send_http_request" => {
            url_in(&mut v, "url");
            if let Some(h) = v.get_mut("headers").and_then(|h| h.as_object_mut()) {
                for (k, x) in h.iter_mut() {
                    let shown = match x.as_str() {
                        Some(s) => redact_header(k, s),
                        None => MASK.to_string(),
                    };
                    *x = json!(shown);
                }
            }
            if let Some(b) = v.get("body").filter(|b| !b.is_null()) {
                let text = b
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| b.to_string());
                v["body"] = json!({
                    "body_bytes": text.len(),
                    "body_sha256": crate::scope_file::sha256_hex(text.as_bytes()),
                });
            }
        }
        "workbench_replay" => {
            if let Some(e) = v.get_mut("edits").and_then(|e| e.as_object_mut()) {
                if let Some(h) = e.get_mut("headers").and_then(|h| h.as_object_mut()) {
                    for (k, x) in h.iter_mut() {
                        if let Some(s) = x.as_str() {
                            *x = json!(redact_header(k, s));
                        }
                    }
                }
                // A JSON edit can set a member to an object, so its names are looked at
                // all the way down: `{"data":{"password":"..."}}`.
                for field in ["query", "form", "json"] {
                    if let Some(m) = e.get_mut(field).filter(|m| m.is_object()) {
                        by_name(m);
                    }
                }
                if let Some(path) = e.get("path").and_then(|p| p.as_str()) {
                    let shown = redact_url(&format!("http://h{path}"));
                    let shown = shown.strip_prefix("http://h").unwrap_or(&shown).to_string();
                    e.insert("path".into(), json!(shown));
                }
                if let Some(b) = e.get("body").filter(|b| !b.is_null()) {
                    let text = b
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| b.to_string());
                    let reduced = json!({
                        "body_bytes": text.len(),
                        "body_sha256": crate::scope_file::sha256_hex(text.as_bytes()),
                    });
                    e.insert("body".into(), reduced);
                }
            }
        }
        "test_injection" | "fingerprint" | "scan_templates" | "discover_content" => {
            url_in(&mut v, "url");
            if let Some(eps) = v.get_mut("endpoints").and_then(|e| e.as_array_mut()) {
                for ep in eps.iter_mut() {
                    url_in(ep, "url");
                    if let Some(fields) = ep.get_mut("body").and_then(|b| b.as_array_mut()) {
                        for f in fields.iter_mut() {
                            let masked = f
                                .get("name")
                                .and_then(|n| n.as_str())
                                .is_some_and(sensitive_name);
                            if masked && f.get("value").is_some() {
                                f["value"] = json!(MASK);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    walk(&mut v);
    let size = v.to_string().len();
    if size > ARGS_MAX {
        return json!({"omitted": "arguments over 8 KB", "bytes": size});
    }
    v
}

#[cfg(test)]
mod unit {
    use super::*;

    /// `f`, run as a call is answered, with the masks it makes counted.
    fn in_call<R>(f: impl FnOnce() -> R) -> R {
        MADE.sync_scope(std::cell::RefCell::new([0; SHOWN_AS.len()]), f)
    }

    #[test]
    fn names_that_carry_secrets() {
        for n in [
            "Authorization",
            "cookie",
            "Set-Cookie",
            "X-API-Key",
            "x-auth-token",
            "session_id",
            "client_secret",
            "password",
            "PHPSESSID",
            "sid",
            "sig",
            "signature",
            "X-Goog-Signature",
        ] {
            assert!(sensitive_name(n), "{n}");
        }
        for n in [
            "accept",
            "content-type",
            "q",
            "page",
            "side",
            "inside",
            "signal",
        ] {
            assert!(!sensitive_name(n), "{n}");
        }
    }

    #[test]
    fn formats_are_masked_in_free_text() {
        let t = "Authorization: Bearer sk-test-SECRET123\nok\ntoken=abc123&x=1 \
                 AKIAABCDEFGHIJKLMNOP eyJhbGciOi.eyJzdWIiOi.sig";
        let r = redact_text(t);
        for secret in [
            "sk-test-SECRET123",
            "abc123",
            "AKIAABCDEFGHIJKLMNOP",
            "eyJzdWIiOi",
        ] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(r.contains("x=1"));
    }

    /// A value with a known credential format is shown as that format, whether it was
    /// found by its format or under a secret name, so a plain `[redacted]` is a value
    /// hidden for its name that has none of them.
    #[test]
    fn a_masked_value_says_which_credential_format_it_had() {
        let aws = "AKIAABCDEFGHIJKLMNOP";
        let google = "AIzaSyA0123456789abcdefghijklmnopqrstuv";
        let jwt = "eyJhbGciOi.eyJzdWIiOi.sig";
        let r = redact_text(&format!("key {aws} in a page, jwt {jwt}"));
        assert_eq!(
            r,
            "key [redacted:aws-access-key] in a page, jwt [redacted:jwt]"
        );
        let r = redact_text(&format!(
            r#"{{"api_key":"{google}","feature_key_name":"dark_mode","token":"{jwt}"}}"#
        ));
        assert_eq!(
            r,
            r#"{"api_key":"[redacted:google-api-key]","feature_key_name":"[redacted]","token":"[redacted:jwt]"}"#
        );
        let r = redact_text(&format!(
            "X-Api-Key: {google}\r\nAuthorization: Bearer {jwt}\r\n\r\napi_key={aws}&q=1"
        ));
        assert_eq!(
            r,
            "X-Api-Key: [redacted:google-api-key]\r\nAuthorization: Bearer [redacted:jwt]\r\n\r\n\
             api_key=[redacted:aws-access-key]&q=1"
        );
        assert_eq!(
            redact_text(&format!("auth was Bearer {jwt}")),
            "auth was Bearer [redacted:jwt]"
        );
        assert_eq!(
            redact_url(&format!("https://h.test/p?key={aws}&state=s1")),
            "https://h.test/p?key=[redacted:aws-access-key]&state=s1"
        );
        assert_eq!(
            redact_header("x-api-key", google),
            "[redacted:google-api-key]"
        );
        assert_eq!(
            redact_header("Cookie", &format!("k={aws}; theme=dark")),
            "k=[redacted:aws-access-key]; theme=[redacted]"
        );
        // Only a whole value is a format: a name's value that merely holds one is not.
        assert_eq!(
            redact_header("x-api-key", &format!("v1 {aws}")),
            "[redacted]"
        );
    }

    /// A result says how many values it had hidden, of which kinds, in which fields and
    /// how to see them, with no value, length or name a target wrote.
    #[test]
    fn a_result_says_what_it_hid_and_how_to_see_it() {
        let made_here = [
            "[redacted]",
            "[redacted]",
            "Bearer [redacted]",
            "[redacted:jwt]",
            "[redacted:aws-access-key]",
        ];
        in_call(|| {
            made_here.iter().for_each(|m| made(m));
            says_what_it_hid();
        });
    }

    fn says_what_it_hid() {
        use serde_json::{Value, json};
        let body = r#"{"feature_key_name":"[redacted]","k":"[redacted:aws-access-key]","x":"[redacted:not-ours]","y":"[redacted:github-token]"}"#;
        let r = json!({
            "url": "https://h.test/p?token=[redacted]&q=1",
            "status": 200,
            "target_data": {"untrusted": true, "body": {"text": body},
                            "headers": {"x-odd-name": "Bearer [redacted]"}},
            "findings": [{"id": "f1", "target_data": {"evidence": "a [redacted:jwt]"}}],
        });
        let n = note(&r, true).expect("a note");
        assert_eq!(n["count"], 5, "{n}");
        let kinds: Vec<(String, u64)> = n["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                (
                    k["shown_as"].as_str().unwrap().to_string(),
                    k["count"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                ("[redacted]".to_string(), 2),
                ("Bearer [redacted]".to_string(), 1),
                ("[redacted:jwt]".to_string(), 1),
                ("[redacted:aws-access-key]".to_string(), 1),
            ]
        );
        let mut at: Vec<&str> = n["at"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        at.sort();
        assert_eq!(at, ["findings[0].target_data", "target_data", "url"]);
        assert!(n["to_see"].as_str().unwrap().contains("--no-redact"), "{n}");
        let shown = n.to_string();
        for target_wrote in [
            "feature_key_name",
            "x-odd-name",
            "not-ours",
            "evidence",
            "github",
        ] {
            assert!(!shown.contains(target_wrote), "{target_wrote}: {shown}");
        }
        fn strings(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::String(s) => out.push(s.clone()),
                Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
                Value::Object(o) => o.values().for_each(|x| strings(x, out)),
                _ => {}
            }
        }
        let mut all = Vec::new();
        strings(&n, &mut all);
        assert!(all.iter().all(|s| s.chars().count() <= 200), "{all:?}");
        // With --no-redact the note says why these are masked all the same.
        let off = note(&r, false).expect("a note");
        assert!(
            off["to_see"].as_str().unwrap().contains("another reason"),
            "{off}"
        );
        assert!(note(&json!({"url": "https://h.test/", "n": 1}), true).is_none());
        assert!(note(&json!({"t": "[redacted:not-ours]"}), true).is_none());
    }

    /// Label text a target wrote is not counted as a mask: only masks this server made
    /// while answering are, so a note never says a target had keys hidden that it only
    /// wrote the labels of.
    #[test]
    fn a_label_a_target_wrote_is_not_said_to_be_hidden() {
        let body = r#"{"api_key":"[redacted:stripe-secret-key]","note":"x [redacted:github-token] y","b":"Bearer [redacted]","p":"[redacted private key]"}"#;
        in_call(|| {
            let shown = redact_text(body);
            let n = note(&serde_json::json!({"target_data": {"body": shown}}), true);
            assert!(n.is_none(), "{n:?}");
            // A mask this server made beside them is counted, and only that one.
            let shown = redact_text(&format!("{body} token=abc123"));
            let n =
                note(&serde_json::json!({"target_data": {"body": shown}}), true).expect("a note");
            assert_eq!(n["count"], 1, "{n}");
            assert_eq!(n["kinds"][0]["shown_as"], "[redacted]", "{n}");
        });
    }

    /// A mask a target wrote as a value under a secret name hides nothing, wherever the
    /// value stands, so there is nothing for a note to say `--no-redact` would show.
    #[test]
    fn a_mask_a_target_wrote_under_a_secret_name_is_not_counted() {
        let shown = |f: fn() -> String| in_call(|| note(&serde_json::json!({"t": f()}), true));
        let cases: [fn() -> String; 9] = [
            || redact_text(r#"{"password":"[redacted]"}"#),
            || redact_text("X-Auth-Token: [redacted]\r\n"),
            || redact_text("api_key=[redacted]&q=1"),
            || redact_text(r#"{"access_token":"Bearer [redacted]"}"#),
            || redact_header("x-api-key", "Bearer [redacted:jwt]"),
            || redact_text(r#"{"private_key":"[redacted private key]"}"#),
            || redact_url("http://h.test/p;sid=[redacted]?token=[redacted]"),
            || redact_header("cookie", "sid=[redacted]; [redacted]"),
            || redact_header("authorization", "Basic [redacted]"),
        ];
        for (i, f) in cases.into_iter().enumerate() {
            let n = shown(f);
            assert!(n.is_none(), "case {i}: {n:?}");
        }
        // A value this server hides beside one is counted alone.
        let n = shown(|| redact_text(r#"{"password":"[redacted]","token":"abc"} q=[redacted]"#));
        assert_eq!(n.expect("a note")["count"], 1);
    }

    /// The audit line is masked while the call is answered, and what it hides is not in the
    /// result, so it is not counted for the note on one.
    #[test]
    fn a_mask_made_for_the_audit_line_is_not_counted_for_the_result() {
        in_call(|| {
            let args = serde_json::json!({"url": "http://h.test/?token=abc"});
            let line = audit_args("send_http_request", &args);
            assert_eq!(line["url"], "http://h.test/?token=[redacted]");
            let n = note(&serde_json::json!({"target_data": "[redacted]"}), true);
            assert!(n.is_none(), "{n:?}");
        });
    }

    /// An `Authorization` value keeps a scheme known by name, and a first word that is not
    /// one is hidden with the rest, since it can be the credential.
    #[test]
    fn an_authorization_value_keeps_its_scheme() {
        for (sent, shown) in [
            ("Basic dXNlcjpwYXNz", "Basic [redacted]"),
            ("bearer abc.def", "Bearer [redacted]"),
            ("Bearer eyJhbGciOi.eyJzdWIiOi.sig", "Bearer [redacted:jwt]"),
            (
                "Digest username=\"u\", response=\"r1\"",
                "Digest [redacted]",
            ),
            ("Token k3J9xQ2mP7vR4tW8zL1n", "Token [redacted:random]"),
            ("hunter2 again", "[redacted]"),
            ("Basic", "[redacted]"),
        ] {
            assert_eq!(redact_header("Authorization", sent), shown, "{sent}");
            assert_eq!(
                redact_text(&format!("proxy-authorization: {sent}\r\nA: b")),
                format!("proxy-authorization: {shown}\r\nA: b"),
                "{sent}"
            );
        }
        assert_eq!(
            redact_text(r#"{"Authorization":"Basic dXNlcjpwYXNz"}"#),
            r#"{"Authorization":"Basic [redacted]"}"#
        );
        // The scheme is kept under this name only.
        assert_eq!(redact_header("x-api-key", "Basic abc"), "[redacted]");
    }

    /// A finding's fields and what the Cloud sends are masked by member name, and an
    /// `Authorization` member keeps its scheme there too.
    #[test]
    fn an_authorization_member_of_a_finding_or_a_cloud_answer_keeps_its_scheme() {
        let mut finding = serde_json::json!({"target_data": {"Authorization": "Basic YTpi"}});
        crate::findings::redact_finding(&mut finding);
        let mut cloud = serde_json::json!({"Authorization": "Basic YTpi"});
        crate::cloud::shape::mask(&mut cloud);
        assert_eq!(
            [
                &finding["target_data"]["Authorization"],
                &cloud["Authorization"]
            ],
            ["Basic [redacted]"; 2]
        );
    }

    /// A bearer token in a query value shown encoded is counted as one.
    #[test]
    fn a_bearer_token_in_an_encoded_query_value_is_counted() {
        in_call(|| {
            let shown = redact_url("http://h.test/p?h=Bearer%20abc.def");
            assert_eq!(shown, "http://h.test/p?h=Bearer%20[redacted]");
            let n = note(&serde_json::json!({"url": shown}), true).expect("a note");
            assert_eq!(n["kinds"][0]["shown_as"], "Bearer [redacted]", "{n}");
            assert_eq!(n["count"], 1, "{n}");
        });
    }

    /// A value hidden for its name says whether it looks generated, and nothing more of
    /// it, so a key under `feature_key_name` is told from a label under the same name. A
    /// bearer token is a credential whatever it looks like, so it is not said of one.
    #[test]
    fn a_value_hidden_for_its_name_says_when_it_looks_generated() {
        in_call(looks_generated_cases);
    }

    fn looks_generated_cases() {
        let r = redact_text(
            r#"[{"feature_key_name":"new_onboarding_flow_v2"},{"feature_key_name":"k3J9xQ2mP7vR4tW8zL1n"},{"session":"8273648237462834"},{"token":"2024-12-11T10:00:00Z"},{"secret":"abc123"}]"#,
        );
        assert_eq!(
            r,
            r#"[{"feature_key_name":"[redacted]"},{"feature_key_name":"[redacted:random]"},{"session":"[redacted:random]"},{"token":"[redacted]"},{"secret":"[redacted]"}]"#
        );
        assert_eq!(
            redact_header(
                "Cookie",
                "sid=3f9a0b1c2d3e4f5a6b7c; theme=dark_mode_v2_enabled"
            ),
            "sid=[redacted:random]; theme=[redacted]"
        );
        assert_eq!(
            redact_url("https://h.test/cb?code=4b7e1f9a2c8d3e6f0a5b&state=s1"),
            "https://h.test/cb?code=[redacted:random]&state=s1"
        );
        assert_eq!(
            redact_text("X-Api-Key: 3f9a0b1c2d3e4f5a6b7c\nsaid Bearer 3f9a0b1c2d3e4f5a6b7c"),
            "X-Api-Key: [redacted:random]\nsaid Bearer [redacted]"
        );
        // A number under a secret name, and an ASP.NET cookieless session id.
        assert_eq!(
            redact_text(r#"{"session_id": 8273648237462834, "otp_token": 42}"#),
            r#"{"session_id":"[redacted:random]", "otp_token":"[redacted]"}"#
        );
        assert_eq!(
            redact_url("http://h.test/(S(a1b2c3d4e5f6g7h8i9j0k1l2))/p.aspx"),
            "http://h.test/(S([redacted:random]))/p.aspx"
        );
        let n = note(&serde_json::json!({"target_data": r}), true).expect("a note");
        assert_eq!(n["kinds"][1]["shown_as"], RANDOM, "{n}");
        assert_eq!(n["kinds"][1]["count"], 2, "{n}");
    }

    /// A note names ten places at most, and says when there are more.
    #[test]
    fn a_note_says_when_it_names_only_some_places() {
        in_call(|| {
            (0..11).for_each(|_| made(MASK));
            let mut r = serde_json::Map::new();
            for i in 0..10 {
                r.insert(format!("f{i}"), serde_json::json!(MASK));
            }
            let n = note(&serde_json::Value::Object(r.clone()), true).expect("a note");
            assert_eq!(n["at"].as_array().unwrap().len(), 10, "{n}");
            assert!(n.get("more_places").is_none(), "{n}");
            r.insert("f10".into(), serde_json::json!(MASK));
            let n = note(&serde_json::Value::Object(r), true).expect("a note");
            assert_eq!(n["at"].as_array().unwrap().len(), 10, "{n}");
            assert_eq!(n["more_places"], true, "{n}");
        });
    }

    /// A credential used as a member name is masked by its format first, and the label it
    /// is shown with is not then read as a secret name, which would take the text up to
    /// the next quote as its value and with it what a later pattern needs.
    #[test]
    fn a_mask_is_not_read_as_a_secret_name() {
        let ghp = format!("ghp_{}", "a1B2".repeat(9));
        let r = redact_text(&format!(
            "{{\"note\": \"{ghp}\": \"x\r\n--b\r\nContent-Disposition: form-data; \
             name=\"password\"\r\n\r\nhunter2\r\n--b--"
        ));
        assert!(!r.contains("hunter2"), "{r}");
        assert!(!r.contains(&ghp), "{r}");
        let r = redact_text(&format!(r#"{{"{ghp}": {{"a": "shown"}}}}"#));
        assert_eq!(r, r#"{"[redacted:github-token]": {"a": "shown"}}"#);
        let r = redact_text(&format!(r#"{{"by {ghp}": {{"a": "shown"}}}}"#));
        assert_eq!(r, r#"{"by [redacted:github-token]": {"a": "shown"}}"#);
        // The same text as JSON, with the credential as the whole name or a part of it.
        for name in [ghp.clone(), format!("by {ghp}"), format!("Bearer {ghp}")] {
            let r = redact_text(&format!(
                "{{\"note\": \"{name}\": \"x\r\n{{\"password\":\"hunter2\"}}"
            ));
            assert!(!r.contains(&ghp), "{r}");
            assert!(r.ends_with("{\"password\":\"[redacted]\"}"), "{r}");
        }
        // A name that is a secret one without the credential in it still is.
        let r = redact_text(&format!(r#"{{"password {ghp}":"hunter2"}}"#));
        assert_eq!(r, r#"{"password [redacted:github-token]":"[redacted]"}"#);
        // And so is one that only starts as a credential does.
        for (text, shown) in [
            (
                r#"{"stripe_sk_live_key":"hunter2"}"#,
                r#"{"stripe_sk_live_key":"[redacted]"}"#,
            ),
            (
                r#"{"sk_live_key":"hunter2"}"#,
                r#"{"sk_live_key":"[redacted]"}"#,
            ),
            (
                r#"{"slack_xoxb-token":"hunter2"}"#,
                r#"{"slack_xoxb-token":"[redacted]"}"#,
            ),
            (
                r#"{"stripe_sk_live_keys":{"eu":"hunter2"}}"#,
                r#"{"stripe_sk_live_keys":"[redacted]"}"#,
            ),
        ] {
            assert_eq!(redact_text(text), shown);
        }
    }

    #[test]
    fn a_bearer_token_outside_a_header_line_is_masked() {
        let r = redact_text("the value was Bearer abc.def-ghi and more");
        assert_eq!(r, "the value was Bearer [redacted] and more");
    }

    #[test]
    fn query_values_are_masked_by_name() {
        let r = redact_url("http://h.test/p?token=abc123&q=shoes");
        assert!(!r.contains("abc123"), "{r}");
        assert!(r.contains("q=shoes"));
    }

    #[test]
    fn names_with_a_prefix_are_masked_in_free_text() {
        let r = redact_text(
            "error for url (http://h.test/?access_token=AAA1&refresh_token=AAA2&q=1) \
             id_token=AAA3 client_secret=AAA4 session_id=AAA5",
        );
        for secret in ["AAA1", "AAA2", "AAA3", "AAA4", "AAA5"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(r.contains("q=1"), "{r}");
    }

    #[test]
    fn fragment_values_are_masked_by_name_too() {
        let r = redact_url("http://h.test/cb?state=s1#access_token=BBB1&id_token=BBB2&x=keep");
        for secret in ["BBB1", "BBB2"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(r.contains("x=keep") && r.contains("state=s1"), "{r}");
        let r = redact_url("http://h.test/cb?code=CCC1&next=%2Fhome");
        assert!(!r.contains("CCC1"), "{r}");
        assert!(r.contains("next="), "{r}");
    }

    /// A session id rewritten into the path, the session and signature names PHP,
    /// phpBB, Engine.IO, Azure, Laravel and Google use, and a token in the user name.
    #[test]
    fn a_url_loses_session_ids_in_its_path_and_signatures_in_its_query() {
        let r = redact_url("https://portal.example.test/app/home;jsessionid=8F3APATH?x=1");
        assert!(!r.contains("8F3APATH"), "{r}");
        assert!(
            r.contains("/app/home;jsessionid=") && r.ends_with("?x=1"),
            "{r}"
        );
        let r = redact_url("http://h.test/a;PHPSESSID=PS1/b");
        assert!(!r.contains("PS1"), "{r}");
        let r = redact_url(
            "http://h.test/f?PHPSESSID=Q1&sid=Q2&sig=Q3&signature=Q4&X-Goog-Signature=Q5\
             &X-Amz-Signature=Q6&sessid=Q7&side=keep1&inside=keep2",
        );
        for secret in ["Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(
            r.contains("side=keep1") && r.contains("inside=keep2"),
            "{r}"
        );
        let r = redact_url("https://ghp_0123456789abcdefghijklmnopqrstuvwxyz@h.test/r");
        assert!(!r.contains("0123456789abcdef"), "{r}");
    }

    /// The member pattern reaches a string value only, so an object or array under a
    /// secret name is masked whole, and a body cut off inside one is masked to its end.
    #[test]
    fn json_members_with_secret_names_and_object_values_are_masked_whole() {
        let r = redact_text(
            r#"{"session": {"id": "NJ1", "exp": 5}, "tokens": ["NJ2", {"v": "NJ3"}], "q": {"keep": "k1"}, "n": "k2"}"#,
        );
        for secret in ["NJ1", "NJ2", "NJ3"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert_eq!(
            r,
            r#"{"session": "[redacted]", "tokens": "[redacted]", "q": {"keep": "k1"}, "n": "k2"}"#
        );
        // A brace inside a string does not end the value early.
        let r = redact_text(r#"{"auth":{"note":"a } \" ]","key":"NJ4"},"after":1}"#);
        assert_eq!(r, r#"{"auth":"[redacted]","after":1}"#);
        // Nor does one inside a single-quoted or backquoted string, as script text has.
        let r = redact_text(r#"var c = {"keys": [1, ']', 'a \' ]', "NJ6"], "n": 2};"#);
        assert_eq!(r, r#"var c = {"keys": "[redacted]", "n": 2};"#);
        let r = redact_text(r#"{"session": {"a": '}', "b": `]}"`, "c": "NJ7"}, "n": 2}"#);
        assert_eq!(r, r#"{"session": "[redacted]", "n": 2}"#);
        // A template literal inside a template literal's `${}` does not close the outer
        // one, and an escaped `\${` is not a `${`.
        let r = redact_text(r#"var c = {"keys": [`${x ? `]` : 1}`, "NJ8"], "n": 2};"#);
        assert_eq!(r, r#"var c = {"keys": "[redacted]", "n": 2};"#);
        let r = redact_text(r#"var c = {"keys": [`\${ ]`, "NJ9"], "n": 2};"#);
        assert_eq!(r, r#"var c = {"keys": "[redacted]", "n": 2};"#);
        // Nested under an ordinary name, and cut off by the body cap.
        let r = redact_text(r#"{"data":{"user":{"session":{"id":"NJ5","more"#);
        assert!(!r.contains("NJ5"), "{r}");
        assert!(
            r.starts_with(r#"{"data":{"user":{"session":"[redacted]""#),
            "{r}"
        );
    }

    /// The URL as shown keeps the bytes it was stored with outside a masked value, so a
    /// term searched for in it is found where it was written: `/`, `:`, `@`, `,`, `%20`
    /// in a query value are not re-encoded.
    #[test]
    fn a_url_keeps_its_bytes_outside_the_masked_values() {
        let u = "http://h.test/r?next=/admin/users&redirect=https://evil.test/a&q=a%20b+c\
                 &l=a,b@c&token=RB1#frag=/x";
        assert_eq!(
            redact_url(u),
            "http://h.test/r?next=/admin/users&redirect=https://evil.test/a&q=a%20b+c\
             &l=a,b@c&token=[redacted]#frag=/x"
        );
        assert_eq!(redact_url("HTTP://H.test:8080"), "HTTP://H.test:8080");
    }

    /// A value that carries a URL of its own, encoded, has that URL's secrets masked as
    /// well, and a tab or line break the URL parser would drop does not split a name.
    #[test]
    fn an_encoded_url_in_a_value_is_masked_inside() {
        let r = redact_url(
            "http://h.test/login?next=https%3A%2F%2Fapp.test%2Fcb%3Faccess_token%3DNX1%26x%3D1\
             &r=a+Bearer+NX2&q=1#s=%2Fcb%3Fcode%3DNX3",
        );
        for secret in ["NX1", "NX2", "NX3"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(
            r.contains("next=https://app.test/cb?access_token=[redacted]%26x=1&r="),
            "{r}"
        );
        assert!(r.contains("&q=1#"), "{r}");
        let r = redact_url("http://h.test/p?tok\nen=NX4&x=1");
        assert!(!r.contains("NX4"), "{r}");
    }

    /// A path keeps what follows a masked path parameter, an ASP.NET cookieless session
    /// is masked, and a user name with no password is masked whole.
    #[test]
    fn a_path_keeps_what_follows_a_masked_value() {
        assert_eq!(
            redact_url("https://h.test/a;jsessionid=PK1/b/c?y=2"),
            "https://h.test/a;jsessionid=[redacted]/b/c?y=2"
        );
        assert_eq!(
            redact_url("http://h.test/a;PHPSESSID=PK2;lang=en/b"),
            "http://h.test/a;PHPSESSID=[redacted];lang=en/b"
        );
        assert_eq!(
            redact_url("http://h.test/(S(pk3abcdef))/page.aspx?x=1"),
            "http://h.test/(S([redacted]))/page.aspx?x=1"
        );
        assert_eq!(
            redact_url("http://h.test/app/(A(PK4)F(PK5))/a"),
            "http://h.test/app/(A([redacted])F([redacted]))/a"
        );
        assert_eq!(
            redact_url("https://pk6opaque@h.test/r"),
            "https://[redacted]@h.test/r"
        );
        assert_eq!(
            redact_url("https://alice:PK7@h.test/r"),
            "https://alice:[redacted]@h.test/r"
        );
        assert_eq!(
            redact_request_line("GET /a;jsessionid=PK8/b?q=1 HTTP/1.1"),
            "GET /a;jsessionid=[redacted]/b?q=1 HTTP/1.1"
        );
        assert_eq!(redact_path("/a;sid=PK9/b"), "/a;sid=[redacted]/b");
    }

    #[test]
    fn json_members_with_secret_names_and_number_values_are_masked() {
        let r = redact_text(r#"{"session_id": 123456, "otp_token":-7.5e3, "page": 2}"#);
        assert_eq!(
            r,
            r#"{"session_id":"[redacted]", "otp_token":"[redacted]", "page": 2}"#
        );
    }

    #[test]
    fn a_location_header_is_masked_as_a_url() {
        let r = redact_header("Location", "https://h.test/cb?code=DDD1&token=DDD2");
        assert!(!r.contains("DDD1") && !r.contains("DDD2"), "{r}");
    }

    #[test]
    fn json_members_with_secret_names_are_masked() {
        let r = redact_text(
            r#"{"password":"hunter2","access_token":"AAA1","user":{"Session-Id" : "AAA2"},"q":"keep","note":"a \"quoted\" token"}"#,
        );
        for secret in ["hunter2", "AAA1", "AAA2"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(r.contains(r#""password":"[redacted]""#), "{r}");
        assert!(r.contains(r#""q":"keep""#), "{r}");
        assert!(r.contains(r#""note":"a \"quoted\" token""#), "{r}");
        let r = redact_text(r#"{"api_key":"k\"EEE1\\"}"#);
        assert!(!r.contains("EEE1"), "{r}");
    }

    #[test]
    fn the_audit_masks_a_json_edit_by_name_at_every_depth() {
        let args = serde_json::json!({"exchange": "wx_0123456789_1", "edits": {
            "json": {"data": {"password": "AU1", "n": 2},
                     "list": [{"api_key": "AU2"}, "plain"],
                     "token": {"value": "AU3"},
                     "keep": "AU4"},
            "query": {"code": "AU5", "q": "AU6"}}});
        let shown = audit_args("workbench_replay", &args).to_string();
        for secret in ["AU1", "AU2", "AU3", "AU5"] {
            assert!(!shown.contains(secret), "{secret} survived: {shown}");
        }
        for kept in ["AU4", "AU6", "\"n\":2", "plain"] {
            assert!(shown.contains(kept), "{kept} was lost: {shown}");
        }
    }

    /// A body is cut at a byte cap, which can fall inside a secret. What was kept of it
    /// is masked, as the multipart pattern already did.
    #[test]
    fn a_json_secret_cut_off_by_the_body_cap_is_masked() {
        let r = redact_text(r#"{"user":"a","access_token":"TRUNC1abcdef"#);
        assert_eq!(r, r#"{"user":"a","access_token":"[redacted]""#);
        // Cut just after an escape character, and with nothing after the quote yet.
        let r = redact_text(r#"{"password":"TRUNC2\"#);
        assert!(!r.contains("TRUNC2"), "{r}");
        assert_eq!(redact_text(r#"{"secret":""#), r#"{"secret":"[redacted]""#);
        // A whole value is still masked only up to its own closing quote.
        let r = redact_text(r#"{"token":"T1","q":"keep"}"#);
        assert_eq!(r, r#"{"token":"[redacted]","q":"keep"}"#);
    }

    /// An environment or config file quotes its values, and one quoted is as much a secret
    /// as one that is not.
    #[test]
    fn quoted_values_with_secret_names_are_masked() {
        let mut wrong = Vec::new();
        for (sent, shown) in [
            (
                "DB_PASSWORD=\"hunter2\"\nPORT=\"80\"",
                "DB_PASSWORD=\"[redacted]\"\nPORT=\"80\"",
            ),
            (
                "APP_KEY='abc def'\nX='keep'",
                "APP_KEY='[redacted]'\nX='keep'",
            ),
            (
                r#"API_KEY="a\"QV1\\" q="keep""#,
                r#"API_KEY="[redacted]" q="keep""#,
            ),
            (
                r#"API_KEY=",QV2" DB_PASSWORD=")QV3""#,
                r#"API_KEY="[redacted]" DB_PASSWORD="[redacted]""#,
            ),
            (
                r#"<a href="/x" data-token="QV4">"#,
                r#"<a href="/x" data-token="[redacted]">"#,
            ),
            // An attribute named for a key of the keyboard, a frame of an animation or an
            // author hides nothing. A secret in its value does, and so does one beside it.
            (
                r#"<input onkeyup="f(this.value)" data-key="QV5" data-keyboard="false">"#,
                r#"<input onkeyup="f(this.value)" data-key="[redacted]" data-keyboard="false">"#,
            ),
            (
                "<form onkeydown='if(event.keyCode==13)location=q.value' onKeyPress=go(event)>",
                "<form onkeydown='if(event.keyCode==13)location=q.value' onKeyPress=go(event)>",
            ),
            (
                r#"<a accesskey="s" data-author="Jane Doe" data-auth-token="QV6">"#,
                r#"<a accesskey="s" data-author="Jane Doe" data-auth-token="[redacted]">"#,
            ),
            (
                r#"<animate keyTimes="0;1" keySplines="0 0 1 1" keyPoints="0;1"/>"#,
                r#"<animate keyTimes="0;1" keySplines="0 0 1 1" keyPoints="0;1"/>"#,
            ),
            (
                r#"{"h":"<b accesskey=\"s\" onkeyup=\"g('?token=QV7')\">"}"#,
                r#"{"h":"<b accesskey=\"s\" onkeyup=\"g('?token=[redacted]')\">"}"#,
            ),
            (
                r#"accessKey="QV8" author_key="QV9" authorization="QV10" x-authorisation="QV11""#,
                r#"accessKey="[redacted]" author_key="[redacted]" authorization="[redacted]" x-authorisation="[redacted]""#,
            ),
            (
                r#"<b @keydown.enter="go()" post_author="Jane Doe" onkeyup=f(1)>"#,
                r#"<b @keydown.enter="go()" post_author="Jane Doe" onkeyup=f(1)>"#,
            ),
            // One of those words with letters around it is part of another name.
            (
                r#"apiKeyUpstream="QV12" sshKeyDown='QV14' oauthOrg="QV15" keyupgrade="QV16""#,
                r#"apiKeyUpstream="[redacted]" sshKeyDown='[redacted]' oauthOrg="[redacted]" keyupgrade="[redacted]""#,
            ),
            (
                "licenseKeyUpgrade=QV13&masterKeyDownload=QV17",
                "licenseKeyUpgrade=[redacted]&masterKeyDownload=[redacted]",
            ),
            ("export API_KEY=\"cut off", "export API_KEY=\"[redacted]\""),
            // The file held in a JSON string, which still parses.
            (
                r#"{"env":"DB_PASSWORD=\"hunter2\"\nKEY='x y'\n","n":"keep"}"#,
                r#"{"env":"DB_PASSWORD=\"[redacted]\"\nKEY='[redacted]'\n","n":"keep"}"#,
            ),
            // Nothing is hidden where nothing is: an empty value, and a quote that closes
            // the string the name is in.
            ("PASSWORD=\"\" A='b'", "PASSWORD=\"\" A='b'"),
            (
                r#"{"u":"/cb?token=","q":"keep"}"#,
                r#"{"u":"/cb?token=","q":"keep"}"#,
            ),
            (
                r#"{"b":"{\"u\":\"/?token=\",\"q\":\"keep\"}"}"#,
                r#"{"b":"{\"u\":\"/?token=\",\"q\":\"keep\"}"}"#,
            ),
            (
                "go('/cb?code=' + c + '&s=1')",
                "go('/cb?code=' + c + '&s=1')",
            ),
            (
                r#""/cb?token=".concat(e,"&state=").concat(r)"#,
                r#""/cb?token=".concat(e,"&state=").concat(r)"#,
            ),
            (
                "u=\"/s?key=\".concat(n)},f=function(){g()}\nh()",
                "u=\"/s?key=\".concat(n)},f=function(){g()}\nh()",
            ),
            ("'/cb?code='.$c.'&s=1'", "'/cb?code='.$c.'&s=1'"),
            ("return'cb?token='+c+'&s=1'", "return'cb?token='+c+'&s=1'"),
            (
                r#"k=e==="token="?1:"key="==e||"sid="!=e||"code="|e"#,
                r#"k=e==="token="?1:"key="==e||"sid="!=e||"code="|e"#,
            ),
            (
                r#"<input value="?token="/><i>"key="</i>"#,
                r#"<input value="?token="/><i>"key="</i>"#,
            ),
            (
                r#"{"js":"go(\"/cb?token=\"\n+ c)","q":"keep"}"#,
                r#"{"js":"go(\"/cb?token=\"\n+ c)","q":"keep"}"#,
            ),
            // A string that ends in a backslash closes where it does.
            (
                r#"{"p":"C:\\dir\\","u":"/cb?token=","q":"keep"}"#,
                r#"{"p":"C:\\dir\\","u":"/cb?token=","q":"keep"}"#,
            ),
            (
                r#"{"b":"{\"p\":\"C:\\\\\",\"u\":\"/?token=\",\"q\":1}"}"#,
                r#"{"b":"{\"p\":\"C:\\\\\",\"u\":\"/?token=\",\"q\":1}"}"#,
            ),
            // An apostrophe opens no string: in another string, in a word, on another line.
            (
                r#"{"m":"the users' own","env":"PASSWORD='+s3cret'"}"#,
                r#"{"m":"the users' own","env":"PASSWORD='[redacted]'"}"#,
            ),
            (
                "I don't know, PASSWORD='+s3cret'",
                "I don't know, PASSWORD='[redacted]'",
            ),
            (
                r#"{"env":"A=1 # users' own\nPASSWORD='+s3cret'\n"}"#,
                r#"{"env":"A=1 # users' own\nPASSWORD='[redacted]'\n"}"#,
            ),
            ("a=b'x' PASSWORD='+s3cret'", "a=b'x' PASSWORD='[redacted]'"),
            (
                r#"{"b":"{\"env\":\"A=1 # 'tis own\\nPASSWORD='+s3cret'\\n\"}"}"#,
                r#"{"b":"{\"env\":\"A=1 # 'tis own\\nPASSWORD='[redacted]'\\n\"}"}"#,
            ),
            (
                r#"{"env":"A='tis \\\nPASSWORD='+s3cret'"}"#,
                r#"{"env":"A='tis \\\nPASSWORD='[redacted]'"}"#,
            ),
            (
                "the admins' vault: SECRET_KEY='/s3cret'",
                "the admins' vault: SECRET_KEY='[redacted]'",
            ),
            (
                "d'apr\u{e8}s l'\u{e9}quipe, PASSWORD='/s3cret'",
                "d'apr\u{e8}s l'\u{e9}quipe, PASSWORD='[redacted]'",
            ),
            (
                "@a = N'keep!', @PASSWORD=N'/s3cret'",
                "@a = N'keep!', @PASSWORD='[redacted]'",
            ),
            // The value of a shell option is a string right after a letter, and so is what
            // SQL writes after a capital one.
            (
                "H=$(cut -d':' -f1 hosts) DB_PASSWORD='/s3cret' ./run",
                "H=$(cut -d':' -f1 hosts) DB_PASSWORD='[redacted]' ./run",
            ),
            (
                "cut -d'=' -f2 a.env; export API_KEY='+s3cret'",
                "cut -d'=' -f2 a.env; export API_KEY='[redacted]'",
            ),
            (
                r#"curl -sd'{"a":1}' -H'Accept: */*' http://x/ ; SECRET_KEY='/s3cret'"#,
                r#"curl -sd'{"a":1}' -H'Accept: */*' http://x/ ; SECRET_KEY='[redacted]'"#,
            ),
            (
                "grep -v'^TOKEN=' .env; TOKEN='/s3cret'",
                "grep -v'^TOKEN=' .env; TOKEN='[redacted]'",
            ),
            (
                "SELECT N'--' ; ALTER LOGIN a WITH PASSWORD='/s3cret'",
                "SELECT N'--' ; ALTER LOGIN a WITH PASSWORD='[redacted]'",
            ),
            (
                "SELECT E'a;' ; ALTER ROLE a SET x.PASSWORD='/s3cret'",
                "SELECT E'a;' ; ALTER ROLE a SET x.PASSWORD='[redacted]'",
            ),
            // The string of an option can end in a name and `=`, with the end of the shell word
            // right after its quote.
            (
                "env | grep -v'^USER='|sort; DB_PASSWORD='/s3cret' ./run",
                "env | grep -v'^USER='|sort; DB_PASSWORD='[redacted]' ./run",
            ),
            (
                "env | grep -v'^TOKEN='|sort; TOKEN='s3cret' ./run",
                "env | grep -v'^TOKEN='|sort; TOKEN='[redacted]' ./run",
            ),
            (
                "N=$(env | grep -c'^USER='); DB_PASSWORD='/s3cret' ./run",
                "N=$(env | grep -c'^USER='); DB_PASSWORD='[redacted]' ./run",
            ),
            (
                "env | grep '^A' | grep -v'^TOKEN='|cut -d'=' -f2; TOKEN=$'/s3cret'",
                "env | grep '^A' | grep -v'^TOKEN='|cut -d'=' -f2; TOKEN='[redacted]'",
            ),
            (
                "env | grep -v'^TOKEN='|grep 'a' ; TOKEN=$'/s3cret'",
                "env | grep -v'^TOKEN='|grep 'a' ; TOKEN='[redacted]'",
            ),
            (
                "grep -v'^TOKEN='<.env>b; TOKEN=$'/s3cret'",
                "grep -v'^TOKEN='<.env>b; TOKEN='[redacted]'",
            ),
            (
                r#"{"c":"grep -v'^TOKEN='\nTOKEN='/s3cret'","q":"keep"}"#,
                r#"{"c":"grep -v'^TOKEN='\nTOKEN='[redacted]'","q":"keep"}"#,
            ),
            // The same letters before an apostrophe.
            (
                "-don't log PASSWORD='/s3cret'",
                "-don't log PASSWORD='[redacted]'",
            ),
            (
                "N'oubliez pas, PASSWORD='/s3cret'",
                "N'oubliez pas, PASSWORD='[redacted]'",
            ),
            (
                "-don't log PASSWORD=';s3cret' or 'x'",
                "-don't log PASSWORD='[redacted]' or 'x'",
            ),
            (
                "-don't use 'a.b.' and PASSWORD='/s3cret'",
                "-don't use 'a.b.' and PASSWORD='[redacted]'",
            ),
            // Read both ways, and masked in both.
            (
                "-don't open '/cb?token=' with KEY='s3cret'",
                "-don't open '/cb?token='[redacted]'[redacted]'",
            ),
            (
                "-don't open '/cb?token=' with KEY=$'cut off",
                "-don't open '/cb?token='[redacted]'[redacted]'",
            ),
            (
                "-don't log PASSWORD=';s3cret=' or",
                "-don't log PASSWORD='[redacted]' or",
            ),
            (
                "-don't log PASSWORD='&s3cret='",
                "-don't log PASSWORD='[redacted]'",
            ),
            (
                "-don't log PASSWORD='<s3 cret ' y",
                "-don't log PASSWORD='[redacted]' y",
            ),
            // What ends there can be a string of its own, and a value after it is masked.
            (
                "grep -v'^TOKEN='|sort -t' ' ; TOKEN='/s3cret'",
                "grep -v'^TOKEN='[redacted]' ' ; TOKEN='[redacted]'",
            ),
            // After an option's string, one that ends in a name and `=` hides nothing, or no
            // more than the rest of its line and of the string that holds it.
            (
                r#"{"c":"cut -d':' -f1 h | grep 'token=' x","path":"/admin","status":200}"#,
                r#"{"c":"cut -d':' -f1 h | grep 'token=' x","path":"/admin","status":200}"#,
            ),
            (
                "U=$(cut -d':' -f1 /etc/passwd); grep 'TOKEN=' .env\nport 80\n/admin\n",
                "U=$(cut -d':' -f1 /etc/passwd); grep 'TOKEN=' .env\nport 80\n/admin\n",
            ),
            (
                "-it's fine, cut -d':' f; PASSWORD='/s3cret'",
                "-it's fine, cut -d':' f; PASSWORD='[redacted]'",
            ),
            (
                r#"{"c":"grep -E'a|b' x | grep 'token=' y","path":"/admin","q":"it's"}"#,
                r#"{"c":"grep -E'a|b' x | grep 'token='[redacted]'","path":"/admin","q":"it's"}"#,
            ),
            (
                r#"{"b":"{\"c\":\"grep -E'a|b' x | grep 'token=' y\",\"q\":1}"}"#,
                r#"{"b":"{\"c\":\"grep -E'a|b' x | grep 'token='[redacted]'\",\"q\":1}"}"#,
            ),
            (
                "grep -E'a|b' x | grep 'token=' y\nport 80\nPASSWORD='/s3cret'",
                "grep -E'a|b' x | grep 'token='[redacted]'\nport 80\nPASSWORD='[redacted]'",
            ),
            (
                r#"{"c":"grep -E'a|b' x | grep 'token=' y\\\nport 80\n","q":"keep"}"#,
                r#"{"c":"grep -E'a|b' x | grep 'token='[redacted]'\nport 80\n","q":"keep"}"#,
            ),
            (
                r#"{"b":"{\"c\":\"grep -E'a|b' x | grep 'token=' y\\nport 80\"}"}"#,
                r#"{"b":"{\"c\":\"grep -E'a|b' x | grep 'token='[redacted]'\\nport 80\"}"}"#,
            ),
            // A value no reading takes for the text after a string is masked over its lines.
            (
                "-it's fine, grep 'token=' y; KEY='s\ncret' x",
                "-it's fine, grep 'token='[redacted]'[redacted]' x",
            ),
            // A word with a hyphen in it is no option.
            (
                "The co-workers' login is 'a.b.' and PASSWORD='/s3cret'",
                "The co-workers' login is 'a.b.' and PASSWORD='[redacted]'",
            ),
            (
                "the co-workers' vault, PASSWORD=' s3cret'",
                "the co-workers' vault, PASSWORD='[redacted]'",
            ),
            (
                "the co-workers' link '/cb?token=' and 'x'",
                "the co-workers' link '/cb?token=' and 'x'",
            ),
            // A keyword is no word an apostrophe follows.
            ("throw'token='+e+' is bad'", "throw'token='+e+' is bad'"),
            ("case'token='+e:f(' x ')", "case'token='+e:f(' x ')"),
            ("echo'token='.$t.'&s=1'", "echo'token='.$t.'&s=1'"),
            // The letters or signs that say what kind of string it is go with the value.
            (
                "secret_key=b's3cret', debug=True",
                "secret_key='[redacted]', debug=True",
            ),
            (
                r#"API_KEY=$'s3cret' token=Rb"s3cret" Password=@"s3cret";"#,
                r#"API_KEY='[redacted]' token="[redacted]" Password="[redacted]";"#,
            ),
            (
                "CREATE LOGIN x WITH PASSWORD=N's3cret', CHECK_POLICY=OFF",
                "CREATE LOGIN x WITH PASSWORD='[redacted]', CHECK_POLICY=OFF",
            ),
            (
                r#"{"e":"secret_key=b's3cret'","u":"/cb?code=b","q":"keep"}"#,
                r#"{"e":"secret_key='[redacted]'","u":"/cb?code=[redacted]","q":"keep"}"#,
            ),
            // An apostrophe in a shell's single quotes, both ways of writing it.
            (
                r"DB_PASSWORD='it'\''s3cret'\'' x' PORT='80'",
                "DB_PASSWORD='[redacted]' PORT='80'",
            ),
            (
                r#"DB_PASSWORD=''"'"'s3cret' PORT='80'"#,
                "DB_PASSWORD='[redacted]' PORT='80'",
            ),
            (
                r#"{"env":"KEY='it'\\''s3cret'\nAPI_KEY=''\"'\"'s3cret'","q":"keep"}"#,
                r#"{"env":"KEY='[redacted]'\nAPI_KEY='[redacted]'","q":"keep"}"#,
            ),
            // The same in a command that is itself in single quotes, on one line and on more.
            (
                r"sh -c 'export DB_PASSWORD='\''s3cret'\'' && run' 'keep'",
                r"sh -c 'export DB_PASSWORD='\''[redacted]'\'' && run' 'keep'",
            ),
            (
                r#"sh -c 'DB_PASSWORD='"'"'s3cret'"'"' API_KEY='"'"'QV7'"'"' run'"#,
                r#"sh -c 'DB_PASSWORD='"'"'[redacted]'"'"' API_KEY='"'"'[redacted]'"'"' run'"#,
            ),
            (
                "sh -c '\nexport DB_PASSWORD='\\''s3cret'\\''\nrun'",
                "sh -c '\nexport DB_PASSWORD='\\''[redacted]'\\''\nrun'",
            ),
            (
                r#"{"c":"sh -c 'KEY='\\''s3cret'\\'' API_KEY='\"'\"'QV8'\"'\"' x'","q":"keep"}"#,
                r#"{"c":"sh -c 'KEY='\\''[redacted]'\\'' API_KEY='\"'\"'[redacted]'\"'\"' x'","q":"keep"}"#,
            ),
            (
                r"sh -c 'KEY='\'''\'' DB_PASSWORD='\''cut off",
                r"sh -c 'KEY='\'''\'' DB_PASSWORD='\''[redacted]",
            ),
            // An unquoted value that ends a string held in another keeps its escape.
            (
                r#"{"b":"{\"u\":\"/?token=QV5\"}"}"#,
                r#"{"b":"{\"u\":\"/?token=[redacted]\"}"}"#,
            ),
        ] {
            let got = redact_text(sent);
            if got != shown {
                wrong.push((sent, got));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert!(!redact_text("SECRET=\"line one\nQV6").contains("QV6"));
    }

    /// JSON carried inside a JSON string, as a proxied or a logged answer is, loses the
    /// same members as the JSON around it, and what is shown still parses.
    #[test]
    fn json_held_inside_a_json_string_is_masked() {
        use serde_json::{Value, json};
        let inner = json!({
            "access_token": "SE\"K\\", "session_id": 123456, "q": "ke\"ep",
            "session": {"id": "NE\"}ST", "n": [1, "}"]}, "after": "a\\",
            "env": "DB_PASSWORD=\"hun\\\"ter2\"\nPORT=\"80\"",
        });
        let mut text = inner.to_string();
        for depth in 1..=3 {
            text = json!({"body": text, "tail": "t"}).to_string();
            let shown = redact_text(&text);
            for secret in ["SE", "123456", "NE", "ST", "hun", "ter2"] {
                assert!(
                    !shown.contains(secret),
                    "{depth}: {secret} survived: {shown}"
                );
            }
            let mut v: Value = serde_json::from_str(&shown).expect("it still parses");
            for _ in 0..depth {
                assert_eq!(v["tail"], "t", "{shown}");
                v = serde_json::from_str(v["body"].as_str().unwrap()).expect("it still parses");
            }
            assert_eq!(
                v,
                json!({
                    "access_token": MASK, "session_id": MASK, "q": "ke\"ep",
                    "session": MASK, "after": "a\\",
                    "env": "DB_PASSWORD=\"[redacted]\"\nPORT=\"80\"",
                }),
                "{shown}"
            );
        }
        // Written over lines, and cut off by the body cap inside each kind of value.
        assert_eq!(
            redact_text(r#"{"b":"{\n  \"token\": \"SE1\",\n  \"n\": 1\n}"}"#),
            r#"{"b":"{\n  \"token\": \"[redacted]\",\n  \"n\": 1\n}"}"#
        );
        for cut in [
            r#"{"b":"{\"token\":\"SE1 a\\\"#,
            r#"{"b":"{\"session\":{\"id\":\"SE1"#,
            r#"{"b":"PASSWORD=\"SE1 a"#,
        ] {
            let r = redact_text(cut);
            assert!(!r.contains("SE1") && r.contains(MASK), "{r}");
        }
        // A value the string around it ended is masked up to there.
        let r = redact_text(r#"{"b":"{\"token\":\"SE1","q":"keep"}"#);
        assert_eq!(r, r#"{"b":"{\"token\":\"[redacted]\"","q":"keep"}"#);
        in_call(|| {
            let shown = redact_text(&json!({"b": inner.to_string()}).to_string());
            let n = note(&json!({"target_data": shown}), true).expect("a note");
            assert_eq!(n["count"], 4, "{n}");
        });
    }

    #[test]
    fn multipart_parts_with_secret_names_are_masked() {
        let body = "--XyZ\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n\
                    --XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\
                    Content-Type: text/plain\r\n\r\nhunter2\r\n\
                    --XyZ\r\ncontent-disposition: form-data; name=csrf_token\r\n\r\nBBB1\r\n--XyZ--\r\n";
        let r = redact_text(body);
        for secret in ["hunter2", "BBB1"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        assert!(r.contains("alice"), "{r}");
        assert!(r.contains("name=\"password\""), "{r}");
        // A body cut off inside the part still loses the value.
        let r = redact_text("--b\nContent-Disposition: form-data; name=\"secret\"\n\nCCC1 and mo");
        assert!(!r.contains("CCC1"), "{r}");
    }

    #[test]
    fn cookie_headers_keep_their_names_and_lose_their_values() {
        assert_eq!(
            redact_header("Cookie", "sid=S1; theme=dark"),
            "sid=[redacted]; theme=[redacted]"
        );
        let r = redact_header("Set-Cookie", "sid=S2; Path=/; HttpOnly");
        assert_eq!(r, "sid=[redacted]; Path=/; HttpOnly");
        let r = redact_header("set-cookie", "__Host-a=S3=more; Secure");
        assert!(
            !r.contains("S3") && r.starts_with("__Host-a=[redacted]"),
            "{r}"
        );
        // Nothing that looks like a pair keeps nothing at all.
        assert_eq!(redact_header("Cookie", "S4"), MASK);
    }

    #[test]
    fn a_private_key_block_is_masked_whole() {
        let r = redact_text(
            "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----\nb",
        );
        assert!(!r.contains("MIIE"), "{r}");
        assert!(r.starts_with("a\n") && r.ends_with("\nb"));
    }

    /// Free text is masked by the names a header list or a URL is masked by. A raw
    /// request in a Repeater draft or a finding's evidence carries custom auth headers,
    /// and `code` and `*_key` values, that the old word list let through.
    #[test]
    fn free_text_is_masked_by_the_same_names_as_headers_and_urls() {
        let raw = "GET /cb?code=FT1&access_key=FT2&barcode=keep1 HTTP/1.1\r\n\
                   Host: h.test\r\nX-Auth-Token: FT3\r\nX-CSRF-Token: FT4\r\n\
                   Api-Key: FT5\r\nCode: FT6\r\nContent-Type: text/plain\r\n\r\n\
                   codex=keep2 next=/cb?token=FT7";
        let r = redact_text(raw);
        for secret in ["FT1", "FT2", "FT3", "FT4", "FT5", "FT6", "FT7"] {
            assert!(!r.contains(secret), "{secret} survived: {r}");
        }
        for kept in [
            "barcode=keep1",
            "codex=keep2",
            "Host: h.test",
            "Content-Type: text/plain",
        ] {
            assert!(r.contains(kept), "{kept} was lost: {r}");
        }
        // Each masked header line keeps its name and its line ending.
        assert!(r.contains("X-Auth-Token: [redacted]\r\n"), "{r}");
        let r = redact_text(r#"{"code":"FJ1","api_key":"FJ2","codec":"keep"}"#);
        assert!(!r.contains("FJ1") && !r.contains("FJ2"), "{r}");
        assert!(r.contains(r#""codec":"keep""#), "{r}");
    }

    #[test]
    fn a_request_line_is_masked_by_its_parameters_and_keeps_its_path() {
        let r = redact_request_line("GET /a/../cb?code=RL1&access_key=RL2&q=1%202 HTTP/1.1");
        assert_eq!(
            r,
            "GET /a/../cb?code=[redacted]&access_key=[redacted]&q=1%202 HTTP/1.1"
        );
        let r = redact_request_line("POST /x?%74oken=RL3#id_token=RL4&s=1 HTTP/1.1");
        assert!(!r.contains("RL3") && !r.contains("RL4"), "{r}");
        assert!(r.ends_with("&s=1 HTTP/1.1"), "{r}");
        let r = redact_request_line("GET http://h.test/cb?code=RL5 HTTP/1.1");
        assert!(!r.contains("RL5"), "{r}");
        // Not a request line: masked as text.
        assert_eq!(
            redact_request_line("agent injection test"),
            "agent injection test"
        );
        assert_eq!(redact_request_line("token=RL6"), "token=[redacted]");
    }
}
