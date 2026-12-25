use super::*;
use std::collections::BTreeSet;

/// The files in toolmark/signatures are the ones files.rs includes, both ways, so a file
/// added to the folder and not to the list fails here rather than never being compiled
/// in. Each entry is named after the file it includes, and every file loads.
#[test]
fn the_compiled_set_is_the_signatures_folder() {
    let root = env!("CARGO_MANIFEST_DIR");
    let on_disk: BTreeSet<String> = std::fs::read_dir(format!("{root}/signatures"))
        .expect("toolmark/signatures")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    let source = std::fs::read_to_string(format!("{root}/src/signatures/files.rs"))
        .expect("src/signatures/files.rs");
    let included: Vec<String> =
        Regex::new(r#"include_str!\(\s*"\.\./\.\./signatures/([^"]+)"\s*\)"#)
            .expect("pattern")
            .captures_iter(&source)
            .map(|c| c[1].to_string())
            .collect();
    let listed: BTreeSet<String> = included.iter().cloned().collect();
    assert_eq!(listed.len(), included.len(), "a file is included twice");
    let unlisted: Vec<&String> = on_disk.difference(&listed).collect();
    let gone: Vec<&String> = listed.difference(&on_disk).collect();
    assert!(
        unlisted.is_empty() && gone.is_empty(),
        "in toolmark/signatures and not in files.rs: {unlisted:?}; \
         in files.rs and not in toolmark/signatures: {gone:?}"
    );
    let names: Vec<&str> = files::FILES.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names, included,
        "each entry is named after the file it includes"
    );
    let (signatures, skipped) = load::load(files::FILES, &crate::knowledge::compiled_stamps());
    assert!(skipped.is_empty(), "{skipped:#?}");
    assert_eq!(signatures.list.len(), files::FILES.len());
}

/// A stamp table reads a stamp,version line under its header and comments, and a line
/// that is not one says so.
#[test]
fn a_stamp_table_line_that_is_not_one_says_why() {
    let table = read_stamps("# from somewhere\nstamp,version\n1687271820,13.1-48.47\n\n").unwrap();
    assert_eq!(
        table.0.get(&1687271820).map(String::as_str),
        Some("13.1-48.47")
    );
    assert_eq!(table.0.len(), 1);
    assert_eq!(
        read_stamps("stamp,version\n1687271820\n").err().as_deref(),
        Some(r#""1687271820" is not stamp,version"#)
    );
    assert_eq!(
        read_stamps("stamp,version\nsoon,13.1-48.47\n")
            .err()
            .as_deref(),
        Some(r#""soon" is no stamp"#)
    );
}

#[test]
fn a_cpe_escapes_what_its_formatted_string_escapes() {
    assert_eq!(cpe_value("joomla!"), "joomla\\!");
    assert_eq!(cpe_value("node.js"), "node.js");
    assert_eq!(cpe_value("http_server"), "http_server");
    assert_eq!(cpe_value("1.2+b3:4"), "1.2\\+b3\\:4");
}

/// Signatures from `files`, which must all load.
fn set(files: &[(&str, &str)]) -> Signatures {
    let (signatures, skipped) = load::load(files, &crate::knowledge::compiled_stamps());
    assert!(skipped.is_empty(), "{skipped:#?}");
    signatures
}

/// A signature `id` whose detect is `detect`, written as YAML.
fn file(id: &str, detect: &str) -> (String, String) {
    (
        format!("{id}.yaml"),
        format!("id: {id}\ninfo: {{ name: {id}, category: Test }}\ndetect: {detect}\n"),
    )
}

/// How each signature in `files` answers on a landing page whose Server header is
/// `server`, at `tier`, with `asked` answered as given and a host that 404s honestly.
fn answers(
    files: &[(String, String)],
    server: &str,
    tier: u8,
    asked: &[(&str, Answered)],
) -> Vec<(String, Answer)> {
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let headers = [("server".to_string(), server.to_string())];
    let mut host = Host::new(&signatures, "http://host.test/", &headers, &[], "", tier);
    host.not_found = NotFound::Honest;
    for (path, answered) in asked {
        host.asked.insert(path.to_string(), answered.clone());
    }
    host.outcomes()
        .into_iter()
        .map(|(s, o)| (s.id.clone(), o.answer))
        .collect()
}

fn status(code: u16, body: &str) -> Answered {
    Answered::new(code, false, body.as_bytes())
}

/// `all`, `any` and `none` over present, absent and unknown, as the plan states them:
/// `all` is absent if a child is, else unknown if one is, else present; `any` present if
/// a child is, else unknown if one is, else absent; `none` present only when every child
/// is absent, absent when one is present, else unknown.
#[test]
fn groups_combine_present_absent_and_unknown() {
    // On this page `yes` is present and `no` absent; the path is never asked, so unknown.
    let yes = "{ header: { name: server, regex: 'yes' } }";
    let no = "{ header: { name: server, regex: 'no' } }";
    let unknown = "{ path: { path: /never-asked } }";
    let cases = [
        (
            "all-present",
            format!("{{ all: [ {yes}, {yes} ] }}"),
            Answer::Present,
        ),
        (
            "all-absent",
            format!("{{ all: [ {yes}, {no}, {unknown} ] }}"),
            Answer::Absent,
        ),
        (
            "all-unknown",
            format!("{{ all: [ {yes}, {unknown} ] }}"),
            Answer::Unknown,
        ),
        (
            "any-present",
            format!("{{ any: [ {no}, {unknown}, {yes} ] }}"),
            Answer::Present,
        ),
        (
            "any-unknown",
            format!("{{ any: [ {no}, {unknown} ] }}"),
            Answer::Unknown,
        ),
        (
            "any-absent",
            format!("{{ any: [ {no}, {no} ] }}"),
            Answer::Absent,
        ),
        (
            "none-present",
            format!("{{ all: [ {yes}, {{ none: [ {no}, {no} ] }} ] }}"),
            Answer::Present,
        ),
        (
            "none-absent",
            format!("{{ all: [ {yes}, {{ none: [ {no}, {yes}, {unknown} ] }} ] }}"),
            Answer::Absent,
        ),
        (
            "none-unknown",
            format!("{{ all: [ {yes}, {{ none: [ {no}, {unknown} ] }} ] }}"),
            Answer::Unknown,
        ),
        (
            "nested",
            format!(
                "{{ any: [ {{ all: [ {yes}, {no} ] }}, {{ all: [ {yes}, {{ none: [ {no} ] }} ] }} ] }}"
            ),
            Answer::Present,
        ),
    ];
    let files: Vec<(String, String)> = cases.iter().map(|(id, d, _)| file(id, d)).collect();
    let got = answers(&files, "yes", STANDARD, &[]);
    let want: Vec<(String, Answer)> = cases
        .iter()
        .map(|(id, _, a)| (id.to_string(), *a))
        .collect();
    assert_eq!(got, want);
}

/// What a present detection carries: the confidence and evidence of the leaves that hold
/// it up, not of one under a branch that failed or under a `none`.
#[test]
fn only_the_leaves_that_hold_a_detection_count_for_it() {
    let files = [file(
        "framework",
        "{ any: [ { all: [ { header: { name: server, regex: 'nginx' } }, \
                          { header: { name: server, regex: 'never' } } ] }, \
                  { all: [ { header: { name: server, regex: 'nginx/' }, confidence: 40 } ] } ] }",
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let (_, skipped) = load::load(&files, &crate::knowledge::compiled_stamps());
    // A confidence goes inside the leaf's own map.
    assert!(skipped[0].contains("map with one key"), "{skipped:?}");

    let files = [file(
        "framework",
        "{ any: [ { all: [ { header: { name: server, regex: 'nginx' } }, \
                          { header: { name: server, regex: 'never' } } ] }, \
                  { all: [ { header: { name: server, regex: 'nginx/', confidence: 40 } }, \
                           { none: [ { header: { name: server, regex: 'apache' } } ] } ] } ] }",
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let headers = [("server".to_string(), "nginx/1.24.0".to_string())];
    let host = Host::new(
        &signatures,
        "http://host.test/",
        &headers,
        &[],
        "",
        STANDARD,
    );
    let found = host.detections();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].confidence, 40);
    assert_eq!(found[0].evidence, ["header server: nginx/1.24.0"]);
}

/// A path leaf is absent only on a 404 or a 410, or on the host's own not-found page.
/// Anything else that is not the evidence is unknown: a 401, a 403, a 429, a 5xx, a
/// redirect, no answer, and a 200 whose body does not match.
#[test]
fn a_path_is_absent_only_on_a_404_a_410_or_the_not_found_page() {
    let leaf = |id: &str, path: &str| {
        file(
            id,
            &format!("{{ path: {{ path: {path}, regex: 'marker' }} }}"),
        )
    };
    let paths = [
        ("ok", "/ok", status(200, "the marker")),
        ("gone-404", "/gone-404", status(404, "")),
        ("gone-410", "/gone-410", status(410, "")),
        ("other", "/other", status(200, "something else")),
        ("auth", "/auth", status(401, "the marker")),
        ("forbidden", "/forbidden", status(403, "the marker")),
        ("slow", "/slow", status(429, "")),
        ("broken", "/broken", status(500, "the marker")),
        ("moved", "/moved", Answered::new(200, true, b"the marker")),
        ("silent", "/silent", Answered::none()),
    ];
    let files: Vec<(String, String)> = paths.iter().map(|(id, path, _)| leaf(id, path)).collect();
    let asked: Vec<(&str, Answered)> = paths
        .iter()
        .map(|(_, path, a)| (*path, a.clone()))
        .collect();
    let got = answers(&files, "", STANDARD, &asked);
    use Answer::*;
    let want = [
        ("ok", Present),
        ("gone-404", Absent),
        ("gone-410", Absent),
        ("other", Unknown),
        ("auth", Unknown),
        ("forbidden", Unknown),
        ("slow", Unknown),
        ("broken", Unknown),
        ("moved", Unknown),
        ("silent", Unknown),
    ];
    let want: Vec<(String, Answer)> = want.iter().map(|(id, a)| (id.to_string(), *a)).collect();
    assert_eq!(got, want);

    // Below the standard tier a path is never looked at, whatever it answered.
    let got = answers(&files[..1], "", 1, &asked[..1]);
    assert_eq!(got, [("ok".to_string(), Unknown)]);
}

/// The not-found page, learned from two random paths, decides a path with no pattern of
/// its own: the same page is absent, another page is the path being there. Where the two
/// random answers differ nothing can be compared, so another page is unknown.
#[test]
fn the_not_found_page_decides_a_path_that_has_no_pattern() {
    let files = [file("exists", "{ path: { path: /admin/ } }")];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let answer = |not_found: NotFound, body: &str| {
        let mut host = Host::new(&signatures, "http://host.test/", &[], &[], "", STANDARD);
        host.not_found = not_found;
        host.asked.insert("/admin/".into(), status(200, body));
        host.outcomes()[0].1.answer
    };
    let catch_all = || {
        NotFound::learn(
            (
                "/0123456789abcdef",
                &status(200, "<p>No page at /0123456789abcdef</p>"),
            ),
            (
                "/fedcba9876543210",
                &status(200, "<p>No page at /fedcba9876543210</p>"),
            ),
        )
    };
    assert!(matches!(catch_all(), NotFound::Page { status: 200, .. }));
    assert_eq!(
        answer(catch_all(), "<p>No page at /admin/</p>"),
        Answer::Absent
    );
    assert_eq!(answer(catch_all(), "<h1>Admin</h1>"), Answer::Present);
    assert_eq!(answer(NotFound::Honest, "<h1>Admin</h1>"), Answer::Present);
    let shifting = NotFound::learn(
        ("/0123456789abcdef", &status(200, "<p>request 1</p>")),
        ("/fedcba9876543210", &status(200, "<p>request 2</p>")),
    );
    assert!(matches!(shifting, NotFound::Unusable));
    assert_eq!(answer(shifting, "<h1>Admin</h1>"), Answer::Unknown);
    let honest = NotFound::learn(("/a1", &status(404, "x")), ("/b2", &status(410, "y")));
    assert!(matches!(honest, NotFound::Honest));
}

/// Framework B refines framework A. Both present: only B is reported. B unknown: A is
/// reported with B as a candidate. B absent: A alone. Through a chain, C refining B
/// refining A, everything unknown above what is present is a candidate.
#[test]
fn a_refining_signature_replaces_its_base_or_is_named_as_a_candidate() {
    let a = "{ header: { name: server, regex: 'frame' } }";
    let files = [
        file("a", a),
        (
            "b.yaml".to_string(),
            "id: b\ninfo: { name: b, category: Test }\nrefines: a\n\
             detect: { all: [ { header: { name: server, regex: 'frame' } }, { path: { path: /b } } ] }\n"
                .to_string(),
        ),
        (
            "c.yaml".to_string(),
            "id: c\ninfo: { name: c, category: Test }\nrefines: b\n\
             detect: { all: [ { header: { name: server, regex: 'frame' } }, { path: { path: /c } } ] }\n"
                .to_string(),
        ),
    ];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let headers = [("server".to_string(), "frame".to_string())];
    let reported = |asked: &[(&str, u16)]| {
        let mut host = Host::new(
            &signatures,
            "http://host.test/",
            &headers,
            &[],
            "",
            STANDARD,
        );
        host.not_found = NotFound::Honest;
        for (path, code) in asked {
            host.asked.insert(path.to_string(), status(*code, "page"));
        }
        host.detections()
            .into_iter()
            .map(|d| (d.name, d.candidates))
            .collect::<Vec<_>>()
    };
    let named = |name: &str, candidates: &[&str]| {
        (
            name.to_string(),
            candidates.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        )
    };
    assert_eq!(reported(&[("/b", 200), ("/c", 404)]), [named("b", &[])]);
    assert_eq!(reported(&[("/b", 200), ("/c", 200)]), [named("c", &[])]);
    assert_eq!(reported(&[("/b", 404), ("/c", 404)]), [named("a", &[])]);
    assert_eq!(reported(&[("/b", 403)]), [named("a", &["b", "c"])]);
    assert_eq!(reported(&[("/b", 200), ("/c", 403)]), [named("b", &["c"])]);
}

/// A signature that refines another and has nothing to detect is a product nothing seen
/// can tell from the one it refines: it is never reported, and wherever the other is
/// reported, it is among the candidates.
#[test]
fn a_refining_signature_with_nothing_to_detect_is_always_a_candidate() {
    let files = [
        file("a", "{ header: { name: server, regex: 'frame' } }"),
        (
            "b.yaml".to_string(),
            "id: b\ninfo: { name: b, category: Test }\nrefines: a\n".to_string(),
        ),
        (
            "c.yaml".to_string(),
            "id: c\ninfo: { name: c, category: Test }\nrefines: a\n\
             detect: { all: [ { header: { name: server, regex: 'frame' } }, { path: { path: /c } } ] }\n"
                .to_string(),
        ),
    ];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let reported = |server: &str, asked: &[(&str, u16)]| {
        let headers = [("server".to_string(), server.to_string())];
        let mut host = Host::new(
            &signatures,
            "http://host.test/",
            &headers,
            &[],
            "",
            STANDARD,
        );
        host.not_found = NotFound::Honest;
        for (path, code) in asked {
            host.asked.insert(path.to_string(), status(*code, "page"));
        }
        host.detections()
            .into_iter()
            .map(|d| (d.name, d.candidates))
            .collect::<Vec<_>>()
    };
    let named = |name: &str, candidates: &[&str]| {
        (
            name.to_string(),
            candidates.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        )
    };
    assert_eq!(reported("frame", &[("/c", 404)]), [named("a", &["b"])]);
    assert_eq!(reported("frame", &[("/c", 403)]), [named("a", &["b", "c"])]);
    assert_eq!(reported("frame", &[("/c", 200)]), [named("c", &[])]);
    assert!(reported("other", &[]).is_empty());
}

/// Only paths that can still change an answer are asked: none for a signature whose
/// passive evidence decided it, the deciding one for a signature that is unknown, and a
/// version path for one reported without a version. Version paths first, then those of
/// signatures with some evidence present, then the rest.
#[test]
fn only_a_path_that_could_change_an_answer_is_worth_asking() {
    let files = [
        file(
            "decided",
            "{ all: [ { header: { name: server, regex: 'nothing' } }, { path: { path: /decided } } ] }",
        ),
        file("blind", "{ path: { path: /blind } }"),
        file(
            "supported",
            "{ all: [ { header: { name: server, regex: 'frame' } }, { path: { path: /supported } } ] }",
        ),
        (
            "versioned.yaml".to_string(),
            "id: versioned\ninfo: { name: versioned, category: Test }\n\
             detect: { header: { name: server, regex: 'frame' } }\n\
             version: [ { header: { name: server, regex: 'frame/([0-9.]+)' } }, \
                        { path: { path: /version.txt, regex: 'v([0-9.]+)' } } ]\n"
                .to_string(),
        ),
    ];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let headers = [("server".to_string(), "frame".to_string())];
    let mut host = Host::new(
        &signatures,
        "http://host.test/",
        &headers,
        &[],
        "",
        STANDARD,
    );
    host.not_found = NotFound::Honest;
    let mut order = Vec::new();
    while let Some(Next::Path(path)) = host.next() {
        order.push(path.clone());
        host.asked.insert(path, status(200, "v2.1"));
    }
    assert_eq!(order, ["/version.txt", "/supported", "/blind"]);
    let versioned = host
        .detections()
        .into_iter()
        .find(|d| d.name == "versioned")
        .expect("versioned");
    assert_eq!(versioned.version.as_deref(), Some("2.1"));

    // With the version in the Server header, the version path is not worth asking.
    let headers = [("server".to_string(), "frame/3.0".to_string())];
    let host = Host::new(
        &signatures,
        "http://host.test/",
        &headers,
        &[],
        "",
        STANDARD,
    );
    assert_eq!(host.next(), Some(Next::NotFound));
    let mut host = host;
    host.not_found = NotFound::Honest;
    assert_eq!(host.next(), Some(Next::Path("/supported".into())));

    // Below the standard tier nothing is asked.
    let host = Host::new(&signatures, "http://host.test/", &headers, &[], "", 1);
    assert_eq!(host.next(), None);
}

/// [`ask`] learns the not-found page first, asks each path once, and stops at the cap,
/// on a 429, or after three failures in a row.
#[tokio::test]
async fn asking_learns_the_not_found_page_first_and_stops_where_it_should() {
    let many: Vec<(String, String)> = (0..40)
        .map(|n| file(&format!("p{n}"), &format!("{{ path: {{ path: /p{n} }} }}")))
        .collect();
    let files: Vec<(&str, &str)> = many.iter().map(|(f, t)| (f.as_str(), t.as_str())).collect();
    let signatures = set(&files);
    let run = |answer: fn(&str) -> Answered| {
        let signatures = &signatures;
        async move {
            let mut host = Host::new(signatures, "http://host.test/", &[], &[], "", STANDARD);
            let mut seen = Vec::new();
            let sent = ask(&mut host, |path, _| {
                seen.push(path.clone());
                std::future::ready(answer(&path))
            })
            .await;
            (sent, seen)
        }
    };

    // A host that 404s anything it does not have: the two random paths, then paths up to
    // the cap, each once.
    let (sent, seen) = run(|path| {
        if path == "/p3" {
            status(200, "")
        } else {
            status(404, "")
        }
    })
    .await;
    assert_eq!(sent, MAX_PATHS);
    assert_eq!(seen.len(), MAX_PATHS);
    assert!(
        seen[..2]
            .iter()
            .all(|p| p.len() == 17 && !p.starts_with("/p")),
        "{seen:?}"
    );
    assert_eq!(seen[2..5], ["/p0", "/p1", "/p2"]);
    let unique: BTreeSet<&String> = seen.iter().collect();
    assert_eq!(unique.len(), seen.len(), "a path asked twice: {seen:?}");

    // A host that says to slow down is left alone.
    let (sent, _) = run(|path| {
        if path.starts_with("/p") {
            status(429, "")
        } else {
            status(404, "")
        }
    })
    .await;
    assert_eq!(sent, 3);

    // A host that keeps failing is left alone after three failures in a row.
    let (sent, _) = run(|path| {
        if path.starts_with("/p") {
            Answered::none()
        } else {
            status(404, "")
        }
    })
    .await;
    assert_eq!(sent, 5);
    let (sent, _) = run(|_| status(503, "")).await;
    assert_eq!(sent, 3);
}

/// `script_src` reads the `src` of each script the landing page loads: present when one
/// matches, absent when none does, and a version from the first that captures one.
#[test]
fn a_script_src_is_read_from_the_landing_page() {
    let files = [(
        "lib.yaml".to_string(),
        "id: lib\ninfo: { name: Lib, category: Test }\n\
         detect: { script_src: { regex: '/lib(?:\\.min)?\\.js' } }\n\
         version: [ { script_src: { regex: '/lib(?:\\.min)?\\.js\\?ver=([0-9.]+)' } } ]\n"
            .to_string(),
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let found = |body: &str| {
        Host::new(&signatures, "http://host.test/", &[], &[], body, 0)
            .detections()
            .into_iter()
            .map(|d| (d.name, d.version, d.evidence))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        found(
            "<script src='/a.js'></script><SCRIPT defer SRC=\"/static/lib.min.js?ver=2.1\"></SCRIPT>"
        ),
        [(
            "Lib".to_string(),
            Some("2.1".to_string()),
            vec!["script src /static/lib.min.js?ver=2.1".to_string()]
        )]
    );
    assert!(found("<script src='/a.js'></script><p>/lib.js</p>").is_empty());
}

/// A `cookie` leaf is present when the landing page sets a cookie its `name` matches, and
/// when the leaf has a `regex`, only when that cookie's value, from the first `=` to the
/// first `;`, matches it too. The evidence names the cookie and never shows its value.
#[test]
fn a_cookie_leaf_with_a_regex_reads_the_value_too() {
    let files = [
        file(
            "signed",
            "{ cookie: { name: '^session$', regex: '^ok\\.' } }",
        ),
        file("named", "{ cookie: { name: '^session$' } }"),
    ];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let found = |cookies: &[&str]| {
        let cookies: Vec<String> = cookies.iter().map(ToString::to_string).collect();
        Host::new(&signatures, "http://host.test/", &[], &cookies, "", 0)
            .detections()
            .into_iter()
            .map(|d| (d.name, d.evidence))
            .collect::<Vec<_>>()
    };
    let by = |name: &str| (name.to_string(), vec!["cookie session".to_string()]);
    assert_eq!(
        found(&["a=ok.1", "session=ok.2=; Path=/; HttpOnly"]),
        [by("signed"), by("named")]
    );
    assert_eq!(found(&["session=no.ok.; Path=/"]), [by("named")]);
    assert_eq!(found(&["session; Path=/"]), [by("named")]);
    assert!(found(&["SESSION=ok.1", "other=ok.1"]).is_empty());
}

/// A `banner` leaf reads what a probe read from a service of its name, and nothing else:
/// not another service's, and not a page that says the same. `distro` leaves read the tag
/// of the build beside the version.
#[test]
fn a_banner_leaf_reads_only_a_service_of_its_name() {
    let files = [(
        "srv.yaml".to_string(),
        "id: srv\ninfo: { name: Srv, category: Test }\n\
         detect: { banner: { name: ssh, regex: '^2\\.0-Srv_' } }\n\
         version: [ { banner: { name: ssh, regex: 'Srv_([0-9.]+)' } } ]\n\
         distro: [ { banner: { name: ssh, regex: 'Srv_\\S+ (\\S+)' } } ]\n"
            .to_string(),
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let found = |service: &str, text: &str| {
        Host::service(&signatures, service, text)
            .detections()
            .into_iter()
            .map(|d| (d.version, d.distro, d.evidence))
            .collect::<Vec<_>>()
    };
    let srv = |version: &str, distro: Option<&str>, banner: &str| {
        (
            Some(version.to_string()),
            distro.map(ToString::to_string),
            vec![format!("ssh banner: {banner}")],
        )
    };
    assert_eq!(
        found("ssh", "2.0-Srv_1.2 Distro-3"),
        [srv("1.2", Some("Distro-3"), "2.0-Srv_1.2 Distro-3")]
    );
    assert_eq!(
        found("ssh", "2.0-Srv_1.2"),
        [srv("1.2", None, "2.0-Srv_1.2")]
    );
    assert!(found("ftp", "2.0-Srv_1.2").is_empty());
    let page = Host::new(&signatures, "http://host.test/", &[], &[], "2.0-Srv_1.2", 0);
    assert!(page.detections().is_empty());
}

/// A `rendered` leaf reads the landing page as a browser built it: unknown below the
/// rendered tier, and at it until a browser has rendered the page.
#[test]
fn a_rendered_leaf_reads_the_page_a_browser_built() {
    let files = [file(
        "spa",
        "{ rendered: { regex: 'id=\"made-by-script\"' } }",
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let built = "<p id=\"made-by-script\">hi</p>".to_string();
    let answer = |host: &Host| {
        let outcomes = host.outcomes();
        (outcomes[0].1.answer, outcomes[0].1.evidence.clone())
    };
    let mut below = Host::new(&signatures, "http://host.test/", &[], &[], "", STANDARD);
    below.rendered(built.clone());
    assert_eq!(answer(&below).0, Answer::Unknown);
    let mut host = Host::new(&signatures, "http://host.test/", &[], &[], "", RENDERED);
    assert_eq!(answer(&host).0, Answer::Unknown);
    host.rendered(built);
    assert_eq!(
        answer(&host),
        (Answer::Present, vec!["rendered page pattern".to_string()])
    );
    let mut plain = Host::new(&signatures, "http://host.test/", &[], &[], "", RENDERED);
    plain.rendered("<p>hi</p>".to_string());
    assert_eq!(answer(&plain).0, Answer::Absent);
}

/// A `tls` leaf reads the subject or the issuer of the certificate the landing page's
/// server presented. It is unknown where no certificate was read, and absent over plain
/// HTTP.
#[test]
fn a_tls_leaf_reads_the_certificate_the_server_presented() {
    let files = [
        file(
            "fake",
            "{ tls: { name: subject, regex: 'CN=Fake Certificate' } }",
        ),
        file("ca", "{ tls: { name: issuer, regex: 'O=Some CA' } }"),
    ];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Fake Certificate");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Some CA");
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    let answers = |host: &Host| {
        host.outcomes()
            .into_iter()
            .map(|(s, o)| (s.id.clone(), o.answer, o.evidence))
            .collect::<Vec<_>>()
    };
    let mut host = Host::new(&signatures, "https://host.test/", &[], &[], "", 0);
    let unread = answers(&host);
    assert!(
        unread.iter().all(|(_, a, _)| *a == Answer::Unknown),
        "{}",
        unread.len()
    );
    host.certificate(&der);
    let read = answers(&host);
    assert_eq!(read[0].1, Answer::Present);
    assert!(
        read[0].2[0].starts_with("certificate subject: "),
        "{:?}",
        read[0].2
    );
    assert!(
        read[0].2[0].contains("CN=Fake Certificate"),
        "{:?}",
        read[0].2
    );
    assert_eq!(read[1].1, Answer::Present);
    assert!(
        read[1].2[0].starts_with("certificate issuer: "),
        "{:?}",
        read[1].2
    );
    host.no_tls();
    assert!(answers(&host).iter().all(|(_, a, _)| *a == Answer::Absent));
}

/// `script` reads the content of the first script the landing page loads from its own
/// host whose `src` matches: asked for like a path, absent with no request when the page
/// loads no such script, and unknown with no request when it comes from another host.
#[test]
fn a_script_is_asked_for_only_when_the_page_loads_it_from_its_own_host() {
    let files = [(
        "lib.yaml".to_string(),
        "id: lib\ninfo: { name: Lib, category: Test }\n\
         detect: { script: { src: 'lib\\.js', regex: 'lib-marker' } }\n\
         version: [ { script: { src: 'lib\\.js', regex: 'Lib v([0-9.]+)' } } ]\n"
            .to_string(),
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let host = |body: &'static str| {
        let mut host = Host::new(
            &signatures,
            "http://host.test/app/",
            &[],
            &[],
            body,
            STANDARD,
        );
        host.not_found = NotFound::Honest;
        host
    };

    // From its own host, by a relative src: the path is asked, query and all.
    let mut own = host("<script src='js/lib.js?v=7'></script>");
    assert_eq!(own.next(), Some(Next::Path("/app/js/lib.js?v=7".into())));
    own.asked.insert(
        "/app/js/lib.js?v=7".into(),
        status(200, "/* lib-marker Lib v1.4.2 */"),
    );
    let found = own.detections();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].version.as_deref(), Some("1.4.2"));
    assert_eq!(found[0].evidence, ["script /app/js/lib.js?v=7: 200"]);
    assert_eq!(own.next(), None);

    // A 404 for it is the script not being there.
    let mut gone = host("<script src='/js/lib.js'></script>");
    gone.asked.insert("/js/lib.js".into(), status(404, ""));
    assert_eq!(gone.outcomes()[0].1.answer, Answer::Absent);

    // From another host: nothing is asked, and it stays unknown.
    let elsewhere = host("<script src='https://cdn.test/lib.js'></script>");
    assert_eq!(elsewhere.next(), None);
    assert_eq!(elsewhere.outcomes()[0].1.answer, Answer::Unknown);

    // Not loaded at all: absent, and nothing is asked.
    let none = host("<script src='/other.js'></script>");
    assert_eq!(none.next(), None);
    assert_eq!(none.outcomes()[0].1.answer, Answer::Absent);
}

/// `not_found` reads what the host answered for the first random path. Nothing else asks
/// for it, yet the two random paths are asked for it alone, and only when its answer
/// could change one. A 403 or a 5xx for a random path is the host refusing or failing,
/// and proves nothing.
#[tokio::test]
async fn an_error_page_leaf_reads_the_not_found_page() {
    let files = [(
        "server.yaml".to_string(),
        "id: server\ninfo: { name: Server, category: Test }\n\
         detect: { any: [ { header: { name: server, regex: 'server' } }, \
                          { not_found: { regex: 'Server/[0-9]' } } ] }\n\
         version: [ { not_found: { regex: 'Server/([0-9.]+)' } } ]\n"
            .to_string(),
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let scan = |server: &'static str, answer: fn() -> Answered| {
        let signatures = &signatures;
        async move {
            let headers = [("server".to_string(), server.to_string())];
            let mut host = Host::new(signatures, "http://host.test/", &headers, &[], "", STANDARD);
            let sent = ask(&mut host, |_, _| std::future::ready(answer())).await;
            let found: Vec<(String, Option<String>, Vec<String>)> = host
                .detections()
                .into_iter()
                .map(|d| (d.name, d.version, d.evidence))
                .collect();
            (sent, found)
        }
    };
    let page = || status(404, "<hr><address>Server/2.4 at host.test</address>");

    // Nothing on the landing page: the not-found page decides, and gives the version.
    assert_eq!(
        scan("other", page).await,
        (
            2,
            vec![(
                "Server".into(),
                Some("2.4".into()),
                vec!["not-found page: 404".into()]
            )]
        )
    );
    // Found from its header without a version: asked for the version, and once asked the
    // not-found page is evidence too.
    assert_eq!(
        scan("server", page).await,
        (
            2,
            vec![(
                "Server".into(),
                Some("2.4".into()),
                vec!["header server: server".into(), "not-found page: 404".into()]
            )]
        )
    );
    // Another server's not-found page: absent.
    assert_eq!(
        scan("other", || status(404, "<h1>Not Found</h1>")).await,
        (2, vec![])
    );
    // Refused: nothing is proved either way.
    let (_, found) = scan("other", || status(403, "Server/2.4")).await;
    assert!(found.is_empty(), "{found:?}");
    let mut host = Host::new(&signatures, "http://host.test/", &[], &[], "", STANDARD);
    host.not_found = NotFound::Unusable;
    host.not_found_page = Some(status(403, "Server/2.4"));
    assert_eq!(host.outcomes()[0].1.answer, Answer::Unknown);
}

/// A `path` or `script` leaf can name its file by checksum: present on exactly those
/// bytes, binary or not, unknown on any other file there, and absent on a 404.
#[test]
fn a_checksum_names_one_exact_file() {
    use sha2::Digest;
    let file_bytes: &[u8] = b"\x89PNG\r\n\x1a\n\xff\xfe exact bytes";
    let hex: String = sha2::Sha256::digest(file_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let files = [file(
        "exact",
        &format!(
            "{{ path: {{ path: /logo.png, sha256: '{}' }} }}",
            hex.to_uppercase()
        ),
    )];
    let answer =
        |answered: Answered| answers(&files, "", STANDARD, &[("/logo.png", answered)])[0].1;
    assert_eq!(
        answer(Answered::new(200, false, file_bytes)),
        Answer::Present
    );
    assert_eq!(
        answer(Answered::new(200, false, b"another file")),
        Answer::Unknown
    );
    assert_eq!(answer(status(404, "")), Answer::Absent);
}

/// A version leaf with `since` or `until` gives where the version lies when its evidence
/// is present, in place of a captured version. The ranges of all that are present hold
/// together; an exact version wins over them; and a path that gives a range is asked
/// for a product found without a version, like any version path.
#[tokio::test]
async fn version_ranges_hold_together_and_an_exact_version_wins() {
    let files = [(
        "cms.yaml".to_string(),
        "id: cms\ninfo: { name: CMS, category: Test }\n\
         detect: { header: { name: x-cms, regex: '.' } }\n\
         version: [ { header: { name: x-cms, regex: 'cms/([0-9.]+)' } }, \
                    { html: { regex: 'blocks\\.css', since: '5.0' } }, \
                    { html: { regex: 'legacy\\.js', until: '6.10' } }, \
                    { path: { path: /new.js, since: '6.4' } } ]\n"
            .to_string(),
    )];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(f, t)| (f.as_str(), t.as_str()))
        .collect();
    let signatures = set(&files);
    let range = |since: Option<&str>, until: Option<&str>| Range {
        since: since.and_then(Version::parse),
        until: until.and_then(Version::parse),
    };
    let found = |cms: &'static str, body: &'static str, new_js: u16| {
        let signatures = &signatures;
        async move {
            let headers = [("x-cms".to_string(), cms.to_string())];
            let mut host = Host::new(
                signatures,
                "http://host.test/",
                &headers,
                &[],
                body,
                STANDARD,
            );
            let sent = ask(&mut host, |path, _| {
                std::future::ready(if path == "/new.js" {
                    status(new_js, "new")
                } else {
                    status(404, "")
                })
            })
            .await;
            let d = host.detections().remove(0);
            (d.version, d.version_range, sent)
        }
    };
    // Two ranges from the page, and one from a path, hold together: 6.4 up to 6.10.
    assert_eq!(
        found("on", "blocks.css legacy.js", 200).await,
        (None, Some(range(Some("6.4"), Some("6.10"))), 3)
    );
    // The path not there: what the page says alone.
    assert_eq!(
        found("on", "blocks.css legacy.js", 404).await,
        (None, Some(range(Some("5.0"), Some("6.10"))), 3)
    );
    // An exact version wins, and nothing is asked for a range.
    assert_eq!(
        found("cms/6.5.1", "blocks.css", 200).await,
        (Some("6.5.1".into()), None, 0)
    );
    // Numbers compare as numbers: 6.10 comes after 6.9, so this range allows nothing.
    let none = range(Some("6.10"), None).and(&range(None, Some("6.9")));
    assert_eq!(none, None);
}

/// A product found, its version and its distro.
type Named = (String, Option<String>, Option<String>);

/// What the shipped signatures find on a landing page with `headers` and `cookies`.
fn shipped(headers: &[(&str, &str)], cookies: &[&str]) -> Vec<Named> {
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let cookies: Vec<String> = cookies.iter().map(ToString::to_string).collect();
    Host::new(
        crate::knowledge::compiled_signatures_for_tests(),
        "http://host.test/",
        &headers,
        &cookies,
        "",
        STANDARD,
    )
    .detections()
    .into_iter()
    .map(|d| (d.name, d.version, d.distro))
    .collect()
}

/// The version and distro of `name` among `found`, when it is there.
fn named(name: &str, found: &[Named]) -> Option<(Option<String>, Option<String>)> {
    found
        .iter()
        .find(|(n, _, _)| n == name)
        .map(|(_, version, distro)| (version.clone(), distro.clone()))
}

/// PHP that a distribution built writes the package's revision after its version, in
/// X-Powered-By and in Server: Debian's and Ubuntu's, deb.sury.org's, an RPM release. The
/// version stays the upstream release the CVE data is filed under, and the revision is
/// its distro. A version with nothing after it, PHP's own -dev, or a tag on another
/// product in Server names no distribution, nor does a revision beside another version
/// than the one read. What Server says of Apache and nginx is read as before.
#[test]
fn php_names_the_package_revision_a_distribution_built() {
    let found = |headers: &[(&str, &str)]| shipped(headers, &["PHPSESSID=1"]);
    let read = |name: &str, found: &[Named]| {
        named(name, found).unwrap_or_else(|| panic!("no {name} in {found:?}"))
    };
    let powered = |value| [("server", "Apache"), ("x-powered-by", value)];
    for (headers, version, distro) in [
        (
            powered("PHP/5.5.9-1ubuntu4.14"),
            "5.5.9",
            Some("1ubuntu4.14"),
        ),
        (powered("PHP/7.0.33-0+deb9u12"), "7.0.33", Some("0+deb9u12")),
        (
            powered("PHP/5.3.3-7+squeeze19"),
            "5.3.3",
            Some("7+squeeze19"),
        ),
        (
            powered("PHP/7.4.33-1+ubuntu20.04.1+deb.sury.org+1"),
            "7.4.33",
            Some("1+ubuntu20.04.1+deb.sury.org+1"),
        ),
        (powered("PHP/5.4.16-46.el7"), "5.4.16", Some("46.el7")),
        (
            powered("PHP/5.5.9-1ubuntu4.14, ASP.NET"),
            "5.5.9",
            Some("1ubuntu4.14"),
        ),
        (powered("PHP/7.4.3"), "7.4.3", None),
        (powered("PHP/8.4.0-dev"), "8.4.0", None),
        (powered("PHP/7.4.3, PHP/5.5.9-1ubuntu4.14"), "7.4.3", None),
        (
            powered("PHP/5.5.9-1ubuntu4.14, PHP/7.4.3"),
            "5.5.9",
            Some("1ubuntu4.14"),
        ),
        (
            [
                ("server", "Apache/2.4.41 (Unix) PHP/5.4.16"),
                ("x-powered-by", "PHP/8.1.2-1ubuntu2.14"),
            ],
            "5.4.16",
            None,
        ),
        (
            [
                ("server", "Apache/2.4.6 (CentOS) PHP/5.4.16"),
                ("x-powered-by", "PHP/5.4.16-46.el7"),
            ],
            "5.4.16",
            Some("46.el7"),
        ),
        (
            [
                (
                    "server",
                    "Apache/2.2.22 (Debian) PHP/5.4.45-0+deb7u14 OpenSSL/1.0.1t",
                ),
                ("x-cache", "MISS"),
            ],
            "5.4.45",
            Some("0+deb7u14"),
        ),
        (
            [
                (
                    "server",
                    "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
                ),
                ("x-powered-by", "PHP/5.4.16"),
            ],
            "5.4.16",
            None,
        ),
    ] {
        assert_eq!(
            read("PHP", &found(&headers)),
            (Some(version.to_string()), distro.map(str::to_string)),
            "{headers:?}"
        );
    }
    for (server, name, version) in [
        ("Apache/2.4.7 (Ubuntu)", "Apache HTTP Server", "2.4.7"),
        ("nginx/1.18.0 (Ubuntu)", "Nginx", "1.18.0"),
        (
            "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips",
            "Apache HTTP Server",
            "2.4.6",
        ),
    ] {
        let found = found(&[
            ("server", server),
            ("x-powered-by", "PHP/5.5.9-1ubuntu4.14"),
        ]);
        let (read_version, read_distro) = read(name, &found);
        assert_eq!(read_version.as_deref(), Some(version), "{server}");
        assert_ne!(read_distro.as_deref(), Some("1ubuntu4.14"), "{server}");
        assert_eq!(
            read("PHP", &found).1.as_deref(),
            Some("1ubuntu4.14"),
            "{server}"
        );
    }
}

/// PHP that Apache's mod_php names in Server is found from Server alone, with no
/// X-Powered-By and no PHPSESSID, beside the Apache it runs in, each with its own version.
/// A name that only ends in php, as mod_suphp's, is not PHP, and gives PHP found another
/// way no version.
#[test]
fn php_named_only_in_server_is_found() {
    let server = |value| shipped(&[("server", value)], &[]);
    for (header, apache, php, distro) in [
        (
            "Apache/2.4.7 (Ubuntu) PHP/5.5.9-1ubuntu4.14",
            "2.4.7",
            "5.5.9",
            Some("1ubuntu4.14"),
        ),
        (
            "Apache/2.4.7 (Ubuntu) PHP/5.5.9-1ubuntu4.14 OpenSSL/1.0.1f",
            "2.4.7",
            "5.5.9",
            Some("1ubuntu4.14"),
        ),
        ("Apache/2.4.41 (Unix) PHP/7.4.3", "2.4.41", "7.4.3", None),
        (
            "Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16",
            "2.4.6",
            "5.4.16",
            None,
        ),
    ] {
        let found = server(header);
        assert_eq!(
            named("Apache HTTP Server", &found).and_then(|(v, _)| v),
            Some(apache.to_string()),
            "{header}: {found:?}"
        );
        assert_eq!(
            named("PHP", &found),
            Some((Some(php.to_string()), distro.map(str::to_string))),
            "{header}: {found:?}"
        );
    }
    for header in [
        "Apache/2.4.62 (Unix) OpenSSL/3.0.13",
        "nginx/1.18.0 (Ubuntu)",
        "Apache/2.2.22 (Debian) mod_suphp/0.7.1",
        "PHP",
    ] {
        let found = server(header);
        assert_eq!(named("PHP", &found), None, "{header}: {found:?}");
    }
    let suphp = shipped(
        &[("server", "Apache/2.2.22 (Debian) mod_suphp/0.7.1")],
        &["PHPSESSID=1"],
    );
    assert_eq!(named("PHP", &suphp), Some((None, None)), "{suphp:?}");
}

/// A page of many tags, each beside a version that is not the one reported, is read in one
/// pass and not once for each tag.
#[test]
fn a_page_of_other_versions_tags_is_read_once() {
    let body = "<address>Apache/1 (Debian) Server at ".repeat(4000);
    let headers = [("server".to_string(), "Apache/9".to_string())];
    let signatures = crate::knowledge::compiled_signatures_for_tests();
    let mut page = Host::new(signatures, "http://host.test/", &headers, &[], "", STANDARD);
    page.not_found_page = Some(Answered::new(404, false, body.as_bytes()));
    let asked = std::time::Instant::now();
    let found = page.detections();
    let took = asked.elapsed();
    let apache = found.iter().find(|d| d.name == "Apache HTTP Server");
    assert_eq!(
        apache.map(|d| (d.version.as_deref(), d.distro.as_deref())),
        Some((Some("9"), None))
    );
    assert!(took.as_secs() < 10, "{took:?}");
}

/// Evidence is cut to a part of its text that shows what matched: the start, or when the
/// match or the version it runs into ends past that, the part that ends there. A cut
/// falls between characters.
#[test]
fn evidence_cut_short_shows_what_matched() {
    let filler = "a".repeat(100);
    let accents = "é".repeat(60);
    let cases = [
        ("Php/8.3.4 b".to_string(), "Php/8.3.4 b".to_string()),
        (
            format!("Php/8.3.4 {filler}"),
            format!("Php/8.3.4 {}…", "a".repeat(70)),
        ),
        (
            format!("{filler} Php/8.3.4"),
            format!("…{} Php/8.3.4", "a".repeat(70)),
        ),
        (
            format!("{filler} Php/8.3.4 {filler}"),
            format!("…{} Php/8.3.4…", "a".repeat(70)),
        ),
        (
            format!("{} Php/8.3.4 b", "a".repeat(74)),
            format!("…{} Php/8.3.4…", "a".repeat(70)),
        ),
        (
            format!("b Php/8{filler}"),
            format!("…Php/8{}…", "a".repeat(75)),
        ),
        (
            format!("{accents}  Php/8.3.4"),
            format!("…{}  Php/8.3.4", "é".repeat(34)),
        ),
    ];
    let shown = Regex::new("Php/[0-9]").unwrap();
    for (text, expected) in cases {
        let matched = shown.find(&text).unwrap();
        assert_eq!(around(&text, matched, 80), expected, "{text}");
    }
    // A pattern that matches the name alone shows the version after it as well.
    let named = Regex::new("Php").unwrap();
    for (text, expected) in [
        (
            format!("{filler} Php/8.3.4, b"),
            format!("…{} Php/8.3.4…", "a".repeat(70)),
        ),
        (
            format!("{filler} Php 8.3.4 1 b"),
            format!("…{} Php 8.3.4…", "a".repeat(70)),
        ),
        (
            format!("{filler} Php b"),
            format!("…{} Php…", "a".repeat(76)),
        ),
    ] {
        let matched = named.find(&text).unwrap();
        assert_eq!(around(&text, matched, 80), expected, "{text}");
    }
}

/// Each kind of evidence that quotes the page shows a match that comes late in its text.
#[test]
fn evidence_that_quotes_the_page_shows_a_late_match() {
    let files = [
        file(
            "header",
            "{ header: { name: server, regex: 'Late/[0-9]' } }",
        ),
        file("meta", "{ meta: { name: generator, regex: 'Late/[0-9]' } }"),
        file("script", "{ script_src: { regex: 'late-[0-9]' } }"),
        file("tls", "{ tls: { name: subject, regex: 'Late/[0-9]' } }"),
        file("banner", "{ banner: { name: ssh, regex: 'Late/[0-9]' } }"),
    ];
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect();
    let signatures = set(&files);
    let filler = "a".repeat(150);
    let late = format!("{filler} Late/1.2");
    let headers = [("server".to_string(), late.clone())];
    let body = format!(
        r#"<meta name="generator" content="{late}"><script src="/{filler}/late-1.2.js"></script>"#
    );
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Late/1.2");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, filler.as_str());
    let key = rcgen::KeyPair::generate().unwrap();
    let mut page = Host::new(&signatures, "https://host.test/", &headers, &[], &body, 0);
    page.certificate(params.self_signed(&key).unwrap().der());
    let service = Host::service(&signatures, "ssh", &late);
    let evidence: Vec<String> = page
        .detections()
        .into_iter()
        .chain(service.detections())
        .flat_map(|d| d.evidence)
        .collect();
    let quoted = format!("…{} Late/1.2", "a".repeat(71));
    assert_eq!(
        evidence,
        [
            format!("header server: {quoted}"),
            format!("meta generator: {quoted}"),
            format!("script src …{}/late-1.2.js", "a".repeat(108)),
            format!("certificate subject: …{},CN=Late/1.2", "a".repeat(68)),
            format!("ssh banner: {quoted}"),
        ]
    );
}
