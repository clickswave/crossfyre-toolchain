//! A refusal's sentence is masked before the client reads it, since it can quote what a
//! Workbench or an engine said. None of the server's own words may be masked
//! by that, so every string literal a refusal is built from is read here and put through
//! the same masking, as written and with a host's name in each of its placeholders.

use crate::redact;
use regex::Regex;
use std::path::{Path, PathBuf};

#[test]
fn no_sentence_the_server_writes_is_masked() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    // A name with a word in it that masking looks for: a sentence that starts with it
    // and a colon reads as a header.
    let placeholder = Regex::new(r"\{[^{}]*\}").unwrap();
    let mut read = 0;
    let mut masked = Vec::new();
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        let mut found = Vec::new();
        for call in ["Refusal::new(", "Refusal::invalid(", "bridge_refusal("] {
            for (i, _) in src.match_indices(call) {
                literals(&src, i + call.len() - 1, (b'(', b')'), &mut found);
            }
        }
        // A function that returns a refusal builds its sentence anywhere in its body.
        for (i, m) in src.match_indices("-> Refusal {") {
            literals(&src, i + m.len() - 1, (b'{', b'}'), &mut found);
        }
        for (line, text) in found {
            read += 1;
            let filled = placeholder.replace_all(&text, "auth.example.test");
            // A host and its port alone is a piece named inside a sentence, never its start.
            let piece = text == "{}:{}";
            if redact::redact_text(&text) != text
                || (!piece && redact::redact_text(&filled) != filled)
            {
                let at = f.strip_prefix(&root).unwrap().display();
                masked.push(format!("{at}:{line}: {text}"));
            }
        }
    }
    assert!(read >= 240, "only {read} literals were read");
    assert!(
        masked.is_empty(),
        "masked by mistake:\n{}",
        masked.join("\n")
    );
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name() != Some("tests".as_ref()) {
                rs_files(&p, out);
            }
        } else if p.extension() == Some("rs".as_ref()) {
            out.push(p);
        }
    }
}

/// Each string literal between the bracket at `at` and the one that closes it, with the
/// line it starts on.
fn literals(src: &str, at: usize, (open, close): (u8, u8), out: &mut Vec<(usize, String)>) {
    let b = src.as_bytes();
    let mut depth = 0usize;
    let mut i = at;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let (text, end) = literal(src, i + 1);
                out.push((src[..i].matches('\n').count() + 1, text));
                i = end;
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            // A char literal such as '(' is skipped, and a lifetime is not one.
            b'\'' if b.get(i + 2) == Some(&b'\'') => {
                i += 3;
                continue;
            }
            b'\'' if b.get(i + 1) == Some(&b'\\') => {
                i += src[i + 2..].find('\'').map_or(1, |n| n + 3);
                continue;
            }
            c if c == open => depth += 1,
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// The text of the string literal whose body starts at `start`, and where it ends.
fn literal(src: &str, start: usize) -> (String, usize) {
    let mut out = String::new();
    let mut chars = src[start..].char_indices().peekable();
    while let Some((k, c)) = chars.next() {
        match c {
            '"' => return (out, start + k + 1),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('0') => out.push('\0'),
                // A line continuation: the break and the indent after it are not text.
                Some('\n') => {
                    while chars.peek().is_some_and(|(_, c)| c.is_whitespace()) {
                        chars.next();
                    }
                }
                Some('u') => {
                    let hex: String = chars
                        .by_ref()
                        .map(|(_, c)| c)
                        .take_while(|c| *c != '}')
                        .filter(|c| *c != '{')
                        .collect();
                    if let Some(c) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(c);
                    }
                }
                Some(c) => out.push(c),
                None => {}
            },
            c => out.push(c),
        }
    }
    (out, src.len())
}
