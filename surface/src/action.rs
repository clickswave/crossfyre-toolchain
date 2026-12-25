//! Which requests perform an action rather than ask for something.
//!
//! A verb in the QUERY is the classic GET drawn as a button (`?action=delete`,
//! `?do=reset`), a body field that dispatches says the same of a POST, and a button of a
//! form says it in its own name (`logout`, `deleteUser`). A verb in the PATH is usually a
//! noun in a URL (`/password/reset` renders a form), so only whole segments that cannot be
//! anything else count. The crawler reports such an endpoint and does not follow it, and the
//! engines that take the crawler's list do not test it. A field named after an action they
//! leave out, and test the rest.
//!
//! The rule comes from a measured failure. Mutillidae draws its settings as links: one GET
//! to `index.php?do=toggle-enforce-ssl` puts the session into SSL-enforced mode, after
//! which every page redirects to `https` on a port that speaks only HTTP. A crawl of 223
//! pages came back with 141 of them empty. The link beside it, `do=toggle-security`, raises
//! the security level of the target about to be tested.

/// Verbs that name an action rather than a destination.
const VERBS: &[&str] = &[
    "toggle",
    "enable",
    "disable",
    "activate",
    "deactivate",
    "delete",
    "destroy",
    "remove",
    "reset",
    "revoke",
    "purge",
    "truncate",
    "wipe",
    "shutdown",
    "restart",
    "reboot",
    "install",
    "uninstall",
    "impersonate",
    "approve",
    "reject",
    "publish",
    "unpublish",
    "ban",
    "unban",
    "lock",
    "unlock",
    "archive",
    "logout",
    "signout",
    "logoff",
    "deauth",
    "drop",
];

/// Fields whose VALUE names what to do rather than what to show. These are the front
/// controller's own dispatch parameters; everywhere else a value is content and must not
/// be read as an instruction.
const DISPATCH_KEYS: &[&str] = &[
    "do", "action", "act", "op", "cmd", "task", "mode", "func", "function", "method", "page",
    "route", "view", "step", "event",
];

/// Path segments that are an action on their own, whatever the query says, written
/// without the `-` or `_` some have between their words.
const PATHS: &[&str] = &[
    "logout",
    "signout",
    "logoff",
    "signoff",
    "endsession",
    "deauth",
    "destroy",
    "truncate",
    "shutdown",
];

/// What a server may put after a handler's name: `/logout.php` is `/logout`.
const HANDLER_SUFFIXES: &[&str] = &[
    ".php", ".asp", ".aspx", ".ashx", ".jsp", ".do", ".action", ".cgi",
];

/// The word in `url`'s query or path that names an action, when requesting it performs one.
pub fn in_url(url: &str) -> Option<String> {
    let url = url.split('#').next().unwrap_or(url);
    let (head, query) = url.split_once('?').unwrap_or((url, ""));
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (k, v) = (decoded(k), decoded(v));
        // A key that is itself a verb is the whole message: `?logout=1`.
        if let Some(verb) = in_name(&k).or_else(|| in_field(&k, &v)) {
            return Some(verb);
        }
    }
    let after = head.split_once("://").map_or(head, |(_, rest)| rest);
    after.split('/').skip(1).find_map(|seg| {
        let seg = decoded(seg).to_ascii_lowercase();
        // A servlet container writes the session id onto the segment: `/logout;jsessionid=1`.
        let seg = seg.split(';').next().unwrap_or("");
        let name = HANDLER_SUFFIXES
            .iter()
            .find_map(|s| seg.strip_suffix(s))
            .unwrap_or(seg);
        PATHS
            .contains(&name.replace(['-', '_'], "").as_str())
            .then(|| name.to_string())
    })
}

/// The verb in `value` when the field `name` dispatches actions.
///
/// A verb under any other name is content. Reading every value would cost real pages:
/// `category=archive` and `tab=locked` say what to show, `do=toggle-security` does not.
pub fn in_field(name: &str, value: &str) -> Option<String> {
    DISPATCH_KEYS
        .contains(&name.to_ascii_lowercase().as_str())
        .then(|| verb_in(value))
        .flatten()
}

/// The verb in a field's own name, when handing the field over performs an action: the
/// button of a form, `logout` or `deleteUser`, whatever its value.
///
/// `publish_date`, `lock_version` and `reset_token` hold a verb and are what a record has.
/// `delete_date=5` can still be the date to delete, so only verbs that take nothing away
/// for good are read so.
pub fn in_name(name: &str) -> Option<String> {
    let verb = verb_in(name)?;
    let of_a_record = match words(name).pop()?.as_str() {
        "date" | "time" | "at" | "by" | "version" | "reason" => matches!(
            verb.as_str(),
            "reset" | "lock" | "install" | "publish" | "archive" | "ban" | "reject" | "approve"
        ),
        "token" | "code" | "key" => verb == "reset",
        _ => false,
    };
    (!of_a_record).then_some(verb)
}

/// The first verb among the [`words`] of `s`, so `toggle-enforce-ssl` yields `toggle`, and
/// `password_resets` yields `resets` rather than `reset`. Two words are read as one as well:
/// `signOut` and `log-out` are `signout` and `logout`.
fn verb_in(s: &str) -> Option<String> {
    let words = words(s);
    (0..words.len()).find_map(|i| {
        let pair = words.get(i + 1).map(|next| format!("{}{next}", words[i]));
        [Some(words[i].clone()), pair]
            .into_iter()
            .flatten()
            .find(|w| VERBS.contains(&w.as_str()))
    })
}

/// The words of a name in lower case, split on anything that is not a letter or digit and
/// where a capital starts one.
pub fn words(name: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut before = ' ';
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && !before.is_ascii_uppercase()) {
            out.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            out.last_mut()
                .expect("starts with one")
                .push(c.to_ascii_lowercase());
        }
        before = c;
    }
    out.retain(|w| !w.is_empty());
    out
}

/// `s` with its percent-escapes and `+` read.
fn decoded(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| (*b as char).to_digit(16));
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
            (b'+', _, _) => out.push(b' '),
            (b, _, _) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_that_names_an_action_gives_its_word() {
        for (u, word) in [
            // The link that started this: one GET and the whole crawl is talking to a port
            // that does not speak TLS.
            (
                "http://h/index.php?do=toggle-enforce-ssl&page=home.php",
                "toggle",
            ),
            (
                "http://h/index.php?do=toggle%2Dsecurity&page=home.php",
                "toggle",
            ),
            ("http://h/i.php?%61ction=%64elete", "delete"),
            ("http://h/admin?action=delete&id=3", "delete"),
            ("http://h/admin?op=reset", "reset"),
            ("http://h/x?mode=reset", "reset"),
            ("http://h/x?logout=1", "logout"),
            ("http://h/index.php?page=logout.php", "logout"),
            ("http://h/app.do?method=deleteUser&id=5", "delete"),
            ("http://h/app?deleteUser=5", "delete"),
            ("http://h/app?action=signOut", "signout"),
            ("http://h/app?action=log-out", "logout"),
        ] {
            assert_eq!(in_url(u).as_deref(), Some(word), "{u}");
        }
    }

    #[test]
    fn a_path_segment_that_is_an_action_counts_without_a_query() {
        for u in [
            "http://h/logout",
            "http://h/logout/",
            "http://h/Logout.php",
            "http://h/logout.do;jsessionid=1A2B",
            "http://h/account/signout?next=/",
            "http://h/account/log-out",
            "http://h/users/sign_out",
            "http://h/connect/endsession",
            "http://h/account/destroy",
            "http://h/admin/shutdown#now",
            "/admin/truncate",
        ] {
            assert!(in_url(u).is_some(), "{u}");
        }
    }

    #[test]
    fn an_ordinary_url_names_no_action() {
        // Every one of these has a verb somewhere in it and is a page, not a button. A
        // guard that blocks these costs more coverage than it saves.
        for u in [
            "http://h/password/reset",                // renders a form
            "http://h/password/reset?token=abc",      // and with its token
            "http://h/password_resets",               // RailsGoat's answer key lives here
            "http://h/posts/how-to-delete-a-user",    // a verb inside a slug
            "http://h/products/logoutdoor-furniture", // and inside a word
            "http://h/clearance/policy",
            "http://logout/account", // the host is not a segment
            "http://h/index.php?page=user-info.php",
            "http://h/products?sort=name&page=2",
            "http://h/archives/2026",
            "http://h/api/v1/locks?id=2",
            "http://h/vulnerabilities/sqli/?id=1&Submit=Submit",
            // A verb in the value of a field that does not dispatch is content.
            "http://h/posts?category=archive",
            "http://h/ui?tab=lock",
            "http://h/items?status=archive&sort=date",
            "http://h/search?q=how+to+delete+a+user",
            // And one in the name of what a record has is a field of it.
            "http://h/posts?publish_date=2026&sort=name",
            "http://h/password?reset_token=abc",
        ] {
            assert_eq!(in_url(u), None, "{u}");
        }
    }

    #[test]
    fn a_field_names_an_action_only_when_it_dispatches() {
        assert_eq!(in_field("Action", "delete_user").as_deref(), Some("delete"));
        for (value, verb) in [
            ("deleteUser", "delete"),
            ("removeItem", "remove"),
            ("DELETE", "delete"),
            ("userSignOut", "signout"),
        ] {
            assert_eq!(in_field("action", value).as_deref(), Some(verb), "{value}");
        }
        assert_eq!(in_field("action", "save"), None);
        assert_eq!(in_field("action", "saveUndeletedItem"), None);
        assert_eq!(in_field("comment", "delete"), None);
        assert_eq!(in_field("transaction", "delete"), None);
    }

    #[test]
    fn a_field_whose_name_is_a_button_is_told_from_one_of_a_record() {
        for (name, verb) in [
            ("logout", "logout"),
            ("Logout", "logout"),
            ("btnDelete", "delete"),
            ("delete_id", "delete"),
            ("delete_date", "delete"),
            ("user[remove]", "remove"),
            ("resetPassword", "reset"),
            ("revoke_token", "revoke"),
        ] {
            assert_eq!(in_name(name).as_deref(), Some(verb), "{name}");
        }
        for name in [
            "publish_date",
            "publishAt",
            "lock_version",
            "reset_token",
            "reject_reason",
            "blocked",
            "enabled",
            "title",
            "",
        ] {
            assert_eq!(in_name(name), None, "{name}");
        }
    }
}
