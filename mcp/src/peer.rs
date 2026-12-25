//! What the server needs from the client on the other end of a call.
//!
//! Kept small so the tests can stand in for a client without speaking the protocol: a
//! label for the audit, whether it can show a form, asking a yes or no question, and
//! reporting progress. The Cloud backend adds three with defaults: telling the client
//! its tool list changed, and sending a person to a URL when the client can.

use crate::guard::BoxFut;
use crate::untrusted;

/// The longest question put to a person, in characters.
const QUESTION_MAX: usize = 4000;

/// A question that is shown whole. One too long for a form cannot be made, so what a
/// person says yes to is never a part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Question(String);

impl Question {
    pub(crate) fn new(text: &str) -> Option<Question> {
        let (text, cut) = untrusted::sanitize(text, QUESTION_MAX);
        (!cut).then_some(Question(text))
    }

    /// `ask` around a list of destinations: the first 50 of `items`, or as many as leave
    /// room for the rest of the question, and how many more there are.
    pub(crate) fn listing(items: &[String], ask: impl Fn(&str) -> String) -> Option<Question> {
        let mut shown = items.len().min(50);
        loop {
            let mut list = items[..shown].join(", ");
            if shown < items.len() {
                let sep = if shown == 0 { "" } else { ", " };
                list.push_str(&format!("{sep}and {} more", items.len() - shown));
            }
            match Question::new(&ask(&list)) {
                None if shown > 1 => shown -= 1,
                q => return q,
            }
        }
    }

    pub(crate) fn into_text(self) -> String {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Accepted with the box ticked.
    Yes,
    /// Declined, or accepted with the box unticked: a person said no.
    No,
    /// Dismissed, not answered in time, or the question could not be asked. Nobody
    /// said yes, and nobody said no either.
    Dismissed,
}

pub(crate) trait ClientPeer: Send + Sync {
    /// The client's own name and version. Unverified: any client can say anything.
    fn label(&self) -> String;
    /// The client said it can show a form to a person.
    fn can_elicit_form(&self) -> bool;
    /// Ask a person one yes or no question, as one required boolean `field`.
    fn confirm<'a>(
        &'a self,
        question: Question,
        field: &'static str,
        title: &'static str,
    ) -> BoxFut<'a, Answer>;
    /// Report progress on the current call, if the client asked for it.
    fn progress<'a>(&'a self, done: f64, total: Option<f64>, message: &'a str) -> BoxFut<'a, ()>;

    /// Tell the client the tool list changed, as a backend comes or goes.
    fn tool_list_changed<'a>(&'a self) -> BoxFut<'a, ()> {
        Box::pin(async {})
    }

    /// The client said it can send a person to a URL.
    fn can_elicit_url(&self) -> bool {
        false
    }

    /// Ask a person to open `url`, such as the page where a launch is approved, for the
    /// reason `message` gives, shown whole like a question. The answer says only whether they went, never what they decided there.
    fn open_url<'a>(&'a self, _message: Question, _url: String, _id: String) -> BoxFut<'a, Answer> {
        Box::pin(async { Answer::Dismissed })
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn a_question_is_whole_or_not_made() {
        let longest = "a".repeat(QUESTION_MAX);
        assert_eq!(Question::new(&longest).unwrap().into_text(), longest);
        assert!(Question::new(&format!("{longest}a")).is_none());
    }

    #[test]
    fn a_list_leaves_room_for_the_rest_of_the_question() {
        let ask = |list: &str| format!("Lists: {list}. Are you authorised?");
        let items = |n: usize, len: usize| -> Vec<String> {
            (0..n)
                .map(|i| format!("{i:03}{}", "h".repeat(len)))
                .collect()
        };
        let text = |i: &[String]| Question::listing(i, ask).unwrap().into_text();
        assert_eq!(text(&items(2, 1)), "Lists: 000h, 001h. Are you authorised?");
        let q = text(&items(60, 1));
        assert!(q.ends_with("049h, and 10 more. Are you authorised?"), "{q}");
        // 50 of these do not fit: fewer are shown, whole, and the rest are counted.
        let long = items(50, 197);
        let q = text(&long);
        assert!(q.chars().count() <= QUESTION_MAX, "{q}");
        assert!(q.ends_with(" more. Are you authorised?"), "{q}");
        let shown = long.iter().filter(|i| q.contains(i.as_str())).count();
        assert!(shown >= 18, "{shown} shown");
        assert!(q.contains(&format!("and {} more", 50 - shown)), "{q}");
        // Where the rest alone is too long, there is no question.
        assert!(Question::listing(&long, |l| format!("{l}{}", "x".repeat(4000))).is_none());
    }
}
