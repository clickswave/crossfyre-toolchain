//! Asking a person before traffic goes out.
//!
//! The scope file is the gate. This is a second, softer check on top of it, because
//! a client can be set to answer these questions on its own. Its value is the moment
//! a person reads the list of destinations and says yes, once per server process.
//!
//! A client can also say it shows forms and then answer the question itself, without
//! showing it to anybody. For that, the person can write the answer in the file
//! (`authorised_by`), tied to the list it answers for, and then nobody is asked. How
//! quickly an answer came back only changes what a refusal says, never what passes.
//!
//! Write actions are different. They can change or destroy data on the target, so
//! they need `allow_writes` in the file AND a yes each time (or once per host for a
//! single request, the way an intercepting proxy asks), and a client that cannot ask
//! is refused rather than waved through.

use crate::core::{Reason, Refusal};
use crate::peer::{Answer, ClientPeer, Question};
use crate::scope_file::{LoadedScope, Statement};
use crate::untrusted;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a person has to answer.
pub(crate) const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// Nobody reads a list of destinations and answers in less. A no or a dismissal back
/// sooner came from the client, and the refusal says so.
pub(crate) const SOONER_THAN_A_PERSON: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeAnswer {
    Unasked,
    /// Said yes in a form.
    Elicited,
    /// The client cannot show a form, so the file is the statement.
    File,
    /// The person wrote the answer in the file, for the list it holds.
    Authorised,
    /// Said no. Latched for the life of the process, so a model retrying in a loop
    /// cannot turn one refusal into a stream of questions. A question dismissed or
    /// left unanswered is not a no, and is asked again on the next call.
    ///
    /// `client_ms` is how soon the no came back, when that was sooner than a person
    /// could have given it.
    Declined {
        client_ms: Option<u128>,
    },
}

pub(crate) struct Confirmations {
    scope: tokio::sync::Mutex<ScopeAnswer>,
    write_hosts: Mutex<HashSet<String>>,
}

/// A write action waiting for a yes, or a read that needs one for another reason.
pub(crate) struct WriteAsk {
    /// The key a yes is remembered under for this process; `None` when every call asks
    /// again. The keys of all tools are kept together, so a key names everything the yes
    /// is limited to: `host:port` for `send_http_request`, and for `workbench_replay`
    /// whether it is a write or a read, the project, `host:port` and the Host and
    /// forwarding headers that name another host.
    pub remember: Option<String>,
    pub message: String,
    pub kind: AskKind,
}

/// What a yes allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AskKind {
    /// A request that can change or destroy data.
    Write,
    /// A read that carries a captured session under another host's name.
    OtherHost,
}

impl Confirmations {
    pub(crate) fn new() -> Self {
        Confirmations {
            scope: tokio::sync::Mutex::new(ScopeAnswer::Unasked),
            write_hosts: Mutex::new(HashSet::new()),
        }
    }

    /// The once-per-process confirmation of the whole scope. Returns how it was given,
    /// for the audit: `elicited`, `file` or `authorised_by`. A refusal comes with the
    /// audit's word for it too.
    ///
    /// Concurrent first calls wait on the lock, so a person sees one question.
    pub(crate) async fn scope(
        &self,
        peer: &dyn ClientPeer,
        scope: &LoadedScope,
    ) -> Result<&'static str, (&'static str, Refusal)> {
        let mut state = self.scope.lock().await;
        match *state {
            ScopeAnswer::Elicited => return Ok("elicited"),
            ScopeAnswer::File => return Ok("file"),
            ScopeAnswer::Authorised => return Ok("authorised_by"),
            ScopeAnswer::Declined { client_ms } => {
                let m = format!(
                    "Sending traffic was declined in this session, so nothing was sent. Restart \
                     the MCP server to be asked again.{}",
                    what_now(scope, client_ms)
                );
                return Err(("declined", Refusal::new(Reason::Declined, m)));
            }
            ScopeAnswer::Unasked => {}
        }
        match &scope.statement {
            Statement::InForce { .. } => {
                *state = ScopeAnswer::Authorised;
                return Ok("authorised_by");
            }
            // The person answered for another list, and nobody can be asked about this
            // one. The file alone would answer for more than they did.
            Statement::Stale { by } if !peer.can_elicit_form() => {
                return Err((
                    "authorised_by_stale",
                    Refusal::new(
                        Reason::NotConfirmed,
                        format!("Nothing was sent. {}", stale(scope, by)),
                    ),
                ));
            }
            _ => {}
        }
        if !peer.can_elicit_form() {
            *state = ScopeAnswer::File;
            return Ok("file");
        }
        let entries: Vec<String> = scope
            .entries
            .iter()
            .map(|e| untrusted::clean(e, 200))
            .collect();
        let question = Question::listing(&entries, |list| {
            format!(
                "crossfyre mcp is about to send traffic. The scope file {} (sha256 {}) lists: \
                 {list}. Confirm that you are authorised to test every destination on this list.",
                scope.path.display(),
                scope.short_sha(),
            )
        })
        .ok_or_else(|| ("not_answered", too_long()))?;
        let asked = Instant::now();
        let answer = peer
            .confirm(
                question,
                "authorized",
                "I am authorised to test everything on this list",
            )
            .await;
        let took = asked.elapsed();
        let client_ms = (took < SOONER_THAN_A_PERSON).then_some(took.as_millis());
        match answer {
            Answer::Yes => {
                *state = ScopeAnswer::Elicited;
                Ok("elicited")
            }
            Answer::No => {
                *state = ScopeAnswer::Declined { client_ms };
                let mut m = String::from(if client_ms.is_some() {
                    "The authorisation question was declined, so nothing was sent. Later \
                     traffic in this session is refused without asking; restart the MCP server \
                     to be asked again."
                } else {
                    "The person did not confirm they are authorised to test the destinations \
                     in the scope file, so nothing was sent. Later traffic in this session is \
                     refused without asking; restart the MCP server to be asked again."
                });
                m.push_str(&what_now(scope, client_ms));
                Err(("declined", Refusal::new(Reason::Declined, m)))
            }
            Answer::Dismissed => {
                let mut m = not_answered().message;
                m.push_str(&what_now(scope, client_ms));
                Err(("not_answered", Refusal::new(Reason::NotConfirmed, m)))
            }
        }
    }

    /// A yes for one write action. Needs a client that can ask.
    pub(crate) async fn write(&self, peer: &dyn ClientPeer, ask: WriteAsk) -> Result<(), Refusal> {
        if let Some(key) = &ask.remember
            && self.write_hosts.lock().is_ok_and(|s| s.contains(key))
        {
            return Ok(());
        }
        let (label, cannot, declined) = match ask.kind {
            AskKind::Write => (
                "Allow this write action",
                "This client cannot show the confirmation that write actions need, so the \
                 request was not sent. Use a read-only method or a client that supports \
                 elicitation.",
                "The write action was not confirmed, so nothing was sent.",
            ),
            AskKind::OtherHost => (
                "Allow the captured session to go out under this Host",
                "This client cannot show the confirmation that a Host header naming another \
                 host needs, so the request was not sent. Replay without that edit, or use a \
                 client that supports elicitation.",
                "Sending the captured session under another host's name was not confirmed, \
                 so nothing was sent.",
            ),
        };
        if !peer.can_elicit_form() {
            return Err(Refusal::new(Reason::NotConfirmed, cannot));
        }
        let question = Question::new(&ask.message).ok_or_else(too_long)?;
        let asked = Instant::now();
        let answer = peer.confirm(question, "allow", label).await;
        let took = asked.elapsed();
        // Nothing can be written in the file for this one: a write needs a person each time.
        let tail = if took < SOONER_THAN_A_PERSON {
            format!(
                " {} It needs a person's yes, so use a client that shows the question.",
                answered_by_client(took.as_millis())
            )
        } else {
            String::new()
        };
        match answer {
            Answer::Yes => {
                if let (Some(key), Ok(mut s)) = (ask.remember, self.write_hosts.lock()) {
                    s.insert(key);
                }
                Ok(())
            }
            Answer::No => Err(Refusal::new(Reason::Declined, format!("{declined}{tail}"))),
            Answer::Dismissed => {
                let mut r = not_answered();
                r.message.push_str(&tail);
                Err(r)
            }
        }
    }
}

/// Nobody is asked half a question.
pub(crate) fn too_long() -> Refusal {
    Refusal::new(
        Reason::NotConfirmed,
        "The question this needs a person's yes to is longer than a form shows whole, so \
         nobody was asked and nothing was sent.",
    )
}

/// What a refusal adds when the person may never have seen the question: that the
/// client answered, and how to answer in the file, or why the file's answer is not one.
fn what_now(scope: &LoadedScope, client_ms: Option<u128>) -> String {
    let mut m = String::new();
    if let Some(ms) = client_ms {
        m.push(' ');
        m.push_str(&answered_by_client(ms));
    }
    match &scope.statement {
        Statement::Stale { by } => {
            m.push(' ');
            m.push_str(&stale(scope, by));
        }
        _ if client_ms.is_some() => {
            m.push(' ');
            m.push_str(&answer_in_file(scope));
        }
        _ => {}
    }
    m
}

/// Said when an answer came back sooner than a person could have given it.
pub(crate) fn answered_by_client(ms: u128) -> String {
    format!(
        "The client answered in {ms} ms, sooner than a person can read the question, so it \
         most likely answered on its own without showing it to anybody."
    )
}

/// How the person gives the answer when the client will not show them the question.
fn answer_in_file(scope: &LoadedScope) -> String {
    format!(
        "To answer it in the scope file instead, the person authorised to test these \
         destinations, never a model, adds these two lines to {} by hand, above every [table] \
         line such as [request_headers], and restarts the MCP server: authorised_by = \
         \"<their name>, <YYYY-MM-DD>\" and authorised_list_sha256 = \"{}\". `crossfyre mcp \
         scope status` prints the same in a terminal.",
        scope.path.display(),
        scope.list_sha256
    )
}

/// Said when the file's answer was written for a list other than the one it holds.
pub(crate) fn stale(scope: &LoadedScope, by: &str) -> String {
    format!(
        "The authorisation in the scope file ({}) was written for another list: the entries, \
         exclude, allow_writes or allow_private changed after it, so it answers for none of \
         this one. If the person who wrote it is authorised to test the whole list as it is \
         now, they set authorised_list_sha256 = \"{}\" in {} by hand and restart the MCP \
         server.",
        untrusted::clean(by, 120),
        scope.list_sha256,
        scope.path.display()
    )
}

fn not_answered() -> Refusal {
    Refusal::new(
        Reason::NotConfirmed,
        "The confirmation was dismissed or not answered in time, so nothing was sent. The next \
         call that sends traffic asks again.",
    )
}
