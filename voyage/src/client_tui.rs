//! Voyage's dashboard.
//!
//! The screen, the keys and the logs come from `cfx_tui`. What stays here is
//! the part that is about subdomain enumeration: counting results and listing
//! what turned up, alongside the source that found it and, when the scan asked for
//! them, its records.

use crate::records::{Answer, Records};
use crate::scanner::StreamEvent;
use cfx_tui::{Cell, Column, Dashboard, Level, Logs, Progress, Stat, Tone, View};
use tokio::sync::mpsc::{self, error::TryRecvError};

const FOUND: char = 'f';
const VIEWS: &[View] = &[View::new(FOUND, "Found")];
const COLUMNS: &[Column] = &[Column::new("Source", 14), Column::rest("Subdomain")];
/// Once a name comes with its records, what the resolvers said goes beside it. The name
/// has the larger share of the room, as it is what a row is read for.
const WITH_RECORDS: &[Column] = &[
    Column::new("Source", 14),
    Column::share("Subdomain", 2),
    Column::new("Answer", 10),
    Column::share("Records", 1),
];

struct Subdomain {
    name: String,
    source: String,
    dns: Option<Records>,
}

/// What the resolvers said of a name, in the word its JSON uses.
fn answer(dns: &Records) -> Cell {
    let (word, tone) = match dns.answer {
        Answer::Resolves => ("resolves", Tone::Good),
        Answer::Dangling => ("dangling", Tone::Warn),
        Answer::Nxdomain => ("nxdomain", Tone::Muted),
        Answer::NoAddress => ("no_address", Tone::Muted),
        Answer::Servfail => ("servfail", Tone::Muted),
        Answer::Unanswered => ("unanswered", Tone::Muted),
    };
    Cell::toned(word, tone)
}

/// A name's records on one line: its addresses, how many were withheld, and its CNAME
/// chain in order, last as it is the longest and a row is cut at its column's end.
fn records_line(dns: &Records) -> String {
    let mut parts = Vec::new();
    for (kind, addresses) in [("a", &dns.a), ("aaaa", &dns.aaaa)] {
        if !addresses.is_empty() {
            parts.push(format!("{kind} {}", addresses.join(", ")));
        }
    }
    if dns.withheld > 0 {
        parts.push(format!("{} withheld", dns.withheld));
    }
    if !dns.cname.is_empty() {
        parts.push(format!("cname {}", dns.cname.join(" > ")));
    }
    parts.join("; ")
}

struct Voyage {
    target: String,
    total: usize,
    scanned: usize,
    found: usize,
    not_found: usize,
    subdomains: Vec<Subdomain>,
    /// A name has come with its records.
    records: bool,
    logs: Logs,
    done: bool,
    /// Why the enumeration broke off, when it did.
    failed: Option<String>,
    #[cfg(feature = "tuning")]
    pacing: cfx_tui::tuning::Snapshot,
}

impl Voyage {
    fn new(target: String, total: usize) -> Self {
        Self {
            target,
            total,
            scanned: 0,
            found: 0,
            not_found: 0,
            subdomains: Vec::new(),
            records: false,
            logs: Logs::new(),
            done: false,
            failed: None,
            #[cfg(feature = "tuning")]
            pacing: cfx_tui::tuning::Snapshot::default(),
        }
    }

    /// Take in every event that has come, and say whether any did. The enumeration is over when
    /// no more can come, whether or not its `done` did.
    fn take(&mut self, rx: &mut mpsc::UnboundedReceiver<StreamEvent>) -> bool {
        let mut came = false;
        loop {
            match rx.try_recv() {
                Ok(event) => self.apply(event),
                Err(TryRecvError::Disconnected) if !self.done => {
                    self.fail("the daemon closed the connection before it was done".to_string());
                }
                Err(_) => return came,
            }
            came = true;
        }
    }

    fn fail(&mut self, why: String) {
        self.done = true;
        self.logs.push(Level::Error, why.clone());
        self.failed = Some(why);
    }

    fn apply(&mut self, event: StreamEvent) {
        match event.kind.as_str() {
            "result" => {
                self.scanned += 1;
                match event.status.as_deref().unwrap_or("not_found") {
                    "found" => {
                        self.found += 1;
                        if let Some(name) = event.subdomain {
                            self.records |= event.dns.is_some();
                            self.subdomains.push(Subdomain {
                                name,
                                source: event.source.unwrap_or_default(),
                                dns: event.dns,
                            });
                        }
                    }
                    _ => self.not_found += 1,
                }
            }
            "log" => {
                let level = Level::parse(event.log_level.as_deref().unwrap_or("info"));
                self.logs.push(level, event.message.unwrap_or_default());
            }
            "done" => {
                self.done = true;
                // Prefer the server's totals: events can be dropped on a slow
                // client, and a summary that disagrees with the rows above it
                // is worse than no summary at all.
                if let Some(f) = event.found {
                    self.found = f;
                }
                if let Some(n) = event.not_found {
                    self.not_found = n;
                }
                if let Some(t) = event.total {
                    self.scanned = t;
                }
                self.logs.info(format!(
                    "found {}, not found {}",
                    self.found, self.not_found
                ));
            }
            "error" => self.fail(event.message.unwrap_or_else(|| "failed".to_string())),
            #[cfg(feature = "tuning")]
            "governor" => {
                self.pacing = cfx_tui::tuning::Snapshot {
                    in_flight: None,
                    limit: event.concurrency.map(|c| c as usize),
                    rate: None,
                    posture: event.posture.clone(),
                    throttled: None,
                };
                if let (Some(d), Some(sc)) = (event.delay_ms, event.score) {
                    self.logs.push(
                        cfx_tui::Level::Debug,
                        format!("pacing: delay {d}ms, score {sc:.2}"),
                    );
                }
            }
            _ => {}
        }
    }
}

impl Dashboard for Voyage {
    fn name(&self) -> &str {
        "VOYAGE"
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn finished(&self) -> bool {
        self.done
    }

    fn views(&self) -> &'static [View] {
        VIEWS
    }

    fn progress(&self) -> Progress {
        Progress::Counted {
            done: self.scanned,
            total: self.total,
        }
    }

    fn stats(&self) -> Vec<Stat> {
        vec![
            Stat::count("Found", self.found).good(),
            Stat::count("Not found", self.not_found),
        ]
    }

    fn columns(&self, _view: char) -> &'static [Column] {
        if self.records { WITH_RECORDS } else { COLUMNS }
    }

    fn len(&self, _view: char) -> usize {
        self.subdomains.len()
    }

    fn row(&self, _view: char, index: usize) -> Vec<Cell> {
        let found = &self.subdomains[index];
        let mut cells = vec![Cell::muted(&found.source), Cell::plain(&found.name)];
        if self.records {
            match &found.dns {
                Some(dns) => cells.extend([answer(dns), Cell::plain(records_line(dns))]),
                None => cells.extend([Cell::muted(""), Cell::muted("")]),
            }
        }
        cells
    }

    fn logs(&mut self) -> &mut Logs {
        &mut self.logs
    }

    #[cfg(feature = "tuning")]
    fn tuning(&self) -> cfx_tui::tuning::Snapshot {
        self.pacing.clone()
    }
}

/// Draw the enumeration until the user quits. One that broke off by then is an error.
pub async fn run(
    rx: mpsc::UnboundedReceiver<StreamEvent>,
    target: String,
    operation_id: String,
    total: usize,
    poll_timeout: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::task::spawn_blocking(move || {
        let mut app = Voyage::new(target, total);
        // The header names the target, so the operation is kept where it can
        // still be read: the first line of the log.
        app.logs.info(format!("operation {operation_id}"));
        let mut rx = rx;
        cfx_tui::run(&mut app, poll_timeout, |app| app.take(&mut rx))?;
        app.failed
            .map_or(Ok(()), |why| Err(std::io::Error::other(why)))
    })
    .await?
    .map_err(|e| -> Box<dyn std::error::Error> { format!("{e}").into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(name: &str, dns: Option<Records>) -> StreamEvent {
        StreamEvent {
            kind: "result".to_string(),
            subdomain: Some(name.to_string()),
            status: Some("found".to_string()),
            source: Some("crtsh".to_string()),
            dns,
            ..Default::default()
        }
    }

    fn records(
        answer: Answer,
        cname: &[&str],
        a: &[&str],
        aaaa: &[&str],
        withheld: usize,
    ) -> Records {
        let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        Records {
            answer,
            cname: owned(cname),
            a: owned(a),
            aaaa: owned(aaaa),
            withheld,
            partial: false,
        }
    }

    fn titles(app: &Voyage) -> Vec<&'static str> {
        app.columns(FOUND).iter().map(|c| c.title).collect()
    }

    fn texts(app: &Voyage, index: usize) -> Vec<String> {
        app.row(FOUND, index).into_iter().map(|c| c.text).collect()
    }

    /// An enumeration that breaks off is over on the dashboard, with why in its log, whether the
    /// daemon said why or only went away. One that is done has not failed when the
    /// connection then closes.
    #[test]
    fn an_enumeration_that_breaks_off_is_over_and_says_why() {
        let event = |kind: &str, message: Option<&str>| -> StreamEvent {
            let line = serde_json::json!({"type": kind, "message": message});
            serde_json::from_value(line).unwrap()
        };
        for (last, failed) in [
            (
                Some(event("error", Some("no database"))),
                Some("no database"),
            ),
            (
                None,
                Some("the daemon closed the connection before it was done"),
            ),
            (Some(event("done", None)), None),
        ] {
            let mut app = Voyage::new("lab.test".to_string(), 3);
            let (tx, mut rx) = mpsc::unbounded_channel();
            tx.send(event("log", Some("started"))).unwrap();
            assert!(app.take(&mut rx));
            assert!(!app.take(&mut rx) && !app.finished(), "{failed:?}");
            if let Some(last) = last {
                tx.send(last).unwrap();
            }
            drop(tx);
            assert!(app.take(&mut rx));
            assert!(app.finished(), "{failed:?}");
            assert_eq!(app.failed.as_deref(), failed);
            // The first line, and how it ended.
            assert_eq!(app.logs.len(), 2, "{failed:?}");
            assert!(!app.take(&mut rx));
        }
    }

    /// A name that comes with its records shows the answer and the records beside it,
    /// and the columns stay as they were until one does.
    #[test]
    fn a_name_with_records_shows_its_answer_and_records() {
        let mut app = Voyage::new("lab.test".to_string(), 3);
        app.apply(found("plain.lab.test", None));
        assert_eq!(titles(&app), ["Source", "Subdomain"]);
        assert_eq!(texts(&app, 0), ["crtsh", "plain.lab.test"]);

        app.apply(found(
            "shop.lab.test",
            Some(records(
                Answer::Dangling,
                &["shop.cdn.test", "gone.cdn.test"],
                &[],
                &[],
                0,
            )),
        ));
        app.apply(found(
            "www.lab.test",
            Some(records(
                Answer::Resolves,
                &["www.cdn.test"],
                &["192.0.2.1", "192.0.2.2"],
                &["2001:db8::1"],
                1,
            )),
        ));
        assert_eq!(titles(&app), ["Source", "Subdomain", "Answer", "Records"]);
        assert_eq!(texts(&app, 0), ["crtsh", "plain.lab.test", "", ""]);
        assert_eq!(
            texts(&app, 1),
            [
                "crtsh",
                "shop.lab.test",
                "dangling",
                "cname shop.cdn.test > gone.cdn.test"
            ]
        );
        assert_eq!(
            texts(&app, 2),
            [
                "crtsh",
                "www.lab.test",
                "resolves",
                "a 192.0.2.1, 192.0.2.2; aaaa 2001:db8::1; 1 withheld; cname www.cdn.test"
            ]
        );
    }

    /// The word shown for each answer is the one its JSON uses.
    #[test]
    fn an_answer_is_shown_in_the_word_its_json_uses() {
        for said in [
            Answer::Resolves,
            Answer::Dangling,
            Answer::Nxdomain,
            Answer::NoAddress,
            Answer::Servfail,
            Answer::Unanswered,
        ] {
            let shown = answer(&records(said, &[], &[], &[], 0)).text;
            assert_eq!(serde_json::json!(said), shown);
        }
    }

    /// In a terminal of 80 columns, a name of 33 characters is shown whole beside its
    /// answer and an IPv4 address of any length.
    #[test]
    fn a_name_is_shown_whole_beside_its_records_at_80_columns() {
        use ratatui::{Terminal, backend::TestBackend};
        let name = "autodiscover.internal.example.com";
        let mut app = Voyage::new("example.com".to_string(), 1);
        app.apply(found(
            name,
            Some(records(
                Answer::Unanswered,
                &["autodiscover.mail.cdn.test"],
                &["198.51.100.200"],
                &[],
                0,
            )),
        ));
        // What the panel's border leaves of 80 columns.
        let mut terminal = Terminal::new(TestBackend::new(78, 2)).unwrap();
        terminal
            .draw(|f| {
                cfx_tui::sheet::draw(
                    f,
                    f.area(),
                    app.columns(FOUND),
                    app.len(FOUND),
                    &|i| app.row(FOUND, i),
                    &mut cfx_tui::sheet::Scroll::new(true),
                    "",
                )
            })
            .unwrap();
        let buffer = terminal.backend().buffer();
        let row: String = (0..78).map(|x| buffer[(x, 1)].symbol()).collect();
        for shown in [name, "unanswered", "a 198.51.100.200"] {
            assert!(row.contains(shown), "{shown:?} is not in {row:?}");
        }
    }
}
