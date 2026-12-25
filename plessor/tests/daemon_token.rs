//! The daemon as an install runs it, with no token set: another account on the machine
//! can open its port, and gets nothing for it.
#![cfg(all(feature = "daemon", unix))]

use cfx_db::testing::{free_port, local_on, toolchain_with};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn plessor(toolchain: &Path, port: u16) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_plessor"));
    cmd.args(["--port", &port.to_string()])
        .env("CROSSFYRE_TOOLCHAIN_DIR", toolchain)
        .env("CFX_NO_AUTOSTART", "1")
        .env_remove("CFX_DAEMON_TOKEN")
        .env_remove("XDG_RUNTIME_DIR");
    cmd
}

/// Stops the daemon and its database however the test ends.
struct Running<'a>(Child, &'a Path);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let account = cfx_db::ThisAccount::new().unwrap();
        let _ = cfx_db::Toolchain::new(self.1.to_path_buf(), &account).stop();
    }
}

/// The first line the daemon answers `request` with.
fn ask(port: u16, request: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    line
}

#[test]
#[ignore = "needs PostgreSQL's programs"]
fn an_installed_daemon_answers_only_who_can_read_its_token() {
    let (_dir, toolchain) = toolchain_with(&local_on(free_port()));
    let port = free_port();
    let daemon = plessor(&toolchain, port)
        .arg("daemon")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _running = Running(daemon, &toolchain);
    let begun = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(begun.elapsed() < Duration::from_secs(60), "never listened");
        std::thread::sleep(Duration::from_millis(100));
    }

    for operation in ["findings", "scans", "db_reset", "scan", "capabilities"] {
        for token in ["", r#","token":"""#, r#","token":"0000""#] {
            let answer = ask(port, &format!(r#"{{"operation":"{operation}"{token}}}"#));
            assert!(
                answer.contains(r#""unauthorized""#),
                "{operation}: {answer}"
            );
        }
    }

    // Its own account's client reads the token, and one that looks elsewhere is refused.
    let out = plessor(&toolchain, port).args(["db", "reset"]).output();
    let out = out.unwrap();
    assert!(out.status.success(), "{out:?}");
    let (_other, elsewhere) = toolchain_with(&local_on(free_port()));
    let out = plessor(&elsewhere, port).args(["db", "reset"]).output();
    let out = out.unwrap();
    assert!(!out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("unauthorized"), "{said}");
}
