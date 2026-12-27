//! An engine's daemon that says what a test has it say, for the tests of the commands that
//! talk to one. Another crate's tests take it by taking dguard as a dev-dependency with the
//! `testing` feature.

use crate::Daemon;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// A daemon that reads one request of each connection, answers it with `lines`, and closes
/// the connection.
pub async fn daemon_saying(lines: &'static str) -> Daemon {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("a listener");
    let port = listener.local_addr().expect("its address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let _ = stream.read_line(&mut String::new()).await;
            let _ = stream.write_all(lines.as_bytes()).await;
        }
    });
    Daemon::new("test", port, false)
}
