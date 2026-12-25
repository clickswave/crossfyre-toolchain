//! Who is listening on an engine's port.
//!
//! An engine listens on a loopback port. Every account on the machine can open that
//! port, and while the engine is stopped, restarting or not yet started, any of them
//! can listen on it. What the node sends an engine can carry the target's credentials,
//! and what comes back is published as the scan's results, so the node sends only to a
//! listener that runs as the account the engines run as, or as root. On Linux the
//! kernel says who owns the engine's end of a connection (see [`dguard::listener`]).
//! Elsewhere it cannot be asked this way, nor on a Linux whose tables list no sockets at
//! all, and the connection is used as it always was.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

/// How long a connection to an engine on this host may take to be made. One that is
/// listening answers at once; one that is not is refused at once, except where the port
/// is held by a socket that does not listen and the system drops the attempt unanswered.
pub(crate) const CONNECT_WITHIN: Duration = Duration::from_secs(10);

/// Connect to the engine at `addr`. A listener another account owns is refused before
/// anything is written to it, and so is a connection that met itself, which a connect to
/// a port nothing listens on can make when the system picks that same port for its own
/// end: it would wait for an answer that never comes.
pub(crate) async fn connect(addr: &str) -> io::Result<tokio::net::TcpStream> {
    let stream = tokio::time::timeout(CONNECT_WITHIN, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no answer within {}s", CONNECT_WITHIN.as_secs()),
            )
        })??;
    not_itself(&stream)?;
    let ends = (stream.local_addr()?, stream.peer_addr()?);
    let trusted = trusted();
    // Reading the kernel's tables takes a few milliseconds on a host with many
    // connections, so it is done off the runtime's workers.
    tokio::task::spawn_blocking(move || dguard::listener::check(ends, &trusted))
        .await
        .map_err(io::Error::other)?
        .map_err(|e| e.into_io(ends.1))?;
    Ok(stream)
}

/// `req` as the line an engine takes, with the engines' token. It is for a connection made
/// here, whose listener was checked.
pub fn encode(req: &serde_json::Value) -> String {
    dguard::encode_with(req, crate::toolchain::config::engine_token().as_deref())
}

/// Refused when `stream` is a connection to itself: nothing listens on its port.
fn not_itself(stream: &tokio::net::TcpStream) -> io::Result<()> {
    if stream.local_addr()? == stream.peer_addr()? {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "nothing listens on {}: the connection met itself",
                stream.peer_addr()?
            ),
        ));
    }
    Ok(())
}

/// [`connect`] without a runtime, waiting at most `timeout` for the connection.
pub fn connect_blocking(addr: SocketAddr, timeout: Duration) -> io::Result<std::net::TcpStream> {
    connect_blocking_trusting(addr, timeout, &trusted())
}

/// [`connect_blocking`], taking only listeners of the accounts in `trusted` for an
/// engine.
pub fn connect_blocking_trusting(
    addr: SocketAddr,
    timeout: Duration,
    trusted: &[u32],
) -> io::Result<std::net::TcpStream> {
    let stream = std::net::TcpStream::connect_timeout(&addr, timeout)?;
    let ends = (stream.local_addr()?, stream.peer_addr()?);
    dguard::listener::check(ends, trusted).map_err(|e| e.into_io(ends.1))?;
    Ok(stream)
}

/// The accounts whose listeners are the engines: root, this process's own and, when it
/// acts for an operator under sudo (as the node service does), the operator's, whose
/// own services the engines are.
pub fn trusted() -> Vec<u32> {
    #[cfg(test)]
    if let Ok(uids) = TRUSTED.try_with(Clone::clone) {
        return uids;
    }
    production_trusted()
}

#[cfg(unix)]
fn production_trusted() -> Vec<u32> {
    static KNOWN: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    if let Some(uids) = KNOWN.get() {
        return uids.clone();
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let mut uids = vec![0, euid];
    let operator = crate::toolchain::sudo_user::sudo_user_info();
    if let Some((uid, ..)) = operator {
        uids.push(uid);
    }
    // A name SUDO_USER gives that could not be looked up, as when a directory service
    // does not answer for a moment, is looked up again next time rather than left out
    // for good.
    let named = euid == 0 && std::env::var("SUDO_USER").is_ok_and(|u| !u.is_empty() && u != "root");
    if operator.is_some() || !named {
        let _ = KNOWN.set(uids.clone());
    }
    uids
}

#[cfg(not(unix))]
fn production_trusted() -> Vec<u32> {
    Vec::new()
}

#[cfg(test)]
tokio::task_local! {
    /// A test's word for which accounts the engines run as: a listener another account
    /// owns cannot be made in a test that runs as one account, so the test says its own
    /// account is not one of them instead.
    pub(crate) static TRUSTED: Vec<u32>;
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// A connect to a port nothing listens on can meet itself when the system gives the
    /// connecting socket that same port. Such a connection is refused, not waited on.
    #[tokio::test]
    async fn a_connection_that_met_itself_is_refused() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = socket.local_addr().unwrap();
        let stream = socket
            .connect(addr)
            .await
            .expect("a socket can meet itself");
        assert_eq!(stream.local_addr().unwrap(), stream.peer_addr().unwrap());
        let err = not_itself(&stream).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(
            err.to_string().ends_with("the connection met itself"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_listener_of_another_account_is_refused_and_this_ones_is_not() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        assert!(connect(&addr.to_string()).await.is_ok());
        assert!(connect_blocking(addr, Duration::from_secs(1)).is_ok());
        let refused = TRUSTED
            .scope(vec![me.wrapping_add(1)], connect(&addr.to_string()))
            .await
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            refused.to_string().contains(&format!("uid {me}")),
            "{refused}"
        );
        let blocking = TRUSTED.sync_scope(vec![me.wrapping_add(1)], || {
            connect_blocking(addr, Duration::from_secs(1))
        });
        assert_eq!(
            blocking.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
