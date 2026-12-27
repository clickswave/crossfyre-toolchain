//! Who is listening on an engine's port.
//!
//! Every account on the machine can open a loopback port, and while an engine is not
//! running any of them can listen on its port. On Linux the kernel says who owns the
//! engine's end of a connection. Elsewhere it cannot be asked this way, nor on a Linux
//! whose tables list no sockets at all.

use std::io;
use std::net::SocketAddr;

/// Why a listener is not taken for an engine.
#[derive(Debug, PartialEq, Eq)]
pub enum NotOurs {
    /// The kernel lists no socket for it.
    Unlisted,
    /// It belongs to an account the engines do not run as.
    Other(u32),
}
use NotOurs::{Other, Unlisted};

impl NotOurs {
    /// The error a connection to `peer` is refused with: `PermissionDenied` when the
    /// listener is another account's, `NotConnected` when none is listed.
    pub fn into_io(self, peer: SocketAddr) -> io::Error {
        let (kind, why) = match self {
            Unlisted => (
                io::ErrorKind::NotConnected,
                format!("no owner could be found for the listener on {peer}"),
            ),
            Other(uid) => (
                io::ErrorKind::PermissionDenied,
                format!(
                    "the listener on {peer} belongs to uid {uid}, which the engines do not run as"
                ),
            ),
        };
        io::Error::new(kind, format!("{why}; nothing was sent to it"))
    }
}

/// `None` where the kernel cannot be asked.
pub type Owners = Option<Vec<u32>>;

/// Whether the engine's end of the connection `ends`, this process's end and then the
/// engine's, belongs to an account in `trusted`. Where the kernel cannot be asked, every
/// listener is taken. It reads the kernel's tables and may wait a moment, so an async
/// caller runs it off the runtime's workers.
pub fn check(ends: (SocketAddr, SocketAddr), trusted: &[u32]) -> Result<(), NotOurs> {
    owned_by(owners(ends), trusted)
}

/// Refused when the connection `ends` is to a listener that must not see the token kept in
/// the toolchain directory: one that is neither this account's nor root's, nor the
/// account's the engines run as for root (see [`crate::operator::service`]). A token set in
/// [`crate::TOKEN_ENV`] is for daemons wherever and as whoever the operator runs them, and
/// goes to any listener.
pub async fn before_token(ends: (SocketAddr, SocketAddr)) -> io::Result<()> {
    if crate::secret::from_env().is_some() {
        return Ok(());
    }
    let trusted = this_account();
    tokio::task::spawn_blocking(move || check(ends, &trusted))
        .await
        .map_err(io::Error::other)?
        .map_err(|e| e.into_io(ends.1))
}

/// This account, root, which can read this account's token anyway, and for root itself the
/// account the engines run as.
fn this_account() -> Vec<u32> {
    #[cfg(test)]
    if let Ok(uids) = THIS_ACCOUNT.try_with(Clone::clone) {
        return uids;
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let own = [0, unsafe { libc::geteuid() }];
        let service = crate::operator::service().map(|(uid, ..)| uid);
        own.into_iter().chain(service).collect()
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

#[cfg(test)]
tokio::task_local! {
    /// A test's word for which account it is, as it cannot make a listener of another's.
    pub(crate) static THIS_ACCOUNT: Vec<u32>;
}

/// Every owner listed has to be trusted, and at least one has to be listed.
fn owned_by(owners: Owners, trusted: &[u32]) -> Result<(), NotOurs> {
    let Some(owners) = owners else {
        return Ok(());
    };
    if owners.is_empty() {
        return Err(Unlisted);
    }
    match owners.into_iter().find(|u| !trusted.contains(u)) {
        Some(u) => Err(Other(u)),
        None => Ok(()),
    }
}

/// The owners the kernel lists for the engine's end of the connection whose own end is
/// `ends.0` and whose engine end is `ends.1`.
#[cfg(target_os = "linux")]
pub fn owners(ends: (SocketAddr, SocketAddr)) -> Owners {
    let ask = || {
        let tables: Vec<String> = ["/proc/net/tcp", "/proc/net/tcp6"]
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .collect();
        listed(&tables, ends)
    };
    let mut owners = ask();
    // The engine's end is listed as soon as the connect returns, but a busy machine is
    // given a moment.
    for _ in 0..4 {
        if owners.as_ref().is_none_or(|o| !o.is_empty()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        owners = ask();
    }
    owners
}

#[cfg(not(target_os = "linux"))]
pub fn owners(_ends: (SocketAddr, SocketAddr)) -> Owners {
    None
}

/// [`owners`] from the kernel's tcp `tables`, those of them that could be read.
///
/// A connection the engine has not accepted yet has no file of its own, which its row
/// says with inode 0, and before Linux 6.17 the kernel prints root as the owner of such
/// a socket whoever is listening. The listening socket's owner is taken in its place.
#[cfg(any(test, target_os = "linux"))]
fn listed(tables: &[String], (local, peer): (SocketAddr, SocketAddr)) -> Owners {
    // A kernel whose tables list no sockets at all, not even this end's, as on WSL 1
    // and in some sandboxes, cannot be asked who listens. Tables that could not be read,
    // or that list other sockets but neither end of this one, say nothing, and nothing
    // is taken on their word: the engine's end shows as unlisted, which is asked again
    // and then refused.
    let no_sockets = |t: &String| t.lines().skip(1).all(|l| l.trim().is_empty());
    if !tables.is_empty() && tables.iter().all(no_sockets) {
        return None;
    }
    let rows: Vec<Row> = tables.iter().flat_map(|t| rows(t)).collect();
    let owners = rows
        .iter()
        .filter(|r| r.local == peer && r.remote == local)
        .flat_map(|end| match end.inode {
            0 => listening_on(&rows, peer),
            _ => vec![end.uid],
        });
    Some(owners.collect())
}

/// The owners of the sockets that listen for connections to `at`: those on that very
/// address, or else on every IPv4 address, or else on every address. That is the order
/// the kernel gives a connection to them in, so a listener on every IPv6 address alone,
/// which any account can add beside an engine's, is not taken for the engine's.
#[cfg(any(test, target_os = "linux"))]
fn listening_on(rows: &[Row], at: SocketAddr) -> Vec<u32> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    [
        at.ip(),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ]
    .into_iter()
    .map(|ip| {
        rows.iter()
            .filter(|r| r.listens && r.local == SocketAddr::new(ip, at.port()))
            .map(|r| r.uid)
            .collect::<Vec<u32>>()
    })
    .find(|owners| !owners.is_empty())
    .unwrap_or_default()
}

/// One socket in the kernel's tcp tables.
#[cfg(any(test, target_os = "linux"))]
struct Row {
    local: SocketAddr,
    remote: SocketAddr,
    listens: bool,
    uid: u32,
    /// 0 for a socket that is no process's file: one not accepted yet, or closed.
    inode: u64,
}

/// The sockets in one of the kernel's tcp tables.
#[cfg(any(test, target_os = "linux"))]
fn rows(table: &str) -> impl Iterator<Item = Row> {
    table.lines().skip(1).filter_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        Some(Row {
            local: table_addr(f.get(1)?)?,
            remote: table_addr(f.get(2)?)?,
            listens: *f.get(3)? == "0A",
            uid: f.get(7)?.parse().ok()?,
            inode: f.get(9)?.parse().ok()?,
        })
    })
}

/// An address as the kernel's tcp tables print it: the address in hex as the host
/// stores it, 32 bits at a time, then the port. An IPv4 address mapped into IPv6, as a
/// dual-stack listener's end shows, is read as the IPv4 address.
#[cfg(any(test, target_os = "linux"))]
fn table_addr(field: &str) -> Option<SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (ip, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| -> Option<[u8; 4]> {
        Some(
            u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16)
                .ok()?
                .to_ne_bytes(),
        )
    };
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            let v6 = Ipv6Addr::from(b);
            v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header line of the kernel's tables.
    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    /// This process's end and the engine's, as every table below has them.
    fn ends() -> (SocketAddr, SocketAddr) {
        (
            "127.0.0.1:41000".parse().unwrap(),
            "127.0.0.1:4445".parse().unwrap(),
        )
    }

    /// A table of rows given as (local, remote, state, uid, inode), the addresses as a
    /// little-endian machine prints them.
    fn table(rows: &[(&str, &str, &str, u32, u64)]) -> String {
        rows.iter()
            .fold(HEADER.to_string(), |t, (local, remote, st, uid, inode)| {
                t + &format!(
                    "   0: {local} {remote} {st} 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1 0\n"
                )
            })
    }

    const ENGINE: &str = "0100007F:115D";
    const NODE: &str = "0100007F:A028";
    const ANY: &str = "00000000:0000";
    const ENGINE_V6: &str = "0000000000000000FFFF00000100007F:115D";
    const NODE_V6: &str = "0000000000000000FFFF00000100007F:A028";
    const EVERY_V4: &str = "00000000:115D";
    const EVERY_V6: &str = "00000000000000000000000000000000:115D";
    const ANY_V6: &str = "00000000000000000000000000000000:0000";

    #[cfg(target_endian = "little")]
    #[test]
    fn the_engines_end_is_found_by_both_addresses() {
        let v4 = table(&[
            (ENGINE, ANY, "0A", 1001, 1),
            (ENGINE, NODE, "01", 1002, 2),
            (NODE, ENGINE, "01", 0, 3),
        ]);
        let (node, engine) = ends();
        assert_eq!(listed(&[v4.clone()], (node, engine)), Some(vec![1002]));
        assert_eq!(listed(&[v4], (engine, node)), Some(vec![0]));
        let v6 = table(&[(ENGINE_V6, NODE_V6, "01", 1002, 4)]);
        assert_eq!(listed(&[HEADER.into(), v6], ends()), Some(vec![1002]));
        assert_eq!(rows("header\nnot a line\n").count(), 0);
    }

    /// Before Linux 6.17 a connection still waiting to be accepted is listed as root's.
    #[cfg(target_endian = "little")]
    #[test]
    fn a_connection_not_accepted_yet_is_its_listeners() {
        let waiting = |listener: &str, any: &str, uid: u32| {
            table(&[
                (listener, any, "0A", uid, 5501),
                (ENGINE, NODE, "01", 0, 0),
                (NODE, ENGINE, "01", 1000, 5502),
            ])
        };
        let trusted = [0, 1000];
        for (listener, any) in [(ENGINE, ANY), (EVERY_V4, ANY), (EVERY_V6, ANY_V6)] {
            let judged = |uid| owned_by(listed(&[waiting(listener, any, uid)], ends()), &trusted);
            assert_eq!(judged(1001), Err(Other(1001)), "{listener}");
            assert_eq!(judged(1000), Ok(()), "{listener}");
        }
        // Accepted, the row has a file and its owner is the one that answers.
        let accepted = table(&[
            (ENGINE, ANY, "0A", 1000, 5501),
            (ENGINE, NODE, "01", 1000, 5503),
        ]);
        assert_eq!(owned_by(listed(&[accepted], ends()), &trusted), Ok(()));
        // With no listener listed there is no one to take it for.
        let gone = table(&[(ENGINE, NODE, "01", 0, 0), (NODE, ENGINE, "01", 1000, 5502)]);
        assert_eq!(owned_by(listed(&[gone], ends()), &trusted), Err(Unlisted));
    }

    /// A listener on every IPv6 address alone can be anyone's beside the engine's own.
    #[cfg(target_endian = "little")]
    #[test]
    fn a_listener_the_connection_did_not_go_to_is_not_judged() {
        for engine in [ENGINE, EVERY_V4] {
            let t = table(&[
                (EVERY_V6, ANY_V6, "0A", 1001, 5500),
                (engine, ANY, "0A", 1000, 5501),
                (ENGINE, NODE, "01", 0, 0),
            ]);
            assert_eq!(owned_by(listed(&[t], ends()), &[0, 1000]), Ok(()));
        }
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn a_kernel_that_lists_no_sockets_is_not_asked() {
        // WSL 1 and some sandboxes list no sockets at all, not even this end.
        assert_eq!(listed(&[HEADER.into(), HEADER.into()], ends()), None);
        assert_eq!(listed(&[HEADER.into()], ends()), None);
        // This end is listed and the engine's is not: that is a listener with no owner.
        let ours = table(&[(NODE, ENGINE, "01", 1000, 3)]);
        assert_eq!(listed(&[ours], ends()), Some(vec![]));
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn tables_that_say_nothing_of_this_connection_refuse_it() {
        // Neither table could be read: nothing says who listens, so no one is taken.
        assert_eq!(listed(&[], ends()), Some(vec![]));
        // The tables list sockets but neither end of this one, as when a read misses
        // entries that move while it runs: that is asked again, not taken.
        let elsewhere = table(&[("0100007F:0016", ANY, "0A", 0, 9)]);
        assert_eq!(listed(&[elsewhere.clone()], ends()), Some(vec![]));
        assert_eq!(listed(&[elsewhere, HEADER.into()], ends()), Some(vec![]));
        assert_eq!(owned_by(Some(vec![]), &[0, 1000]), Err(Unlisted));
    }

    #[test]
    fn only_a_listener_of_a_trusted_account_is_an_engine() {
        assert_eq!(owned_by(Some(vec![1000]), &[0, 1000]), Ok(()));
        assert_eq!(owned_by(Some(vec![0]), &[0, 1000]), Ok(()));
        assert_eq!(
            owned_by(Some(vec![1000, 1001]), &[0, 1000]),
            Err(Other(1001))
        );
        assert_eq!(owned_by(Some(vec![]), &[0, 1000]), Err(Unlisted));
        assert_eq!(owned_by(None, &[0]), Ok(()));
    }

    /// The kernel's own tables, with a listener that never accepts and one that has.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_names_this_account_before_and_after_the_accept() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let ends = (s.local_addr().unwrap(), s.peer_addr().unwrap());
        let others = [0, me.wrapping_add(1)];
        if me != 0 {
            assert_eq!(check(ends, &others), Err(Other(me)));
        }
        assert_eq!(check(ends, &[0, me]), Ok(()));
        let _accepted = l.accept().unwrap();
        if me != 0 {
            assert_eq!(check(ends, &others), Err(Other(me)));
        }
        assert_eq!(check(ends, &[0, me]), Ok(()));
    }
}
