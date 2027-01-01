//! Reloads and upgrades without dropping a connection, the way nginx and
//! HAProxy do: on SIGUSR2 the running gateway starts its successor (the
//! binary at its original path, so an upgrade takes effect) and hands it the
//! listening sockets. The kernel queues new connections on those sockets
//! throughout, so none is refused. Once the successor is serving it tells
//! its predecessor through a pipe; the predecessor makes it systemd's main
//! process, stops accepting and lets its in-flight requests finish. If the
//! successor fails to start (a bad configuration, say), the running gateway
//! carries on as before.
//!
//! `wafi-gateway reload` (systemd's ExecReload) checks the configuration,
//! sends the signal and waits for the outcome, which the gateway writes to
//! `/run/wafi-gateway/handoff`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, bail};

const LISTEN_FDS: &str = "WAFI_LISTEN_FDS";
const READY_FD: &str = "WAFI_READY_FD";
/// Where the outcome of the last handoff is written
/// (`WAFI_HANDOFF_STATUS` overrides it).
const STATUS_FILE: &str = "/run/wafi-gateway/handoff";

/// Where a handoff's outcome is recorded: the service's runtime directory
/// (systemd's RuntimeDirectory), or, where that cannot be written (a
/// gateway run by hand), a file of the user's in the temporary directory.
/// The gateway and `wafi-gateway reload` find the same one.
fn status_file() -> PathBuf {
    if let Some(path) = std::env::var_os("WAFI_HANDOFF_STATUS") {
        return PathBuf::from(path);
    }
    let default = PathBuf::from(STATUS_FILE);
    let writable = default.parent().is_some_and(|dir| {
        let Ok(dir) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
            return false;
        };
        // SAFETY: access(2) on a NUL-terminated path.
        unsafe { libc::access(dir.as_ptr(), libc::W_OK) == 0 }
    });
    if writable {
        default
    } else {
        // SAFETY: getuid(2) cannot fail.
        let uid = unsafe { libc::getuid() };
        std::env::temp_dir().join(format!("wafi-gateway-{uid}-reload-status"))
    }
}
/// How long a successor may take to start (WAF rules and the
/// prompt-injection model load first).
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// The listening socket `name` (public, admin, redirect): inherited from a
/// predecessor when it is bound to `addr`, otherwise bound afresh.
pub fn listener(name: &str, addr: SocketAddr) -> std::io::Result<TcpListener> {
    if let Some(fd) = inherited(name) {
        // SAFETY: the predecessor passed this descriptor for this listener;
        // nothing else in the process owns it.
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        let bound = listener.local_addr()?;
        if bound == addr || (addr.port() == 0 && bound.ip() == addr.ip()) {
            listener.set_nonblocking(true)?;
            deepen_backlog(&listener);
            tracing::info!(listener = name, %addr, "listening socket taken over from the previous process");
            return Ok(listener);
        }
        // The configuration moved the listener: the old socket closes.
        tracing::info!(listener = name, from = %bound, to = %addr, "listener moved");
    }
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    deepen_backlog(&listener);
    Ok(listener)
}

/// The listening sockets `name` for `n` accept loops: one each, bound with
/// SO_REUSEPORT, so that the kernel spreads new connections over their
/// accept queues instead of waking every loop for each one (nginx's
/// `reuseport`). Inherited from a predecessor (`name`, `name#1`, ...) when
/// bound to `addr`; the rest are bound afresh. A single socket, which the
/// loops share, where the option cannot be used (a socket inherited from a
/// version that did not set it, or a kernel without it).
pub fn listener_group(name: &str, addr: SocketAddr, n: usize) -> std::io::Result<Vec<TcpListener>> {
    group_with(name, addr, n, &inherited)
}

/// [`listener_group`], with the predecessor's descriptors from `inherited`.
fn group_with(
    name: &str,
    addr: SocketAddr,
    n: usize,
    inherited: &dyn Fn(&str) -> Option<RawFd>,
) -> std::io::Result<Vec<TcpListener>> {
    let mut group = Vec::new();
    for i in 0.. {
        let Some(fd) = inherited(&group_member(name, i)) else {
            break;
        };
        // SAFETY: as in `listener`.
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        let bound = listener.local_addr()?;
        if bound == addr || (addr.port() == 0 && bound.ip() == addr.ip()) {
            listener.set_nonblocking(true)?;
            deepen_backlog(&listener);
            group.push(listener);
        } else {
            tracing::info!(listener = name, from = %bound, to = %addr, "listener moved");
        }
    }
    if !group.is_empty() {
        tracing::info!(listener = name, %addr, sockets = group.len(), "listening sockets taken over from the previous process");
        let reuse_port = socket2::SockRef::from(&group[0])
            .reuse_port()
            .unwrap_or(false);
        if !reuse_port {
            group.truncate(1);
            return Ok(group);
        }
    }
    // Bound afresh; the first fixes the port when `addr` asks for any.
    let mut at = match group.first() {
        Some(first) => first.local_addr()?,
        None => addr,
    };
    while group.len() < n.max(1) {
        match bind_reuse_port(at) {
            Ok(listener) => {
                if group.is_empty() {
                    at = listener.local_addr()?;
                }
                group.push(listener);
            }
            Err(e) if group.is_empty() => {
                tracing::info!(listener = name, error = %e, "SO_REUSEPORT unavailable: one socket for every core");
                return Ok(vec![listener(name, addr)?]);
            }
            Err(e) => {
                tracing::warn!(listener = name, error = %e, sockets = group.len(), "could not bind more SO_REUSEPORT sockets");
                break;
            }
        }
    }
    Ok(group)
}

/// The name a successor knows member `i` of group `name` by.
pub fn group_member(name: &str, i: usize) -> String {
    if i == 0 {
        name.to_string()
    } else {
        format!("{name}#{i}")
    }
}

fn bind_reuse_port(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// Connections the kernel may hold for `accept` (std binds with 128):
/// bursts of new connections are queued, not dropped (capped by
/// net.core.somaxconn; nginx asks for 511, Go servers for somaxconn).
const BACKLOG: i32 = 4096;

fn deepen_backlog(listener: &TcpListener) {
    // SAFETY: listen(2) on a descriptor this listener owns; calling it again
    // on a listening socket only changes the backlog.
    unsafe {
        libc::listen(listener.as_raw_fd(), BACKLOG);
    }
}

/// The UDP socket `name` (HTTP/3, a `[[udp]]` proxy), inherited or bound
/// like [`listener`]; non-blocking.
pub fn udp_socket(name: &str, addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    if let Some(fd) = inherited(name) {
        // SAFETY: as in `listener`.
        let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        let bound = socket.local_addr()?;
        if bound == addr || (addr.port() == 0 && bound.ip() == addr.ip()) {
            socket.set_nonblocking(true)?;
            tracing::info!(socket = name, %addr, "UDP socket taken over from the previous process");
            return Ok(socket);
        }
        tracing::info!(socket = name, from = %bound, to = %addr, "listener moved");
    }
    let socket = std::net::UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// The names and descriptors the predecessor passed.
fn passed() -> Vec<(String, RawFd)> {
    let list = std::env::var(LISTEN_FDS).unwrap_or_default();
    list.split(',')
        .filter_map(|pair| {
            let (name, fd) = pair.split_once('=')?;
            Some((name.to_string(), fd.parse().ok()?))
        })
        .collect()
}

/// The passed descriptors a listener has taken.
static TAKEN: Mutex<Vec<RawFd>> = Mutex::new(Vec::new());

/// The descriptor passed for `name`, now the caller's.
fn inherited(name: &str) -> Option<RawFd> {
    let fd = passed().into_iter().find(|(n, _)| n == name)?.1;
    TAKEN.lock().unwrap().push(fd);
    // It came through an exec without close-on-exec; the next successor
    // gets the copies `start_successor` is given, not this one too.
    // SAFETY: fcntl(2) sets a flag on a descriptor.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    Some(fd)
}

/// Close the sockets passed for listeners the configuration no longer has:
/// left open, their ports stay bound and what arrives waits for no one.
fn close_untaken() {
    let taken = TAKEN.lock().unwrap();
    for (_, fd) in passed() {
        if !taken.contains(&fd) {
            // SAFETY: passed to this process, and no listener owns it.
            unsafe { libc::close(fd) };
        }
    }
}

/// Tell the predecessor (if any) that this process is serving.
pub fn announce_ready() {
    let Some(fd) = std::env::var(READY_FD)
        .ok()
        .and_then(|v| v.parse::<RawFd>().ok())
    else {
        notify("READY=1");
        return;
    };
    close_untaken();
    // SAFETY: the predecessor passed the write end of its pipe; only this
    // function uses it, once.
    let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
    let _ = pipe.write_all(b"1");
    // SAFETY: as above; the variables are not read again.
    unsafe {
        std::env::remove_var(READY_FD);
        std::env::remove_var(LISTEN_FDS);
    }
    notify("READY=1");
}

/// Send a message to systemd (no-op outside a Type=notify service).
pub fn notify(message: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let bytes = path.as_encoded_bytes();
    let result = if let Some(name) = bytes.strip_prefix(b"@") {
        // Abstract socket namespace.
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(name)
            .and_then(|addr| socket.send_to_addr(message.as_bytes(), &addr))
    } else {
        socket.send_to(message.as_bytes(), Path::new(&path))
    };
    if let Err(e) = result {
        tracing::debug!(error = %e, "sd_notify failed");
    }
}

/// Start the successor with these listeners and wait until it serves.
/// Returns its process ID.
pub fn start_successor(listeners: &[(&str, RawFd)]) -> anyhow::Result<u32> {
    use std::os::unix::process::CommandExt;
    let mut fds = [0 as RawFd; 2];
    // SAFETY: pipe2 fills two descriptors on success.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe: {}", std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and are owned here.
    let (read_end, write_end) =
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // The binary at the path this process was started from: a new version
    // installed there is what starts.
    let mut args = std::env::args_os();
    let program = args.next().context("no program path")?;
    let inherit: Vec<RawFd> = listeners
        .iter()
        .map(|(_, fd)| *fd)
        .chain([write_end.as_raw_fd()])
        .collect();
    let mut command = std::process::Command::new(&program);
    command
        .args(args)
        .env(
            LISTEN_FDS,
            listeners
                .iter()
                .map(|(n, fd)| format!("{n}={fd}"))
                .collect::<Vec<_>>()
                .join(","),
        )
        .env(READY_FD, write_end.as_raw_fd().to_string());
    // SAFETY: only async-signal-safe calls (fcntl) between fork and exec.
    unsafe {
        command.pre_exec(move || {
            for &fd in &inherit {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {}", program.to_string_lossy()))?;
    drop(write_end);
    // Wait for "ready", or for the pipe to close without it (the successor
    // exited), or for the time limit.
    let mut pipe = std::fs::File::from(read_end);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        let _ = tx.send(matches!(pipe.read(&mut byte), Ok(1)));
    });
    match rx.recv_timeout(READY_TIMEOUT) {
        Ok(true) => Ok(child.id()),
        outcome => {
            let _ = child.kill();
            let status = child.wait().ok();
            if outcome.is_err() {
                bail!(
                    "the new process did not become ready within {} s",
                    READY_TIMEOUT.as_secs()
                );
            }
            bail!(
                "the new process exited before serving ({})",
                status.map_or("unknown".into(), |s| s.to_string())
            );
        }
    }
}

/// Record the outcome of a handoff for `wafi-gateway reload`.
pub fn record(outcome: &str) {
    let path = status_file();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, format!("{outcome}\n"));
}

/// `wafi-gateway reload`: signal the running gateway (process `pid`) and
/// wait for its handoff's outcome.
pub fn request_reload(pid: i32) -> anyhow::Result<String> {
    let status = status_file();
    let before = std::fs::metadata(&status).and_then(|m| m.modified()).ok();
    // SAFETY: plain kill(2).
    if unsafe { libc::kill(pid, libc::SIGUSR2) } != 0 {
        bail!(
            "signalling process {pid}: {}",
            std::io::Error::last_os_error()
        );
    }
    let deadline = std::time::Instant::now() + READY_TIMEOUT + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        // A stat every 10 ms: a handoff takes a few hundred ms, and a 200 ms
        // poll added up to 200 ms (100 on average) to every reload command.
        std::thread::sleep(Duration::from_millis(10));
        let modified = std::fs::metadata(&status).and_then(|m| m.modified()).ok();
        if modified.is_some() && modified != before {
            let outcome = std::fs::read_to_string(&status)?.trim().to_string();
            if let Some(reason) = outcome.strip_prefix("failed: ") {
                bail!("reload failed, the gateway keeps running as before: {reason}");
            }
            return Ok(outcome);
        }
    }
    bail!(
        "no answer from the gateway within {} s",
        (READY_TIMEOUT + Duration::from_secs(10)).as_secs()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    fn accept_all(group: &[TcpListener], want: usize) -> Vec<usize> {
        // Each socket's share of `want` connections (non-blocking accepts).
        let mut per = vec![0; group.len()];
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while per.iter().sum::<usize>() < want && std::time::Instant::now() < deadline {
            for (i, l) in group.iter().enumerate() {
                match l.accept() {
                    Ok(_) => per[i] += 1,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => panic!("accept: {e}"),
                }
            }
        }
        per
    }

    #[test]
    fn a_group_is_one_port_with_a_socket_a_core() {
        let none = |_: &str| None;
        let group = group_with("public", "127.0.0.1:0".parse().unwrap(), 4, &none).unwrap();
        assert_eq!(group.len(), 4);
        let addr = group[0].local_addr().unwrap();
        for l in &group {
            assert_eq!(l.local_addr().unwrap(), addr);
            assert!(socket2::SockRef::from(l).reuse_port().unwrap());
        }
        // Connections spread over the sockets (by the kernel's hash of the
        // address pair): every one is accepted by some member.
        let _clients: Vec<_> = (0..64)
            .map(|_| std::net::TcpStream::connect(addr).unwrap())
            .collect();
        let per = accept_all(&group, 64);
        assert_eq!(per.iter().sum::<usize>(), 64, "{per:?}");
        assert!(per.iter().filter(|&&n| n > 0).count() > 1, "{per:?}");
    }

    #[test]
    fn a_successor_takes_the_whole_group_over() {
        let none = |_: &str| None;
        let old = group_with("public", "127.0.0.1:0".parse().unwrap(), 3, &none).unwrap();
        let addr = old[0].local_addr().unwrap();
        let fds: Vec<RawFd> = old
            .iter()
            .map(|l| {
                use std::os::fd::IntoRawFd;
                l.try_clone().unwrap().into_raw_fd()
            })
            .collect();
        let passed = |name: &str| {
            (0..fds.len())
                .find(|&i| group_member("public", i) == name)
                .map(|i| fds[i])
        };
        // The same sockets (no new bind): a connection queued on one before
        // the takeover is accepted after it.
        let _queued = std::net::TcpStream::connect(addr).unwrap();
        let new = group_with("public", addr, 3, &passed).unwrap();
        assert_eq!(new.len(), 3);
        drop(old);
        assert_eq!(accept_all(&new, 1).iter().sum::<usize>(), 1);
        // A successor on a bigger machine binds the sockets it lacks.
        let more: Vec<RawFd> = new
            .iter()
            .map(|l| {
                use std::os::fd::IntoRawFd;
                l.try_clone().unwrap().into_raw_fd()
            })
            .collect();
        let passed = |name: &str| {
            (0..more.len())
                .find(|&i| group_member("public", i) == name)
                .map(|i| more[i])
        };
        let bigger = group_with("public", addr, 5, &passed).unwrap();
        assert_eq!(bigger.len(), 5);
        assert!(bigger.iter().all(|l| l.local_addr().unwrap() == addr));
    }

    #[test]
    fn a_socket_without_reuse_port_is_shared() {
        // Inherited from a version that bound one plain socket.
        let plain = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = plain.local_addr().unwrap();
        let fd = {
            use std::os::fd::IntoRawFd;
            plain.try_clone().unwrap().into_raw_fd()
        };
        let passed = |name: &str| (name == "public").then_some(fd);
        let group = group_with("public", addr, 4, &passed).unwrap();
        assert_eq!(group.len(), 1);
        assert_eq!(group[0].local_addr().unwrap(), addr);
    }
}
