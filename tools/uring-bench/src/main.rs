//! epoll (tokio) against io_uring for the same minimal HTTP/1.1 server: a
//! keep-alive connection's requests (`GET`, no body) each answered with a
//! fixed 1 KiB response. Both serve one SO_REUSEPORT listener per core with
//! one thread per core, so only the I/O model differs. Measured with wrk from
//! another machine (docs/performance-tuning.md has the run and the result).
//!
//!   uring-bench epoll|uring <port>

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};

const BODY: usize = 1024;

fn response() -> Vec<u8> {
    let mut r =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\nContent-Type: text/plain\r\n\r\n")
            .into_bytes();
    r.extend(std::iter::repeat_n(b'x', BODY));
    r
}

/// How many complete requests (`\r\n\r\n`-terminated heads) `buf` holds,
/// and the bytes after the last one.
fn requests(buf: &[u8]) -> (usize, usize) {
    let mut count = 0;
    let mut end = 0;
    let mut i = 0;
    while i + 4 <= buf.len() {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            count += 1;
            end = i + 4;
            i += 4;
        } else {
            i += 1;
        }
    }
    (count, buf.len() - end)
}

fn listener(port: u16) -> socket2::Socket {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    s.set_reuse_port(true).unwrap();
    s.set_reuse_address(true).unwrap();
    s.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())
        .unwrap();
    s.listen(4096).unwrap();
    s
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().expect("epoll|uring");
    let port: u16 = args.next().map_or(8090, |p| p.parse().unwrap());
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads: Vec<_> = (0..cores)
        .map(|_| {
            let mode = mode.clone();
            std::thread::spawn(move || match mode.as_str() {
                "epoll" => epoll(port),
                "uring" => uring(port),
                other => panic!("unknown mode {other}"),
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

fn epoll(port: u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    rt.block_on(async move {
        let l = listener(port);
        l.set_nonblocking(true).unwrap();
        let l = tokio::net::TcpListener::from_std(l.into()).unwrap();
        let resp: &'static [u8] = Box::leak(response().into_boxed_slice());
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            s.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut have = 0;
                let mut out = Vec::new();
                loop {
                    let n = match s.read(&mut buf[have..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    have += n;
                    let (count, rest) = requests(&buf[..have]);
                    buf.copy_within(have - rest..have, 0);
                    have = rest;
                    out.clear();
                    for _ in 0..count {
                        out.extend_from_slice(resp);
                    }
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
}

fn uring(port: u16) {
    use io_uring::{IoUring, opcode, types};
    const ACCEPT: u64 = u64::MAX;
    const RECV: u64 = 0;
    const SEND: u64 = 1;
    struct Conn {
        fd: RawFd,
        buf: Vec<u8>,
        have: usize,
        out: Vec<u8>,
    }
    let l = listener(port);
    let lfd = l.as_raw_fd();
    let resp = response();
    let mut ring = IoUring::builder()
        .setup_single_issuer()
        .setup_coop_taskrun()
        .build(4096)
        .unwrap();
    let mut conns: Vec<Option<Conn>> = Vec::new();
    let mut free: Vec<usize> = Vec::new();
    let accept = opcode::AcceptMulti::new(types::Fd(lfd))
        .build()
        .user_data(ACCEPT);
    // SAFETY: the SQE refers to the listener, which outlives the ring loop.
    unsafe { ring.submission().push(&accept).unwrap() };
    let recv = |c: &mut Conn, id: usize| {
        opcode::Recv::new(
            types::Fd(c.fd),
            c.buf[c.have..].as_mut_ptr(),
            (c.buf.len() - c.have) as u32,
        )
        .build()
        .user_data(((id as u64) << 1) | RECV)
    };
    loop {
        ring.submit_and_wait(1).unwrap();
        let completions: Vec<(u64, i32, u32)> = ring
            .completion()
            .map(|c: io_uring::cqueue::Entry| (c.user_data(), c.result(), c.flags()))
            .collect();
        for (data, result, flags) in completions {
            if data == ACCEPT {
                if result >= 0 {
                    let fd = result;
                    let one: libc::c_int = 1;
                    // SAFETY: setsockopt on a socket we own, with a live int.
                    unsafe {
                        libc::setsockopt(
                            fd,
                            libc::IPPROTO_TCP,
                            libc::TCP_NODELAY,
                            (&one as *const libc::c_int).cast(),
                            4,
                        );
                    }
                    let c = Conn {
                        fd,
                        buf: vec![0; 4096],
                        have: 0,
                        out: Vec::new(),
                    };
                    let id = match free.pop() {
                        Some(id) => {
                            conns[id] = Some(c);
                            id
                        }
                        None => {
                            conns.push(Some(c));
                            conns.len() - 1
                        }
                    };
                    let sqe = recv(conns[id].as_mut().unwrap(), id);
                    // SAFETY: the buffer lives in `conns` until the
                    // connection's completion is seen.
                    unsafe { push(&mut ring, &sqe) };
                }
                if !io_uring::cqueue::more(flags) {
                    // SAFETY: as for the first accept.
                    unsafe { push(&mut ring, &accept) };
                }
                continue;
            }
            let id = (data >> 1) as usize;
            let Some(c) = conns[id].as_mut() else {
                continue;
            };
            if data & 1 == RECV {
                if result <= 0 {
                    // SAFETY: closing a socket we own, once.
                    unsafe { libc::close(c.fd) };
                    conns[id] = None;
                    free.push(id);
                    continue;
                }
                c.have += result as usize;
                let (count, rest) = requests(&c.buf[..c.have]);
                let have = c.have;
                c.buf.copy_within(have - rest..have, 0);
                c.have = rest;
                if count == 0 {
                    let sqe = recv(c, id);
                    unsafe { push(&mut ring, &sqe) };
                    continue;
                }
                c.out.clear();
                for _ in 0..count {
                    c.out.extend_from_slice(&resp);
                }
                let sqe = opcode::Send::new(types::Fd(c.fd), c.out.as_ptr(), c.out.len() as u32)
                    .build()
                    .user_data(((id as u64) << 1) | SEND);
                // SAFETY: `out` lives in `conns` until the send completes.
                unsafe { push(&mut ring, &sqe) };
            } else {
                if result < 0 || (result as usize) < c.out.len() {
                    // (A short send of 1 KiB responses does not happen on
                    // loopback-sized windows; treat it as the end.)
                    unsafe { libc::close(c.fd) };
                    conns[id] = None;
                    free.push(id);
                    continue;
                }
                let sqe = recv(c, id);
                unsafe { push(&mut ring, &sqe) };
            }
        }
    }
}

/// Push an SQE, submitting first if the queue is full.
///
/// # Safety
/// The SQE's buffers must stay valid until its completion.
unsafe fn push(ring: &mut io_uring::IoUring, sqe: &io_uring::squeue::Entry) {
    loop {
        // SAFETY: forwarded from the caller.
        if unsafe { ring.submission().push(sqe) }.is_ok() {
            return;
        }
        ring.submit().unwrap();
    }
}
