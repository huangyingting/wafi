//! The Redis protocol policy (`[tcp.protocol_policy]` on a `protocol =
//! "redis"` listener) against a client that tries to get around it: blocked
//! commands in other cases, as inline commands with quotes and `\x`
//! escapes, split across many writes, queued in a transaction, and
//! malformed RESP framing; in a read-only session writes and scripts. Each
//! is refused before the server sees it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::Gateway;
use wafi_core::tcp;

/// Length of the first complete command in `buf` (a RESP array of bulk
/// strings, or an inline line).
fn command_len(buf: &[u8]) -> Option<usize> {
    if buf.first() != Some(&b'*') {
        return buf.iter().position(|&b| b == b'\n').map(|p| p + 1);
    }
    let line = |at: usize| {
        buf[at..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| at + p)
    };
    let end = line(0)?;
    let count: usize = std::str::from_utf8(&buf[1..end]).ok()?.parse().ok()?;
    let mut pos = end + 2;
    for _ in 0..count {
        let e = line(pos)?;
        let n: usize = std::str::from_utf8(&buf[pos + 1..e]).ok()?.parse().ok()?;
        pos = e + 2 + n + 2;
        if pos > buf.len() {
            return None;
        }
    }
    Some(pos)
}

/// A server that answers +OK to every command and records them.
async fn server(seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    while let Some(len) = command_len(&buf) {
                        let cmd: Vec<u8> = buf.drain(..len).collect();
                        seen.lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&cmd).to_ascii_uppercase());
                        if s.write_all(b"+OK\r\n").await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

struct Proxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    _stop: watch::Sender<bool>,
}

async fn proxy(policy: &str) -> Proxy {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = server(seen.clone()).await;
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let text = format!(
        "listen = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\nadmin_token_file = \"/dev/null\"\n\
         [[tcp]]\nname = \"redis\"\nlisten = \"{addr}\"\nprotocol = \"redis\"\nupstreams = [\"{upstream}\"]\n\
         [tcp.protocol_policy]\n{policy}\n"
    );
    let config: Config = toml::from_str(&text).unwrap();
    config.validate().unwrap();
    let tcp_cfg = config.tcp[0].clone();
    let app = App::new(config, "t".into()).unwrap();
    let gw = Gateway::new(app, Vec::new()).unwrap();
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(tcp::serve(gw, tcp_cfg, std_listener, None, stop_rx));
    Proxy {
        addr,
        seen,
        _stop: stop,
    }
}

impl Proxy {
    /// Send `bytes` (in `step`-byte writes) on a new connection; what came
    /// back before `wait` passed or the connection closed.
    async fn send(&self, bytes: &[u8], step: usize) -> String {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        for piece in bytes.chunks(step.max(1)) {
            if s.write_all(piece).await.is_err() {
                break;
            }
            if step < bytes.len() {
                tokio::task::yield_now().await;
            }
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(300), s.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn reached(&self, word: &str) -> bool {
        self.seen.lock().unwrap().iter().any(|c| c.contains(word))
    }
}

fn resp(args: &[&str]) -> String {
    let mut out = format!("*{}\r\n", args.len());
    for a in args {
        out.push_str(&format!("${}\r\n{a}\r\n", a.len()));
    }
    out
}

#[tokio::test]
async fn blocked_commands_in_every_spelling_are_refused() {
    let p = proxy("blocked_commands = [\"FLUSHALL\", \"CONFIG\"]").await;
    for (what, bytes) in [
        ("RESP lower case", resp(&["flushall"])),
        ("RESP mixed case", resp(&["FlUsHaLl"])),
        ("RESP with an argument", resp(&["FLUSHALL", "ASYNC"])),
        ("CONFIG SET", resp(&["config", "set", "dir", "/tmp"])),
        ("inline", "FLUSHALL\r\n".into()),
        ("inline lower case, LF only", "flushall\n".into()),
        ("inline with leading spaces", "   FLUSHALL\r\n".into()),
        ("inline double-quoted", "\"FLUSHALL\"\r\n".into()),
        ("inline single-quoted", "'FLUSHALL'\r\n".into()),
        ("inline with a \\x escape", "\"\\x46LUSHALL\"\r\n".into()),
        (
            "inline with \\x escapes only",
            "\"\\x46\\x4c\\x55\\x53\\x48\\x41\\x4c\\x4c\"\r\n".into(),
        ),
        (
            "inline CONFIG with a tab",
            "CONFIG\tSET dir /tmp\r\n".into(),
        ),
        (
            "queued in a transaction",
            format!(
                "{}{}{}",
                resp(&["MULTI"]),
                resp(&["FLUSHALL"]),
                resp(&["EXEC"])
            ),
        ),
        (
            "behind a harmless command",
            format!("{}{}", resp(&["PING"]), resp(&["FLUSHALL"])),
        ),
    ] {
        for step in [usize::MAX, 1] {
            let answer = p.send(bytes.as_bytes(), step).await;
            assert!(
                answer.contains("-ERR") || answer.is_empty(),
                "{what} (writes of {step}): {answer:?}"
            );
        }
    }
    assert!(!p.reached("FLUSHALL"), "{:?}", p.seen.lock().unwrap());
    assert!(!p.reached("CONFIG"), "{:?}", p.seen.lock().unwrap());
    assert!(!p.reached("FLUSHALL") && !p.reached("\\X46"));
    // Allowed commands go through, in order.
    assert_eq!(
        p.send(resp(&["GET", "k"]).as_bytes(), usize::MAX).await,
        "+OK\r\n"
    );
}

#[tokio::test]
async fn malformed_resp_closes_the_connection() {
    let p = proxy("blocked_commands = [\"FLUSHALL\"]").await;
    for (what, bytes) in [
        (
            "a bulk length longer than its data, hiding a command",
            "*2\r\n$100\r\nGET\r\n$8\r\nFLUSHALL\r\n",
        ),
        ("a negative bulk length", "*1\r\n$-5\r\nFLUSHALL\r\n"),
        ("a non-numeric count", "*x\r\n$8\r\nFLUSHALL\r\n"),
        ("a huge count", "*99999999999\r\n$3\r\nGET\r\n"),
        ("a bulk string without its CRLF", "*1\r\n$8\r\nFLUSHALLxx"),
        ("a type other than bulk in a command", "*1\r\n+FLUSHALL\r\n"),
        ("an unterminated inline quote", "\"FLUSHALL\r\n"),
        ("text after a closing quote", "\"FLUSH\"ALL\r\n"),
    ] {
        let answer = p.send(bytes.as_bytes(), usize::MAX).await;
        assert!(!answer.contains("+OK"), "{what}: {answer:?}");
    }
    assert!(!p.reached("FLUSHALL"), "{:?}", p.seen.lock().unwrap());
}

#[tokio::test]
async fn a_read_only_session_cannot_write() {
    let p = proxy("read_only = true").await;
    for args in [
        &["SET", "k", "v"][..],
        &["set", "k", "v"],
        &["DEL", "k"],
        &["EVAL", "return redis.call('SET','k','v')", "0"],
        &["EVALSHA", "0123456789012345678901234567890123456789", "0"],
        &["FCALL", "f", "0"],
        &["SCRIPT", "LOAD", "return 1"],
        &[
            "FUNCTION",
            "LOAD",
            "#!lua name=x\nredis.register_function('f', function() end)",
        ],
        &["SORT", "k", "STORE", "dst"],
        &["GEORADIUS", "k", "0", "0", "1", "km", "STORE", "dst"],
        &["PUBLISH", "c", "m"],
        &["MODULE", "LOAD", "/tmp/evil.so"],
        &["SLAVEOF", "evil.example", "6379"],
        &["REPLICAOF", "evil.example", "6379"],
        &["MIGRATE", "evil.example", "6379", "k", "0", "1000"],
    ] {
        let answer = p.send(resp(args).as_bytes(), usize::MAX).await;
        assert!(answer.starts_with("-ERR"), "{args:?}: {answer:?}");
    }
    // In a transaction too.
    let answer = p
        .send(
            format!(
                "{}{}{}",
                resp(&["MULTI"]),
                resp(&["SET", "k", "v"]),
                resp(&["EXEC"])
            )
            .as_bytes(),
            usize::MAX,
        )
        .await;
    assert!(answer.contains("-ERR"), "{answer:?}");
    let seen = p.seen.lock().unwrap().join("|");
    for word in [
        "SET\r\n",
        "DEL",
        "EVAL\r\n",
        "FCALL\r\n",
        "STORE",
        "MODULE",
        "SLAVEOF",
        "REPLICAOF",
        "MIGRATE",
        "PUBLISH",
    ] {
        assert!(!seen.contains(word), "{word} reached the server: {seen}");
    }
    // Reads and read-only scripts pass.
    for args in [
        &["GET", "k"][..],
        &["EVAL_RO", "return 1", "0"],
        &["SORT_RO", "k"],
    ] {
        assert_eq!(
            p.send(resp(args).as_bytes(), usize::MAX).await,
            "+OK\r\n",
            "{args:?}"
        );
    }
}

/// The SHA1 of a script (`return 1`).
const SHA: &str = "e0e1f9fabfc9d4800c877a703b823ac0578ff8db";

#[tokio::test]
async fn scripts_cannot_run_blocked_commands() {
    let p = proxy("blocked_commands = [\"FLUSHALL\"]").await;
    for args in [
        &["EVAL", "return redis.call('FLUSHALL')", "0"][..],
        &["EVAL", "return redis.call('FLUSH'..'ALL')", "0"],
        &["eval", "return 1", "0"],
        &["EVALSHA", SHA, "0"],
        &["EVAL_RO", "return redis.call('KEYS', '*')", "0"],
        &["EVALSHA_RO", SHA, "0"],
        &["FCALL", "flush_everything", "0"],
        &["FCALL_RO", "read_everything", "0"],
        &["SCRIPT", "LOAD", "return redis.call('FLUSHALL')"],
        &["script", "load", "return 1"],
        &[
            "FUNCTION",
            "LOAD",
            "#!lua name=lib\nredis.register_function('f', function() end)",
        ],
        &["FUNCTION", "RESTORE", "payload"],
    ] {
        for step in [usize::MAX, 1] {
            let answer = p.send(resp(args).as_bytes(), step).await;
            assert!(answer.starts_with("-ERR"), "{args:?}: {answer:?}");
        }
    }
    assert!(
        p.seen.lock().unwrap().is_empty(),
        "{:?}",
        p.seen.lock().unwrap()
    );
    // Inline commands are refused the same way.
    let answer = p.send(b"EVAL \"return 1\" 0\r\n", usize::MAX).await;
    assert!(answer.starts_with("-ERR"), "{answer:?}");
    // The subcommands that load no code still go through.
    for args in [
        &["SCRIPT", "FLUSH"][..],
        &["SCRIPT", "EXISTS", SHA],
        &["FUNCTION", "LIST"],
    ] {
        assert_eq!(p.send(resp(args).as_bytes(), usize::MAX).await, "+OK\r\n");
    }
    assert!(!p.reached("EVAL") && !p.reached("LOAD") && !p.reached("FCALL"));
}

#[tokio::test]
async fn allow_scripts_lets_scripts_through_a_block_list() {
    let p = proxy("blocked_commands = [\"FLUSHALL\"]\nallow_scripts = true").await;
    for args in [
        &["EVAL", "return 1", "0"][..],
        &["EVALSHA", SHA, "0"],
        &["EVAL_RO", "return 1", "0"],
        &["FCALL", "f", "0"],
        &["SCRIPT", "LOAD", "return 1"],
        &["FUNCTION", "LOAD", "#!lua name=lib"],
    ] {
        assert_eq!(
            p.send(resp(args).as_bytes(), usize::MAX).await,
            "+OK\r\n",
            "{args:?}"
        );
    }
    assert!(p.reached("EVAL") && p.reached("FCALL") && p.reached("LOAD"));
    // The block list itself still holds.
    let answer = p.send(resp(&["FLUSHALL"]).as_bytes(), usize::MAX).await;
    assert!(answer.starts_with("-ERR"), "{answer:?}");
    assert!(!p.reached("FLUSHALL"));
}

#[tokio::test]
async fn allow_scripts_does_not_lift_read_only() {
    let p = proxy("read_only = true\nallow_scripts = true").await;
    for args in [
        &["EVAL", "return redis.call('SET', 'k', 'v')", "0"][..],
        &["EVALSHA", SHA, "0"],
        &["FCALL", "f", "0"],
        &["SCRIPT", "LOAD", "return 1"],
        &["FUNCTION", "LOAD", "#!lua name=lib"],
    ] {
        let answer = p.send(resp(args).as_bytes(), usize::MAX).await;
        assert!(answer.starts_with("-ERR"), "{args:?}: {answer:?}");
    }
    assert!(
        p.seen.lock().unwrap().is_empty(),
        "{:?}",
        p.seen.lock().unwrap()
    );
}
