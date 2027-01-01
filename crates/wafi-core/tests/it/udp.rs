//! UDP proxies (`[[udp]]`) through real sockets: datagrams both ways,
//! sessions per client, bans, throttles, per-source rates, idle sessions.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use wafi_core::App;
use wafi_core::config::{Config, UdpProxy};
use wafi_core::ext::Gateway;

/// Answers each datagram with `echo:<data>`.
async fn echo_upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&buf[..n]);
            // "port?": which session asked.
            if &buf[..n] == b"port?" {
                out = from.port().to_string().into_bytes();
            }
            let _ = socket.send_to(&out, from).await;
        }
    });
    addr
}

/// A gateway serving one UDP proxy.
async fn proxy(extra: &str) -> (SocketAddr, Arc<Gateway>) {
    let upstream = echo_upstream().await;
    let udp: UdpProxy = toml::from_str(&format!(
        "name = \"u\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"{upstream}\"]\n{extra}"
    ))
    .unwrap();
    let config = Config {
        udp: vec![udp.clone()],
        ..Config::default()
    };
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let serving = gw.clone();
    tokio::spawn(async move {
        wafi_core::udp::serve(serving, udp, socket, stopped)
            .await
            .unwrap()
    });
    (addr, gw)
}

async fn client() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

/// The reply to one datagram, if one comes within half a second.
async fn ask(socket: &UdpSocket, to: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
    socket.send_to(data, to).await.unwrap();
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

fn metric(gw: &Gateway, needle: &str) -> u64 {
    gw.render_metrics()
        .lines()
        .find(|l| l.starts_with(needle))
        .and_then(|l| l.rsplit(' ').next()?.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn datagrams_go_both_ways_per_client() {
    let (addr, gw) = proxy("").await;
    let (a, b) = (client().await, client().await);
    assert_eq!(ask(&a, addr, b"one").await.unwrap(), b"echo:one");
    assert_eq!(ask(&a, addr, b"two").await.unwrap(), b"echo:two");
    assert_eq!(ask(&b, addr, b"three").await.unwrap(), b"echo:three");
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 2);
    assert_eq!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"forwarded\"}"
        ),
        3
    );
    assert_eq!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"returned\"}"
        ),
        3
    );
}

#[tokio::test]
async fn bans_and_throttles_apply() {
    let (addr, gw) = proxy("").await;
    let c = client().await;
    assert!(ask(&c, addr, b"hi").await.is_some());
    gw.app
        .security
        .state
        .ban("127.0.0.1".parse().unwrap(), 60, "test")
        .await;
    assert!(
        ask(&c, addr, b"hi").await.is_none(),
        "a banned client gets nothing"
    );
    assert!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"banned\"}"
        ) >= 1
    );
    gw.app
        .security
        .state
        .unban("127.0.0.1".parse().unwrap())
        .await;
    // A throttle: its requests per second as packets per second.
    gw.app
        .security
        .state
        .throttle("127.0.0.1".parse().unwrap(), 60, 1, 2, "test")
        .await;
    let mut answered = 0;
    for i in 0..10 {
        c.send_to(format!("p{i}").as_bytes(), addr).await.unwrap();
    }
    let mut buf = vec![0u8; 64];
    while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(300), c.recv(&mut buf)).await {
        answered += 1;
    }
    assert!((1..=3).contains(&answered), "{answered} of 10 answered");
}

#[tokio::test]
async fn sources_are_rate_limited() {
    let (addr, gw) = proxy("packets_per_second_per_source = 5").await;
    let c = client().await;
    for i in 0..30 {
        c.send_to(format!("p{i}").as_bytes(), addr).await.unwrap();
    }
    let mut answered = 0;
    let mut buf = vec![0u8; 64];
    while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(300), c.recv(&mut buf)).await {
        answered += 1;
    }
    assert!((4..=7).contains(&answered), "{answered} of 30 answered");
    assert!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"rate_limited\"}"
        ) >= 20
    );
}

#[tokio::test]
async fn idle_sessions_close() {
    let (addr, gw) = proxy("idle_timeout_secs = 1").await;
    let c = client().await;
    assert!(ask(&c, addr, b"hi").await.is_some());
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 1);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 0);
    // A new datagram opens a new session.
    assert!(ask(&c, addr, b"again").await.is_some());
}

#[tokio::test]
async fn sources_hold_a_limited_number_of_sessions() {
    let (addr, gw) = proxy("max_sessions_per_source = 2").await;
    let (a, b, c) = (client().await, client().await, client().await);
    assert!(ask(&a, addr, b"one").await.is_some());
    assert!(ask(&b, addr, b"two").await.is_some());
    // A third port of the same address gets no session.
    assert!(ask(&c, addr, b"three").await.is_none());
    assert!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"full\"}"
        ) >= 1
    );
    // Sessions already open go on.
    assert_eq!(ask(&a, addr, b"again").await.unwrap(), b"echo:again");
}

#[tokio::test]
async fn sessions_free_their_source_slot_when_idle() {
    let (addr, _gw) = proxy("max_sessions_per_source = 1\nidle_timeout_secs = 1").await;
    let (a, b) = (client().await, client().await);
    assert!(ask(&a, addr, b"one").await.is_some());
    assert!(ask(&b, addr, b"two").await.is_none());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(ask(&b, addr, b"two").await.unwrap(), b"echo:two");
}

#[tokio::test]
async fn bad_configurations_are_refused() {
    for udp in [
        "name = \"u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = []",
        "name = \"u u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = [\"10.0.0.1:53\"]",
        "name = \"u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = [\"nonsense\"]",
        "name = \"u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = [\"10.0.0.1:53\"]\nmax_sessions_per_source = 0",
    ] {
        let udp: UdpProxy = toml::from_str(udp).unwrap();
        let config = Config {
            udp: vec![udp],
            ..Config::default()
        };
        assert!(config.validate().is_err());
    }
}

#[tokio::test]
async fn dns_listeners_pass_queries_refuse_any_and_truncate_large_replies() {
    // Answers a query with itself as a response, padded to 2000 bytes.
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut reply = buf[..n].to_vec();
            reply[2] |= 0x80;
            reply.resize(2000, 0);
            let _ = socket.send_to(&reply, from).await;
        }
    });
    let query = |qtype: u8| {
        let mut q = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\0");
        q.extend_from_slice(&[0, qtype, 0, 1]);
        q
    };
    for (limit, answered) in [(1232, query(1).len()), (0, 2000)] {
        let udp: UdpProxy = toml::from_str(&format!(
            "name = \"u\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"{upstream}\"]\n\
             protocol = \"dns\"\n[dns]\nmax_response_bytes = {limit}"
        ))
        .unwrap();
        let config = Config {
            udp: vec![udp.clone()],
            ..Config::default()
        };
        config.validate().unwrap();
        let app = App::new(config, "admin".into()).unwrap();
        let gw = Gateway::new(app, vec![]).unwrap();
        let listening = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = listening.local_addr().unwrap();
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let serving = gw.clone();
        tokio::spawn(wafi_core::udp::serve(serving, udp, listening, stopped));
        let socket = client().await;
        assert_eq!(ask(&socket, addr, &query(1)).await.unwrap().len(), answered);
        let refused = ask(&socket, addr, &query(255)).await.unwrap();
        assert_eq!((refused.len(), refused[3] & 0x0f), (query(255).len(), 5));
        assert_eq!(ask(&socket, addr, b"not a query at all").await, None);
        assert_eq!(
            metric(
                &gw,
                "wafi_gateway_udp_packets_total{listener=\"u\",result=\"dns_invalid\"}"
            ),
            1
        );
    }
}

/// A client at another loopback address.
async fn client_at(last: u8) -> UdpSocket {
    UdpSocket::bind(format!("127.0.0.{last}:0")).await.unwrap()
}

/// Sources that send one datagram each (as forged ones do) do not keep
/// new clients out of a full table, nor push out a conversation.
#[tokio::test]
async fn one_off_sources_do_not_lock_out_new_clients() {
    let (addr, gw) = proxy("max_sessions = 4").await;
    let talking = client().await;
    let session = ask(&talking, addr, b"port?").await.unwrap();
    assert_eq!(ask(&talking, addr, b"port?").await.unwrap(), session);
    for i in 0..20u8 {
        let one_off = client_at(2 + i).await;
        assert!(
            ask(&one_off, addr, b"x").await.is_some(),
            "new client {i} refused"
        );
    }
    assert_eq!(ask(&talking, addr, b"port?").await.unwrap(), session);
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 4);
}

/// Sources that go on after a reply cannot take the whole table either.
#[tokio::test]
async fn conversations_leave_room_for_new_clients() {
    let (addr, gw) = proxy("max_sessions = 4").await;
    for i in 0..8u8 {
        let c = client_at(2 + i).await;
        assert!(ask(&c, addr, b"one").await.is_some(), "client {i}");
        assert!(ask(&c, addr, b"two").await.is_some(), "client {i}");
    }
    assert!(ask(&client().await, addr, b"new").await.is_some());
    assert!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}") <= 4);
}

/// A gateway serving one UDP proxy that looks names up at `dns`.
async fn proxy_resolving(upstreams: &str, dns: SocketAddr) -> SocketAddr {
    let udp: UdpProxy = toml::from_str(&format!(
        "name = \"u\"\nlisten = \"127.0.0.1:0\"\nupstreams = [{upstreams}]\n"
    ))
    .unwrap();
    let config = Config {
        udp: vec![udp.clone()],
        ..Config::default()
    };
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app, vec![]).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let resolver = wafi_core::dns::CachingResolver::with_resolver(
        wafi_core::dns::Resolver::new(vec![dns])
            .with_timeout(Duration::from_secs(3))
            .with_attempts(1),
        Duration::from_secs(1),
        Duration::from_secs(60),
        Duration::from_secs(60),
        None,
    );
    tokio::spawn(wafi_core::udp::serve_resolving(
        gw, udp, socket, stopped, resolver,
    ));
    addr
}

/// A DNS server giving every name the address 127.0.0.1.
async fn loopback_dns() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            // The question: the name, its type and class.
            let Some(end) = buf[12..n].iter().position(|&b| b == 0) else {
                continue;
            };
            let end = 12 + end + 5;
            let a = buf[end - 3] == 1;
            let mut reply = buf[..2].to_vec();
            reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(a), 0, 0, 0, 0]);
            reply.extend_from_slice(&buf[12..end]);
            if a {
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            let _ = socket.send_to(&reply, from).await;
        }
    });
    addr
}

#[tokio::test]
async fn named_upstreams_are_resolved() {
    let upstream = echo_upstream().await;
    let dns = loopback_dns().await;
    let addr = proxy_resolving(&format!("\"game.test:{}\"", upstream.port()), dns).await;
    let c = client().await;
    assert_eq!(ask(&c, addr, b"hi").await.unwrap(), b"echo:hi");
}

/// A name that takes long to look up holds up no one else's datagrams.
#[tokio::test]
async fn a_slow_lookup_does_not_stop_the_listener() {
    let upstream = echo_upstream().await;
    // Takes queries and never answers.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy_resolving(
        &format!("\"slow.test:53\", \"{upstream}\""),
        silent.local_addr().unwrap(),
    )
    .await;
    // Past the first lookup, before the listener receives.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let started = std::time::Instant::now();
    let mut answered = 0;
    for _ in 0..6 {
        // In turn: every other session's upstream has no address yet.
        answered += usize::from(ask(&client().await, addr, b"hi").await.is_some());
    }
    assert_eq!(answered, 3);
    // Three half-second waits for the ones with nowhere to go.
    assert!(
        started.elapsed() < Duration::from_millis(2500),
        "{:?}",
        started.elapsed()
    );
}

/// A datagram's source may be forged: its refusal is recorded, and neither
/// scored nor banned.
#[tokio::test]
async fn refused_datagrams_are_audited_and_ban_nobody() {
    let (addr, gw) = proxy("allow = [\"10.0.0.0/8\"]").await;
    let socket = client().await;
    assert_eq!(ask(&socket, addr, b"x").await, None);
    let events = gw.app.security.audit.recent(10, |e| e.source == "l4");
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].rule.as_deref(), Some("raw:not_allowed"));
    assert_eq!(events[0].detail.as_deref(), Some("udp listener u"));
    let local = "127.0.0.1".parse().unwrap();
    assert!(gw.app.security.state.banned(local).is_none());
}
