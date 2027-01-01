use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::super::{Client, Value};
use super::*;

const SECOND: Duration = Duration::from_secs(1);
const PATIENCE: Duration = Duration::from_secs(60);

#[test]
fn parses_lists_and_sentinel_urls() {
    let one = Endpoint::parse("redis://127.0.0.1:7000/3").unwrap();
    assert_eq!(one.addresses, [("127.0.0.1".to_string(), 7000)]);
    assert_eq!((one.target.db, one.master.clone()), (3, None));
    assert!(!one.fails_over());

    let list = Endpoint::parse("rediss://u:p%23w@a:1,b,[::1]:3/2").unwrap();
    assert_eq!(
        list.addresses,
        [
            ("a".to_string(), 1),
            ("b".to_string(), 6379),
            ("::1".to_string(), 3)
        ]
    );
    assert_eq!(list.target.password.as_deref(), Some("p#w"));
    assert_eq!((list.target.host.as_str(), list.target.tls), ("a", true));
    assert!(list.fails_over());
    assert!(Target::parse("redis://a,b").is_err());

    let sentinel = Endpoint::parse("redis-sentinel://:pa#ss@s1,s2:2/1#mymaster").unwrap();
    assert_eq!(sentinel.master.as_deref(), Some("mymaster"));
    assert_eq!(
        sentinel.addresses,
        [("s1".to_string(), 26379), ("s2".to_string(), 2)]
    );
    assert_eq!(sentinel.target.password.as_deref(), Some("pa#ss"));
    assert_eq!(sentinel.target.db, 1);
    assert!(sentinel.fails_over());
    assert!(Endpoint::parse("rediss-sentinel://s#m").unwrap().target.tls);

    let many = format!("redis://{}", vec!["h"; MAX_ADDRESSES + 1].join(","));
    for bad in [
        "redis-sentinel://s1",
        "redis-sentinel://s1#",
        "redis-sentinel://s1#a b",
        "redis://a,,b",
        "redis://a,",
        "redis://[::1]x",
        "redis+cluster://a",
        &many,
    ] {
        assert!(Endpoint::parse(bad).is_err(), "{bad}");
    }
}

/// A server that takes a connection and never answers is given up.
#[tokio::test]
async fn a_silent_server_loses_the_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let target = Target::parse(&format!("redis://127.0.0.1:{port}")).unwrap();
    let client = Client::connect(&target, None, SECOND, Duration::from_millis(50))
        .await
        .unwrap();
    assert!(client.get("k").await.is_err());
    assert!(!client.is_closed(), "one late reply is not a dead server");
    let started = Instant::now();
    while !client.is_closed() {
        assert!(started.elapsed() < PATIENCE, "the connection was kept");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct Server(Child, u16);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn direct(port: u16) -> anyhow::Result<Client> {
    let target = Target::parse(&format!("redis://127.0.0.1:{port}")).unwrap();
    Client::connect(&target, None, SECOND, SECOND).await
}

/// A `redis-server` of the test's own; another port when one is taken
/// between choosing and binding.
async fn server(arguments: impl Fn(u16) -> Vec<String>) -> Server {
    for _ in 0..5 {
        let port = free_port();
        let child = Command::new("redis-server")
            .args(arguments(port))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Server(child, port);
        let started = Instant::now();
        while started.elapsed() < PATIENCE && server.0.try_wait().unwrap().is_none() {
            if let Ok(client) = direct(port).await
                && client.cmd(&[b"PING"]).await.is_ok()
                && server.0.try_wait().unwrap().is_none()
            {
                return server;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    panic!("redis-server did not start");
}

/// For other modules' tests: a server of their own and its port, or `None`
/// without `redis-server`.
pub(crate) async fn own_server(dir: &std::path::Path) -> Option<(impl Drop + use<>, u16)> {
    if Command::new("redis-server")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_err()
    {
        wafi_common::test_env::missing("redis-server is not installed");
        return None;
    }
    let server = data_server(dir, None).await;
    let port = server.1;
    Some((server, port))
}

async fn data_server(dir: &std::path::Path, replica_of: Option<u16>) -> Server {
    server(|port| {
        let mut args: Vec<String> = [
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--repl-diskless-sync-delay",
            "0",
            "--dir",
        ]
        .map(String::from)
        .to_vec();
        args.push(dir.display().to_string());
        args.extend(["--port".into(), port.to_string()]);
        args.extend(["--dbfilename".into(), format!("dump-{port}.rdb")]);
        if let Some(primary) = replica_of {
            args.extend([
                "--replicaof".into(),
                "127.0.0.1".into(),
                primary.to_string(),
            ]);
        }
        args
    })
    .await
}

/// A connected client for `url` that takes a write, retried until the
/// servers have settled.
async fn writer(url: &str) -> Client {
    let endpoint = Endpoint::parse(url).unwrap();
    let started = Instant::now();
    loop {
        let attempt = async {
            let client = Client::discover(&endpoint, None, SECOND, SECOND).await?;
            client.set("wafi-sentinel", "v").await?;
            anyhow::Ok(client)
        };
        match attempt.await {
            Ok(client) => return client,
            Err(e) => assert!(started.elapsed() < PATIENCE, "{url}: {e:#}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn port_of(client: &Client) -> u16 {
    let reply = client.cmd(&[b"CONFIG", b"GET", b"port"]).await.unwrap();
    match reply {
        Value::Array(items) => {
            u16::try_from(items.into_iter().nth(1).unwrap().int().unwrap()).unwrap()
        }
        other => panic!("{other:?}"),
    }
}

async fn until_role(port: u16, role: &str) {
    let started = Instant::now();
    loop {
        if let Ok(client) = direct(port).await
            && let Ok(Value::Array(items)) = client.cmd(&[b"ROLE"]).await
            && items.first() == Some(&Value::Bulk(role.as_bytes().to_vec()))
        {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "{port} never became {role}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn follows_the_primary_through_failovers() {
    if Command::new("redis-server")
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .is_err()
    {
        wafi_common::test_env::missing("redis-server is not installed");
        return;
    }
    let dir = wafi_common::scratch::Scratch::dir("wafi-redis-sentinel");
    let first = data_server(&dir, None).await;
    let second = data_server(&dir, Some(first.1)).await;
    until_role(second.1, "slave").await;
    let config = dir.join("sentinel.conf");
    let sentinel = server(|port| {
        std::fs::write(
            &config,
            format!(
                "port {port}\nbind 127.0.0.1\ndir {}\n\
                 sentinel monitor wafi 127.0.0.1 {} 1\n\
                 sentinel down-after-milliseconds wafi 1000\n\
                 sentinel failover-timeout wafi 3000\n",
                dir.display(),
                first.1
            ),
        )
        .unwrap();
        vec![config.display().to_string(), "--sentinel".into()]
    })
    .await;

    // Several addresses: the standby listed first is passed over.
    let listed = format!("redis://127.0.0.1:{},127.0.0.1:{}", second.1, first.1);
    let through_list = writer(&listed).await;
    assert_eq!(port_of(&through_list).await, first.1);
    let through_sentinel = format!("redis-sentinel://127.0.0.1:1,127.0.0.1:{}#wafi", sentinel.1);
    let client = writer(&through_sentinel).await;
    assert_eq!(port_of(&client).await, first.1);
    let unknown = format!("redis-sentinel://127.0.0.1:{}#nothing", sentinel.1);
    let endpoint = Endpoint::parse(&unknown).unwrap();
    let error = Client::discover(&endpoint, None, SECOND, SECOND)
        .await
        .err()
        .expect("an unknown master");
    assert!(format!("{error:#}").contains("no master"), "{error:#}");

    // A failover asked for (once the sentinel knows the replica).
    let asking = direct(sentinel.1).await.unwrap();
    let started = Instant::now();
    while let Err(e) = asking.cmd(&[b"SENTINEL", b"FAILOVER", b"wafi"]).await {
        assert!(started.elapsed() < PATIENCE, "{e:#}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    until_role(second.1, "master").await;
    until_role(first.1, "slave").await;
    // The old connections are closed by the sentinel or refused a write,
    // and either way given up.
    for old in [&through_list, &client] {
        let started = Instant::now();
        while !old.is_closed() {
            let _ = old.set("wafi-sentinel", "stale").await;
            assert!(started.elapsed() < PATIENCE, "kept the old primary");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert_eq!(port_of(&writer(&listed).await).await, second.1);
    let client = writer(&through_sentinel).await;
    assert_eq!(port_of(&client).await, second.1);

    // The primary is lost; the sentinel promotes the other.
    let lost = second.1;
    drop(second);
    until_role(first.1, "master").await;
    let client = writer(&through_sentinel).await;
    assert_eq!(port_of(&client).await, first.1);
    assert_ne!(first.1, lost);
}
