//! `wafi-gateway reload` with a `[[udp]]` proxy, as processes: the listening
//! socket goes to the successor, and a proxy the configuration drops gives
//! its port back.

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use wafi_common::scratch::Scratch;

const BIN: &str = env!("CARGO_BIN_EXE_wafi-gateway");
const PATIENCE: Duration = Duration::from_secs(60);

/// The gateway processes of this test, ended with it.
struct Processes(Vec<u32>);

impl Drop for Processes {
    fn drop(&mut self) {
        for pid in &self.0 {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// The reply to `data`, if one comes.
async fn ask(to: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(data, to).await.unwrap();
    let mut buf = vec![0u8; 64];
    match tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

async fn answers(to: SocketAddr, log: &Path) {
    let started = Instant::now();
    while ask(to, b"hi").await.as_deref() != Some(b"echo:hi") {
        assert!(
            started.elapsed() < PATIENCE,
            "{}",
            std::fs::read_to_string(log).unwrap_or_default()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_gateway_with_a_udp_proxy_reloads() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64];
        loop {
            let (n, from) = upstream.recv_from(&mut buf).await.unwrap();
            let _ = upstream
                .send_to(&[b"echo:", &buf[..n]].concat(), from)
                .await;
        }
    });

    let dir = Scratch::dir("wafi-udp-reload");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "admin").unwrap();
    let (config, log, status) = (
        dir.join("gateway.toml"),
        dir.join("gateway.log"),
        dir.join("handoff"),
    );
    let (listen, admin, udp) = {
        let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let admin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        (
            listen.local_addr().unwrap(),
            admin.local_addr().unwrap(),
            udp.local_addr().unwrap(),
        )
    };
    let write = |with_udp: bool| {
        let mut text = format!(
            "admin_token_file = \"{token}\"\nlisten = \"{listen}\"\nadmin_listen = \"{admin}\"\n\
             [timeouts]\nshutdown_drain_ms = 2000\n\
             [[sites]]\nname = \"default\"\nkind = \"proxy\"\nupstreams = [\"http://127.0.0.1:9\"]\n",
            token = dir.join("admin.token").display(),
        );
        if with_udp {
            text.push_str(&format!(
                "[[udp]]\nname = \"echo\"\nlisten = \"{udp}\"\nupstreams = [\"{echo}\"]\n"
            ));
        }
        std::fs::write(&config, text).unwrap();
    };
    write(true);

    let out = std::fs::File::create(&log).unwrap();
    let mut first = Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&config)
        .env("WAFI_HANDOFF_STATUS", &status)
        .stdout(Stdio::from(out.try_clone().unwrap()))
        .stderr(Stdio::from(out))
        .spawn()
        .unwrap();
    let mut processes = Processes(vec![first.id()]);
    answers(udp, &log).await;

    // Reloads the gateway `pid`; the successor's process ID.
    let reload = async |pid: u32| -> u32 {
        let mut command = Command::new(BIN);
        command
            .args(["reload", "--config"])
            .arg(&config)
            .args(["--pid", &pid.to_string()])
            .env("WAFI_HANDOFF_STATUS", &status);
        let output = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{said}{}{}",
            String::from_utf8_lossy(&output.stderr),
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        // "ok: process N took over"
        said.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    let gone = async |pid: u32| {
        let started = Instant::now();
        while std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !stat.contains(") Z "))
        {
            assert!(started.elapsed() < PATIENCE, "process {pid} did not end");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };

    // The same configuration: the proxy goes on in the successor.
    let second = reload(first.id()).await;
    processes.0.push(second);
    gone(first.id()).await;
    first.wait().unwrap();
    processes.0.retain(|&pid| pid != first.id());
    answers(udp, &log).await;

    // Without the proxy its port is given back.
    write(false);
    let third = reload(second).await;
    processes.0.push(third);
    gone(second).await;
    processes.0.retain(|&pid| pid != second);
    drop(
        UdpSocket::bind(udp)
            .await
            .expect("a removed proxy's port is free"),
    );

    // And it can be added again.
    write(true);
    let fourth = reload(third).await;
    processes.0.push(fourth);
    gone(third).await;
    processes.0.retain(|&pid| pid != third);
    answers(udp, &log).await;
}
