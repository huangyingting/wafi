//! Finding the Redis server that takes writes: one address, several tried
//! for the primary among them, or Redis Sentinels asked for it. Redis
//! Cluster is not spoken (no `MOVED`/`ASK`, one database of keys).
//!
//! Sentinel clients: <https://redis.io/docs/latest/develop/reference/sentinel-clients/>.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail, ensure};
use tokio::io::AsyncWriteExt;
use tokio::task::JoinSet;

use super::{Reader, Stream, Target, Value, encode, open};

/// Addresses a URL may list: servers or sentinels.
const MAX_ADDRESSES: usize = 16;
const SENTINEL_PORT: u16 = 26379;

/// Where the data is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// Credentials, TLS and database of the data servers; its host and port
    /// are the first address's.
    pub target: Target,
    /// Data servers, or sentinels when `master` is named.
    pub addresses: Vec<(String, u16)>,
    /// The name the sentinels know the primary by.
    pub master: Option<String>,
    /// What the sentinels are given, if they require a password.
    pub sentinel_password: Option<String>,
}

impl Endpoint {
    /// `redis://[user[:password]@]host[:port][,host[:port]...][/db]`, or
    /// `redis-sentinel://[user[:password]@]sentinel[:port][,...][/db]#master`;
    /// `rediss` for TLS.
    pub fn parse(url: &str) -> anyhow::Result<Self> {
        let (scheme, rest) = url
            .split_once("://")
            .context("a Redis URL is redis:// or rediss://")?;
        let (tls, sentinel) = match scheme {
            "redis" => (false, false),
            "rediss" => (true, false),
            "redis-sentinel" => (false, true),
            "rediss-sentinel" => (true, true),
            _ => {
                bail!("a Redis URL is redis://, rediss://, redis-sentinel:// or rediss-sentinel://")
            }
        };
        // A '#' after the credentials names the master; before, it is part
        // of a password.
        let after_userinfo = rest.rfind('@').map_or(0, |at| at + 1);
        let (rest, master) = match rest[after_userinfo..].find('#') {
            Some(hash) if sentinel => {
                let hash = after_userinfo + hash;
                (&rest[..hash], Some(&rest[hash + 1..]))
            }
            _ => (rest, None),
        };
        let master = match (sentinel, master) {
            (false, _) => None,
            (true, Some(name))
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()) =>
            {
                Some(name.to_string())
            }
            (true, _) => bail!("a Sentinel URL ends in #<master name>"),
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (userinfo, hostports) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let decode = |s: &str| -> anyhow::Result<String> {
            Ok(String::from_utf8(
                wafi_common::percent::decode(s.as_bytes()).into_owned(),
            )?)
        };
        let (username, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((user, pass)) => (
                    (!user.is_empty()).then(|| decode(user)).transpose()?,
                    Some(decode(pass)?),
                ),
                None => ((!u.is_empty()).then(|| decode(u)).transpose()?, None),
            },
            None => (None, None),
        };
        let default_port = if sentinel { SENTINEL_PORT } else { 6379 };
        let addresses = hostports
            .split(',')
            .map(|a| host_port(a, default_port))
            .collect::<anyhow::Result<Vec<_>>>()?;
        ensure!(
            addresses.len() <= MAX_ADDRESSES,
            "Redis URL lists more than {MAX_ADDRESSES} addresses"
        );
        let db = path
            .split('?')
            .next()
            .filter(|d| !d.is_empty())
            .map(str::parse)
            .transpose()
            .context("Redis URL: bad database")?;
        let (host, port) = addresses[0].clone();
        Ok(Self {
            target: Target {
                host,
                port,
                tls,
                username,
                password,
                db: db.unwrap_or(0),
            },
            addresses,
            master,
            sentinel_password: None,
        })
    }

    /// Whether the primary can be elsewhere on the next connection.
    pub fn fails_over(&self) -> bool {
        self.master.is_some() || self.addresses.len() > 1
    }

    /// A connected, authenticated stream to the server that takes writes.
    /// Addresses are tried at once, so one that does not answer delays
    /// nothing.
    pub(super) async fn open(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        timeout: Duration,
    ) -> anyhow::Result<Reader<Box<dyn Stream>>> {
        if !self.fails_over() {
            return open(&self.target, tls, timeout).await;
        }
        let mut attempts = JoinSet::new();
        for (host, port) in self.addresses.clone() {
            let (endpoint, tls) = (self.clone(), tls.clone());
            attempts.spawn(async move {
                let attempt = async {
                    match &endpoint.master {
                        Some(master) => {
                            let (host, port) = endpoint
                                .ask_sentinel(&host, port, master, tls.clone(), timeout)
                                .await?;
                            endpoint.primary_at(host, port, tls, timeout).await
                        }
                        None => endpoint.primary_at(host.clone(), port, tls, timeout).await,
                    }
                };
                tokio::time::timeout(timeout, attempt)
                    .await
                    .context("timed out")?
                    .with_context(|| format!("{host}:{port}"))
            });
        }
        let mut failures = Vec::new();
        while let Some(outcome) = attempts.join_next().await {
            match outcome? {
                Ok(stream) => return Ok(stream),
                Err(e) => failures.push(format!("{e:#}")),
            }
        }
        bail!("no Redis primary: {}", failures.join("; "))
    }

    async fn ask_sentinel(
        &self,
        host: &str,
        port: u16,
        master: &str,
        tls: Option<Arc<rustls::ClientConfig>>,
        timeout: Duration,
    ) -> anyhow::Result<(String, u16)> {
        let sentinel = Target {
            host: host.to_string(),
            port,
            tls: self.target.tls,
            username: None,
            password: self.sentinel_password.clone(),
            db: 0,
        };
        let mut stream = open(&sentinel, tls, timeout).await?;
        let question = encode(&[b"SENTINEL", b"get-master-addr-by-name", master.as_bytes()]);
        stream.stream.write_all(&question).await?;
        match stream.next().await?.into_result()? {
            Value::Array(items) if items.len() == 2 => {
                let mut items = items.into_iter();
                let host = items.next().map(Value::text).transpose()?.flatten();
                let port = items.next().map(Value::int).transpose()?;
                let host = host.filter(|h| !h.is_empty()).context("no master host")?;
                let port = port
                    .and_then(|p| u16::try_from(p).ok())
                    .context("no master port")?;
                Ok((host, port))
            }
            Value::Nil => bail!("the sentinel knows no master {master:?}"),
            other => bail!("unexpected sentinel reply {other:?}"),
        }
    }

    /// A connection to `host`, refused unless it is a primary: a sentinel's
    /// answer can be out of date, and a listed standby takes no writes.
    async fn primary_at(
        &self,
        host: String,
        port: u16,
        tls: Option<Arc<rustls::ClientConfig>>,
        timeout: Duration,
    ) -> anyhow::Result<Reader<Box<dyn Stream>>> {
        let target = Target {
            host,
            port,
            ..self.target.clone()
        };
        let mut stream = open(&target, tls, timeout).await?;
        stream.stream.write_all(&encode(&[b"ROLE"])).await?;
        let role = stream.next().await?.into_result().context("ROLE")?;
        match role {
            Value::Array(items) if items.first() == Some(&Value::Bulk(b"master".to_vec())) => {
                Ok(stream)
            }
            _ => bail!("{}:{} is not a primary", target.host, target.port),
        }
    }
}

/// `host[:port]`, an IPv6 address in brackets.
fn host_port(text: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    let (host, port) = if let Some(v6) = text.strip_prefix('[') {
        let (host, after) = v6.split_once(']').context("Redis URL: unclosed [")?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port),
            None => {
                ensure!(after.is_empty(), "Redis URL: text after ]");
                None
            }
        };
        (host, port)
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    ensure!(!host.is_empty(), "Redis URL has no host");
    let port = port
        .map(str::parse)
        .transpose()
        .context("Redis URL: bad port")?;
    Ok((host.to_string(), port.unwrap_or(default_port)))
}

#[cfg(test)]
#[path = "discovery_tests.rs"]
pub(crate) mod tests;
