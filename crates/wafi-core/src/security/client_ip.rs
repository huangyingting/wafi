//! The client's address behind trusted proxies, and the origin check.

use super::ipset::IpSet;
use crate::config::Config;
use anyhow::Context;
use std::net::IpAddr;
use std::net::SocketAddr;
use wafi_http_types::HeaderMap;
use wafi_http_types::HeaderName;

/// Resolves the real client behind trusted proxies.
pub struct ClientIp {
    pub(crate) trusted: IpSet,
    pub(super) header: HeaderName,
    pub(super) required: Option<(HeaderName, Vec<String>)>,
}

impl ClientIp {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let edge = &config.edge;
        let mut entries: Vec<&str> = edge.trusted_proxies.iter().map(String::as_str).collect();
        if config.trust_loopback_forwarded_for {
            entries.extend(["127.0.0.0/8", "::1"]);
        }
        let trusted = IpSet::parse(entries).context("edge.trusted_proxies")?;
        let header = HeaderName::try_from(edge.client_ip_header.to_ascii_lowercase())
            .context("edge.client_ip_header")?;
        let required = edge
            .require_header
            .as_ref()
            .map(|r| {
                Ok::<_, anyhow::Error>((
                    HeaderName::try_from(r.name.to_ascii_lowercase())
                        .context("edge.require_header.name")?,
                    r.values.clone(),
                ))
            })
            .transpose()?;
        Ok(Self {
            trusted,
            header,
            required,
        })
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted.contains(ip)
    }

    /// The client address: the peer, or for trusted peers the right-most
    /// untrusted address in the client IP header (proxies append to it).
    /// Walks strictly right-to-left so client-injected garbage on the left
    /// (`X-Forwarded-For: invalid, 203.0.113.50`) never causes a fallback to
    /// the trusted proxy's internal IP.
    pub fn resolve(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let peer_ip = peer.ip().to_canonical();
        if !self.trusted.contains(peer_ip) {
            return peer_ip;
        }
        let values: Vec<&wafi_http_types::HeaderValue> =
            headers.get_all(&self.header).iter().collect();
        let mut last_valid: Option<IpAddr> = None;
        'walk: for value in values.into_iter().rev() {
            let Ok(text) = value.to_str() else {
                break 'walk;
            };
            for entry in text.rsplit(',') {
                let entry = entry.trim();
                // Tolerate "ip:port" and "[v6]:port".
                let ip = entry
                    .parse::<IpAddr>()
                    .ok()
                    .or_else(|| entry.parse::<SocketAddr>().ok().map(|s| s.ip()));
                match ip {
                    Some(ip) => {
                        let ip = ip.to_canonical();
                        if !self.trusted.contains(ip) {
                            return ip;
                        }
                        last_valid = Some(ip);
                    }
                    None => break 'walk,
                }
            }
        }
        last_valid.unwrap_or(peer_ip)
    }

    /// False when `require_header` is configured and the request lacks it.
    pub fn origin_ok(&self, headers: &HeaderMap) -> bool {
        match &self.required {
            None => true,
            Some((name, values)) => headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| values.iter().any(|allowed| allowed == v)),
        }
    }
}
