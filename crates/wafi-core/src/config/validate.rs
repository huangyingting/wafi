//! Checking a configuration: [`Config::validate`], each site's settings,
//! and the rules that go with them.

use std::collections::HashSet;

use anyhow::{Context, ensure};

use super::edge::{AcmeChallenge, DnsProvider, Tls};
use super::route::{LbPolicy, LoadBalancing};
use super::site::{HeaderOps, Site, valid_site_name};
use super::tcp::{TcpProtocol, TcpTls, UdpProtocol, host_port};
use super::upstream::{ClientAuth, SIGNING_ALGS, UpstreamAuth, UpstreamTls};
use super::{Config, SiteKind};

impl Config {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.max_body_bytes >= 1024,
            "max_body_bytes is unreasonably small"
        );
        ensure!(
            self.circuit.max_ejection_percent <= 100,
            "circuit.max_ejection_percent must be 0..=100"
        );
        ensure!(
            !self.edge.accept_proxy_protocol || !self.edge.trusted_proxies.is_empty(),
            "edge.accept_proxy_protocol needs edge.trusted_proxies, the proxies that send the header"
        );
        ensure!(
            (1..=8).contains(&self.edge.tls_tickets_per_connection),
            "edge.tls_tickets_per_connection must be 1 to 8 (edge.tls_session_tickets = false turns tickets off)"
        );
        ensure!(
            self.edge.rss_soft_limit_bytes == 0
                || self.edge.rss_hard_limit_bytes == 0
                || self.edge.rss_soft_limit_bytes <= self.edge.rss_hard_limit_bytes,
            "edge.rss_soft_limit_bytes must be <= edge.rss_hard_limit_bytes"
        );
        ensure!(
            self.edge.lingering_close_ms <= 30_000,
            "edge.lingering_close_ms must be at most 30000"
        );
        if let Some(overload) = &self.edge.overload {
            overload.check()?;
        }
        let mut token_names = std::collections::HashSet::new();
        for token in &self.admin_tokens {
            ensure!(
                !token.name.is_empty()
                    && token.name.len() <= 64
                    && token
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                "admin_tokens: a name of letters, digits, '-', '_' and '.'"
            );
            ensure!(
                token_names.insert(&token.name),
                "admin_tokens: {} is named twice",
                token.name
            );
            ensure!(
                !token.token_file.as_os_str().is_empty(),
                "admin_tokens {}: token_file",
                token.name
            );
            token.expiry()?;
            for site in &token.sites {
                ensure!(
                    self.sites.iter().any(|s| &s.name == site),
                    "admin_tokens {}: no site {site}",
                    token.name
                );
            }
        }
        ensure!(
            (0.0..=1.0).contains(&self.request_log_sample),
            "request_log_sample: 0 to 1"
        );
        if let Some(otlp) = &self.otlp {
            otlp.validate()?;
        }
        if let Some(certs) = &self.client_certs {
            for file in std::iter::once(&certs.ca_file).chain(&certs.crl_files) {
                ensure!(
                    file.is_file(),
                    "client_certs: {} is not a file",
                    file.display()
                );
            }
        }
        if let Some(tracing) = &self.tracing {
            ensure!(
                tracing.endpoint.starts_with("http://") || tracing.endpoint.starts_with("https://"),
                "tracing.endpoint must be an http(s) URL"
            );
            ensure!(
                (0.0..=1.0).contains(&tracing.sample_ratio),
                "tracing.sample_ratio: 0 to 1"
            );
            for (name, value) in &tracing.headers {
                ensure!(
                    wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok()
                        && wafi_http_types::HeaderValue::from_str(value).is_ok(),
                    "tracing.headers: {name}"
                );
            }
        }

        ensure!(
            (1..=65_536).contains(&self.tap.max_in_flight),
            "tap.max_in_flight must be 1 to 65536"
        );
        ensure!(
            self.tap.max_buffered_bytes >= 1,
            "tap.max_buffered_bytes must be at least 1"
        );

        let mut names = HashSet::new();
        let mut hosts = HashSet::new();
        let mut default_sites = 0;
        for site in &self.sites {
            ensure!(
                valid_site_name(&site.name),
                "site name {:?} (hosts {:?}): lower-case letters, digits and - only, starting with a letter or digit",
                site.name,
                site.hosts
            );
            ensure!(
                names.insert(site.name.as_str()),
                "site name {} is used twice",
                site.name
            );
            if site.hosts.is_empty() {
                default_sites += 1;
            }
            for host in &site.hosts {
                ensure!(
                    host == &host.to_ascii_lowercase(),
                    "site host {host} must be lower case"
                );
                ensure!(
                    hosts.insert(host.as_str()),
                    "host {host} appears in two sites"
                );
            }
            self.validate_site(site)
                .with_context(|| format!("site {}", site.name))?;
        }
        ensure!(default_sites <= 1, "only one site may omit hosts");

        crate::security::ClientIp::from_config(self)?;
        if let Some(redis) = &self.security.redis {
            redis.validate()?;
        }
        for exporter in &self.security.exporters {
            exporter.validate()?;
        }
        self.security.redact.compile().context("security.redact")?;
        if let Some(required) = &self.edge.require_header {
            ensure!(
                !required.values.is_empty(),
                "edge.require_header.values must not be empty"
            );
        }
        ensure!(!self.http3 || self.tls.is_some(), "http3 needs [tls]");
        if let Some(admin_tls) = &self.admin_tls {
            admin_tls.validate()?;
        }
        let mut tcp_names = HashSet::new();
        let mut taken = vec![self.listen, self.admin_listen];
        taken.extend(self.http_redirect_listen);
        if let Some(health) = self.health_listen {
            ensure!(
                !taken.contains(&health),
                "health_listen needs an address of its own"
            );
            taken.push(health);
        }
        if let Some(v) = &self.volumetric {
            v.validate()?;
        }
        let mut udp_names = HashSet::new();
        for udp in &self.udp {
            ensure!(
                udp.protocol == UdpProtocol::Dns || udp.dns.is_none(),
                "udp {}: [udp.dns] is for protocol = \"dns\"",
                udp.name
            );
            let name = &udp.name;
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "udp.name {name:?}: letters, digits, - and _ only"
            );
            ensure!(
                udp_names.insert(name.as_str()),
                "udp {name} is defined twice"
            );
            ensure!(!udp.upstreams.is_empty(), "udp {name} has no upstreams");
            for upstream in &udp.upstreams {
                ensure!(
                    host_port(upstream).is_some(),
                    "udp {name}: upstream {upstream} is not host:port"
                );
            }
            ensure!(
                udp.max_sessions >= 1 && udp.max_sessions_per_source >= 1,
                "udp {name}: max_sessions and max_sessions_per_source must be at least 1"
            );
            crate::security::ipset::IpSet::parse(udp.allow.iter().map(String::as_str))
                .with_context(|| format!("udp {name}: allow"))?;
            ensure!(
                !(self.http3 && udp.listen.port() == self.listen.port()),
                "udp {name}: port {} is HTTP/3's",
                udp.listen.port()
            );
        }
        for tcp in &self.tcp {
            let name = &tcp.name;
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "tcp.name {name:?}: letters, digits, - and _ only"
            );
            ensure!(
                tcp_names.insert(name.as_str()),
                "tcp {name} is defined twice"
            );
            ensure!(
                !taken.contains(&tcp.listen),
                "tcp {name}: {} is already a listener",
                tcp.listen
            );
            taken.push(tcp.listen);
            for upstream in tcp.upstreams.iter().chain(tcp.routes.values().flatten()) {
                ensure!(
                    host_port(upstream).is_some(),
                    "tcp {name}: upstream {upstream} is not host:port"
                );
            }
            let policy = &tcp.protocol_policy;
            ensure!(
                (1024..=48_000_000).contains(&policy.mongodb_max_message_bytes),
                "tcp {name}: mongodb_max_message_bytes must be 1024 to 48000000"
            );
            ensure!(
                tcp.protocol == TcpProtocol::Mqtt
                    || policy.mqtt_publish_topics.is_empty()
                        && policy.mqtt_subscribe_topics.is_empty(),
                "tcp {name}: mqtt_publish_topics and mqtt_subscribe_topics are for protocol = \"mqtt\""
            );
            for filter in policy
                .mqtt_publish_topics
                .iter()
                .chain(&policy.mqtt_subscribe_topics)
            {
                ensure!(
                    crate::l4_protocols::mqtt_filter_valid(filter),
                    "tcp {name}: {filter:?} is not an MQTT topic filter"
                );
            }
            if let Some(check) = &tcp.health_check {
                ensure!(
                    check.interval_secs >= 1 && check.timeout_ms >= 1,
                    "tcp {name}: health_check interval_secs and timeout_ms must be at least 1"
                );
                ensure!(
                    check.fails >= 1 && check.passes >= 1,
                    "tcp {name}: health_check fails and passes must be at least 1"
                );
                ensure!(
                    check.send.len() <= 1024 && check.expect.len() <= 1024,
                    "tcp {name}: health_check send and expect are at most 1024 bytes"
                );
            }
            if let Some(tls) = tcp.upstream_tls.settings() {
                tls.check().with_context(|| format!("tcp {name}"))?;
            }
            match tcp.tls {
                TcpTls::Passthrough => {
                    ensure!(
                        tcp.protocol == TcpProtocol::Raw,
                        "tcp {name}: protocol inspection is incompatible with tls = \"passthrough\""
                    );
                    ensure!(
                        !tcp.upstreams.is_empty() || !tcp.routes.is_empty(),
                        "tcp {name} has no upstreams or routes"
                    );
                    ensure!(
                        !tcp.upstream_tls.enabled(),
                        "tcp {name}: upstream_tls with passthrough would encrypt twice"
                    );

                    for host in tcp.routes.keys() {
                        ensure!(
                            crate::acme::valid_hostname(host),
                            "tcp {name}: route {host} is not a host name or *.domain"
                        );
                    }
                }
                TcpTls::Terminate | TcpTls::None => {
                    if tcp.protocol == TcpProtocol::Postgres {
                        ensure!(
                            !tcp.upstreams.is_empty() || !tcp.routes.is_empty(),
                            "tcp {name} has no upstreams or database routes"
                        );
                        for db in tcp.routes.keys() {
                            ensure!(
                                !db.is_empty() && !db.contains('\0'),
                                "tcp {name}: route {db:?} is not a valid database name"
                            );
                        }
                    } else {
                        ensure!(!tcp.upstreams.is_empty(), "tcp {name} has no upstreams");
                        ensure!(
                            tcp.routes.is_empty(),
                            "tcp {name}: routes are for tls = \"passthrough\" or protocol = \"postgres\""
                        );
                    }
                }
            }
            ensure!(
                !tcp.require_client_cert
                    || (tcp.tls == TcpTls::Terminate && self.client_certs.is_some()),
                "tcp {name}: require_client_cert needs tls = \"terminate\" and [client_certs]"
            );
            if tcp.tls == TcpTls::Terminate {
                ensure!(
                    self.tls.is_some(),
                    "tcp {name}: tls = \"terminate\" needs [tls]"
                );
                ensure!(
                    !tcp.hosts.is_empty() || matches!(self.tls, Some(Tls::Files { .. })),
                    "tcp {name}: name its certificate's hosts"
                );
                for host in &tcp.hosts {
                    ensure!(
                        crate::acme::valid_hostname(host) && !host.starts_with("*."),
                        "tcp {name}: host {host} is not a host name"
                    );
                }
            }
            crate::security::ipset::IpSet::parse(tcp.allow.iter().map(String::as_str))
                .with_context(|| format!("tcp {name}: allow"))?;
            ensure!(
                tcp.max_connections >= 1
                    && tcp.max_connections_per_ip >= 1
                    && tcp.connect_timeout_ms >= 1
                    && tcp.idle_timeout_secs >= 1,
                "tcp {name}: limits and timeouts must be at least 1"
            );
        }
        if let Some(Tls::Acme {
            domains,
            challenge,
            dns,
            on_demand,
            eab,
            profile,
            fallback,
            ..
        }) = &self.tls
        {
            let fallback_eab = fallback.as_ref().and_then(|f| f.eab.as_ref());
            ensure!(
                eab.as_deref()
                    .into_iter()
                    .chain(fallback_eab)
                    .all(|e| !e.kid.is_empty()),
                "tls.eab: kid must not be empty"
            );
            let fallback_profile = fallback.as_ref().and_then(|f| f.profile.as_ref());
            ensure!(
                profile
                    .iter()
                    .chain(fallback_profile)
                    .all(|p| !p.is_empty()),
                "tls: profile must not be empty"
            );
            if let Some(fallback) = fallback {
                ensure!(
                    fallback.directory_url.starts_with("https://"),
                    "tls.fallback.directory_url must be an https URL"
                );
            }
            for name in domains {
                ensure!(
                    crate::acme::valid_hostname(&name.to_ascii_lowercase()),
                    "tls.domains: {name} is not a host name"
                );
                ensure!(
                    !name.starts_with("*.") || dns.is_some(),
                    "tls.domains: {name} is a wildcard, which needs dns-01 ([tls] dns)"
                );
            }
            match challenge {
                AcmeChallenge::Dns01 => ensure!(dns.is_some(), "challenge dns-01 needs [tls] dns"),
                AcmeChallenge::Http01 => ensure!(
                    self.http_redirect_listen.is_some(),
                    "challenge http-01 needs http_redirect_listen (port 80)"
                ),
                AcmeChallenge::TlsAlpn01 => {}
            }
            match dns.as_deref() {
                Some(DnsProvider::Exec { command }) => {
                    ensure!(!command.is_empty(), "tls.dns: command must not be empty")
                }
                Some(DnsProvider::Azure { zone, .. }) => {
                    ensure!(!zone.is_empty(), "tls.dns: zone must be set")
                }
                Some(DnsProvider::Cloudflare { zone_id, .. }) => {
                    ensure!(!zone_id.is_empty(), "tls.dns: zone_id must be set")
                }
                None => {}
            }
            if let Some(od) = on_demand {
                ensure!(
                    !od.allow.is_empty() || od.ask.is_some(),
                    "tls.on_demand needs allow or ask: otherwise anyone could make the gateway request certificates"
                );
                for pattern in &od.allow {
                    ensure!(
                        crate::acme::valid_hostname(pattern),
                        "tls.on_demand.allow: {pattern} is not a host name or *.domain"
                    );
                }
                if let Some(ask) = &od.ask {
                    ensure!(
                        ask.starts_with("http://") || ask.starts_with("https://"),
                        "tls.on_demand.ask must be an http(s) URL"
                    );
                }
                ensure!(
                    od.per_minute >= 1,
                    "tls.on_demand.per_minute must be at least 1"
                );
            }
        }
        if let Some(xdp) = &self.xdp {
            ensure!(!xdp.interface.is_empty(), "xdp.interface must be set");
            ensure!(
                xdp.syn_per_second == 0 || xdp.syn_burst >= 1,
                "xdp.syn_burst must be at least 1"
            );
            ensure!(xdp.sync_secs >= 1, "xdp.sync_secs must be at least 1");
            ensure!(
                xdp.quic_per_second == 0 || xdp.quic_burst >= 1,
                "xdp.quic_burst must be at least 1"
            );
            ensure!(
                xdp.udp_per_second == 0 || xdp.udp_burst >= 1,
                "xdp.udp_burst must be at least 1"
            );
            for country in &xdp.deny_countries {
                ensure!(
                    country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic()),
                    "xdp.deny_countries: {country} is not an ISO country code"
                );
            }
            ensure!(
                (xdp.deny_countries.is_empty() && xdp.deny_asns.is_empty())
                    || self.security.policy_file.is_some(),
                "xdp.deny_countries and deny_asns need the security policy's [geo] databases"
            );
            crate::security::ipset::IpSet::parse(xdp.allow.iter().map(String::as_str))
                .context("xdp.allow")?;
        }
        for module in crate::ext::modules() {
            module
                .validate(self)
                .with_context(|| format!("{} settings", module.name()))?;
        }
        Ok(())
    }
}

impl Config {
    /// One site's settings (its name and hosts are checked with the others').
    fn validate_site(&self, site: &Site) -> anyhow::Result<()> {
        let kinds = crate::ext::known_kinds();
        let product = crate::ext::product().name;
        let kind = site.kind.resolved();
        ensure!(
            kinds.contains(&kind),
            "kind {kind} is not served by {product} (kinds: {})",
            kinds.join(", ")
        );
        let web = kind == SiteKind::PROXY || kind == SiteKind::STATIC;
        let tap = kind == SiteKind::TAP;
        if tap {
            validate_tap_site(site)?;
        }
        ensure!(
            web || site.upstreams.is_empty(),
            "upstreams are for proxy sites ({kind} sites are served by their module)"
        );
        if kind == SiteKind::STATIC {
            ensure!(site.root.is_some(), "a static site needs a root");
            ensure!(site.upstreams.is_empty(), "a static site has no upstreams");
        } else {
            ensure!(
                site.root.is_none() && !site.spa,
                "root and spa are for static sites (or routes with root)"
            );
        }
        let mut paths = HashSet::new();
        // On a site whose upstreams ignore case, routes differing only in
        // case would be one path served under two routes' protections.
        let fold = site.path_case == crate::paths::PathCase::Insensitive;
        for route in &site.routes {
            let path = &route.path;
            ensure!(path.starts_with('/'), "route path {path} must start with /");
            let key = if fold {
                path.to_ascii_lowercase()
            } else {
                path.clone()
            };
            ensure!(
                paths.insert(key),
                "route {path} is defined twice{}",
                if fold {
                    " (path_case = \"insensitive\": routes differing only in case are one)"
                } else {
                    ""
                }
            );
            ensure!(
                !route.strip_prefix || path != "/",
                "route /: strip_prefix has nothing to strip"
            );
            let route_kind = route.kind_in(kind);
            ensure!(
                kinds.contains(&route_kind),
                "route {path}: kind {route_kind} is not served by {product} (kinds: {})",
                kinds.join(", ")
            );
            ensure!(
                route_kind != SiteKind::TAP || tap,
                "route {path}: tap is a site's kind, not a route's"
            );
            ensure!(
                web || route_kind == kind,
                "route {path}: the routes of {kind} sites are {kind} routes"
            );
            match route_kind {
                SiteKind::PROXY => ensure!(
                    !route.upstreams.is_empty() && route.root.is_none(),
                    "route {path}: a proxy route needs upstreams (and no root)"
                ),
                SiteKind::STATIC => ensure!(
                    route.root.is_some() && route.upstreams.is_empty(),
                    "route {path}: a static route needs a root (and no upstreams)"
                ),
                _ => {
                    ensure!(
                        route.upstreams.is_empty()
                            && route.root.is_none()
                            && route.upstream_auth.is_none()
                            && route.upstream_tls.is_none()
                            && route.lb.is_none()
                            && route.retries.is_none()
                            && route.mirror.is_none()
                            && route.timeouts.is_none()
                            && route.health_check.is_none()
                            && route.circuit.is_none()
                            && route.bulkhead.is_none()
                            && route.headers.request.is_empty(),
                        "route {path}: {route_kind} routes are served by their module; upstreams, root, upstream_auth, upstream_tls, lb, retries, mirror, timeouts, health_check, circuit, bulkhead and headers.request are for proxy and static routes"
                    );
                }
            }
        }
        for root in site
            .root
            .iter()
            .chain(site.routes.iter().filter_map(|r| r.root.as_ref()))
        {
            ensure!(root.is_dir(), "root {} is not a directory", root.display());
        }
        ensure!(
            !site.grpc || kind == SiteKind::PROXY,
            "grpc is for proxy sites"
        );
        ensure!(!site.grpc_web || site.grpc, "grpc_web needs grpc = true");
        let found = site
            .discovery
            .iter()
            .chain(site.routes.iter().filter_map(|r| r.discovery.as_ref()));
        for discovery in found {
            discovery.check()?;
            ensure!(kind == SiteKind::PROXY, "discovery is for proxy sites");
        }
        ensure!(
            site.routes
                .iter()
                .all(|r| r.discovery.is_none() || !r.upstreams.is_empty()),
            "a route's discovery needs upstreams"
        );
        if let Some(c) = &site.compression {
            ensure!(site.compress, "compression needs compress = true");
            ensure!(
                (1..=9).contains(&c.gzip_level)
                    && c.brotli_level <= 11
                    && (1..=19).contains(&c.zstd_level),
                "compression: gzip_level is 1 to 9, brotli_level 0 to 11, zstd_level 1 to 19"
            );
        }
        ensure!(
            web || (site.refusal_page.is_none() && site.error_page.is_none()),
            "refusal_page and error_page are for proxy and static sites"
        );
        if let Some(check) = &site.health_check {
            ensure!(kind == SiteKind::PROXY, "health_check is for proxy sites");
            check.check(site.grpc)?;
        }
        for route in &site.routes {
            if let Some(check) = &route.health_check {
                ensure!(
                    !route.upstreams.is_empty(),
                    "route {}: a health_check needs upstreams",
                    route.path
                );
                check.check(site.grpc)?;
            }
        }
        for circuit in site
            .circuit
            .iter()
            .chain(site.routes.iter().filter_map(|r| r.circuit.as_ref()))
        {
            ensure!(
                circuit.max_ejection_percent.is_none_or(|p| p <= 100),
                "circuit.max_ejection_percent must be 0..=100"
            );
        }
        if let Some(auth) = &site.forward_auth {
            ensure!(
                web,
                "forward_auth is for proxy and static sites ({kind} sites have their own authentication)"
            );
            ensure!(
                auth.url.starts_with("http://") || auth.url.starts_with("https://"),
                "forward_auth.url must be an http(s) URL"
            );
            for name in &auth.copy_headers {
                ensure!(
                    wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                    "forward_auth.copy_headers: {name} is not a header name"
                );
            }
            for path in &auth.exclude_paths {
                ensure!(
                    path.starts_with('/') && !path.trim_end_matches('/').is_empty(),
                    "forward_auth.exclude_paths: {path} must be a path below /"
                );
            }
            ensure!(
                auth.timeout_ms >= 1,
                "forward_auth.timeout_ms must be at least 1"
            );
        }
        ensure!(
            web || tap || site.trusted_identity_headers.is_empty(),
            "trusted_identity_headers is for proxy, static and tap sites ({kind} sites pass no client headers on)"
        );
        for name in &site.trusted_identity_headers {
            ensure!(
                wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "trusted_identity_headers: {name} is not a header name"
            );
            ensure!(
                crate::identity_headers::is_identity_header(name),
                "trusted_identity_headers: {name} is not an identity header (the gateway removes \
                 only those, see docs/gateway.md, \"Identity headers\"), so there is nothing to trust"
            );
        }
        validate_upstream_access(site, kind)?;
        validate_site_rules(self, site, kind)?;
        if kind == SiteKind::PROXY {
            ensure!(
                !site.upstreams.is_empty() || !site.routes.is_empty(),
                "a proxy site needs upstreams or routes"
            );
        }
        for upstream in site
            .upstreams
            .iter()
            .chain(site.routes.iter().flat_map(|r| &r.upstreams))
        {
            if let Some(path) = upstream.strip_prefix("unix:") {
                ensure!(
                    !site.grpc,
                    "upstream {upstream}: gRPC upstreams are reached over TCP"
                );
                ensure!(
                    crate::upstream_pool::Origin::unix(path.trim_end_matches('/')).is_some(),
                    "upstream {upstream}: a unix socket's path is absolute and at most 107 bytes"
                );
            } else {
                ensure!(
                    upstream.starts_with("http://") || upstream.starts_with("https://"),
                    "upstream {upstream} must be an http(s) URL or unix:/path"
                );
            }
        }
        Ok(())
    }
}

/// A `tap` site serves nothing: only its names, limits, rewrites and routes
/// (for route-level protection) mean anything.
fn validate_tap_site(site: &Site) -> anyhow::Result<()> {
    let no_headers = |h: &crate::config::HeaderRules| h.request.is_empty() && h.response.is_empty();
    ensure!(
        site.upstreams.is_empty()
            && site.root.is_none()
            && !site.spa
            && !site.compress
            && site.compression.is_none()
            && site.refusal_page.is_none()
            && site.error_page.is_none()
            && !site.grpc
            && !site.grpc_web
            && site.health_check.is_none()
            && site.circuit.is_none()
            && site.forward_auth.is_none()
            && site.upstream_auth.is_none()
            && site.upstream_tls.is_none()
            && no_headers(&site.headers)
            && site.cors.is_none()
            && site.redirects.is_empty()
            && site.discovery.is_none()
            && site.lb.is_none()
            && site.retries.is_none()
            && site.mirror.is_none()
            && site.timeouts.is_none()
            && site.bulkhead.is_none()
            && site.cache.is_none()
            && site.client_certs.is_none()
            && site.client_cert_principal.is_none()
            && !site.forward_client_cert
            && site.origin_auth.is_none(),
        "a tap site serves nothing: only name, hosts, path_case, max_body_bytes, \
         trusted_identity_headers, rewrites and routes apply"
    );
    ensure!(
        site.ext.is_empty(),
        "a tap site takes no module settings (auth, plugins)"
    );
    for route in &site.routes {
        ensure!(
            route.upstreams.is_empty()
                && route.root.is_none()
                && !route.strip_prefix
                && route.upstream_auth.is_none()
                && route.upstream_tls.is_none()
                && no_headers(&route.headers)
                && route.discovery.is_none()
                && route.lb.is_none()
                && route.retries.is_none()
                && route.mirror.is_none()
                && route.timeouts.is_none()
                && route.health_check.is_none()
                && route.circuit.is_none()
                && route.bulkhead.is_none()
                && route.ext.is_empty(),
            "route {}: a tap route takes only its path",
            route.path
        );
    }
    Ok(())
}

/// Headers, CORS, redirects, rewrites, load balancing, retries, timeouts,
/// cache and client certificates of a site.
fn validate_site_rules(config: &Config, site: &Site, kind: &str) -> anyhow::Result<()> {
    let proxy = kind == SiteKind::PROXY;
    let rules = std::iter::once(&site.headers).chain(site.routes.iter().map(|r| &r.headers));
    for rules in rules {
        ensure!(
            proxy || rules.request.is_empty(),
            "headers.request is for proxy sites"
        );
        check_header_ops(&rules.request, crate::site_rules::PROTECTED_REQUEST)
            .context("headers.request")?;
        check_header_ops(&rules.response, crate::site_rules::PROTECTED_RESPONSE)
            .context("headers.response")?;
    }
    if let Some(cors) = &site.cors {
        ensure!(
            !cors.allow_origins.is_empty(),
            "cors.allow_origins is empty"
        );
        for origin in &cors.allow_origins {
            ensure!(
                crate::site_rules::valid_origin_pattern(origin),
                "cors.allow_origins: {origin} is not *, scheme://host[:port] or scheme://*.domain"
            );
        }
        ensure!(
            !(cors.allow_credentials && cors.allow_origins.iter().any(|o| o == "*")),
            "cors: allow_credentials cannot go with * origins (browsers refuse it)"
        );
        for method in &cors.allow_methods {
            ensure!(
                wafi_http_types::Method::from_bytes(method.as_bytes()).is_ok(),
                "cors.allow_methods: {method}"
            );
        }
        for name in cors.allow_headers.iter().chain(&cors.expose_headers) {
            ensure!(
                name == "*" || wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "cors: {name} is not a header name"
            );
        }
    }
    for redirect in &site.redirects {
        crate::site_rules::check_matcher(redirect.path.as_deref(), redirect.regex.as_deref())
            .context("redirects")?;
        crate::site_rules::check_target(&redirect.to, true).context("redirects.to")?;
        ensure!(
            matches!(redirect.status, 301 | 302 | 303 | 307 | 308),
            "redirects.status {} is not a redirect",
            redirect.status
        );
    }
    for rewrite in &site.rewrites {
        crate::site_rules::check_matcher(rewrite.path.as_deref(), rewrite.regex.as_deref())
            .context("rewrites")?;
        crate::site_rules::check_target(&rewrite.to, false).context("rewrites.to")?;
    }
    for retries in site
        .retries
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.retries.as_ref()))
    {
        ensure!(
            retries.budget_percent <= 100,
            "retries.budget_percent: 0 to 100"
        );
    }
    for mirror in site
        .mirror
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.mirror.as_ref()))
    {
        ensure!(
            mirror.upstream.starts_with("http://") || mirror.upstream.starts_with("https://"),
            "mirror.upstream {} must be an http(s) URL",
            mirror.upstream
        );
        ensure!(
            (1..=100).contains(&mirror.percent),
            "mirror.percent: 1 to 100"
        );
        ensure!(
            mirror.max_in_flight >= 1,
            "mirror.max_in_flight must be at least 1"
        );
    }
    if let Some(cache) = &site.cache {
        for name in &cache.key.headers {
            ensure!(
                wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "cache.key.headers: {name} is not a header name"
            );
        }
        ensure!(
            cache
                .key
                .cookies
                .iter()
                .chain(&cache.key.ignore_query)
                .all(|name| !name.is_empty()),
            "cache.key: cookies and ignore_query names cannot be empty"
        );
    }
    let proxy_only = site.lb.is_some()
        || site.retries.is_some()
        || site.mirror.is_some()
        || site.timeouts.is_some()
        || site.circuit.is_some()
        || site.cache.is_some()
        || site.forward_client_cert
        || site.routes.iter().any(|r| {
            r.lb.is_some()
                || r.retries.is_some()
                || r.mirror.is_some()
                || r.timeouts.is_some()
                || r.circuit.is_some()
        });
    ensure!(
        proxy || !proxy_only,
        "lb, retries, mirror, timeouts, circuit, cache and forward_client_cert are for proxy sites"
    );
    let weighted = |lb: Option<&LoadBalancing>| lb.is_some_and(|lb| !lb.weights.is_empty());
    let discovered_weights = site
        .routes
        .iter()
        .filter(|r| !r.upstreams.is_empty())
        .any(|r| {
            r.discovery.or(site.discovery).is_some() && weighted(r.lb.as_ref().or(site.lb.as_ref()))
        })
        || (!site.upstreams.is_empty() && site.discovery.is_some() && weighted(site.lb.as_ref()));
    ensure!(
        !discovered_weights,
        "lb.weights cannot be used with discovery (addresses weigh the same)"
    );
    let mut balanced: Vec<(&LoadBalancing, usize)> = Vec::new();
    if let Some(lb) = &site.lb {
        if !site.upstreams.is_empty() {
            balanced.push((lb, site.upstreams.len()));
        }
        for route in site
            .routes
            .iter()
            .filter(|r| r.lb.is_none() && !r.upstreams.is_empty())
        {
            balanced.push((lb, route.upstreams.len()));
        }
    }
    for route in &site.routes {
        if let Some(lb) = &route.lb {
            ensure!(
                !route.upstreams.is_empty(),
                "route {}: lb without upstreams",
                route.path
            );
            balanced.push((lb, route.upstreams.len()));
        }
    }
    for (lb, upstreams) in balanced {
        ensure!(
            lb.weights.is_empty() || lb.weights.len() == upstreams,
            "lb.weights: one per upstream ({upstreams})"
        );
        ensure!(
            lb.weights.iter().all(|w| *w >= 1 && *w <= 1000),
            "lb.weights: 1 to 1000"
        );
        ensure!(
            (lb.policy == LbPolicy::Header) == lb.header.is_some(),
            "lb.header is for (and needed by) policy = \"header\""
        );
        if let Some(header) = &lb.header {
            ensure!(
                wafi_http_types::HeaderName::from_bytes(header.as_bytes()).is_ok(),
                "lb.header: {header}"
            );
        }
        ensure!(
            lb.policy == LbPolicy::Cookie
                || (lb.cookie.is_none() && lb.cookie_max_age_secs.is_none()),
            "lb.cookie is for policy = \"cookie\""
        );
        if let Some(cookie) = &lb.cookie {
            ensure!(
                !cookie.is_empty()
                    && cookie
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                "lb.cookie: {cookie} is not a cookie name"
            );
        }
    }
    let retries = site
        .retries
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.retries.as_ref()));
    for retries in retries {
        ensure!(
            retries.tries.is_none_or(|t| (1..=10).contains(&t)),
            "retries.tries: 1 to 10"
        );
    }
    let timeouts = site
        .timeouts
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.timeouts.as_ref()));
    for timeouts in timeouts {
        ensure!(
            timeouts.connect_ms.is_none_or(|t| t >= 1)
                && timeouts.first_byte_ms.is_none_or(|t| t >= 1),
            "timeouts must be at least 1 ms"
        );
    }
    if let Some(cache) = &site.cache {
        ensure!(
            cache.max_bytes >= cache.max_entry_bytes as u64 && cache.max_entry_bytes >= 1,
            "cache: max_entry_bytes must be at least 1 and at most max_bytes"
        );
    }
    if let Some(_mode) = site.client_certs {
        ensure!(
            config.client_certs.is_some(),
            "client_certs needs the global [client_certs] (its CAs)"
        );
        ensure!(config.tls.is_some(), "client_certs needs [tls]");
    }
    ensure!(
        !site.forward_client_cert || site.client_certs.is_some(),
        "forward_client_cert needs client_certs"
    );
    ensure!(
        site.client_cert_principal.is_none() || site.client_certs.is_some(),
        "client_cert_principal needs client_certs"
    );
    if let Some(auth) = &site.forward_auth {
        ensure!(
            auth.scopes_header.is_none() || auth.principal_header.is_some(),
            "forward_auth.scopes_header needs forward_auth.principal_header"
        );
        for name in auth.principal_header.iter().chain(&auth.scopes_header) {
            ensure!(
                wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "forward_auth: {name:?} is not a header name"
            );
        }
    }
    Ok(())
}

fn check_header_ops(ops: &HeaderOps, protected: &[&str]) -> anyhow::Result<()> {
    let names = ops
        .set
        .keys()
        .chain(ops.add.keys())
        .chain(ops.default.keys())
        .chain(&ops.remove);
    for name in names {
        ensure!(
            wafi_http_types::HeaderName::from_bytes(name.as_bytes()).is_ok(),
            "{name} is not a header name"
        );
        let lower = name.to_ascii_lowercase();
        ensure!(
            !protected.contains(&lower.as_str()),
            "{name} is managed by the gateway"
        );
    }
    for value in ops
        .set
        .values()
        .chain(ops.add.values())
        .chain(ops.default.values())
    {
        crate::site_rules::check_template(value)?;
        ensure!(
            !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
            "header values cannot hold line breaks"
        );
    }
    Ok(())
}

/// `upstream_auth` and `upstream_tls` of a site and its routes.
fn validate_upstream_access(site: &Site, kind: &str) -> anyhow::Result<()> {
    let routes_set = site
        .routes
        .iter()
        .any(|r| r.upstream_auth.is_some() || r.upstream_tls.is_some());
    if kind != SiteKind::PROXY {
        ensure!(
            site.upstream_auth.is_none() && site.upstream_tls.is_none() && !routes_set,
            "upstream_auth and upstream_tls are for proxy sites"
        );
        return Ok(());
    }
    for route in &site.routes {
        ensure!(
            route.root.is_none() || (route.upstream_auth.is_none() && route.upstream_tls.is_none()),
            "route {}: upstream_auth and upstream_tls are for routes with upstreams",
            route.path
        );
    }
    let auths = site
        .upstream_auth
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.upstream_auth.as_ref()));
    for auth in auths {
        match auth {
            UpstreamAuth::ApiKey {
                key_file,
                header,
                scheme,
            } => {
                let parsed = wafi_http_types::HeaderName::from_bytes(header.as_bytes());
                ensure!(
                    parsed.is_ok(),
                    "upstream_auth.header: {header} is not a header name"
                );
                let lower = header.to_ascii_lowercase();
                ensure!(
                    !matches!(
                        lower.as_str(),
                        "host" | "content-length" | "transfer-encoding" | "connection" | "te"
                    ) && !lower.starts_with("x-forwarded-"),
                    "upstream_auth.header: {header} cannot carry credentials"
                );
                ensure!(
                    scheme
                        .as_deref()
                        .is_none_or(|s| s.bytes().all(|b| b.is_ascii_graphic())),
                    "upstream_auth.scheme must be one word"
                );
                ensure!(
                    key_file.is_file(),
                    "upstream_auth.key_file {} is not a file",
                    key_file.display()
                );
            }
            UpstreamAuth::Oauth {
                token_url,
                client_id,
                client_secret_file,
                params,
                client_auth,
                private_key_file,
                certificate_file,
                signing_alg,
                ..
            } => {
                match client_auth {
                    ClientAuth::PrivateKeyJwt => {
                        ensure!(
                            client_secret_file.is_none(),
                            "upstream_auth: private_key_jwt uses private_key_file, not client_secret_file"
                        );
                        let key = private_key_file
                            .as_ref()
                            .context("upstream_auth: private_key_jwt needs private_key_file")?;
                        for file in std::iter::once(key).chain(certificate_file) {
                            ensure!(
                                file.is_file(),
                                "upstream_auth: {} is not a file",
                                file.display()
                            );
                        }
                        ensure!(
                            signing_alg
                                .as_deref()
                                .is_none_or(|a| SIGNING_ALGS.contains(&a)),
                            "upstream_auth.signing_alg: one of {}",
                            SIGNING_ALGS.join(", ")
                        );
                    }
                    _ => {
                        let secret = client_secret_file
                            .as_ref()
                            .context("upstream_auth: client_secret_file is needed (or client_auth = \"private_key_jwt\")")?;
                        ensure!(
                            secret.is_file(),
                            "upstream_auth.client_secret_file {} is not a file",
                            secret.display()
                        );
                        ensure!(
                            private_key_file.is_none() && certificate_file.is_none(),
                            "upstream_auth: private_key_file is for client_auth = \"private_key_jwt\""
                        );
                    }
                }
                let url: wafi_http_types::Uri = token_url
                    .parse()
                    .with_context(|| format!("upstream_auth.token_url {token_url}"))?;
                // The client secret goes there: TLS, except on this machine.
                let local = match url.host() {
                    Some("localhost") => true,
                    Some(host) => host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback()),
                    None => false,
                };
                ensure!(
                    url.scheme_str() == Some("https")
                        || (url.scheme_str() == Some("http") && local),
                    "upstream_auth.token_url must be https:// (http:// only on loopback)"
                );
                ensure!(!client_id.is_empty(), "upstream_auth.client_id is empty");
                for key in params.keys() {
                    ensure!(
                        !matches!(
                            key.as_str(),
                            "grant_type"
                                | "client_id"
                                | "client_secret"
                                | "scope"
                                | "client_assertion"
                                | "client_assertion_type"
                        ),
                        "upstream_auth.params: {key} is set by the gateway"
                    );
                }
            }
            UpstreamAuth::ManagedIdentity { resource, .. } => {
                ensure!(!resource.is_empty(), "upstream_auth.resource is empty");
            }
        }
    }
    // Each TLS setting must reach an https:// upstream.
    let mut uses: Vec<(&UpstreamTls, &[String])> = Vec::new();
    if let Some(tls) = &site.upstream_tls {
        uses.push((tls, &site.upstreams));
    }
    for route in &site.routes {
        if let Some(tls) = route.upstream_tls.as_ref().or(site.upstream_tls.as_ref()) {
            uses.push((tls, &route.upstreams));
        }
    }
    for tls in site
        .upstream_tls
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.upstream_tls.as_ref()))
    {
        tls.check()?;
        let reaches = uses
            .iter()
            .filter(|(t, _)| std::ptr::eq(*t, tls))
            .any(|(_, ups)| ups.iter().any(|u| u.starts_with("https://")));
        ensure!(reaches, "upstream_tls applies to no https:// upstream");
    }
    Ok(())
}
