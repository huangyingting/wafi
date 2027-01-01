//! Delivery of security audit events to SIEMs: Azure Monitor (Logs
//! Ingestion API, so Microsoft Sentinel can use them), Splunk HTTP Event
//! Collector, any HTTP endpoint taking JSON, or a syslog collector
//! (RFC 5424; CEF, LEEF or JSON). Events to HTTP are batched (500 or every 5
//! seconds) and compressed; syslog sends them as they come. Sends are
//! retried; when a destination stays down, events are dropped and counted
//! rather than slowing requests. An `alert_webhook` turns events into
//! aggregated alerts instead ([`super::alerting`]).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use wafi_common::json;
use wafi_common::json::Value;

use super::alerting::{self, AlertOptions};
use super::audit::SecurityEvent;

const BATCH: usize = 500;
const FLUSH: Duration = Duration::from_secs(5);
/// Logs Ingestion accepts 1 MB per call; leave room.
const MAX_BODY: usize = 900 * 1024;
const QUEUE: usize = 20_000;
/// Syslog's facility for security events: local0, which CEF collectors take.
const FACILITY: u8 = 16;
/// Longest CEF field value (the events' own are clipped shorter).
const CEF_VALUE: usize = 1024;
/// Longest a syslog connection or write may take.
const SYSLOG_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ExporterConfig {
    /// Azure Monitor Logs Ingestion API with the VM's managed identity
    /// (needs Monitoring Metrics Publisher on the data collection rule).
    AzureMonitor {
        name: Option<String>,
        /// Data collection endpoint or the DCR's logs ingestion endpoint.
        endpoint: String,
        dcr_immutable_id: String,
        /// e.g. Custom-WaFiSecurity_CL
        stream: String,
        /// User-assigned identity (client ID).
        client_id: Option<String>,
        /// Only these actions (block, rate_limit, ban, ...); all by default.
        actions: Option<Vec<String>>,
        /// Longest wait before a partial batch is sent (default 5).
        flush_secs: Option<u64>,
    },
    Http {
        name: Option<String>,
        url: String,
        #[serde(default)]
        format: HttpFormat,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Sent as `Authorization: Bearer` (Splunk: `Splunk <token>`).
        token_file: Option<PathBuf>,
        #[serde(default = "yes")]
        gzip: bool,
        actions: Option<Vec<String>>,
        flush_secs: Option<u64>,
    },
    /// A syslog collector (RFC 5424): one message an event, as CEF, LEEF or
    /// the event's JSON.
    Syslog {
        name: Option<String>,
        /// `host:port`, an IPv6 address in brackets.
        address: String,
        #[serde(default)]
        transport: SyslogTransport,
        #[serde(default)]
        format: SyslogFormat,
        /// TLS: trust only the CA certificates in this PEM file, instead of
        /// the platform's.
        ca_file: Option<PathBuf>,
        actions: Option<Vec<String>>,
    },
    /// Alerts to a webhook: events counted by source, action and site, one
    /// signed alert a window, with a cooldown and a rate limit
    /// ([`super::alerting`]).
    AlertWebhook {
        name: Option<String>,
        url: String,
        /// The HMAC-SHA256 signing key, at least 16 bytes.
        secret_file: PathBuf,
        /// Actions counted toward `threshold` (block, ban and rate_limit by
        /// default).
        actions: Option<Vec<String>>,
        /// Events in one window that make an alert (default 50).
        threshold: Option<u64>,
        /// Default 60.
        window_secs: Option<u64>,
        /// Shortest time between two alerts of one kind, site and action
        /// (default 300).
        cooldown_secs: Option<u64>,
        /// Default 10.
        max_per_minute: Option<u32>,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransport {
    /// TLS over TCP, octet-counted (RFC 5425).
    #[default]
    Tls,
    /// TCP, octet-counted (RFC 6587); in clear.
    Tcp,
    /// One datagram an event (RFC 5426); in clear, and lost unnoticed.
    Udp,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyslogFormat {
    /// ArcSight Common Event Format.
    #[default]
    Cef,
    /// IBM QRadar's Log Event Extended Format (LEEF 1.0, tab-separated).
    Leef,
    /// The event's JSON, as in the audit log.
    Json,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HttpFormat {
    /// A JSON array of events.
    #[default]
    JsonArray,
    /// One JSON event per line.
    Ndjson,
    /// Splunk HTTP Event Collector (`/services/collector/event`).
    SplunkHec,
    /// OTLP/HTTP logs in JSON (`/v1/logs`): a log record an event.
    Otlp,
}

fn otlp_record(event: &SecurityEvent) -> Value {
    // WARN, or INFO for what was let through.
    let severity = match event.action.as_str() {
        "block" | "ban" | "rate_limit" | "challenge" => 13,
        _ => 9,
    };
    let fields = wafi_common::json::to_value(event).unwrap_or_default();
    crate::otlp::log_record(event.ts, severity, "wafi.security", &fields)
}

fn yes() -> bool {
    true
}

impl ExporterConfig {
    pub fn name(&self) -> String {
        match self {
            ExporterConfig::AzureMonitor { name, .. } => {
                name.clone().unwrap_or_else(|| "azure_monitor".into())
            }
            ExporterConfig::Http { name, format, .. } => {
                name.clone().unwrap_or_else(|| match format {
                    HttpFormat::SplunkHec => "splunk".into(),
                    HttpFormat::Otlp => "otlp".into(),
                    _ => "http".into(),
                })
            }
            ExporterConfig::Syslog { name, .. } => name.clone().unwrap_or_else(|| "syslog".into()),
            ExporterConfig::AlertWebhook { name, .. } => {
                name.clone().unwrap_or_else(|| "alert_webhook".into())
            }
        }
    }

    /// The events the exporter is given.
    fn actions(&self) -> Option<&Vec<String>> {
        match self {
            ExporterConfig::AzureMonitor { actions, .. }
            | ExporterConfig::Http { actions, .. }
            | ExporterConfig::Syslog { actions, .. } => actions.as_ref(),
            // Alerts read every event: some alert whatever `actions` says.
            ExporterConfig::AlertWebhook { .. } => None,
        }
    }

    fn alert_options(&self) -> Option<anyhow::Result<AlertOptions>> {
        let ExporterConfig::AlertWebhook {
            actions,
            threshold,
            window_secs,
            cooldown_secs,
            max_per_minute,
            ..
        } = self
        else {
            return None;
        };
        Some(AlertOptions::new(
            actions.as_deref(),
            *threshold,
            *window_secs,
            *cooldown_secs,
            *max_per_minute,
        ))
    }

    fn flush_interval(&self) -> Duration {
        match self {
            ExporterConfig::AzureMonitor { flush_secs, .. }
            | ExporterConfig::Http { flush_secs, .. } => {
                flush_secs.map_or(FLUSH, |s| Duration::from_secs(s.max(1)))
            }
            ExporterConfig::Syslog { .. } | ExporterConfig::AlertWebhook { .. } => FLUSH,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            ExporterConfig::AzureMonitor {
                endpoint,
                dcr_immutable_id,
                stream,
                ..
            } => {
                validate_exporter_url(endpoint, "exporter endpoint")?;
                anyhow::ensure!(
                    dcr_immutable_id.starts_with("dcr-")
                        && dcr_immutable_id.len() > 4
                        && dcr_immutable_id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                    "dcr_immutable_id must look like dcr-<id> using only [A-Za-z0-9._-]"
                );
                anyhow::ensure!(
                    (stream.starts_with("Custom-") || stream.starts_with("Microsoft-"))
                        && stream
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                    "stream must look like Custom-<Table>_CL using only [A-Za-z0-9._-]"
                );
            }
            ExporterConfig::Http {
                url, token_file, ..
            } => {
                validate_exporter_url(url, "exporter url")?;
                if let Some(file) = token_file {
                    wafi_common::util::read_secret(file)?;
                }
            }
            ExporterConfig::Syslog {
                address,
                transport,
                ca_file,
                ..
            } => {
                syslog_address(address)?;
                anyhow::ensure!(
                    ca_file.is_none() || *transport == SyslogTransport::Tls,
                    "syslog exporter: ca_file is for transport = \"tls\""
                );
                if *transport == SyslogTransport::Tls {
                    syslog_tls(ca_file.as_deref())?;
                }
            }
            ExporterConfig::AlertWebhook {
                url, secret_file, ..
            } => {
                validate_exporter_url(url, "alert_webhook url")?;
                alerting::signing_key(secret_file)?;
                if let Some(options) = self.alert_options() {
                    options?;
                }
            }
        }
        Ok(())
    }
}

fn validate_exporter_url(raw: &str, label: &str) -> anyhow::Result<()> {
    let parsed =
        wafi_http::url::Url::parse(raw).map_err(|e| anyhow::anyhow!("{label} is invalid: {e}"))?;
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{label} must not contain userinfo"
    );
    anyhow::ensure!(parsed.port() != Some(0), "{label} has invalid port 0");
    let is_loopback = match parsed.host() {
        wafi_http::url::Host::Domain(d) => {
            anyhow::ensure!(
                !crate::is_forbidden_metadata_host(d),
                "{label} cannot target metadata host {d}"
            );
            d == "localhost"
        }
        wafi_http::url::Host::Ipv4(v4) => {
            anyhow::ensure!(
                !crate::is_forbidden_backend_ip(std::net::IpAddr::V4(*v4)),
                "{label} cannot target forbidden IP {v4}"
            );
            v4.is_loopback()
        }
        wafi_http::url::Host::Ipv6(v6) => {
            anyhow::ensure!(
                !crate::is_forbidden_backend_ip(std::net::IpAddr::V6(*v6)),
                "{label} cannot target forbidden IP {v6}"
            );
            v6.is_loopback()
        }
    };
    anyhow::ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback),
        "{label} must use https:// (plain http:// is allowed only for loopback)"
    );
    Ok(())
}

/// An event as Azure Monitor and Sentinel see it: TimeGenerated plus the
/// event's own fields.
fn azure_record(event: &SecurityEvent) -> Value {
    let mut record = wafi_common::json::to_value(event).unwrap_or_default();
    let seconds = event.ts.trunc() as i64;
    let nanos = (event.ts.fract() * 1e9) as u32;
    let time = chrono_like(seconds, nanos);
    record["TimeGenerated"] = Value::String(time);
    record
}

/// RFC 3339 UTC without a date library.
fn chrono_like(seconds: i64, nanos: u32) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        nanos / 1_000_000
    )
}

struct Exporter {
    config: ExporterConfig,
    name: String,
    client: wafi_http::client::Client,
    imds: wafi_http::client::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    bearer: Option<String>,
    sent: wafi_common::metrics::IntCounterVec,
}

impl Exporter {
    /// Request bodies for a batch, each within the size limit, with the
    /// number of events in each.
    fn bodies(&self, events: &[Arc<SecurityEvent>]) -> Vec<(Vec<u8>, u64)> {
        let lines: Vec<Vec<u8>> = events
            .iter()
            .map(|e| {
                let value = match &self.config {
                    ExporterConfig::AzureMonitor { .. } => azure_record(e),
                    ExporterConfig::Http { format: HttpFormat::SplunkHec, .. } => {
                        json!({"time": e.ts, "sourcetype": "wafi:security", "source": "wafi-gateway", "event": e.as_ref()})
                    }
                    ExporterConfig::Http { format: HttpFormat::Otlp, .. } => otlp_record(e),
                    ExporterConfig::Http { .. }
                    | ExporterConfig::Syslog { .. }
                    | ExporterConfig::AlertWebhook { .. } => {
                        wafi_common::json::to_value(e.as_ref()).unwrap_or_default()
                    }
                };
                wafi_common::json::to_vec(&value).unwrap_or_default()
            })
            .collect();
        let otlp = matches!(
            self.config,
            ExporterConfig::Http {
                format: HttpFormat::Otlp,
                ..
            }
        );
        // OTLP's records are a list inside an envelope.
        let array = otlp
            || matches!(
                self.config,
                ExporterConfig::AzureMonitor { .. }
                    | ExporterConfig::Http {
                        format: HttpFormat::JsonArray,
                        ..
                    }
            );
        let mut bodies = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        let mut count = 0;
        for line in lines {
            if !current.is_empty() && current.len() + line.len() + 2 > MAX_BODY {
                bodies.push((std::mem::take(&mut current), count));
                count = 0;
            }
            if !current.is_empty() {
                current.push(if array { b',' } else { b'\n' });
            }
            current.extend(line);
            count += 1;
        }
        if !current.is_empty() {
            bodies.push((current, count));
        }
        if otlp {
            let (prefix, suffix) = crate::otlp::logs_envelope("wafi-gateway");
            for (body, _) in &mut bodies {
                body.splice(0..0, prefix.bytes());
                body.extend_from_slice(suffix.as_bytes());
            }
        } else if array {
            for (body, _) in &mut bodies {
                body.insert(0, b'[');
                body.push(b']');
            }
        }
        bodies
    }

    async fn send(&self, body: Vec<u8>) -> anyhow::Result<()> {
        let (url, gzip) = match &self.config {
            ExporterConfig::AzureMonitor {
                endpoint,
                dcr_immutable_id,
                stream,
                ..
            } => (
                format!(
                    "{}/dataCollectionRules/{dcr_immutable_id}/streams/{stream}?api-version=2023-01-01",
                    endpoint.trim_end_matches('/')
                ),
                true,
            ),
            ExporterConfig::Http { url, gzip, .. } => (url.clone(), *gzip),
            ExporterConfig::Syslog { .. } | ExporterConfig::AlertWebhook { .. } => {
                anyhow::bail!("not an event exporter over HTTP")
            }
        };
        let content_type = match &self.config {
            ExporterConfig::Http {
                format: HttpFormat::Ndjson,
                ..
            } => "application/x-ndjson",
            _ => "application/json",
        };
        let mut request = self.client.post(url).header("content-type", content_type);
        let body = if gzip {
            request = request.header("content-encoding", "gzip");
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(&body)?;
            encoder.finish()?
        } else {
            body
        };
        match &self.config {
            ExporterConfig::AzureMonitor { client_id, .. } => {
                let token = crate::azure::managed_identity_token(
                    &self.imds,
                    "https://monitor.azure.com",
                    client_id.as_deref(),
                    &self.token,
                )
                .await
                .context("managed identity token for Azure Monitor")?;
                request = request.bearer_auth(token);
            }
            ExporterConfig::Http {
                headers, format, ..
            } => {
                for (name, value) in headers {
                    request = request.header(name, value);
                }
                if let Some(token) = &self.bearer {
                    let scheme = if *format == HttpFormat::SplunkHec {
                        "Splunk"
                    } else {
                        "Bearer"
                    };
                    request = request.header("authorization", format!("{scheme} {token}"));
                }
            }
            ExporterConfig::Syslog { .. } | ExporterConfig::AlertWebhook { .. } => {}
        }
        let response = request.body(body).send().await?;
        let status = response.status();
        anyhow::ensure!(
            status.is_success(),
            "{status}: {}",
            response
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(300)
                .collect::<String>()
        );
        Ok(())
    }

    async fn flush(&self, batch: &mut Vec<Arc<SecurityEvent>>) {
        if batch.is_empty() {
            return;
        }
        for (body, count) in self.bodies(batch) {
            let mut delay = Duration::from_secs(1);
            let mut result = "failed";
            for attempt in 1..=3 {
                match self.send(body.clone()).await {
                    Ok(()) => {
                        result = "ok";
                        break;
                    }
                    Err(e) if attempt == 3 => {
                        tracing::warn!(exporter = %self.name, error = %format!("{e:#}"), events = count, "security events could not be exported; dropping them");
                    }
                    Err(_) => {
                        tokio::time::sleep(delay).await;
                        delay *= 4;
                    }
                }
            }
            self.sent
                .with_label_values(&[self.name.as_str(), result])
                .inc_by(count);
        }
        batch.clear();
    }

    async fn run(self, mut rx: mpsc::Receiver<Arc<SecurityEvent>>) {
        let mut batch = Vec::with_capacity(BATCH);
        let period = self.config.flush_interval();
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        loop {
            tokio::select! {
                next = rx.recv() => match next {
                    Some(event) => {
                        batch.push(event);
                        if batch.len() >= BATCH {
                            self.flush(&mut batch).await;
                        }
                    }
                    None => {
                        self.flush(&mut batch).await;
                        return;
                    }
                },
                _ = tick.tick() => self.flush(&mut batch).await,
            }
        }
    }
}

/// The host and port of a syslog `address`: not a metadata service's.
fn syslog_address(address: &str) -> anyhow::Result<(String, u16)> {
    let (host, port) = address
        .rsplit_once(':')
        .context("syslog address must be host:port")?;
    let host = match host.strip_prefix('[') {
        Some(v6) => v6
            .strip_suffix(']')
            .filter(|v6| v6.parse::<Ipv6Addr>().is_ok())
            .context("syslog address: [ must hold an IPv6 address")?,
        None => {
            anyhow::ensure!(
                !host.is_empty()
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
                "syslog address: not a host name or address (IPv6 goes in brackets)"
            );
            host
        }
    };
    let port: u16 = port.parse().context("syslog address: not a port")?;
    anyhow::ensure!(port != 0, "syslog address: port 0");
    match host.parse::<IpAddr>() {
        Ok(ip) => anyhow::ensure!(
            !crate::is_forbidden_backend_ip(ip),
            "syslog address cannot target forbidden IP {ip}"
        ),
        Err(_) => anyhow::ensure!(
            !crate::is_forbidden_metadata_host(host),
            "syslog address cannot target metadata host {host}"
        ),
    }
    Ok((host.to_string(), port))
}

/// TLS to a syslog collector: the platform's roots, or `ca_file`'s.
fn syslog_tls(ca_file: Option<&Path>) -> anyhow::Result<tokio_rustls::TlsConnector> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?;
    let config = match ca_file {
        Some(ca) => {
            let context = || format!("syslog ca_file {}", ca.display());
            let mut roots = rustls::RootCertStore::empty();
            for cert in
                rustls::pki_types::CertificateDer::pem_file_iter(ca).with_context(context)?
            {
                roots
                    .add(cert.with_context(context)?)
                    .with_context(context)?;
            }
            anyhow::ensure!(!roots.is_empty(), "{}: no certificate", context());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        None => builder
            .dangerous()
            .with_custom_certificate_verifier(wafi_http::verifier::platform()?)
            .with_no_client_auth(),
    };
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// A syslog header field: printable ASCII, at most `max` bytes, `-` for none.
fn header_field(s: &str, max: usize) -> String {
    let field: String = s.chars().filter(char::is_ascii_graphic).take(max).collect();
    if field.is_empty() { "-".into() } else { field }
}

/// A character that would break a CEF line: a control, or one some readers
/// take as a line break.
fn breaks(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

fn clip_to(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// A CEF header field: `\\` and `|` escaped, breaks blanked.
fn cef_header(out: &mut String, s: &str) {
    for c in clip_to(s, CEF_VALUE).chars() {
        match c {
            '\\' | '|' => {
                out.push('\\');
                out.push(c);
            }
            c if breaks(c) => out.push(' '),
            c => out.push(c),
        }
    }
}

/// A CEF extension value: `\\`, `=` and line ends escaped, so that nothing
/// a client writes starts another field or line.
fn cef_value(out: &mut String, s: &str) {
    for c in clip_to(s, CEF_VALUE).chars() {
        match c {
            '\\' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if breaks(c) => out.push(' '),
            c => out.push(c),
        }
    }
}

/// An event's severity in CEF's and LEEF's 0 to 10.
fn siem_severity(event: &SecurityEvent) -> u8 {
    match event.action.as_str() {
        "ban" => 8,
        "block" => 7,
        "detect" | "rate_limit" | "would_block" => 5,
        "challenge" => 4,
        "allow" => 1,
        _ => 3,
    }
}

/// What an event is an instance of: its rule, else its first WAF rule.
fn signature(event: &SecurityEvent) -> &str {
    event
        .rule
        .as_deref()
        .or(event.waf_rules.first().map(String::as_str))
        .unwrap_or(&event.source)
}

fn request_target(event: &SecurityEvent) -> String {
    match &event.query {
        Some(query) => format!("{}?{query}", event.path),
        None => event.path.clone(),
    }
}

/// An event as one CEF line.
fn cef(event: &SecurityEvent) -> String {
    let severity = siem_severity(event);
    let signature = signature(event);
    let mut out = String::with_capacity(512);
    out.push_str(concat!(
        "CEF:0|WaFi|Gateway|",
        env!("CARGO_PKG_VERSION"),
        "|"
    ));
    cef_header(&mut out, signature);
    out.push('|');
    cef_header(&mut out, &format!("{} {}", event.source, event.action));
    let _ = write!(out, "|{severity}|rt={}", (event.ts * 1000.0) as u64);
    let request = request_target(event);
    let status = (event.status != 0).then(|| event.status.to_string());
    let asn = event.asn.map(|a| a.to_string());
    let rules = event.waf_rules.join(",");
    let fields: [(&str, Option<&str>, Option<&str>); 18] = [
        ("externalId", None, Some(&event.request_id)),
        ("src", None, Some(&event.client_ip)),
        ("act", None, Some(&event.action)),
        ("cat", None, Some(&event.source)),
        ("outcome", None, status.as_deref()),
        ("requestMethod", None, Some(&event.method)),
        ("request", None, Some(&request)),
        ("dhost", None, Some(&event.host)),
        (
            "requestClientApplication",
            None,
            event.user_agent.as_deref(),
        ),
        ("suser", None, event.operator.as_deref()),
        ("cs1", Some("site"), event.site.as_deref()),
        ("cs2", Some("route"), event.route.as_deref()),
        ("cs3", Some("wafRules"), Some(&rules)),
        ("cs4", Some("ja4"), event.ja4.as_deref()),
        ("cs5", Some("country"), event.country.as_deref()),
        ("cs6", Some("profile"), event.profile.as_deref()),
        ("cn1", Some("asn"), asn.as_deref()),
        ("msg", None, event.detail.as_deref()),
    ];
    for (key, label, value) in fields {
        let Some(value) = value.filter(|v| !v.is_empty()) else {
            continue;
        };
        if let Some(label) = label {
            let _ = write!(out, " {key}Label={label}");
        }
        let _ = write!(out, " {key}=");
        cef_value(&mut out, value);
    }
    out
}

/// A LEEF header field: `|`, which has no escape, becomes `_`, breaks a
/// space.
fn leef_header(out: &mut String, s: &str) {
    for c in clip_to(s, CEF_VALUE).chars() {
        match c {
            '|' => out.push('_'),
            c if breaks(c) => out.push(' '),
            c => out.push(c),
        }
    }
}

/// A LEEF attribute value. A tab ends an attribute and LEEF escapes
/// nothing, so every control character becomes a space.
fn leef_value(out: &mut String, s: &str) {
    for c in clip_to(s, CEF_VALUE).chars() {
        out.push(if breaks(c) { ' ' } else { c });
    }
}

/// An event as one LEEF 1.0 line.
fn leef(event: &SecurityEvent) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(concat!(
        "LEEF:1.0|WaFi|Gateway|",
        env!("CARGO_PKG_VERSION"),
        "|"
    ));
    leef_header(&mut out, signature(event));
    let _ = write!(
        out,
        "|devTime={}\tsev={}",
        (event.ts * 1000.0) as u64,
        siem_severity(event)
    );
    let url = request_target(event);
    let status = (event.status != 0).then(|| event.status.to_string());
    let asn = event.asn.map(|a| a.to_string());
    let rules = event.waf_rules.join(",");
    let fields: [(&str, Option<&str>); 17] = [
        ("requestId", Some(&event.request_id)),
        ("src", Some(&event.client_ip)),
        ("act", Some(&event.action)),
        ("cat", Some(&event.source)),
        ("status", status.as_deref()),
        ("requestMethod", Some(&event.method)),
        ("url", Some(&url)),
        ("dhost", Some(&event.host)),
        ("userAgent", event.user_agent.as_deref()),
        ("usrName", event.operator.as_deref()),
        ("site", event.site.as_deref()),
        ("route", event.route.as_deref()),
        ("wafRules", Some(&rules)),
        ("ja4", event.ja4.as_deref()),
        ("country", event.country.as_deref()),
        ("profile", event.profile.as_deref()),
        ("asn", asn.as_deref()),
    ];
    let detail = [("msg", event.detail.as_deref())];
    for (key, value) in fields.into_iter().chain(detail) {
        if let Some(value) = value.filter(|v| !v.is_empty()) {
            let _ = write!(out, "\t{key}=");
            leef_value(&mut out, value);
        }
    }
    out
}

/// An RFC 5424 message of an event.
fn syslog_message(
    event: &SecurityEvent,
    format: SyslogFormat,
    hostname: &str,
    pid: u32,
) -> Vec<u8> {
    let severity = match event.action.as_str() {
        "block" | "ban" => 4,
        "rate_limit" | "challenge" => 5,
        _ => 6,
    };
    let seconds = event.ts.trunc() as i64;
    let nanos = (event.ts.fract() * 1e9) as u32;
    let mut out = format!(
        "<{}>1 {} {hostname} wafi {pid} {} - ",
        FACILITY * 8 + severity,
        chrono_like(seconds, nanos),
        header_field(&event.action, 32),
    )
    .into_bytes();
    match format {
        SyslogFormat::Cef => out.extend_from_slice(cef(event).as_bytes()),
        SyslogFormat::Leef => out.extend_from_slice(leef(event).as_bytes()),
        // JSON escapes every control character.
        SyslogFormat::Json => out.extend(wafi_common::json::to_vec(event).unwrap_or_default()),
    }
    out
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

enum Link {
    Stream(Box<dyn Stream>),
    Udp(tokio::net::UdpSocket),
}

/// Whether the collector closed the connection (an idle timeout, a
/// restart): a write would seem to succeed and be lost.
async fn closed(stream: &mut Box<dyn Stream>) -> bool {
    std::future::poll_fn(|cx| {
        let mut bytes = [0u8; 64];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        std::task::Poll::Ready(
            match std::pin::Pin::new(&mut **stream).poll_read(cx, &mut read) {
                std::task::Poll::Ready(Ok(())) => read.filled().is_empty(),
                std::task::Poll::Ready(Err(_)) => true,
                std::task::Poll::Pending => false,
            },
        )
    })
    .await
}

struct Syslog {
    name: String,
    host: String,
    port: u16,
    transport: SyslogTransport,
    format: SyslogFormat,
    tls: Option<tokio_rustls::TlsConnector>,
    hostname: String,
    sent: wafi_common::metrics::IntCounterVec,
}

impl Syslog {
    async fn connect(&self) -> anyhow::Result<Link> {
        use wafi_http::client::Resolve;
        let ips = crate::SafeBackendDnsResolver.resolve(&self.host).await?;
        let addrs: Vec<SocketAddr> = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, self.port))
            .collect();
        if self.transport == SyslogTransport::Udp {
            let addr = *addrs.first().context("no address")?;
            let local: SocketAddr = if addr.is_ipv4() {
                (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let socket = tokio::net::UdpSocket::bind(local).await?;
            socket.connect(addr).await?;
            return Ok(Link::Udp(socket));
        }
        let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
        tcp.set_nodelay(true)?;
        Ok(Link::Stream(match &self.tls {
            Some(tls) => {
                let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                    .context("syslog host is not a TLS name")?;
                Box::new(tls.connect(name, tcp).await?)
            }
            None => Box::new(tcp),
        }))
    }

    /// Write `messages` over `link`, connecting first where needed. UDP:
    /// how many datagrams could not be sent; streams: all of them or an
    /// error.
    async fn write(&self, link: &mut Option<Link>, messages: &[Vec<u8>]) -> anyhow::Result<u64> {
        if let Some(Link::Stream(stream)) = link
            && closed(stream).await
        {
            *link = None;
        }
        if link.is_none() {
            let connected = tokio::time::timeout(SYSLOG_TIMEOUT, self.connect()).await;
            *link = Some(connected.context("connect timed out")??);
        }
        match link.as_mut().expect("connected above") {
            Link::Udp(socket) => {
                let mut failed = 0;
                for message in messages {
                    failed += u64::from(socket.send(message).await.is_err());
                }
                Ok(failed)
            }
            Link::Stream(stream) => {
                let mut frames = Vec::new();
                for message in messages {
                    let _ = write!(frames, "{} ", message.len());
                    frames.extend_from_slice(message);
                }
                tokio::time::timeout(SYSLOG_TIMEOUT, async {
                    stream.write_all(&frames).await?;
                    stream.flush().await
                })
                .await
                .context("write timed out")??;
                Ok(0)
            }
        }
    }

    async fn send(&self, link: &mut Option<Link>, messages: &[Vec<u8>]) {
        let count = messages.len() as u64;
        let mut delay = Duration::from_secs(1);
        for attempt in 1..=3 {
            match self.write(link, messages).await {
                Ok(failed) => {
                    self.sent
                        .with_label_values(&[self.name.as_str(), "ok"])
                        .inc_by(count - failed);
                    if failed > 0 {
                        self.sent
                            .with_label_values(&[self.name.as_str(), "failed"])
                            .inc_by(failed);
                    }
                    return;
                }
                Err(e) => {
                    *link = None;
                    if attempt == 3 {
                        tracing::warn!(exporter = %self.name, error = %format!("{e:#}"), events = count, "security events could not be exported; dropping them");
                    } else {
                        tokio::time::sleep(delay).await;
                        delay *= 4;
                    }
                }
            }
        }
        self.sent
            .with_label_values(&[self.name.as_str(), "failed"])
            .inc_by(count);
    }

    async fn run(self, mut rx: mpsc::Receiver<Arc<SecurityEvent>>) {
        let pid = std::process::id();
        let mut link = None;
        let mut batch = Vec::with_capacity(BATCH);
        while rx.recv_many(&mut batch, BATCH).await > 0 {
            let messages: Vec<Vec<u8>> = batch
                .drain(..)
                .map(|e| syslog_message(&e, self.format, &self.hostname, pid))
                .collect();
            self.send(&mut link, &messages).await;
        }
    }
}

/// An exporter's action filter and queue.
type Queue = (Option<Vec<String>>, mpsc::Sender<Arc<SecurityEvent>>);

/// Senders feeding each exporter's task.
pub struct Exporters {
    queues: Vec<Queue>,
    dropped: wafi_common::metrics::IntCounter,
}

impl Exporters {
    pub fn spawn(
        configs: &[ExporterConfig],
        metrics: &crate::metrics::Metrics,
    ) -> anyhow::Result<Self> {
        let mut queues = Vec::new();
        for config in configs {
            config.validate()?;
            if let ExporterConfig::AlertWebhook {
                url, secret_file, ..
            } = config
                && let Some(options) = config.alert_options()
            {
                let webhook = alerting::Webhook {
                    name: config.name(),
                    url: url.clone(),
                    key: alerting::signing_key(secret_file)?,
                    client: wafi_http::client::Client::builder()
                        .redirect(wafi_http::client::Redirect::none())
                        .no_proxy()
                        .dns_resolver(Arc::new(crate::SafeBackendDnsResolver))
                        .timeout(Duration::from_secs(10))
                        .build()?,
                    sent: metrics.security_exported.clone(),
                };
                let aggregator = alerting::Aggregator::new(options?, hostname());
                let (tx, rx) = mpsc::channel(QUEUE);
                tokio::spawn(webhook.run(aggregator, rx));
                queues.push((None, tx));
                continue;
            }
            if let ExporterConfig::Syslog {
                address,
                transport,
                format,
                ca_file,
                ..
            } = config
            {
                let (host, port) = syslog_address(address)?;
                let tls = match transport {
                    SyslogTransport::Tls => Some(syslog_tls(ca_file.as_deref())?),
                    _ => None,
                };
                let exporter = Syslog {
                    name: config.name(),
                    host,
                    port,
                    transport: *transport,
                    format: *format,
                    tls,
                    hostname: header_field(&hostname(), 255),
                    sent: metrics.security_exported.clone(),
                };
                let (tx, rx) = mpsc::channel(QUEUE);
                tokio::spawn(exporter.run(rx));
                queues.push((config.actions().cloned(), tx));
                continue;
            }
            let bearer = match config {
                ExporterConfig::Http {
                    token_file: Some(f),
                    ..
                } => Some(wafi_common::util::read_secret(f)?),
                _ => None,
            };
            let exporter = Exporter {
                name: config.name(),
                config: config.clone(),
                client: wafi_http::client::Client::builder()
                    .redirect(wafi_http::client::Redirect::none())
                    .no_proxy()
                    .dns_resolver(Arc::new(crate::SafeBackendDnsResolver))
                    .timeout(Duration::from_secs(30))
                    .build()?,
                imds: wafi_http::client::Client::builder()
                    .redirect(wafi_http::client::Redirect::none())
                    .no_proxy()
                    .build()?,
                token: tokio::sync::Mutex::new(None),
                bearer,
                sent: metrics.security_exported.clone(),
            };
            let (tx, rx) = mpsc::channel(QUEUE);
            tokio::spawn(exporter.run(rx));
            queues.push((config.actions().cloned(), tx));
        }
        Ok(Self {
            queues,
            dropped: metrics.audit_dropped.clone(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    pub fn send(&self, event: &Arc<SecurityEvent>) {
        for (actions, tx) in &self.queues {
            if actions
                .as_ref()
                .is_some_and(|a| !a.iter().any(|x| *x == event.action))
            {
                continue;
            }
            if tx.try_send(event.clone()).is_err() {
                self.dropped.inc();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(chrono_like(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            chrono_like(1_798_000_000, 123_000_000),
            "2026-12-23T04:26:40.123Z"
        );
        assert_eq!(chrono_like(951_782_400, 0), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn export_urls_and_sentinel_ids_are_validated() {
        assert!(validate_exporter_url("https://logs.example.com/ingest", "webhook").is_ok());
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/v1",
            "https://user:pass@logs.example.com/ingest",
            "https://logs.example.com:0/ingest",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_exporter_url(bad, "webhook").is_err(),
                "expected rejection for export URL: {bad}"
            );
        }
        let azure = |dcr: &str, stream: &str| ExporterConfig::AzureMonitor {
            name: None,
            endpoint: "https://dce.eastus-1.ingest.monitor.azure.com".into(),
            dcr_immutable_id: dcr.into(),
            stream: stream.into(),
            client_id: None,
            actions: None,
            flush_secs: None,
        };
        assert!(azure("dcr-abc_123", "Custom-Wafi_CL").validate().is_ok());
        for (dcr, stream) in [
            ("dcr-../evil", "Custom-Wafi_CL"),
            ("dcr-a/b", "Custom-Wafi_CL"),
            ("dcr-abc", "Custom-Wafi?x=1"),
            ("dcr-abc", "Custom-Wafi#frag"),
        ] {
            assert!(
                azure(dcr, stream).validate().is_err(),
                "expected rejection for dcr={dcr} stream={stream}"
            );
        }
    }

    fn event(action: &str) -> SecurityEvent {
        SecurityEvent {
            ts: 951_782_400.5,
            request_id: "r1".into(),
            action: action.into(),
            source: "waf".into(),
            waf_rules: vec!["942100".into(), "949110".into()],
            status: 403,
            client_ip: "203.0.113.9".into(),
            host: "a.test".into(),
            method: "GET".into(),
            path: "/x|y\\z".into(),
            query: Some("q=1 act=allow".into()),
            user_agent: Some("a\r\nCEF:0|forged\u{2028}b\0c\u{1b}[1m".into()),
            site: Some("app".into()),
            ..Default::default()
        }
    }

    #[test]
    fn cef_lets_no_value_start_a_field_or_a_line() {
        let line = cef(&event("block"));
        assert!(
            !line.chars().any(breaks),
            "a control character or line break: {line:?}"
        );
        assert!(
            line.starts_with("CEF:0|WaFi|Gateway|") && line.contains("|942100|waf block|7|"),
            "{line}"
        );
        assert!(line.contains("|7|rt=951782400500 "), "{line}");
        assert!(
            line.contains(" request=/x|y\\\\z?q\\=1 act\\=allow "),
            "{line}"
        );
        assert!(
            line.contains(" requestClientApplication=a\\r\\nCEF:0|forged b c [1m "),
            "{line}"
        );
        assert!(line.contains(" cs1Label=site cs1=app "), "{line}");
        assert!(
            line.contains(" cs3Label=wafRules cs3=942100,949110"),
            "{line}"
        );
        // Every `=` that ends a key is one of the exporter's own.
        let keys = line.split_once("|7|").unwrap().1;
        let unescaped = keys
            .match_indices('=')
            .filter(|(i, _)| !keys[..*i].ends_with('\\'))
            .count();
        assert_eq!(unescaped, 14, "{keys}");

        let mut header = String::new();
        cef_header(&mut header, "a|b\\c\nd");
        assert_eq!(header, "a\\|b\\\\c d");
    }

    #[test]
    fn leef_lets_no_value_start_an_attribute_or_a_line() {
        let mut e = event("block");
        e.rule = Some("a|b\tc".into());
        e.user_agent = Some("x\ty=1\r\nLEEF:1.0|forged".into());
        let line = leef(&e);
        assert!(
            line.starts_with("LEEF:1.0|WaFi|Gateway|") && line.contains("|a_b c|devTime="),
            "{line}"
        );
        let attributes: Vec<&str> = line.split_once("|a_b c|").unwrap().1.split('\t').collect();
        assert!(
            attributes.iter().all(|a| !a.chars().any(breaks)),
            "{line:?}"
        );
        let keys: Vec<&str> = attributes
            .iter()
            .map(|a| a.split_once('=').unwrap().0)
            .collect();
        assert!(!keys.contains(&"y"), "{keys:?}");
        assert!(attributes.contains(&"sev=7"), "{line}");
        assert!(
            attributes.contains(&"userAgent=x y=1  LEEF:1.0|forged"),
            "{line}"
        );
        let text = String::from_utf8(syslog_message(&e, SyslogFormat::Leef, "gw", 1)).unwrap();
        assert!(text.contains(" block - LEEF:1.0|"), "{text}");
    }

    #[test]
    fn syslog_messages_are_rfc5424() {
        let text = String::from_utf8(syslog_message(
            &event("block"),
            SyslogFormat::Cef,
            "gw-1",
            42,
        ))
        .unwrap();
        assert!(
            text.starts_with("<132>1 2000-02-29T00:00:00.500Z gw-1 wafi 42 block - CEF:0|"),
            "{text}"
        );
        let json = syslog_message(&event("detect"), SyslogFormat::Json, "gw", 1);
        let text = String::from_utf8(json).unwrap();
        let (head, body) = text.split_once(" - ").unwrap();
        assert_eq!(head, "<134>1 2000-02-29T00:00:00.500Z gw wafi 1 detect");
        assert!(!body.contains('\n'));
        let value: Value = wafi_common::json::from_str(body).unwrap();
        assert_eq!(value["path"], "/x|y\\z");
        assert_eq!(header_field(" \u{e9}\n", 8), "-");
    }

    #[test]
    fn syslog_addresses_are_validated() {
        for good in [
            "siem.example.com:6514",
            "10.0.0.5:514",
            "127.0.0.1:514",
            "[2001:db8::1]:6514",
        ] {
            assert!(syslog_address(good).is_ok(), "{good}");
        }
        for bad in [
            "siem.example.com",
            "siem.example.com:0",
            "siem.example.com:65536",
            ":514",
            "a b:514",
            "::1:514",
            "[siem]:514",
            "169.254.169.254:514",
            "metadata.google.internal:514",
        ] {
            assert!(syslog_address(bad).is_err(), "{bad}");
        }
        let syslog = |transport| ExporterConfig::Syslog {
            name: None,
            address: "siem.test:6514".into(),
            transport,
            format: SyslogFormat::Cef,
            ca_file: Some("/nonexistent/ca.pem".into()),
            actions: None,
        };
        for transport in [SyslogTransport::Tcp, SyslogTransport::Tls] {
            assert!(syslog(transport).validate().is_err(), "{transport:?}");
        }
    }

    #[tokio::test]
    async fn alert_webhook_posts_a_signed_alert() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-alerts");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("key"), "0123456789abcdef\n").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/alerts", listener.local_addr().unwrap());
        let (tx, mut rx) = mpsc::channel(4);
        let app = wafi_http::router::Router::new().route(
            "/alerts",
            wafi_http::router::post(
                move |headers: wafi_http_types::HeaderMap, body: bytes::Bytes| {
                    let tx = tx.clone();
                    async move {
                        tx.send((headers, body)).await.ok();
                        "ok"
                    }
                },
            ),
        );
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await });
        let config = ExporterConfig::AlertWebhook {
            name: None,
            url,
            secret_file: dir.join("key"),
            actions: None,
            threshold: None,
            window_secs: None,
            cooldown_secs: None,
            max_per_minute: None,
        };
        let exporters = Exporters::spawn(&[config], &crate::metrics::Metrics::new()).unwrap();
        let mut attack = event("on");
        attack.source = "under_attack".into();
        exporters.send(&Arc::new(attack));
        let (headers, body) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let alert: Value = wafi_common::json::from_slice(&body).unwrap();
        assert_eq!(alert["kind"], "under_attack");
        let timestamp = headers["x-wafi-timestamp"].to_str().unwrap();
        let signature = headers["x-wafi-signature"].to_str().unwrap();
        let mac: Vec<u8> = signature
            .strip_prefix("sha256=")
            .unwrap()
            .as_bytes()
            .chunks(2)
            .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
            .collect();
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, b"0123456789abcdef");
        let mut signed = format!("{timestamp}.").into_bytes();
        signed.extend_from_slice(&body);
        aws_lc_rs::hmac::verify(&key, &signed, &mac).unwrap();
    }

    fn spawn(address: String, transport: SyslogTransport, ca_file: Option<PathBuf>) -> Exporters {
        let config = ExporterConfig::Syslog {
            name: None,
            address,
            transport,
            format: SyslogFormat::Cef,
            ca_file,
            actions: Some(vec!["block".into()]),
        };
        Exporters::spawn(&[config], &crate::metrics::Metrics::new()).unwrap()
    }

    /// One octet-counted message.
    async fn frame(stream: &mut (impl AsyncRead + Unpin)) -> String {
        use tokio::io::AsyncReadExt;
        let mut length = 0;
        loop {
            match stream.read_u8().await.unwrap() {
                b' ' => break,
                digit => length = length * 10 + usize::from(digit - b'0'),
            }
        }
        let mut message = vec![0; length];
        stream.read_exact(&mut message).await.unwrap();
        String::from_utf8(message).unwrap()
    }

    fn sent(exporters: &Exporters, action: &str, request_id: &str) {
        let mut event = event(action);
        event.request_id = request_id.into();
        exporters.send(&Arc::new(event));
    }

    #[tokio::test]
    async fn syslog_over_tcp_reconnects_when_the_collector_closes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let exporters = spawn(address, SyslogTransport::Tcp, None);
        sent(&exporters, "detect", "filtered");
        sent(&exporters, "block", "first");
        let (mut conn, _) = listener.accept().await.unwrap();
        assert!(frame(&mut conn).await.contains("externalId=first "));
        drop(conn);
        tokio::time::sleep(Duration::from_millis(100)).await;
        sent(&exporters, "block", "second");
        let (mut conn, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(frame(&mut conn).await.contains("externalId=second "));
    }

    #[tokio::test]
    async fn syslog_over_udp_sends_one_datagram_an_event() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let exporters = spawn(address, SyslogTransport::Udp, None);
        sent(&exporters, "block", "one");
        sent(&exporters, "block", "two");
        let mut buf = vec![0; 65_536];
        for id in ["one", "two"] {
            let n = tokio::time::timeout(Duration::from_secs(10), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let message = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(message.starts_with("<132>1 "), "{message}");
            assert!(message.contains(&format!("externalId={id} ")), "{message}");
        }
    }

    #[tokio::test]
    async fn syslog_over_tls_verifies_the_collector() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-syslog");
        std::fs::create_dir_all(&dir).unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(dir.join("ca.pem"), generated.cert.pem()).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(generated.signing_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let exporters = spawn(
            format!("localhost:{port}"),
            SyslogTransport::Tls,
            Some(dir.join("ca.pem")),
        );
        sent(&exporters, "block", "secret");
        let (tcp, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut conn = acceptor.accept(tcp).await.unwrap();
        assert!(frame(&mut conn).await.contains("externalId=secret "));
    }
}
