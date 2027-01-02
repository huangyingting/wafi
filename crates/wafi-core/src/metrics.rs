//! Prometheus metrics of the core. Extensions register theirs in the same
//! registry (`registry`), so every metric keeps its `wafi_gateway_` name.
//! Labels are restricted to bounded sets (sites, rules, status codes);
//! per-caller analytics belong in the request log.

use wafi_common::metrics::{
    Collector, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts,
    Registry,
};

pub struct Metrics {
    /// Metrics named `wafi_gateway_*`; extensions register theirs here.
    pub registry: Registry,
    /// Process-wide collectors that carry their full names.
    pub shared: Registry,
    pub rejected: IntCounterVec,
    pub log_dropped: IntCounter,
    pub upstream_healthy: IntGaugeVec,
    pub cache_lookups: IntCounterVec,
    pub cache_bytes: IntGaugeVec,
    pub trace_dropped: IntCounterVec,
    pub upstream_retries: IntCounterVec,
    pub upstream_retries_refused: IntCounterVec,
    pub mirrored: IntCounterVec,
    pub bulkhead_rejected: IntCounterVec,
    /// Mirrored requests of tap sites, by site and what they would have met
    /// inline.
    pub tap_requests: IntCounterVec,
    pub upstream_circuit_trips: IntCounterVec,
    pub body_budget_bytes: IntGauge,
    pub connections_rejected: IntCounter,
    pub connections_closed: IntCounterVec,
    pub overload_level: IntGauge,
    pub overload_reading: IntGaugeVec,
    pub overload_actions: IntCounterVec,
    pub waf: IntCounterVec,
    pub waf_rules: IntCounterVec,
    pub site_requests: IntCounterVec,
    pub security_decisions: IntCounterVec,
    pub security_rule_matches: IntCounterVec,
    pub security_reloads: IntCounterVec,
    pub audit_dropped: IntCounter,
    pub redis_errors: IntCounter,
    pub redis_unshared: IntGauge,
    pub redis_circuit_open: IntGauge,
    pub security_exported: IntCounterVec,
    pub response_leak_scans: IntCounterVec,
    pub response_leak_findings: IntCounterVec,
    pub csp_reports: IntCounterVec,
    pub logins: IntCounterVec,
    pub leaked_passwords: IntCounterVec,
    pub leaked_check_errors: IntCounterVec,
    pub login_detections: IntCounterVec,
    pub login_actions: IntCounterVec,
    /// The listeners' certificates, for their expiry gauge.
    pub(crate) certificates: std::sync::Arc<crate::edge::Inventories>,
    pub tls_handshakes: IntCounterVec,
    pub acme_issuance: IntCounterVec,
    pub tcp_connections: IntCounterVec,
    pub tcp_active: IntGaugeVec,
    pub tcp_bytes: IntCounterVec,
    pub tcp_upstream_trips: IntCounterVec,
    pub tcp_upstream_healthy: IntGaugeVec,
    pub tcp_session_duration: HistogramVec,
    pub protocol_commands: IntCounterVec,
    pub protocol_blocked: IntCounterVec,
    pub protocol_errors: IntCounterVec,
    pub protocol_slow_commands: IntCounterVec,
    pub fd_budget_used: IntGauge,
    pub fd_budget_limit: IntGauge,
    pub fd_rejected: IntCounterVec,
    pub process_rss_bytes: IntGauge,
    pub rss_pressure_level: IntGauge,
    pub rss_evictions: IntCounter,
    pub rss_shed: IntCounter,
    pub dns_lookups: IntCounterVec,
    pub reputation_signals: IntCounterVec,
    pub reputation_clients: IntGauge,
    pub enforcement: IntCounterVec,
    /// Keys dropped from the bounded tables of limits and counters.
    pub counter_evictions: IntCounterVec,
    pub enforcement_entries: IntGaugeVec,
    pub under_attack: IntGauge,
    pub udp_packets: IntCounterVec,
    pub udp_sessions: IntGaugeVec,
    pub nic_rx_bits: IntGauge,
    pub nic_rx_packets: IntGauge,
    pub nic_rx_dropped: IntGauge,
    pub nic_utilization: IntGauge,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::with_prefix("wafi_gateway");
        let rejected = IntCounterVec::new(
            Opts::new("rejected_total", "Requests rejected before proxying"),
            &["reason"],
        )
        .unwrap();
        let log_dropped = IntCounter::new(
            "request_log_dropped_total",
            "Request log records dropped under pressure",
        )
        .unwrap();
        let upstream_healthy = IntGaugeVec::new(
            Opts::new(
                "upstream_healthy",
                "1 when a proxy upstream passes its health checks",
            ),
            &["site", "upstream"],
        )
        .unwrap();
        let cache_lookups = IntCounterVec::new(
            Opts::new(
                "cache_lookups_total",
                "Response cache lookups by result (hit, miss, expired, stale, revalidated)",
            ),
            &["site", "result"],
        )
        .unwrap();
        let cache_bytes = IntGaugeVec::new(
            Opts::new("cache_bytes", "Memory held by a site's response cache"),
            &["site"],
        )
        .unwrap();
        let trace_dropped = IntCounterVec::new(
            Opts::new("trace_spans_dropped_total", "Trace spans not exported"),
            &["reason"],
        )
        .unwrap();
        let upstream_retries = IntCounterVec::new(
            Opts::new(
                "upstream_retries_total",
                "Requests sent again to an upstream, by reason",
            ),
            &["site", "reason"],
        )
        .unwrap();
        let upstream_retries_refused = IntCounterVec::new(
            Opts::new(
                "upstream_retries_refused_total",
                "Retries not made because the route's retry budget was spent",
            ),
            &["site"],
        )
        .unwrap();
        let mirrored = IntCounterVec::new(
            Opts::new(
                "mirrored_requests_total",
                "Requests copied to a mirror upstream, or not, by result",
            ),
            &["site", "result"],
        )
        .unwrap();
        let bulkhead_rejected = IntCounterVec::new(
            Opts::new(
                "bulkhead_rejected_total",
                "Requests shed by route/upstream bulkheads, adaptive concurrency, or body memory budget",
            ),
            &["site", "scope"],
        )
        .unwrap();
        let upstream_circuit_trips = IntCounterVec::new(
            Opts::new(
                "upstream_circuit_trips_total",
                "Passive circuit breaker ejections per site, upstream, and reason",
            ),
            &["site", "upstream", "reason"],
        )
        .unwrap();
        let body_budget_bytes = IntGauge::new(
            "body_budget_bytes",
            "Bytes currently reserved for concurrently buffered HTTP request bodies",
        )
        .unwrap();
        let connections_rejected = IntCounter::new(
            "connections_rejected_total",
            "Connections refused by global or per-IP connection limits",
        )
        .unwrap();
        let connections_closed = IntCounterVec::new(
            Opts::new(
                "connections_closed_total",
                "Connections closed by the gateway: idle, send_stall, websocket_idle, banned (refused before TLS), h2_flood; stream_stall counts HTTP/2 response streams reset",
            ),
            &["reason"],
        )
        .unwrap();
        let tap_requests = IntCounterVec::new(
            Opts::new(
                "tap_requests_total",
                "Mirrored requests of tap sites: passed, would_block, error or dropped",
            ),
            &["site", "outcome"],
        )
        .unwrap();
        let waf = IntCounterVec::new(
            Opts::new("waf_matches_total", "Requests matched by the WAF, by mode"),
            &["mode"],
        )
        .unwrap();
        let waf_rules = IntCounterVec::new(
            Opts::new("waf_rule_matches_total", "WAF matches by CRS rule"),
            &["rule"],
        )
        .unwrap();
        let site_requests = IntCounterVec::new(
            Opts::new(
                "site_requests_total",
                "Reverse-proxy site requests by site and status",
            ),
            &["site", "status"],
        )
        .unwrap();
        let security_decisions = IntCounterVec::new(
            Opts::new(
                "security_decisions_total",
                "Requests refused by the security layer, by source and action",
            ),
            &["source", "action"],
        )
        .unwrap();
        let security_rule_matches = IntCounterVec::new(
            Opts::new(
                "security_rule_matches_total",
                "Security policy rule matches by rule and action",
            ),
            &["rule", "action"],
        )
        .unwrap();
        let security_reloads = IntCounterVec::new(
            Opts::new(
                "security_reloads_total",
                "Security policy reloads by result",
            ),
            &["result"],
        )
        .unwrap();
        let audit_dropped = IntCounter::new(
            "security_audit_dropped_total",
            "Security audit records dropped under pressure",
        )
        .unwrap();
        let redis_errors = IntCounter::new(
            "security_redis_errors_total",
            "Redis operations that failed or timed out (local state used instead)",
        )
        .unwrap();
        let redis_unshared = IntGauge::new(
            "security_redis_unshared_changes",
            "Bans and other changes made here that Redis has not taken yet",
        )
        .unwrap();
        let redis_circuit_open = IntGauge::new(
            "security_redis_circuit_open",
            "1 while Redis does not answer and is not waited for (local state used)",
        )
        .unwrap();
        let security_exported = IntCounterVec::new(
            Opts::new(
                "security_exported_total",
                "Security events sent to SIEM exporters, by exporter and result",
            ),
            &["exporter", "result"],
        )
        .unwrap();
        let response_leak_scans = IntCounterVec::new(
            Opts::new(
                "response_leak_scans_total",
                "Upstream responses the leak scan read (scanned) or could not decode (undecodable)",
            ),
            &["result"],
        )
        .unwrap();
        let response_leak_findings = IntCounterVec::new(
            Opts::new(
                "response_leak_findings_total",
                "Leaks found in upstream responses, by rule and action",
            ),
            &["rule", "action"],
        )
        .unwrap();
        let csp_reports = IntCounterVec::new(
            Opts::new(
                "csp_reports_total",
                "Violations in client_scripts reports, recorded or ignored",
            ),
            &["result"],
        )
        .unwrap();
        let logins = IntCounterVec::new(
            Opts::new(
                "logins_total",
                "Answered requests to declared login endpoints, by site, kind and outcome",
            ),
            &["site", "kind", "outcome"],
        )
        .unwrap();
        let leaked_passwords = IntCounterVec::new(
            Opts::new(
                "leaked_passwords_total",
                "Leaked or banned passwords at declared login endpoints, by site, kind and action",
            ),
            &["site", "kind", "action"],
        )
        .unwrap();
        let leaked_check_errors = IntCounterVec::new(
            Opts::new(
                "leaked_check_errors_total",
                "Passwords that could not be looked up (let through), by reason",
            ),
            &["reason"],
        )
        .unwrap();
        let login_detections = IntCounterVec::new(
            Opts::new(
                "login_detections_total",
                "Login attacks found (account.detection), by site and detection",
            ),
            &["site", "detection"],
        )
        .unwrap();
        let login_actions = IntCounterVec::new(
            Opts::new(
                "login_actions_total",
                "Logins challenged, delayed or refused (enforced=no: detect mode)",
            ),
            &["site", "action", "enforced"],
        )
        .unwrap();
        let tls_handshakes = IntCounterVec::new(
            Opts::new(
                "tls_handshakes_total",
                "TLS handshakes by listener, result (ok, failed, timeout, refused), version and resumption",
            ),
            &["listener", "result", "version", "resumed"],
        )
        .unwrap();
        let acme_issuance = IntCounterVec::new(
            Opts::new(
                "acme_issuance_total",
                "Certificates ordered from an ACME CA, by result",
            ),
            &["result"],
        )
        .unwrap();
        let tcp_connections = IntCounterVec::new(
            Opts::new(
                "tcp_connections_total",
                "TCP proxy connections by listener and outcome",
            ),
            &["listener", "outcome"],
        )
        .unwrap();
        let tcp_active = IntGaugeVec::new(
            Opts::new("tcp_active_connections", "Open TCP proxy connections"),
            &["listener"],
        )
        .unwrap();
        let tcp_bytes = IntCounterVec::new(
            Opts::new(
                "tcp_bytes_total",
                "Bytes relayed by TCP proxies (upstream: client to upstream)",
            ),
            &["listener", "direction"],
        )
        .unwrap();
        let tcp_upstream_healthy = IntGaugeVec::new(
            Opts::new(
                "tcp_upstream_healthy",
                "1 when a TCP upstream passes its health checks",
            ),
            &["listener", "upstream"],
        )
        .unwrap();
        let tcp_upstream_trips = IntCounterVec::new(
            Opts::new(
                "tcp_upstream_trips_total",
                "TCP upstream circuit-breaker ejections",
            ),
            &["listener", "upstream"],
        )
        .unwrap();
        let tcp_session_duration = HistogramVec::new(
            HistogramOpts::new(
                "tcp_session_duration_seconds",
                "TCP proxy session duration in seconds",
            )
            .buckets(vec![0.01, 0.05, 0.25, 1.0, 5.0, 30.0, 120.0, 600.0, 3600.0]),
            &["listener"],
        )
        .unwrap();
        let protocol_commands = IntCounterVec::new(
            Opts::new(
                "protocol_commands_total",
                "Protocol-aware L4.5 commands/queries observed by listener, protocol, and command class",
            ),
            &["listener", "protocol", "command"],
        )
        .unwrap();
        let protocol_blocked = IntCounterVec::new(
            Opts::new(
                "protocol_blocked_total",
                "Protocol-aware L4.5 commands or handshakes blocked by gateway policy",
            ),
            &["listener", "protocol", "reason"],
        )
        .unwrap();
        let protocol_errors = IntCounterVec::new(
            Opts::new(
                "protocol_errors_total",
                "Protocol-aware L4.5 upstream error responses observed",
            ),
            &["listener", "protocol"],
        )
        .unwrap();
        let protocol_slow_commands = IntCounterVec::new(
            Opts::new(
                "protocol_slow_commands_total",
                "Protocol-aware L4.5 commands exceeding configured slow_command_ms",
            ),
            &["listener", "protocol"],
        )
        .unwrap();
        let fd_budget_used = IntGauge::new(
            "fd_budget_used",
            "Tracked socket file descriptors currently held across L7 and L4 listeners",
        )
        .unwrap();
        let fd_budget_limit = IntGauge::new(
            "fd_budget_limit",
            "Process-wide socket file descriptor admission ceiling (0 = unbounded)",
        )
        .unwrap();
        let fd_rejected = IntCounterVec::new(
            Opts::new(
                "fd_rejected_total",
                "Connections rejected by the global file descriptor admission guard",
            ),
            &["listener"],
        )
        .unwrap();
        let process_rss_bytes = IntGauge::new(
            "process_rss_bytes",
            "Current gateway process resident set size in bytes",
        )
        .unwrap();
        let rss_pressure_level = IntGauge::new(
            "rss_pressure_level",
            "RSS memory pressure level (0 = normal, 1 = soft, 2 = hard)",
        )
        .unwrap();
        let overload_level = IntGauge::new(
            "overload_level",
            "Overload level of [edge.overload] (0 = normal, 1 = high, 2 = critical)",
        )
        .unwrap();
        let overload_reading = IntGaugeVec::new(
            Opts::new(
                "overload_reading_percent",
                "The signals overload protection reads: cpu_stall, cpu_busy, fds, connections",
            ),
            &["signal"],
        )
        .unwrap();
        let overload_actions = IntCounterVec::new(
            Opts::new(
                "overload_actions_total",
                "Overload actions taken: shed, refused_stream, closed_connection, refused_connection",
            ),
            &["action"],
        )
        .unwrap();
        let rss_evictions = IntCounter::new(
            "rss_evictions_total",
            "Response cache eviction passes triggered by the soft RSS watermark",
        )
        .unwrap();
        let rss_shed = IntCounter::new(
            "rss_shed_total",
            "Requests and connections shed by the hard RSS memory watermark",
        )
        .unwrap();
        let dns_lookups = IntCounterVec::new(
            Opts::new(
                "dns_lookups_total",
                "Caching DNS resolver lookups by outcome (hit, stale_hit, miss, error)",
            ),
            &["outcome"],
        )
        .unwrap();
        let reputation_signals = IntCounterVec::new(
            Opts::new(
                "reputation_signals_total",
                "Reputation signals recorded, by signal",
            ),
            &["signal"],
        )
        .unwrap();
        let reputation_clients = IntGauge::new(
            "reputation_clients",
            "Clients with a reputation score on this instance",
        )
        .unwrap();
        let enforcement = IntCounterVec::new(Opts::new("enforcement_total", "Responses the edge escalated to (challenge, rate_limit, throttle, ban, net_ban, asn_flag, ja4_refused)"), &["action", "source"]).unwrap();
        let counter_evictions = IntCounterVec::new(
            Opts::new(
                "counter_evictions_total",
                "Keys dropped from a full table of limits or counters, by table (rule, event, reputation, client, report, path, tcp, udp)",
            ),
            &["table"],
        )
        .unwrap();
        let enforcement_entries = IntGaugeVec::new(
            Opts::new(
                "enforcement_entries",
                "Enforcement in force, by kind (bans, throttles, ja4_bans, asn_flags)",
            ),
            &["kind"],
        )
        .unwrap();
        let under_attack =
            IntGauge::new("under_attack", "1 while the under-attack mode is on").unwrap();
        let udp_packets = IntCounterVec::new(Opts::new("udp_packets_total", "UDP proxy datagrams by result (forwarded, returned, banned, rate_limited, full, not_allowed, error, dns_refused, dns_invalid, dns_truncated)"), &["listener", "result"]).unwrap();
        let udp_sessions = IntGaugeVec::new(
            Opts::new("udp_sessions", "Open UDP proxy sessions"),
            &["listener"],
        )
        .unwrap();
        let nic_rx_bits = IntGauge::new(
            "nic_rx_bits_per_second",
            "Incoming bandwidth on the public interface",
        )
        .unwrap();
        let nic_rx_packets = IntGauge::new(
            "nic_rx_packets_per_second",
            "Incoming packets per second on the public interface",
        )
        .unwrap();
        let nic_rx_dropped = IntGauge::new(
            "nic_rx_dropped_per_second",
            "Incoming packets the interface dropped per second",
        )
        .unwrap();
        let nic_utilization = IntGauge::new(
            "nic_utilization_percent",
            "Share of the link capacity in use, incoming",
        )
        .unwrap();
        let certificates = std::sync::Arc::new(crate::edge::Inventories::default());
        registry
            .register(crate::edge::expiry_gauge(certificates.clone()))
            .unwrap();
        let shared = Registry::new();
        for collector in [
            Box::new(rejected.clone()) as Box<dyn Collector>,
            Box::new(log_dropped.clone()),
            Box::new(upstream_healthy.clone()),
            Box::new(tcp_upstream_healthy.clone()),
            Box::new(cache_lookups.clone()),
            Box::new(cache_bytes.clone()),
            Box::new(trace_dropped.clone()),
            Box::new(upstream_retries.clone()),
            Box::new(upstream_retries_refused.clone()),
            Box::new(mirrored.clone()),
            Box::new(bulkhead_rejected.clone()),
            Box::new(upstream_circuit_trips.clone()),
            Box::new(body_budget_bytes.clone()),
            Box::new(connections_rejected.clone()),
            Box::new(connections_closed.clone()),
            Box::new(waf.clone()),
            Box::new(waf_rules.clone()),
            Box::new(site_requests.clone()),
            Box::new(security_decisions.clone()),
            Box::new(security_rule_matches.clone()),
            Box::new(security_reloads.clone()),
            Box::new(audit_dropped.clone()),
            Box::new(redis_errors.clone()),
            Box::new(redis_unshared.clone()),
            Box::new(redis_circuit_open.clone()),
            Box::new(security_exported.clone()),
            Box::new(response_leak_scans.clone()),
            Box::new(tap_requests.clone()),
            Box::new(response_leak_findings.clone()),
            Box::new(csp_reports.clone()),
            Box::new(logins.clone()),
            Box::new(leaked_passwords.clone()),
            Box::new(login_detections.clone()),
            Box::new(login_actions.clone()),
            Box::new(leaked_check_errors.clone()),
            Box::new(tls_handshakes.clone()),
            Box::new(acme_issuance.clone()),
            Box::new(tcp_connections.clone()),
            Box::new(tcp_active.clone()),
            Box::new(tcp_bytes.clone()),
            Box::new(tcp_upstream_trips.clone()),
            Box::new(tcp_session_duration.clone()),
            Box::new(protocol_commands.clone()),
            Box::new(protocol_blocked.clone()),
            Box::new(protocol_errors.clone()),
            Box::new(protocol_slow_commands.clone()),
            Box::new(fd_budget_used.clone()),
            Box::new(fd_budget_limit.clone()),
            Box::new(fd_rejected.clone()),
            Box::new(process_rss_bytes.clone()),
            Box::new(rss_pressure_level.clone()),
            Box::new(overload_level.clone()),
            Box::new(overload_reading.clone()),
            Box::new(overload_actions.clone()),
            Box::new(rss_evictions.clone()),
            Box::new(rss_shed.clone()),
            Box::new(dns_lookups.clone()),
            Box::new(reputation_signals.clone()),
            Box::new(reputation_clients.clone()),
            Box::new(enforcement.clone()),
            Box::new(counter_evictions.clone()),
            Box::new(enforcement_entries.clone()),
            Box::new(under_attack.clone()),
            Box::new(udp_packets.clone()),
            Box::new(udp_sessions.clone()),
            Box::new(nic_rx_bits.clone()),
            Box::new(nic_rx_packets.clone()),
            Box::new(nic_rx_dropped.clone()),
            Box::new(nic_utilization.clone()),
        ] {
            registry.register(collector).unwrap();
        }
        Self {
            registry,
            shared,
            rejected,
            log_dropped,
            upstream_healthy,
            cache_lookups,
            cache_bytes,
            trace_dropped,
            upstream_retries,
            upstream_retries_refused,
            mirrored,
            bulkhead_rejected,
            upstream_circuit_trips,
            body_budget_bytes,
            connections_rejected,
            connections_closed,
            waf,
            waf_rules,
            site_requests,
            security_decisions,
            security_rule_matches,
            security_reloads,
            audit_dropped,
            redis_errors,
            redis_unshared,
            redis_circuit_open,
            security_exported,
            response_leak_scans,
            tap_requests,
            response_leak_findings,
            csp_reports,
            logins,
            leaked_passwords,
            login_detections,
            login_actions,
            leaked_check_errors,
            certificates,
            tls_handshakes,
            acme_issuance,
            tcp_connections,
            tcp_active,
            tcp_bytes,
            tcp_upstream_trips,
            tcp_upstream_healthy,
            tcp_session_duration,
            protocol_commands,
            protocol_blocked,
            protocol_errors,
            protocol_slow_commands,
            fd_budget_used,
            fd_budget_limit,
            fd_rejected,
            process_rss_bytes,
            rss_pressure_level,
            overload_level,
            overload_reading,
            overload_actions,
            rss_evictions,
            rss_shed,
            dns_lookups,
            reputation_signals,
            reputation_clients,
            enforcement,
            counter_evictions,
            enforcement_entries,
            under_attack,
            udp_packets,
            udp_sessions,
            nic_rx_bits,
            nic_rx_packets,
            nic_rx_dropped,
            nic_utilization,
        }
    }

    pub fn render(&self) -> String {
        let mut out = self.registry.render();
        out.push_str(&self.shared.render());
        out
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
