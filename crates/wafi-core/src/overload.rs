//! Overload protection in steps, as Envoy's overload manager. Once a second
//! the CPU, file descriptors, connections and memory watermarks are read
//! into a level (normal, high, critical; a level is left only 10% below
//! where it began), and the level turns the configured actions on
//! (`[edge.overload]`; without it nothing here runs). Requests and
//! connections read one atomic byte.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wafi_common::metrics::{IntCounter, IntCounterVec, IntGauge, IntGaugeVec};

/// How loaded the gateway is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    #[default]
    Normal,
    High,
    Critical,
}

/// The level an action starts at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum At {
    #[default]
    Off,
    High,
    Critical,
}

/// What a site or route's requests are worth when some must go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// Shed first (`shed_low`).
    Low,
    /// Shed only if `shed_normal` says so.
    #[default]
    Normal,
    /// Never shed by priority.
    High,
}

/// Where a signal's levels begin, in percent; 0: never.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Thresholds {
    pub high: u8,
    pub critical: u8,
}

const fn at(high: u8, critical: u8) -> Thresholds {
    Thresholds { high, critical }
}

/// `[edge.overload]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OverloadConfig {
    /// Linux pressure stall information, CPU `some avg10`: the share of the
    /// last seconds in which a task of the gateway's cgroup (else of the
    /// host) waited for a CPU.
    pub cpu_stall: Thresholds,
    /// Where there is no pressure stall information: the process's CPU time
    /// as a share of the CPUs it may use.
    pub cpu_busy: Thresholds,
    /// Share of `max_open_fds` (or the process's descriptor limit) in use.
    pub fds: Thresholds,
    /// Open public connections as a share of `max_connections`.
    pub connections: Thresholds,
    /// Idle and header timeouts while `shorten_timeouts` is on.
    pub timeout_ms: u64,
    pub shorten_timeouts: At,
    /// `Connection: close` (HTTP/1.1) and GOAWAY (HTTP/2, HTTP/3) with the
    /// next request.
    pub close_connections: At,
    /// New HTTP/2 and HTTP/3 requests refused (retryable).
    pub refuse_streams: At,
    /// New connections (HTTP, TCP proxy, QUIC) dropped before a handshake,
    /// health probes on new connections included.
    pub stop_accepting: At,
    /// 503 for requests of sites and routes with `priority = "low"`.
    pub shed_low: At,
    /// 503 for requests of `priority = "normal"` (the default).
    pub shed_normal: At,
}

impl Default for OverloadConfig {
    fn default() -> Self {
        Self {
            cpu_stall: at(50, 80),
            cpu_busy: at(90, 98),
            fds: at(80, 95),
            connections: at(80, 95),
            timeout_ms: 5_000,
            shorten_timeouts: At::High,
            close_connections: At::High,
            refuse_streams: At::Critical,
            stop_accepting: At::Off,
            shed_low: At::High,
            shed_normal: At::Off,
        }
    }
}

impl OverloadConfig {
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        for (name, t) in [
            ("cpu_stall", self.cpu_stall),
            ("cpu_busy", self.cpu_busy),
            ("fds", self.fds),
            ("connections", self.connections),
        ] {
            anyhow::ensure!(
                t.high <= 100 && t.critical <= 100,
                "edge.overload.{name}: thresholds are percentages"
            );
            anyhow::ensure!(
                t.high == 0 || t.critical == 0 || t.high <= t.critical,
                "edge.overload.{name}: high must not be above critical"
            );
        }
        anyhow::ensure!(
            self.timeout_ms >= 100,
            "edge.overload.timeout_ms must be at least 100"
        );
        Ok(())
    }

    fn actions(&self, level: Level) -> u8 {
        let on = |at: At| match at {
            At::Off => false,
            At::High => level >= Level::High,
            At::Critical => level == Level::Critical,
        };
        [
            (self.shorten_timeouts, SHORTEN),
            (self.close_connections, CLOSE),
            (self.refuse_streams, REFUSE_STREAMS),
            (self.stop_accepting, STOP_ACCEPT),
            (self.shed_low, SHED_LOW),
            (self.shed_normal, SHED_NORMAL),
        ]
        .into_iter()
        .filter(|(at, _)| on(*at))
        .fold(0, |bits, (_, bit)| bits | bit)
    }
}

const SHORTEN: u8 = 1;
const CLOSE: u8 = 2;
const REFUSE_STREAMS: u8 = 4;
const STOP_ACCEPT: u8 = 8;
const SHED_LOW: u8 = 16;
const SHED_NORMAL: u8 = 32;

const ACTION_NAMES: [(u8, &str); 6] = [
    (SHORTEN, "shorten_timeouts"),
    (CLOSE, "close_connections"),
    (REFUSE_STREAMS, "refuse_streams"),
    (STOP_ACCEPT, "stop_accepting"),
    (SHED_LOW, "shed_low"),
    (SHED_NORMAL, "shed_normal"),
];

/// One reading of the signals, in percent.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Readings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_stall: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_busy: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fds: Option<f64>,
    pub connections: f64,
    /// From the RSS watermarks: soft is high, hard critical.
    pub memory: Level,
}

/// A signal's level: at its thresholds, and held until 10% below.
fn step(value: Option<f64>, t: Thresholds, previous: Level) -> Level {
    let Some(value) = value else {
        return Level::Normal;
    };
    let reached = |threshold: u8, level: Level| {
        threshold > 0
            && (value >= f64::from(threshold)
                || (previous >= level && value >= f64::from(threshold) * 0.9))
    };
    if reached(t.critical, Level::Critical) {
        Level::Critical
    } else if reached(t.high, Level::High) {
        Level::High
    } else {
        Level::Normal
    }
}

#[derive(Default)]
struct State {
    /// Each signal's level: CPU stall, CPU busy, FDs, connections.
    signals: [Level; 4],
    readings: Readings,
    cpu: Option<Cpu>,
}

struct Metrics {
    level: IntGauge,
    readings: IntGaugeVec,
    shed: IntCounter,
    refused_streams: IntCounter,
    closed: IntCounter,
    refused_connections: IntCounter,
}

/// The gateway's overload state.
pub struct Overload {
    config: Option<OverloadConfig>,
    actions: AtomicU8,
    level: AtomicU8,
    state: Mutex<State>,
    metrics: Metrics,
}

/// What an action did, for its counter.
#[derive(Clone, Copy, Debug)]
pub enum Done {
    Shed,
    RefusedStream,
    Closed,
    RefusedConnection,
}

impl Overload {
    pub fn new(
        config: Option<OverloadConfig>,
        level: IntGauge,
        readings: IntGaugeVec,
        actions: &IntCounterVec,
    ) -> Arc<Self> {
        let cpu = config.as_ref().map(|_| Cpu::detect());
        let counter = |action| actions.with_label_values(&[action]);
        Arc::new(Self {
            config,
            actions: AtomicU8::new(0),
            level: AtomicU8::new(0),
            state: Mutex::new(State {
                cpu,
                ..State::default()
            }),
            metrics: Metrics {
                level,
                readings,
                shed: counter("shed"),
                refused_streams: counter("refused_stream"),
                closed: counter("closed_connection"),
                refused_connections: counter("refused_connection"),
            },
        })
    }

    pub fn enabled(&self) -> bool {
        self.config.is_some()
    }

    /// Reads the signals (the caller gives what only it knows) and sets the
    /// level and actions; nothing without `[edge.overload]`.
    pub fn sample(&self, fds: Option<f64>, connections: f64, memory: Level) -> Level {
        if self.config.is_none() {
            return Level::Normal;
        }
        let (cpu_stall, cpu_busy) = self
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cpu
            .as_mut()
            .map_or((None, None), Cpu::read);
        self.update(Readings {
            cpu_stall,
            cpu_busy,
            fds,
            connections,
            memory,
        })
    }

    /// Sets the level and actions from `readings`.
    pub fn update(&self, readings: Readings) -> Level {
        let Some(config) = &self.config else {
            return Level::Normal;
        };
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let signals = [
            (readings.cpu_stall, config.cpu_stall),
            (readings.cpu_busy, config.cpu_busy),
            (readings.fds, config.fds),
            (Some(readings.connections), config.connections),
        ];
        for (previous, (value, thresholds)) in state.signals.iter_mut().zip(signals) {
            *previous = step(value, thresholds, *previous);
        }
        state.readings = readings;
        let level = state
            .signals
            .iter()
            .copied()
            .chain([readings.memory])
            .max()
            .unwrap_or_default();
        let actions = config.actions(level);
        for (name, value) in [
            ("cpu_stall", readings.cpu_stall),
            ("cpu_busy", readings.cpu_busy),
            ("fds", readings.fds),
            ("connections", Some(readings.connections)),
        ] {
            if let Some(value) = value {
                self.metrics
                    .readings
                    .with_label_values(&[name])
                    .set(value.round() as i64);
            }
        }
        self.metrics.level.set(level as i64);
        self.actions.store(actions, Ordering::Relaxed);
        if self.level.swap(level as u8, Ordering::Relaxed) != level as u8 {
            tracing::warn!(?level, ?readings, "overload level changed");
        }
        level
    }

    pub fn level(&self) -> Level {
        match self.level.load(Ordering::Relaxed) {
            2 => Level::Critical,
            1 => Level::High,
            _ => Level::Normal,
        }
    }

    #[inline]
    fn on(&self, action: u8) -> bool {
        self.actions.load(Ordering::Relaxed) & action != 0
    }

    /// The idle and header timeout while timeouts are shortened.
    #[inline]
    pub fn short_timeout(&self) -> Option<Duration> {
        if !self.on(SHORTEN) {
            return None;
        }
        self.config
            .as_ref()
            .map(|c| Duration::from_millis(c.timeout_ms))
    }

    #[inline]
    pub fn close_connections(&self) -> bool {
        self.on(CLOSE)
    }

    #[inline]
    pub fn refuse_streams(&self) -> bool {
        self.on(REFUSE_STREAMS)
    }

    #[inline]
    pub fn stop_accepting(&self) -> bool {
        self.on(STOP_ACCEPT)
    }

    /// Whether any priority is being shed (before a request's is looked up).
    #[inline]
    pub fn shedding(&self) -> bool {
        self.on(SHED_LOW | SHED_NORMAL)
    }

    pub fn sheds(&self, priority: Priority) -> bool {
        match priority {
            Priority::Low => self.on(SHED_LOW),
            Priority::Normal => self.on(SHED_NORMAL),
            Priority::High => false,
        }
    }

    pub fn record(&self, done: Done) {
        match done {
            Done::Shed => &self.metrics.shed,
            Done::RefusedStream => &self.metrics.refused_streams,
            Done::Closed => &self.metrics.closed,
            Done::RefusedConnection => &self.metrics.refused_connections,
        }
        .inc();
    }

    /// For `/admin/v1/debug/runtime`.
    pub fn snapshot(&self) -> Snapshot {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let actions = self.actions.load(Ordering::Relaxed);
        Snapshot {
            enabled: self.enabled(),
            level: self.level(),
            actions: ACTION_NAMES
                .iter()
                .filter(|(bit, _)| actions & bit != 0)
                .map(|(_, name)| *name)
                .collect(),
            readings: state.readings,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub enabled: bool,
    pub level: Level,
    pub actions: Vec<&'static str>,
    pub readings: Readings,
}

/// Where the CPU reading comes from.
enum Cpu {
    /// A `cpu.pressure` file (cgroup v2's, or `/proc/pressure/cpu`).
    Stall(PathBuf),
    Busy {
        last: Option<(Instant, Duration)>,
        cpus: f64,
        smoothed: f64,
    },
}

impl Cpu {
    fn detect() -> Self {
        let own = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|text| {
                let path = text.lines().find_map(|line| line.strip_prefix("0::"))?;
                Some(
                    PathBuf::from("/sys/fs/cgroup")
                        .join(path.trim_start_matches('/'))
                        .join("cpu.pressure"),
                )
            });
        let stall = own
            .into_iter()
            .chain([PathBuf::from("/proc/pressure/cpu")])
            .find(|path| read_stall(path).is_some());
        match stall {
            Some(path) => {
                tracing::info!(path = %path.display(), "overload: CPU pressure from PSI");
                Self::Stall(path)
            }
            None => {
                tracing::info!("overload: no PSI here; using the process's CPU time");
                Self::Busy {
                    last: None,
                    cpus: std::thread::available_parallelism().map_or(1.0, |n| n.get() as f64),
                    smoothed: 0.0,
                }
            }
        }
    }

    /// (stall, busy), in percent.
    fn read(&mut self) -> (Option<f64>, Option<f64>) {
        match self {
            Self::Stall(path) => (read_stall(path), None),
            Self::Busy {
                last,
                cpus,
                smoothed,
            } => {
                let Some(used) = process_cpu_time() else {
                    return (None, None);
                };
                let now = Instant::now();
                let previous = last.replace((now, used));
                let Some((then, before)) = previous else {
                    return (None, None);
                };
                let wall = now.saturating_duration_since(then).as_secs_f64();
                if wall <= 0.0 {
                    return (None, Some(*smoothed));
                }
                let share =
                    used.saturating_sub(before).as_secs_f64() / (wall * cpus.max(1.0)) * 100.0;
                // One second's share is noisy: as PSI's avg10, smoothed.
                *smoothed += (share.min(100.0) - *smoothed) * 0.3;
                (None, Some(*smoothed))
            }
        }
    }
}

fn read_stall(path: &std::path::Path) -> Option<f64> {
    parse_stall(&std::fs::read_to_string(path).ok()?)
}

/// `some avg10=1.23 avg60=... total=...`
fn parse_stall(text: &str) -> Option<f64> {
    let some = text.lines().find_map(|line| line.strip_prefix("some "))?;
    some.split_whitespace()
        .find_map(|field| field.strip_prefix("avg10="))?
        .parse()
        .ok()
        .filter(|v: &f64| v.is_finite() && *v >= 0.0)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn process_cpu_time() -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for `clock_gettime`.
    let ok = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) } == 0;
    ok.then(|| {
        Duration::new(
            u64::try_from(ts.tv_sec).unwrap_or(0),
            u32::try_from(ts.tv_nsec).unwrap_or(0),
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn process_cpu_time() -> Option<Duration> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overload(config: OverloadConfig) -> Arc<Overload> {
        build(Some(config))
    }

    fn build(config: Option<OverloadConfig>) -> Arc<Overload> {
        let level = IntGauge::new("overload_level", "level").unwrap();
        let readings = IntGaugeVec::new(
            wafi_common::metrics::Opts::new("overload_reading", "reading"),
            &["signal"],
        )
        .unwrap();
        let actions = IntCounterVec::new(
            wafi_common::metrics::Opts::new("overload_actions_total", "actions"),
            &["action"],
        )
        .unwrap();
        Overload::new(config, level, readings, &actions)
    }

    fn stall(percent: f64) -> Readings {
        Readings {
            cpu_stall: Some(percent),
            ..Readings::default()
        }
    }

    #[test]
    fn levels_turn_actions_on_and_are_left_10_percent_below() {
        let o = overload(OverloadConfig::default());
        assert_eq!(o.update(stall(10.0)), Level::Normal);
        assert!(!o.close_connections() && !o.refuse_streams() && o.short_timeout().is_none());

        assert_eq!(o.update(stall(50.0)), Level::High);
        assert!(o.close_connections() && !o.refuse_streams() && !o.stop_accepting());
        assert_eq!(o.short_timeout(), Some(Duration::from_secs(5)));
        assert!(o.sheds(Priority::Low) && !o.sheds(Priority::Normal));

        assert_eq!(o.update(stall(80.0)), Level::Critical);
        assert!(o.refuse_streams() && !o.sheds(Priority::High));
        // Within 10% below critical (72..80): stays.
        assert_eq!(o.update(stall(73.0)), Level::Critical);
        assert_eq!(o.update(stall(71.0)), Level::High);
        // Within 10% below high (45..50): stays.
        assert_eq!(o.update(stall(46.0)), Level::High);
        assert_eq!(o.update(stall(44.0)), Level::Normal);
        assert!(!o.close_connections() && o.short_timeout().is_none() && !o.shedding());
        // Not entered from below within the band.
        assert_eq!(o.update(stall(46.0)), Level::Normal);
    }

    #[test]
    fn the_level_is_the_highest_of_the_signals_and_memory() {
        let o = overload(OverloadConfig {
            stop_accepting: At::Critical,
            shed_normal: At::Critical,
            ..OverloadConfig::default()
        });
        let calm = Readings {
            cpu_stall: Some(0.0),
            fds: Some(0.0),
            ..Readings::default()
        };
        assert_eq!(o.update(calm), Level::Normal);
        assert_eq!(
            o.update(Readings {
                memory: Level::High,
                ..calm
            }),
            Level::High
        );
        assert_eq!(
            o.update(Readings {
                fds: Some(96.0),
                memory: Level::High,
                ..calm
            }),
            Level::Critical
        );
        assert!(o.stop_accepting() && o.sheds(Priority::Normal));
        assert_eq!(
            o.update(Readings {
                connections: 81.0,
                ..calm
            }),
            Level::High
        );
        assert_eq!(o.snapshot().level, Level::High);
        assert!(o.snapshot().actions.contains(&"close_connections"));
    }

    #[test]
    fn a_zero_threshold_never_applies_and_no_config_does_nothing() {
        let o = overload(OverloadConfig {
            cpu_stall: Thresholds::default(),
            ..OverloadConfig::default()
        });
        assert_eq!(o.update(stall(100.0)), Level::Normal);

        let off = build(None);
        assert_eq!(off.update(stall(100.0)), Level::Normal);
        assert_eq!(
            off.sample(Some(100.0), 100.0, Level::Critical),
            Level::Normal
        );
        assert!(!off.close_connections() && !off.shedding());
    }

    #[test]
    fn sampling_reads_the_cpu_and_takes_the_rest_as_given() {
        let o = overload(OverloadConfig {
            cpu_stall: Thresholds::default(),
            cpu_busy: Thresholds::default(),
            ..OverloadConfig::default()
        });
        for _ in 0..2 {
            assert_eq!(o.sample(Some(10.0), 10.0, Level::Normal), Level::Normal);
        }
        assert_eq!(o.sample(Some(99.0), 10.0, Level::Normal), Level::Critical);
        let readings = o.snapshot().readings;
        assert_eq!(readings.fds, Some(99.0));
        assert!(readings.cpu_stall.is_some() || readings.cpu_busy.is_some());
    }

    #[test]
    fn reads_pressure_stall_information() {
        let text = "some avg10=12.34 avg60=1.00 avg300=0.50 total=100\n\
                    full avg10=2.00 avg60=0.00 avg300=0.00 total=1\n";
        assert_eq!(parse_stall(text), Some(12.34));
        assert_eq!(parse_stall("full avg10=2.00\n"), None);
        assert_eq!(parse_stall("some avg10=NaN\n"), None);
        let partial: OverloadConfig = toml::from_str("fds = { high = 90 }").unwrap();
        assert_eq!((partial.fds.critical, partial.cpu_stall.critical), (0, 80));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busy_cpu_is_a_share_of_the_cpus() {
        let mut cpu = Cpu::Busy {
            last: None,
            cpus: 1.0,
            smoothed: 0.0,
        };
        assert_eq!(cpu.read(), (None, None));
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(50) {
            std::hint::black_box(0);
        }
        let (stall, busy) = cpu.read();
        let busy = busy.unwrap();
        assert!(stall.is_none() && busy > 0.0 && busy <= 100.0, "{busy}");
    }

    #[test]
    fn thresholds_are_checked() {
        let bad = |config: OverloadConfig| config.check().is_err();
        assert!(!bad(OverloadConfig::default()));
        assert!(bad(OverloadConfig {
            fds: at(90, 80),
            ..OverloadConfig::default()
        }));
        assert!(bad(OverloadConfig {
            connections: at(0, 101),
            ..OverloadConfig::default()
        }));
        assert!(bad(OverloadConfig {
            timeout_ms: 0,
            ..OverloadConfig::default()
        }));
    }
}
