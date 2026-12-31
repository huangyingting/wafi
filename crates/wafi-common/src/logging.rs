//! The binaries' log output: `tracing` events, and the `log` records of
//! dependencies (rustls, aya, wasmtime), written one per line as text or as
//! JSON, filtered by `RUST_LOG` directives. It replaces `tracing-subscriber`
//! (and its 30 crates; #137) for the part WaFi used:
//!
//! - **Filter:** the `RUST_LOG` directives `level`, `target` and
//!   `target=level`, comma-separated. A target matches the targets that
//!   start with it, and the longest matching directive wins; with none, the
//!   bare level (none: nothing). As `tracing-subscriber`'s `EnvFilter`, a
//!   bare target means every level. Span and field directives
//!   (`target[span{field=value}]=level`) are not supported: a spec with one
//!   is refused, and [`Filter::from_env`] falls back to `info`.
//! - **Text:** `2026-12-29T01:50:01.123456Z  INFO target: message key=value`,
//!   as `tracing-subscriber`'s default format: string fields quoted, others
//!   as their `Debug`. Control characters are escaped (`\n`, `\u{1b}`), so a
//!   logged value cannot forge lines or terminal escapes.
//! - **JSON** (`WAFI_LOG_FORMAT=json`): one object a line, as
//!   `tracing-subscriber`'s flattened JSON: `timestamp`, `level`, the
//!   fields (`message` first), `target`. Numbers and booleans stay numbers
//!   and booleans.
//!
//! Spans are accepted and not printed (no WaFi code enters one). A filtered
//! out call site is never asked again (`Interest::never`), so a disabled
//! level costs nothing.

use std::cell::RefCell;
use std::fmt::{self, Write as _};
use std::io::{self, IsTerminal, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata};

/// How verbose: 0 off, 1 error, 2 warn, 3 info, 4 debug, 5 trace.
type Rank = u8;

fn rank(level: Level) -> Rank {
    match level {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    }
}

fn log_rank(level: log::Level) -> Rank {
    match level {
        log::Level::Error => 1,
        log::Level::Warn => 2,
        log::Level::Info => 3,
        log::Level::Debug => 4,
        log::Level::Trace => 5,
    }
}

fn parse_rank(text: &str) -> Option<Rank> {
    Some(match text.to_ascii_lowercase().as_str() {
        "off" => 0,
        "error" => 1,
        "warn" => 2,
        "info" => 3,
        "debug" => 4,
        "trace" => 5,
        _ => return None,
    })
}

/// Which events are written: `RUST_LOG` directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// For targets no directive names.
    default: Rank,
    /// `(target, rank)`, longest target first.
    targets: Vec<(String, Rank)>,
}

impl Filter {
    /// Parse directives (`info`, `wafi_core=debug,warn`, `rustls`).
    pub fn parse(spec: &str) -> Result<Filter, String> {
        let mut default = 0;
        let mut targets: Vec<(String, Rank)> = Vec::new();
        for directive in spec.split(',').map(str::trim).filter(|d| !d.is_empty()) {
            if directive.contains(['[', ']', '{', '}']) {
                return Err(format!(
                    "span and field directives are not supported: {directive}"
                ));
            }
            match directive.split_once('=') {
                Some((target, level)) => {
                    let level = parse_rank(level.trim())
                        .ok_or_else(|| format!("unknown level in {directive}"))?;
                    let target = target.trim();
                    if target.is_empty() {
                        default = level;
                    } else {
                        targets.retain(|(t, _)| t != target);
                        targets.push((target.to_string(), level));
                    }
                }
                None => match parse_rank(directive) {
                    Some(level) => default = level,
                    None => {
                        targets.retain(|(t, _)| t != directive);
                        targets.push((directive.to_string(), 5));
                    }
                },
            }
        }
        targets.sort_by_key(|t| std::cmp::Reverse(t.0.len()));
        Ok(Filter { default, targets })
    }

    /// `RUST_LOG`'s directives, or `info` when it is unset or invalid (an
    /// invalid one is reported on standard error).
    pub fn from_env() -> Filter {
        match std::env::var("RUST_LOG") {
            Ok(spec) => Filter::parse(&spec).unwrap_or_else(|e| {
                eprintln!("RUST_LOG ignored ({e}); logging at info");
                Filter::level(Level::INFO)
            }),
            Err(_) => Filter::level(Level::INFO),
        }
    }

    /// Every target at `level` and above.
    pub fn level(level: Level) -> Filter {
        Filter {
            default: rank(level),
            targets: Vec::new(),
        }
    }

    fn rank_for(&self, target: &str) -> Rank {
        self.targets
            .iter()
            .find(|(t, _)| target.starts_with(t.as_str()))
            .map_or(self.default, |&(_, r)| r)
    }

    fn enabled(&self, target: &str, rank: Rank) -> bool {
        rank <= self.rank_for(target)
    }

    fn max(&self) -> Rank {
        self.targets
            .iter()
            .map(|&(_, r)| r)
            .fold(self.default, Rank::max)
    }
}

type MakeWriter = Box<dyn Fn() -> Box<dyn io::Write> + Send + Sync>;

/// Configures and installs the logger.
pub struct Builder {
    filter: Filter,
    json: bool,
    ansi: Option<bool>,
    writer: Option<MakeWriter>,
}

/// A logger at `info`, as text on standard output.
pub fn builder() -> Builder {
    Builder {
        filter: Filter::level(Level::INFO),
        json: false,
        ansi: None,
        writer: None,
    }
}

impl Builder {
    pub fn filter(mut self, filter: Filter) -> Self {
        self.filter = filter;
        self
    }

    /// One JSON object a line instead of text.
    pub fn json(mut self, json: bool) -> Self {
        self.json = json;
        self
    }

    /// Colour the level (text only). Default: when standard output is a
    /// terminal and `NO_COLOR` is unset.
    pub fn ansi(mut self, ansi: bool) -> Self {
        self.ansi = Some(ansi);
        self
    }

    /// Where each line goes: `make()` is called once a line.
    pub fn writer<W, F>(mut self, make: F) -> Self
    where
        W: io::Write + 'static,
        F: Fn() -> W + Send + Sync + 'static,
    {
        self.writer = Some(Box::new(move || Box::new(make())));
        self
    }

    /// The logger, not installed (for `tracing::subscriber::set_default`).
    pub fn finish(self) -> Logger {
        let ansi = !self.json
            && self.ansi.unwrap_or_else(|| {
                self.writer.is_none()
                    && io::stdout().is_terminal()
                    && std::env::var_os("NO_COLOR").is_none()
            });
        Logger(Arc::new(Inner {
            filter: self.filter,
            json: self.json,
            ansi,
            writer: self.writer,
            next_span: AtomicU64::new(1),
        }))
    }

    /// Install it for the process: `tracing` events and `log` records.
    pub fn try_init(self) -> Result<(), String> {
        let logger = self.finish();
        let bridge = LogBridge(logger.0.clone());
        let max = logger.0.filter.max();
        tracing::subscriber::set_global_default(logger).map_err(|e| e.to_string())?;
        if log::set_boxed_logger(Box::new(bridge)).is_ok() {
            log::set_max_level(match max {
                0 => log::LevelFilter::Off,
                1 => log::LevelFilter::Error,
                2 => log::LevelFilter::Warn,
                3 => log::LevelFilter::Info,
                4 => log::LevelFilter::Debug,
                _ => log::LevelFilter::Trace,
            });
        }
        Ok(())
    }

    /// As [`Builder::try_init`]; panics if a logger is installed already.
    pub fn init(self) {
        if let Err(e) = self.try_init() {
            panic!("a logger is installed already: {e}");
        }
    }
}

struct Inner {
    filter: Filter,
    json: bool,
    ansi: bool,
    writer: Option<MakeWriter>,
    next_span: AtomicU64,
}

/// A `tracing` subscriber that writes events as lines.
pub struct Logger(Arc<Inner>);

/// Sends dependencies' `log` records to the same output.
struct LogBridge(Arc<Inner>);

/// The largest line buffer a thread keeps between records.
const MAX_KEPT_LINE: usize = 16 * 1024;

thread_local! {
    /// A line being formatted.
    static LINE: RefCell<String> = const { RefCell::new(String::new()) };
}

impl Inner {
    /// Format one record with `fields` and write it as a line.
    fn write(&self, rank: Rank, target: &str, fields: impl FnOnce(&mut Line<'_>)) {
        let mut fields = Some(fields);
        let mut emit = |out: &mut String| {
            out.clear();
            let mut line = Line {
                out: &mut *out,
                json: self.json,
                first: true,
            };
            line.start(rank, target, self.ansi);
            if let Some(fields) = fields.take() {
                fields(&mut line);
            }
            line.end(target);
            let bytes = out.as_bytes();
            let _ = match &self.writer {
                Some(make) => make().write_all(bytes),
                None => io::stdout().lock().write_all(bytes),
            };
            // One long line does not keep a large buffer.
            if out.capacity() > MAX_KEPT_LINE {
                *out = String::new();
            }
        };
        // A record logged while one is formatted (a Debug impl that logs)
        // gets a buffer of its own.
        let done = LINE
            .try_with(|line| match line.try_borrow_mut() {
                Ok(mut out) => {
                    emit(&mut out);
                    true
                }
                Err(_) => false,
            })
            .unwrap_or(false);
        if !done {
            emit(&mut String::new());
        }
    }
}

/// A line under construction.
struct Line<'a> {
    out: &'a mut String,
    json: bool,
    /// No field written yet (text: no separator; JSON: the message comes
    /// first).
    first: bool,
}

const LEVELS: [&str; 6] = ["OFF", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"];
const COLOURS: [&str; 6] = [
    "", "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[34m", "\x1b[35m",
];

impl Line<'_> {
    fn start(&mut self, rank: Rank, target: &str, ansi: bool) {
        let level = LEVELS[usize::from(rank)];
        if self.json {
            self.out.push_str("{\"timestamp\":\"");
            timestamp(self.out);
            self.out.push_str("\",\"level\":\"");
            self.out.push_str(level);
            self.out.push('"');
        } else {
            timestamp(self.out);
            self.out.push(' ');
            if ansi {
                self.out.push_str(COLOURS[usize::from(rank)]);
            }
            let _ = write!(self.out, "{level:>5}");
            if ansi {
                self.out.push_str("\x1b[0m");
            }
            self.out.push(' ');
            escape_text(self.out, target);
            self.out.push_str(": ");
        }
    }

    fn end(&mut self, target: &str) {
        if self.json {
            self.out.push_str(",\"target\":");
            json_string(self.out, target);
            self.out.push_str("}\n");
        } else {
            self.out.push('\n');
        }
    }

    /// The message (written as is in text, never quoted).
    fn message(&mut self, args: fmt::Arguments<'_>) {
        if self.json {
            self.out.push_str(",\"message\":");
            let mut text = String::new();
            let _ = text.write_fmt(args);
            json_string(self.out, &text);
        } else {
            self.separator();
            let _ = Escaped(&mut *self.out).write_fmt(args);
        }
    }

    fn separator(&mut self) {
        if !self.first {
            self.out.push(' ');
        }
        self.first = false;
    }

    fn name(&mut self, name: &str) {
        let name = name.strip_prefix("r#").unwrap_or(name);
        if self.json {
            self.out.push(',');
            json_string(self.out, name);
            self.out.push(':');
        } else {
            self.separator();
            escape_text(self.out, name);
            self.out.push('=');
        }
    }

    /// A field whose value is written as its `Debug` (a string in JSON).
    fn debug(&mut self, name: &str, value: &dyn fmt::Debug) {
        self.name(name);
        if self.json {
            json_string(self.out, &format!("{value:?}"));
        } else {
            let _ = write!(Escaped(&mut *self.out), "{value:?}");
        }
    }

    /// A field whose value is a JSON number or boolean (`Display`).
    fn scalar(&mut self, name: &str, value: &dyn fmt::Display) {
        self.name(name);
        let _ = write!(self.out, "{value}");
    }
}

impl Visit for Line<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message(format_args!("{value:?}")),
            name if name.starts_with("log.") => {}
            name => self.debug(name, value),
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message(format_args!("{value}")),
            // JSON: the string itself; text: quoted, as its Debug.
            name if self.json => {
                self.name(name);
                json_string(self.out, value);
            }
            name => self.debug(name, &value),
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.scalar(field.name(), &value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.scalar(field.name(), &value);
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.scalar(field.name(), &value);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.scalar(field.name(), &value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.scalar(field.name(), &value);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if value.is_finite() {
            self.scalar(field.name(), &value);
        } else {
            self.debug(field.name(), &value);
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SS.ffffffZ`, now, in UTC.
fn timestamp(out: &mut String) {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = since.as_secs() as i64;
    let (year, month, day) = civil(secs.div_euclid(86_400));
    let in_day = secs.rem_euclid(86_400);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        in_day / 3600,
        in_day / 60 % 60,
        in_day % 60,
        since.subsec_micros()
    );
}

/// The year, month and day of a day since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
pub fn civil(d: i64) -> (i64, i64, i64) {
    let z = d + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// Text with its control characters escaped (`\n`, `\t`, `\u{1b}`).
fn escape_text(out: &mut String, text: &str) {
    let _ = Escaped(out).write_str(text);
}

/// A `fmt::Write` that escapes control characters on the way.
struct Escaped<'a>(&'a mut String);

impl fmt::Write for Escaped<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let mut rest = text;
        while let Some(at) = rest.find(|c: char| c.is_control()) {
            self.0.push_str(&rest[..at]);
            let c = rest[at..].chars().next().unwrap_or_default();
            match c {
                '\n' => self.0.push_str("\\n"),
                '\r' => self.0.push_str("\\r"),
                '\t' => self.0.push_str("\\t"),
                c => {
                    let _ = write!(self.0, "\\u{{{:x}}}", u32::from(c));
                }
            }
            rest = &rest[at + c.len_utf8()..];
        }
        self.0.push_str(rest);
        Ok(())
    }
}

/// A JSON string (RFC 8259 escapes).
fn json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl tracing::Subscriber for Logger {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.enabled(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        use tracing::level_filters::LevelFilter;
        Some(match self.0.filter.max() {
            0 => LevelFilter::OFF,
            1 => LevelFilter::ERROR,
            2 => LevelFilter::WARN,
            3 => LevelFilter::INFO,
            4 => LevelFilter::DEBUG,
            _ => LevelFilter::TRACE,
        })
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.0
            .filter
            .enabled(metadata.target(), rank(*metadata.level()))
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(self.0.next_span.fetch_add(1, Ordering::Relaxed).max(1))
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        self.0
            .write(rank(*metadata.level()), metadata.target(), |line| {
                event.record(line)
            });
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

impl log::Log for LogBridge {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        self.0
            .filter
            .enabled(metadata.target(), log_rank(metadata.level()))
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            self.0
                .write(log_rank(record.level()), record.target(), |line| {
                    line.message(*record.args())
                });
        }
    }

    fn flush(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn directives() {
        let f = Filter::parse("warn,wafi_core=debug,wafi_core::edge=off,rustls").unwrap();
        assert!(f.enabled("wafi_core::proxy", 4));
        assert!(!f.enabled("wafi_core::proxy", 5));
        assert!(!f.enabled("wafi_core::edge", 1));
        assert!(f.enabled("rustls::server", 5));
        assert!(f.enabled("aya", 2));
        assert!(!f.enabled("aya", 3));
        assert_eq!(f.max(), 5);
        // No bare level: other targets are off.
        let f = Filter::parse("wafi_modsec=info").unwrap();
        assert!(!f.enabled("tokio", 1));
        assert!(f.enabled("wafi_modsec::engine", 3));
        assert_eq!(Filter::parse("INFO").unwrap(), Filter::level(Level::INFO));
        assert_eq!(Filter::parse(" ").unwrap().max(), 0);
        assert!(Filter::parse("wafi[span]=debug").is_err());
        assert!(Filter::parse("wafi=loud").is_err());
    }

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_723), (2024, 1, 1));
        assert_eq!(civil(20_816), (2026, 12, 29));
        assert_eq!(civil(11_016), (2000, 2, 29));
    }

    fn capture(json: bool, emit: impl FnOnce()) -> String {
        static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        struct Out;
        impl io::Write for Out {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                OUT.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let _serial = SERIAL.lock().unwrap();
        OUT.lock().unwrap().clear();
        let logger = builder()
            .filter(Filter::parse("debug").unwrap())
            .json(json)
            .ansi(false)
            .writer(|| Out)
            .finish();
        tracing::subscriber::with_default(logger, emit);
        String::from_utf8(std::mem::take(&mut *OUT.lock().unwrap())).unwrap()
    }
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn text_lines() {
        let out = capture(false, || {
            tracing::warn!(rule_id = 21, file = "a.data", ok = true, "holds no phrase");
            tracing::trace!("filtered out");
            tracing::info!(target: "x", "line\nbreak \u{1b}[31m{}", 5);
        });
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "{out}");
        let (stamp, rest) = lines[0].split_at(27);
        assert!(
            stamp.ends_with('Z') && stamp.as_bytes()[10] == b'T',
            "{stamp}"
        );
        assert_eq!(
            rest,
            "  WARN wafi_common::logging::tests: holds no phrase rule_id=21 file=\"a.data\" ok=true"
        );
        assert!(
            lines[1].ends_with("  INFO x: line\\nbreak \\u{1b}[31m5"),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn log_records_from_dependencies() {
        use log::Log;
        let _serial = SERIAL.lock().unwrap();
        static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        struct Out;
        impl io::Write for Out {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                OUT.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let logger = builder()
            .filter(Filter::parse("info,rustls=warn").unwrap())
            .ansi(false)
            .writer(|| Out)
            .finish();
        let bridge = LogBridge(logger.0.clone());
        let record = |level, target| {
            bridge.log(
                &log::Record::builder()
                    .level(level)
                    .target(target)
                    .args(format_args!("peer sent {}", "alert\r"))
                    .build(),
            )
        };
        record(log::Level::Info, "rustls::server");
        record(log::Level::Warn, "rustls::server");
        record(log::Level::Info, "aya::programs");
        let out = String::from_utf8(std::mem::take(&mut *OUT.lock().unwrap())).unwrap();
        let lines: Vec<&str> = out.lines().map(|l| &l[27..]).collect();
        assert_eq!(
            lines,
            [
                "  WARN rustls::server: peer sent alert\\r",
                "  INFO aya::programs: peer sent alert\\r"
            ]
        );
    }

    #[test]
    fn json_lines() {
        let out = capture(true, || {
            tracing::error!(n = -3, ratio = 0.5, name = "q\"\n", "failed: {}", "x");
        });
        let body = out.trim_end().split_once(",\"level\"").unwrap().1;
        assert_eq!(
            body,
            ":\"ERROR\",\"message\":\"failed: x\",\"n\":-3,\"ratio\":0.5,\"name\":\"q\\\"\\n\",\"target\":\"wafi_common::logging::tests\"}"
        );
        let value: crate::json::Value = crate::json::from_str(out.trim_end()).unwrap();
        assert_eq!(value.get("name").and_then(|v| v.as_str()), Some("q\"\n"));
    }
}
