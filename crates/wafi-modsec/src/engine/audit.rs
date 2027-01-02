//! ModSecurity's audit log (#105), as v3 writes it
//! (`src/audit_log/audit_log.cc` and its writers): `SecAuditEngine`
//! (`On`, `RelevantOnly`, `Off`), `SecAuditLog`, `SecAuditLog2`,
//! `SecAuditLogParts`, `SecAuditLogType` (`Serial`, `Concurrent` or
//! `Parallel`), `SecAuditLogFormat` (`Native` or `JSON`),
//! `SecAuditLogStorageDir`, `SecAuditLogRelevantStatus`,
//! `SecAuditLogDirMode`, `SecAuditLogFileMode` and `SecAuditLogPrefix`,
//! with `ctl:auditEngine` and `ctl:auditLogParts`; so that tools that read
//! ModSecurity's audit logs read this engine's.
//!
//! What a record holds is written by the transaction
//! (`engine::transaction::audit`); this module keeps the configuration and
//! the files. A serial log is one file, written a record at a time under a
//! lock; a concurrent one is a file per transaction under the storage
//! directory (`/YYYYmmdd/YYYYmmdd-HHMM/YYYYmmdd-HHMMSS-<unique id>`, the id
//! cut to the characters a file name may safely have), with an index line
//! in `SecAuditLog2`, else `SecAuditLog`. Files are opened when the rules
//! load, so a path that cannot be written fails the load, as in v3, and
//! opened again when the path no longer names them (log rotation). Times
//! are UTC (v3 writes local time). v3's HTTPS type (posting each record to
//! a URL) is refused: the gateway has its own log shipping.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::engine::control::AuditEngineMode;
use crate::error::{Error, Result};
use crate::line_regex::{LineRegex, Syntax};

/// `SecAuditLogType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogType {
    /// One file (`Serial`).
    Serial,
    /// A file per transaction (`Concurrent`, `Parallel`).
    Concurrent,
}

/// `SecAuditLogFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditLogFormat {
    /// The native (multi-part) format.
    Native,
    /// One JSON object a record.
    Json,
}

/// A part of a record, by letter: `A` (header) to `K`, and `Z` (end).
pub type AuditParts = u16;

/// The bit of part `letter`, if it is one (`A`-`K`, `Z`, any case).
pub fn part_bit(letter: char) -> Option<AuditParts> {
    match letter.to_ascii_uppercase() {
        c @ 'A'..='K' => Some(1 << (c as u8 - b'A')),
        'Z' => Some(1 << 11),
        _ => None,
    }
}

/// The parts `letters` names.
pub fn parts_of(letters: &str) -> AuditParts {
    letters.chars().filter_map(part_bit).fold(0, |a, b| a | b)
}

/// v3's default parts: `ABCFHZ`.
pub const DEFAULT_PARTS: &str = "ABCFHZ";

/// The audit log directives, as written.
#[derive(Debug, Clone, Default)]
pub struct AuditLogConfig {
    /// `SecAuditEngine`.
    pub engine: Option<AuditEngineMode>,
    /// `SecAuditLog`.
    pub path1: Option<PathBuf>,
    /// `SecAuditLog2`.
    pub path2: Option<PathBuf>,
    /// `SecAuditLogStorageDir`.
    pub storage_dir: Option<PathBuf>,
    /// `SecAuditLogParts`, as written.
    pub parts: Option<String>,
    /// `SecAuditLogType`.
    pub log_type: Option<AuditLogType>,
    /// `SecAuditLogFormat`.
    pub format: Option<AuditLogFormat>,
    /// `SecAuditLogRelevantStatus`.
    pub relevant_status: Option<String>,
    /// `SecAuditLogPrefix`.
    pub prefix: String,
    /// `SecAuditLogDirMode` (0750 when unset).
    pub dir_mode: Option<u32>,
    /// `SecAuditLogFileMode` (0640 when unset).
    pub file_mode: Option<u32>,
}

/// The audit log of a rule set: its configuration and open files.
pub struct AuditLog {
    pub(crate) engine: AuditEngineMode,
    pub(crate) parts: String,
    pub(crate) log_type: AuditLogType,
    pub(crate) format: AuditLogFormat,
    pub(crate) prefix: String,
    relevant: Option<LineRegex>,
    storage_dir: Option<PathBuf>,
    #[cfg(unix)]
    storage_dir_fd: Option<wafi_common::unix_sys::DirFd>,
    dir_mode: u32,
    explicit_dir_mode: Option<u32>,
    file_mode: u32,
    explicit_file_mode: Option<u32>,
    path1: Option<SharedFile>,
    path2: Option<SharedFile>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("engine", &self.engine)
            .field("parts", &self.parts)
            .field("log_type", &self.log_type)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// A file records are appended to, a whole record at a time. One rotated
/// away (renamed, removed or replaced) is opened again at its path.
struct SharedFile {
    path: PathBuf,
    default_mode: u32,
    explicit_mode: Option<u32>,
    open: Mutex<OpenFile>,
}

struct OpenFile {
    file: std::fs::File,
    /// The device and inode opened.
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
}

impl OpenFile {
    fn new(file: std::fs::File) -> Self {
        #[cfg(unix)]
        let identity = file.metadata().ok().map(|m| {
            use std::os::unix::fs::MetadataExt;
            (m.dev(), m.ino())
        });
        Self {
            file,
            #[cfg(unix)]
            identity,
        }
    }

    /// Whether `path` no longer names this file.
    fn moved_from(&self, path: &std::path::Path) -> bool {
        match std::fs::symlink_metadata(path) {
            #[cfg(unix)]
            Ok(there) => {
                use std::os::unix::fs::MetadataExt;
                self.identity
                    .is_some_and(|held| held != (there.dev(), there.ino()))
            }
            #[cfg(not(unix))]
            Ok(_) => false,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
    }
}

fn open_file(
    path: &std::path::Path,
    default_mode: u32,
    explicit_mode: Option<u32>,
    create_new: bool,
) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    if create_new {
        options.write(true).create_new(true);
    } else {
        options.append(true).create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mode = explicit_mode.unwrap_or(default_mode);
        options.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = (default_mode, explicit_mode);
    options.open(path)
}

impl SharedFile {
    fn open(
        path: &std::path::Path,
        default_mode: u32,
        explicit_mode: Option<u32>,
        create_new: bool,
    ) -> Result<Self> {
        let file = open_file(path, default_mode, explicit_mode, create_new).map_err(|e| {
            Error::parse(
                format!("SecAuditLog: cannot open {}: {e}", path.display()),
                "",
            )
        })?;
        // Only override process umask via `fchmod` when `SecAuditLogFileMode`
        // was explicitly configured.
        #[cfg(unix)]
        if create_new {
            if let Some(m) = explicit_mode {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(std::fs::Permissions::from_mode(m));
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            default_mode,
            explicit_mode,
            open: Mutex::new(OpenFile::new(file)),
        })
    }

    fn append(&self, bytes: &[u8]) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.moved_from(&self.path) {
            match open_file(&self.path, self.default_mode, self.explicit_mode, false) {
                Ok(file) => *open = OpenFile::new(file),
                // Kept: the records still go somewhere.
                Err(e) => {
                    tracing::warn!(path = %self.path.display(), error = %e, "audit log not reopened")
                }
            }
        }
        if let Err(e) = open.file.write_all(bytes) {
            tracing::warn!(path = %self.path.display(), error = %e, "audit log write failed");
        }
    }
}

impl AuditLog {
    /// The audit log `config` describes, its files opened; `None` when it
    /// is off and no rule turns it on (`ctl_audit_engine`), as v3's
    /// `AuditLog::init` makes no writer then.
    pub fn open(config: &AuditLogConfig, ctl_audit_engine: bool) -> Result<Option<Self>> {
        let engine = config.engine.unwrap_or(AuditEngineMode::Off);
        if engine == AuditEngineMode::Off && !ctl_audit_engine {
            return Ok(None);
        }
        // Off, with a rule that could turn it on but nowhere to write: no
        // log (v3 would fail the load on the empty path; a rule set that
        // never meant to log, CRS's `ctl:auditEngine` aside, loads).
        if engine == AuditEngineMode::Off && config.path1.is_none() && config.storage_dir.is_none()
        {
            tracing::warn!("ctl:auditEngine is used but no SecAuditLog is set: no audit log");
            return Ok(None);
        }
        let log_type = config.log_type.unwrap_or(AuditLogType::Serial);
        let file_mode = config.file_mode.unwrap_or(0o640);
        let dir_mode = config.dir_mode.unwrap_or(0o750);
        let relevant = match config.relevant_status.as_deref() {
            Some(pattern) if !pattern.is_empty() => Some(
                LineRegex::new(
                    pattern,
                    Syntax {
                        unicode: false,
                        case_insensitive: false,
                    },
                )
                .map_err(|e| {
                    Error::parse(
                        format!("SecAuditLogRelevantStatus: invalid pattern {pattern}: {e}"),
                        "",
                    )
                })?,
            ),
            _ => None,
        };
        let open = |path: &Option<PathBuf>| {
            path.as_ref()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| SharedFile::open(p, file_mode, config.file_mode, false))
                .transpose()
        };
        #[cfg(unix)]
        let mut storage_dir_fd = None;
        let (path1, path2) = match log_type {
            AuditLogType::Serial => {
                if config.path1.is_none() {
                    return Err(Error::parse(
                        "SecAuditEngine needs SecAuditLog for a serial audit log",
                        "",
                    ));
                }
                (open(&config.path1)?, None)
            }
            AuditLogType::Concurrent => {
                let Some(dir) = &config.storage_dir else {
                    return Err(Error::parse(
                        "a concurrent audit log needs SecAuditLogStorageDir",
                        "",
                    ));
                };
                #[cfg(unix)]
                {
                    let fd = wafi_common::unix_sys::DirFd::open_or_create_nofollow(
                        dir,
                        dir_mode,
                        config.dir_mode,
                    )
                    .map_err(|e| {
                        Error::parse(format!("audit log directory {}: {e}", dir.display()), "")
                    })?;
                    storage_dir_fd = Some(fd);
                }
                #[cfg(not(unix))]
                create_dir(dir, dir_mode)?;
                (open(&config.path1)?, open(&config.path2)?)
            }
        };
        Ok(Some(Self {
            engine,
            parts: config
                .parts
                .clone()
                .unwrap_or_else(|| DEFAULT_PARTS.to_string()),
            log_type,
            format: config.format.unwrap_or(AuditLogFormat::Native),
            prefix: config.prefix.clone(),
            relevant,
            storage_dir: config.storage_dir.clone(),
            #[cfg(unix)]
            storage_dir_fd,
            dir_mode,
            explicit_dir_mode: config.dir_mode,
            file_mode,
            explicit_file_mode: config.file_mode,
            path1,
            path2,
        }))
    }

    /// Whether `status` is one `SecAuditLogRelevantStatus` names (none is,
    /// without it).
    pub(crate) fn is_relevant(&self, status: u16) -> bool {
        let text = status.to_string();
        self.relevant
            .as_ref()
            .is_some_and(|re| re.for_haystack(text.as_bytes()).is_match(text.as_bytes()))
    }

    /// Write `record`: to the serial log, or to a file of its own under
    /// the storage directory with `index` (given the file's path, size and
    /// MD5) appended to the index log.
    pub(crate) fn write(
        &self,
        record: &[u8],
        unique_id: &str,
        stamp: &Stamp,
        index: impl FnOnce(&str, usize, &str) -> String,
    ) {
        match self.log_type {
            AuditLogType::Serial => {
                if let Some(file) = &self.path1 {
                    file.append(record);
                }
            }
            AuditLogType::Concurrent => {
                let Some(dir) = &self.storage_dir else {
                    return;
                };
                let day_name = format!("{:04}{:02}{:02}", stamp.year, stamp.month, stamp.day);
                let minute_name = format!(
                    "{:04}{:02}{:02}-{:02}{:02}",
                    stamp.year, stamp.month, stamp.day, stamp.hour, stamp.minute
                );
                let safe_id: String = unique_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                    .collect();
                let file_name = format!(
                    "{:04}{:02}{:02}-{:02}{:02}{:02}-{safe_id}",
                    stamp.year, stamp.month, stamp.day, stamp.hour, stamp.minute, stamp.second
                );
                let path = dir.join(&day_name).join(&minute_name).join(&file_name);

                #[cfg(unix)]
                {
                    let Some(root_fd) = &self.storage_dir_fd else {
                        return;
                    };
                    let Ok(day_fd) =
                        root_fd.mkdir_open(&day_name, self.dir_mode, self.explicit_dir_mode)
                    else {
                        tracing::warn!(dir = %dir.join(&day_name).display(), "audit log directory not created");
                        return;
                    };
                    let Ok(minute_fd) =
                        day_fd.mkdir_open(&minute_name, self.dir_mode, self.explicit_dir_mode)
                    else {
                        tracing::warn!(dir = %dir.join(&day_name).join(&minute_name).display(), "audit log directory not created");
                        return;
                    };
                    let mut file = match minute_fd.create_new_file(
                        &file_name,
                        self.file_mode,
                        self.explicit_file_mode,
                    ) {
                        Ok(f) => f,
                        Err(e) => {
                            tracing::warn!(path = %path.display(), error = %e, "audit log file not written");
                            return;
                        }
                    };
                    if let Err(e) = file.write_all(record) {
                        tracing::warn!(path = %path.display(), error = %e, "audit log write failed");
                        return;
                    }
                }
                #[cfg(not(unix))]
                {
                    let day = dir.join(&day_name);
                    let minute = day.join(&minute_name);
                    if ensure_real_dir(dir).is_err()
                        || create_single_dir(&day, self.dir_mode).is_err()
                        || create_single_dir(&minute, self.dir_mode).is_err()
                    {
                        tracing::warn!(dir = %minute.display(), "audit log directory not created");
                        return;
                    }
                    match SharedFile::open(&path, self.file_mode, self.explicit_file_mode, true) {
                        Ok(file) => file.append(record),
                        Err(e) => {
                            tracing::warn!(error = %e, "audit log file not written");
                            return;
                        }
                    }
                }
                let digest = crate::transformations::digest::md5(record);
                let md5: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                let line = index(&path.to_string_lossy(), record.len(), &md5);
                if let Some(file) = self.path2.as_ref().or(self.path1.as_ref()) {
                    file.append(line.as_bytes());
                }
            }
        }
    }
}

#[cfg(not(unix))]
fn ensure_real_dir(dir: &std::path::Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| Error::parse(format!("audit log directory {}: {e}", dir.display()), ""))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::parse(
            format!(
                "audit log directory {} is not a regular directory",
                dir.display()
            ),
            "",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_single_dir(dir: &std::path::Path, mode: u32) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::parse(
                    format!(
                        "audit log directory {} is not a regular directory",
                        dir.display()
                    ),
                    "",
                ));
            }
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::parse(
                format!("audit log directory {}: {e}", dir.display()),
                "",
            ));
        }
    }
    let _ = mode;
    let builder = std::fs::DirBuilder::new();
    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => ensure_real_dir(dir),
        Err(e) => Err(Error::parse(
            format!("audit log directory {}: {e}", dir.display()),
            "",
        )),
    }
}

#[cfg(not(unix))]
fn create_dir(dir: &PathBuf, mode: u32) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::parse(
                    format!(
                        "audit log directory {} is not a regular directory",
                        dir.display()
                    ),
                    "",
                ));
            }
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::parse(
                format!("audit log directory {}: {e}", dir.display()),
                "",
            ));
        }
    }
    let _ = mode;
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    builder
        .create(dir)
        .map_err(|e| Error::parse(format!("audit log directory {}: {e}", dir.display()), ""))?;
    ensure_real_dir(dir)
}

/// A time, broken down (UTC).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stamp {
    pub(crate) year: i64,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u64,
    pub(crate) minute: u64,
    pub(crate) second: u64,
    /// 0 for Sunday.
    pub(crate) weekday: u64,
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

impl Stamp {
    /// `secs` since the Unix epoch.
    pub(crate) fn of(secs: u64) -> Self {
        let (days, rest) = (secs / 86_400, secs % 86_400);
        // Civil date of a day count (Howard Hinnant's algorithm).
        let z = days as i64 + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = yoe + era * 400 + i64::from(month <= 2);
        Self {
            year,
            month,
            day,
            hour: rest / 3600,
            minute: rest % 3600 / 60,
            second: rest % 60,
            weekday: (days + 4) % 7,
        }
    }

    /// `[26/Dec/2026:19:00:00 +0000]`, as v3's native records and index
    /// lines write it.
    pub(crate) fn bracketed(&self) -> String {
        format!(
            "[{:02}/{}/{:04}:{:02}:{:02}:{:02} +0000]",
            self.day,
            MONTHS[self.month as usize - 1],
            self.year,
            self.hour,
            self.minute,
            self.second
        )
    }

    /// `Sat Dec 26 19:00:00 2026`, as C's `asctime` (v3's JSON records).
    pub(crate) fn asctime(&self) -> String {
        format!(
            "{} {} {:>2} {:02}:{:02}:{:02} {}",
            DAYS[self.weekday as usize],
            MONTHS[self.month as usize - 1],
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.year
        )
    }
}

/// `bytes` as a valid UTF-8 JSON string's contents (RFC 8259): `"` and `\`
/// escaped, control characters as `\b`, `\f`, `\n`, `\r`, `\t` or `\u00XX`,
/// valid UTF-8 sequences passed through, and every invalid UTF-8 byte escaped
/// as `\u00XX` so malformed wire bytes never corrupt JSON audit logs.
pub(crate) fn json_escape(out: &mut Vec<u8>, bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        for &b in chunk.valid().as_bytes() {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                b if b < 0x20 => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
                b => out.push(b),
            }
        }
        for &b in chunk.invalid() {
            out.extend_from_slice(format!("\\u{b:04x}").as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_written_as_v3_writes_them() {
        // 2026-12-26 19:05:09 UTC, a Saturday
        let stamp = Stamp::of(1_798_311_909);
        assert_eq!(stamp.bracketed(), "[26/Dec/2026:19:05:09 +0000]");
        assert_eq!(stamp.asctime(), "Sat Dec 26 19:05:09 2026");
        assert_eq!(Stamp::of(0).asctime(), "Thu Jan  1 00:00:00 1970");
    }

    #[test]
    fn parts_are_letters() {
        assert_eq!(parts_of("ABZ"), 0b1000_0000_0011);
        assert_eq!(parts_of("abz"), parts_of("ABZ"));
        assert_eq!(parts_of("X?"), 0);
    }

    #[test]
    fn json_strings_are_escaped_as_yajl_escapes_them() {
        let mut out = Vec::new();
        json_escape(&mut out, b"a\"b\\c/\n\x01\xc3\xa9");
        assert_eq!(out, b"a\\\"b\\\\c/\\n\\u0001\xc3\xa9");
    }
}
