//! Leaked passwords (`[account.leaked_passwords]`, issue #66): whether a
//! declared login, signup or password change sends a password seen in a data
//! breach.
//!
//! With `source = "hibp"` only the first five hex digits of the password's
//! SHA-1 leave the gateway (Have I Been Pwned's range API: k-anonymity, with
//! padding). The answer is compared here and cached by prefix for a day. With
//! `source = "file"` nothing leaves: a sorted table of digests, made by
//! `account pwned-index`, is searched. A list of banned passwords
//! (`extra_files`) is checked beside either. A lookup that fails or runs out
//! of time lets the request through unmarked, and is counted.

use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;
use tokio::sync::Semaphore;
use wafi_common::cache::Cache;
use wafi_common::hex;
use wafi_http::client::{Client, Redirect};
use wafi_http_types::{HeaderMap, HeaderName};
use wafi_modsec::transformations::sha1;

/// A password's SHA-1, the form every list holds.
pub type Digest = [u8; 20];

const HIBP_URL: &str = "https://api.pwnedpasswords.com";
/// The index file's first bytes, then its record count (`u64`, little
/// endian), then the records in ascending order.
const MAGIC: &[u8; 8] = b"WAFIPWN1";
/// A range answer is about 40 KB with its padding.
const MAX_RANGE: usize = 1024 * 1024;
const RANGE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Range requests under way at once; more are not made.
const MAX_PENDING: usize = 128;
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LISTS: usize = 16;
/// Headers the gateway cannot use to mark a request.
const RESERVED: &[&str] = &[
    "authorization",
    "connection",
    "content-length",
    "content-type",
    "cookie",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Hibp,
    File,
}

/// What a login with a leaked password gets.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Forwarded with the header.
    #[default]
    Header,
    /// The proof-of-work page unless the client holds a clearance, then
    /// forwarded with the header.
    Challenge,
    /// Refused with 403.
    Block,
    /// Forwarded, audited only.
    Log,
}

/// What a signup or password change to a leaked password gets.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NewPassword {
    #[default]
    Header,
    /// Refused with 422.
    Reject,
    Log,
}

fn default_header() -> String {
    "Wafi-Leaked-Password".into()
}

fn default_timeout_ms() -> u64 {
    300
}

fn default_cache_mb() -> u64 {
    32
}

/// `[account.leaked_passwords]` as written.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LeakedConfig {
    pub source: SourceKind,
    /// The index (`source = "file"`).
    pub file: Option<PathBuf>,
    /// Banned passwords, one per line.
    #[serde(default)]
    pub extra_files: Vec<PathBuf>,
    #[serde(default)]
    pub action: Action,
    #[serde(default)]
    pub new_password: NewPassword,
    /// Added upstream, set to `1`; a client's own is removed.
    #[serde(default = "default_header")]
    pub header: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// The range cache (`source = "hibp"`).
    #[serde(default = "default_cache_mb")]
    pub cache_mb: u64,
    /// The range API (`source = "hibp"`): HIBP, or a mirror.
    pub url: Option<String>,
}

impl LeakedConfig {
    /// The files read, which a change reloads.
    pub(crate) fn files(&self) -> impl Iterator<Item = &PathBuf> {
        self.file.iter().chain(&self.extra_files)
    }
}

/// Why a password could not be looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError {
    Timeout,
    Request,
    Status,
    Response,
    Busy,
    File,
}

impl LookupError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Request => "request",
            Self::Status => "status",
            Self::Response => "response",
            Self::Busy => "busy",
            Self::File => "file",
        }
    }
}

/// The compiled check.
pub struct LeakCheck {
    lookup: Lookup,
    banned: Vec<Digest>,
    pub action: Action,
    pub new_password: NewPassword,
    pub header: HeaderName,
    /// `header` with `_` read as `-`, as some applications read it.
    folded: String,
}

enum Lookup {
    Hibp(Arc<Hibp>),
    File(Arc<Index>),
}

struct Hibp {
    client: Client,
    base: String,
    timeout: Duration,
    cache_mb: u64,
    /// The digests of each five-digit prefix looked up, sorted.
    cache: Cache<u32, Arc<[Digest]>>,
    pending: Semaphore,
}

impl LeakCheck {
    /// Compile `config`; the range cache of `previous` is kept when its
    /// settings did not change.
    pub(crate) fn compile(
        config: &LeakedConfig,
        previous: Option<&LeakCheck>,
    ) -> anyhow::Result<LeakCheck> {
        ensure!(
            (10..=10_000).contains(&config.timeout_ms),
            "timeout_ms: 10 to 10000"
        );
        ensure!((1..=1024).contains(&config.cache_mb), "cache_mb: 1 to 1024");
        ensure!(
            config.extra_files.len() <= MAX_LISTS,
            "extra_files: at most {MAX_LISTS}"
        );
        let header: HeaderName = config
            .header
            .parse()
            .map_err(|_| anyhow::anyhow!("header {:?} is not a header name", config.header))?;
        ensure!(
            !RESERVED.contains(&header.as_str()),
            "header {header} is not one the gateway can set"
        );
        let lookup = match config.source {
            SourceKind::Hibp => {
                ensure!(config.file.is_none(), "file is for source = \"file\"");
                let base = config.url.as_deref().unwrap_or(HIBP_URL);
                let base = base.trim_end_matches('/').to_string();
                let local = check_url(&base)?;
                let timeout = Duration::from_millis(config.timeout_ms);
                match previous.map(|p| &p.lookup) {
                    Some(Lookup::Hibp(h))
                        if h.base == base
                            && h.timeout == timeout
                            && h.cache_mb == config.cache_mb =>
                    {
                        Lookup::Hibp(h.clone())
                    }
                    _ => Lookup::Hibp(Arc::new(Hibp {
                        client: client(local)?,
                        base,
                        timeout,
                        cache_mb: config.cache_mb,
                        cache: Cache::new(config.cache_mb * 1024 * 1024),
                        pending: Semaphore::new(MAX_PENDING),
                    })),
                }
            }
            SourceKind::File => {
                ensure!(config.url.is_none(), "url is for source = \"hibp\"");
                let file = config.file.as_deref().context(
                    "source = \"file\" needs file, an index made by `account pwned-index`",
                )?;
                Lookup::File(Arc::new(Index::open(file)?))
            }
        };
        Ok(LeakCheck {
            lookup,
            banned: banned_list(&config.extra_files)?,
            action: config.action,
            new_password: config.new_password,
            folded: header.as_str().replace('_', "-"),
            header,
        })
    }

    fn is_mark(&self, name: &HeaderName) -> bool {
        crate::identity_headers::same_name(name.as_str().as_bytes(), self.folded.as_bytes())
    }

    /// Whether `headers` carry the mark, in any spelling.
    pub(crate) fn marked(&self, headers: &HeaderMap) -> bool {
        headers.keys().any(|n| self.is_mark(n))
    }

    /// Remove a client's own mark: only the gateway's reaches the upstream.
    pub(crate) fn unmark(&self, headers: &mut HeaderMap) {
        let found: Vec<HeaderName> = headers
            .keys()
            .filter(|n| self.is_mark(n))
            .cloned()
            .collect();
        for name in found {
            headers.remove(name);
        }
    }

    /// Whether `password` is banned or has leaked.
    pub async fn leaked(&self, password: &str) -> Result<bool, LookupError> {
        let digest = sha1(password.as_bytes());
        if self.banned.binary_search(&digest).is_ok() {
            return Ok(true);
        }
        match &self.lookup {
            Lookup::Hibp(hibp) => hibp.contains(&digest).await,
            // Off the request's thread: a cold file reads from disk.
            Lookup::File(index) => {
                let index = index.clone();
                tokio::task::spawn_blocking(move || index.contains(&digest))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .ok_or(LookupError::File)
            }
        }
    }
}

fn client(local: bool) -> anyhow::Result<Client> {
    let builder = Client::builder().redirect(Redirect::none());
    // A server on this machine is asked directly, whatever the environment's
    // proxies.
    let builder = if local { builder.no_proxy() } else { builder };
    Ok(builder.build()?)
}

/// The range API carries digest prefixes: TLS, but to this machine (true:
/// over plain HTTP to it).
fn check_url(base: &str) -> anyhow::Result<bool> {
    let uri: wafi_http_types::Uri = base.parse().with_context(|| format!("url {base:?}"))?;
    let host = uri.host().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    ensure!(
        !host.is_empty()
            && uri.query().is_none()
            && (uri.scheme_str() == Some("https") || uri.scheme_str() == Some("http") && local),
        "url {base:?} is not an https:// URL (http:// only to this machine)"
    );
    Ok(local)
}

impl Hibp {
    async fn contains(&self, digest: &Digest) -> Result<bool, LookupError> {
        let prefix = u32::from_be_bytes([0, digest[0], digest[1], digest[2]]) >> 4;
        let range = match self.cache.get(&prefix) {
            Some(range) => range,
            None => {
                let _permit = self.pending.try_acquire().map_err(|_| LookupError::Busy)?;
                let range = tokio::time::timeout(self.timeout, self.fetch(prefix))
                    .await
                    .map_err(|_| LookupError::Timeout)??;
                let weight = (range.len() * size_of::<Digest>() + 64) as u64;
                self.cache
                    .insert(prefix, range.clone(), weight, Some(RANGE_TTL));
                range
            }
        };
        Ok(range.binary_search(digest).is_ok())
    }

    async fn fetch(&self, prefix: u32) -> Result<Arc<[Digest]>, LookupError> {
        let mut response = self
            .client
            .get(format!("{}/range/{prefix:05X}", self.base))
            .header("Add-Padding", "true")
            .header("User-Agent", "wafi-gateway")
            .send()
            .await
            .map_err(|_| LookupError::Request)?;
        if !response.status().is_success() {
            return Err(LookupError::Status);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| LookupError::Request)? {
            if body.len() + chunk.len() > MAX_RANGE {
                return Err(LookupError::Response);
            }
            body.extend_from_slice(&chunk);
        }
        parse_range(prefix, &body)
            .map(Into::into)
            .ok_or(LookupError::Response)
    }
}

/// A range answer (`<35 hex digits>:<count>` lines; a count of 0 is
/// padding) as sorted digests. `None`: not such an answer.
fn parse_range(prefix: u32, body: &[u8]) -> Option<Vec<Digest>> {
    let mut hex = [b'0'; 40];
    write!(&mut hex[..5], "{prefix:05X}").ok()?;
    let mut digests = Vec::new();
    let mut lines = 0usize;
    for line in body.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let (suffix, count) = line.split_at_checked(35)?;
        let count: u64 = std::str::from_utf8(count.strip_prefix(b":")?)
            .ok()?
            .parse()
            .ok()?;
        hex[5..].copy_from_slice(suffix);
        let mut digest = Digest::default();
        hex::decode_to_slice(hex, &mut digest).ok()?;
        lines += 1;
        if count > 0 {
            digests.push(digest);
        }
    }
    digests.sort_unstable();
    // An empty answer is an outage, not a prefix no password has.
    (lines > 0).then_some(digests)
}

/// An index on disk, searched where it lies.
struct Index {
    file: File,
    count: u64,
}

impl Index {
    fn open(path: &Path) -> anyhow::Result<Self> {
        let context = || format!("pwned password index {}", path.display());
        let file = File::open(path).with_context(context)?;
        let len = file.metadata().with_context(context)?.len();
        let mut header = [0u8; 16];
        file.read_exact_at(&mut header, 0).with_context(context)?;
        ensure!(
            header[..8] == MAGIC[..],
            "{}: not made by `account pwned-index`",
            path.display()
        );
        let count = u64::from_le_bytes(header[8..].try_into().expect("8 bytes"));
        ensure!(
            count.checked_mul(20).and_then(|n| n.checked_add(16)) == Some(len),
            "{}: truncated",
            path.display()
        );
        Ok(Self { file, count })
    }

    fn contains(&self, digest: &Digest) -> std::io::Result<bool> {
        let (mut low, mut high) = (0, self.count);
        let mut record = Digest::default();
        while low < high {
            let middle = low + (high - low) / 2;
            self.file.read_exact_at(&mut record, 16 + middle * 20)?;
            match record.cmp(digest) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(true),
            }
        }
        Ok(false)
    }
}

/// The digests of the banned passwords: every non-empty line, as written.
fn banned_list(files: &[PathBuf]) -> anyhow::Result<Vec<Digest>> {
    let mut digests = Vec::new();
    for path in files {
        let context = || format!("extra_files: {}", path.display());
        let mut data = Vec::new();
        File::open(path)
            .with_context(context)?
            .take(MAX_LIST_BYTES + 1)
            .read_to_end(&mut data)
            .with_context(context)?;
        ensure!(
            data.len() as u64 <= MAX_LIST_BYTES,
            "{}: over 16 MiB",
            context()
        );
        digests.extend(
            data.split(|&b| b == b'\n')
                .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
                .filter(|line| !line.is_empty())
                .map(sha1),
        );
    }
    digests.sort_unstable();
    digests.dedup();
    Ok(digests)
}

/// Make the index at `output` from a Pwned Passwords text download
/// (`<SHA-1 hex>:<count>` lines in ascending order, as
/// haveibeenpwned-downloader writes a single file). Returns the passwords
/// indexed.
pub fn build_index(input: &Path, output: &Path) -> anyhow::Result<u64> {
    let mut name = output
        .file_name()
        .context("output names no file")?
        .to_os_string();
    name.push(format!(".tmp-{}", std::process::id()));
    let partial = output.with_file_name(name);
    let written = write_index(input, &partial)
        .and_then(|count| {
            std::fs::rename(&partial, output)?;
            Ok(count)
        })
        .with_context(|| format!("indexing {}", input.display()));
    if written.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    written
}

fn write_index(input: &Path, output: &Path) -> anyhow::Result<u64> {
    let mut reader = BufReader::with_capacity(1 << 20, File::open(input)?);
    let mut out = BufWriter::with_capacity(1 << 20, File::create(output)?);
    out.write_all(MAGIC)?;
    out.write_all(&0u64.to_le_bytes())?;
    let mut last: Option<Digest> = None;
    let mut count = 0u64;
    let mut line = Vec::new();
    for number in 1u64.. {
        line.clear();
        if (&mut reader).take(129).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        ensure!(line.len() <= 128, "line {number}: too long");
        let text = line.trim_ascii();
        if text.is_empty() {
            continue;
        }
        let mut digest = Digest::default();
        let (hash, times) = text
            .split_at_checked(40)
            .with_context(|| format!("line {number}: not a SHA-1"))?;
        hex::decode_to_slice(hash, &mut digest)
            .map_err(|_| anyhow::anyhow!("line {number}: not a SHA-1"))?;
        match times.strip_prefix(b":") {
            // Padding.
            Some(b"0") => continue,
            Some(times) if times.iter().all(u8::is_ascii_digit) => {}
            None if times.is_empty() => {}
            _ => bail!("line {number}: not `<SHA-1>:<count>`"),
        }
        match last {
            Some(last) if last == digest => continue,
            Some(last) if last > digest => bail!(
                "line {number}: the hashes are not in ascending order (sort the file with `LC_ALL=C sort`)"
            ),
            _ => {}
        }
        out.write_all(&digest)?;
        last = Some(digest);
        count += 1;
    }
    let mut file = out.into_inner().map_err(|e| e.into_error())?;
    file.seek(SeekFrom::Start(8))?;
    file.write_all(&count.to_le_bytes())?;
    file.sync_all()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_common::scratch::Scratch;

    fn upper(password: &str) -> String {
        hex::encode(sha1(password.as_bytes())).to_ascii_uppercase()
    }

    fn config(toml: &str) -> anyhow::Result<LeakCheck> {
        LeakCheck::compile(&toml::from_str::<LeakedConfig>(toml)?, None)
    }

    #[test]
    fn a_range_answer_skips_padding_and_refuses_what_is_not_one() {
        let digest = sha1(b"password123");
        let hex = upper("password123");
        let prefix = u32::from_str_radix(&hex[..5], 16).unwrap();
        let body = format!(
            "{}:3\r\n{}:0\r\n{}:12",
            "0".repeat(35),
            "F".repeat(35),
            hex[5..].to_ascii_lowercase()
        );
        let range = parse_range(prefix, body.as_bytes()).unwrap();
        assert_eq!(range.len(), 2);
        assert!(range.binary_search(&digest).is_ok());
        for bad in [
            "",
            "<html>down</html>",
            "0123:1",
            "0000000000000000000000000000000000G:1",
            "00000000000000000000000000000000000:x",
            "00000000000000000000000000000000000",
        ] {
            assert!(parse_range(prefix, bad.as_bytes()).is_none(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn an_index_holds_what_it_was_given() {
        let dir = Scratch::dir("wafi-pwned");
        let words = ["a", "b", "c", "password123", "zz"];
        let mut lines: Vec<String> = words.iter().map(|w| format!("{}:5", upper(w))).collect();
        lines.push(format!("{}:0", upper("padding")));
        lines.sort();
        // A line given twice, and Windows line ends.
        lines.insert(1, lines[1].clone());
        let text = dir.join("pwned.txt");
        std::fs::write(&text, lines.join("\r\n")).unwrap();
        let index = dir.join("pwned.bin");
        assert_eq!(build_index(&text, &index).unwrap(), words.len() as u64);
        let check = config(&format!(
            "source = \"file\"\nfile = {:?}",
            index.display().to_string()
        ))
        .unwrap();
        for word in words {
            assert_eq!(check.leaked(word).await, Ok(true), "{word}");
        }
        for word in ["", "d", "padding", "Password123"] {
            assert_eq!(check.leaked(word).await, Ok(false), "{word}");
        }

        for (bad, why) in [
            ("nothex:1\n".to_string(), "not a SHA-1"),
            (format!("{}:x\n", upper("a")), "not `<SHA-1>"),
            (
                format!("{}\n{}\n", upper("password123"), upper("a")),
                "ascending",
            ),
            ("A".repeat(200), "too long"),
        ] {
            std::fs::write(&text, &bad).unwrap();
            let error = format!("{:#}", build_index(&text, &index).unwrap_err());
            assert!(error.contains(why), "{bad:?}: {error}");
        }
        // A failed build leaves the last index, and no partial file.
        assert_eq!(check.leaked("password123").await, Ok(true));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

        let whole = std::fs::read(&index).unwrap();
        std::fs::write(&index, &whole[..whole.len() - 1]).unwrap();
        let cut = config(&format!(
            "source = \"file\"\nfile = {:?}",
            index.display().to_string()
        ));
        assert!(format!("{:#}", cut.err().unwrap()).contains("truncated"));
    }

    #[tokio::test]
    async fn banned_passwords_are_leaked_without_a_lookup() {
        let dir = Scratch::dir("wafi-banned");
        let list = dir.join("banned.txt");
        std::fs::write(&list, "Company2026!\r\n\n spaced \n").unwrap();
        // Nothing listens there: a lookup would fail.
        let check = config(&format!(
            "source = \"hibp\"\nurl = \"http://127.0.0.1:1\"\ntimeout_ms = 2000\nextra_files = [{:?}]",
            list.display().to_string()
        ))
        .unwrap();
        for word in ["Company2026!", " spaced "] {
            assert_eq!(check.leaked(word).await, Ok(true), "{word}");
        }
        assert_eq!(check.leaked("spaced").await, Err(LookupError::Request));
    }

    #[test]
    fn settings_are_checked() {
        assert!(config("source = \"hibp\"").is_ok());
        assert!(config("source = \"hibp\"\nurl = \"http://[::1]:8/\"").is_ok());
        for bad in [
            "action = \"block\"",
            "source = \"ldap\"",
            "source = \"file\"",
            "source = \"file\"\nfile = \"/nonexistent\"",
            "source = \"hibp\"\nfile = \"/x\"",
            "source = \"hibp\"\nurl = \"http://pwned.test\"",
            "source = \"hibp\"\nurl = \"ftp://127.0.0.1\"",
            "source = \"hibp\"\naction = \"reject\"",
            "source = \"hibp\"\nnew_password = \"block\"",
            "source = \"hibp\"\nheader = \"Cookie\"",
            "source = \"hibp\"\nheader = \"a b\"",
            "source = \"hibp\"\ntimeout_ms = 0",
            "source = \"hibp\"\ncache_mb = 0",
            "source = \"hibp\"\nextra_files = [\"/nonexistent\"]",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }
    }
}
