//! Static files for `files` sites and routes, replacing tower-http's
//! `ServeDir`: GET and HEAD of files under a root.
//!
//! - The path is percent-decoded and must stay under the root: `..`, a
//!   NUL, or a symbolic link that resolves outside it is not found.
//! - A directory is served by its `index.html` (a path to it without the
//!   trailing slash is redirected to one with it).
//! - `Content-Type` by extension; `Last-Modified` and a strong `ETag` (from
//!   the modification time and size, one per encoding) with RFC 9110's
//!   conditions (`If-Match`, `If-None-Match`, `If-Modified-Since`,
//!   `If-Unmodified-Since`); one byte range (`Range`, `If-Range`), several
//!   ignored; pre-compressed `.br`, `.zst` and `.gz` siblings, the one the
//!   client ranks highest (in that order when it ranks them alike).
//! - With `spa`, a path that is not found gets the root's `index.html`.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use wafi_common::tools::http_date;
use wafi_http::router::Response;
use wafi_http_types::header::{self, HeaderMap, HeaderValue};
use wafi_http_types::{Method, StatusCode};

/// Files up to this size are read at once; larger ones are streamed in
/// pieces of it.
const PIECE: usize = 64 * 1024;

/// A directory served as files.
#[derive(Clone, Debug)]
pub struct Files {
    root: Arc<PathBuf>,
    spa: bool,
}

/// What a request resolved to.
struct Found {
    file: tokio::fs::File,
    len: u64,
    modified: Option<SystemTime>,
    content_type: &'static str,
    encoding: Option<&'static str>,
}

impl Files {
    pub fn new(root: &Path, spa: bool) -> Self {
        Self {
            root: Arc::new(root.to_path_buf()),
            spa,
        }
    }

    /// The response to a GET or HEAD of `path` (with the route's prefix
    /// already taken off) and these request headers.
    pub async fn serve(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> Response {
        let found = match self.resolve(path).await {
            Some(Target::File(file)) => self.open(&file, headers).await,
            Some(Target::Directory) => {
                // Collapse any leading `/`, `\`, or ASCII whitespace/control bytes
                // so `GET //<dir>` or `GET /\t/<dir>` cannot emit a protocol-relative
                // `Location` open redirect.
                let clean = path.trim_start_matches(|c: char| {
                    matches!(c, '/' | '\\') || c.is_ascii_control() || c.is_ascii_whitespace()
                });
                let location = match query {
                    Some(q) => format!("/{clean}/?{q}"),
                    None => format!("/{clean}/"),
                };
                return redirect(&location);
            }
            None => None,
        };
        let found = match found {
            Some(found) => found,
            None if self.spa => match self.open(&self.root.join("index.html"), headers).await {
                Some(found) => found,
                None => return status(StatusCode::NOT_FOUND),
            },
            None => return status(StatusCode::NOT_FOUND),
        };
        respond(method, headers, found).await
    }

    /// The file `path` names under the root, if it may be served.
    async fn resolve(&self, path: &str) -> Option<Target> {
        let decoded = wafi_common::codec::percent::decode(path.as_bytes());
        let decoded = std::str::from_utf8(&decoded).ok()?;
        if decoded.contains('\0') {
            return None;
        }
        let mut file = self.root.as_ref().clone();
        for component in Path::new(decoded.trim_start_matches('/')).components() {
            match component {
                Component::Normal(name) => file.push(name),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        // A symbolic link may lead anywhere: only within the root.
        let real = tokio::fs::canonicalize(&file).await.ok()?;
        let root = tokio::fs::canonicalize(self.root.as_ref()).await.ok()?;
        if !real.starts_with(&root) {
            return None;
        }
        if tokio::fs::metadata(&real).await.ok()?.is_dir() {
            if !path.ends_with('/') {
                return Some(Target::Directory);
            }
            file.push("index.html");
        }
        Some(Target::File(file))
    }

    /// `file`, or its pre-compressed sibling the client accepts, if it is
    /// a regular file.
    async fn open(&self, file: &Path, headers: &HeaderMap) -> Option<Found> {
        let content_type = content_type(file);
        // Best ratio first, then by the client's ranking (a stable sort).
        let mut codings = [("br", "br"), ("zstd", "zst"), ("gzip", "gz")]
            .map(|(coding, suffix)| (quality(headers, coding), coding, suffix));
        codings.sort_by(|a, b| b.0.total_cmp(&a.0));
        for (q, coding, suffix) in codings {
            if q <= 0.0 {
                continue;
            }
            let mut name = file.as_os_str().to_owned();
            name.push(".");
            name.push(suffix);
            if let Some(found) = open_regular(Path::new(&name), &self.root).await {
                return Some(Found {
                    content_type,
                    encoding: Some(coding),
                    ..found
                });
            }
        }
        let found = open_regular(file, &self.root).await?;
        Some(Found {
            content_type,
            ..found
        })
    }
}

enum Target {
    File(PathBuf),
    /// A directory named without its trailing slash.
    Directory,
}

/// `path` opened, if it is a regular file under `root` (its pre-compressed
/// sibling may be a link too).
async fn open_regular(path: &Path, root: &Path) -> Option<Found> {
    let real = tokio::fs::canonicalize(path).await.ok()?;
    let root = tokio::fs::canonicalize(root).await.ok()?;
    if !real.starts_with(&root) {
        return None;
    }
    let file = tokio::fs::File::open(&real).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(Found {
        file,
        len: meta.len(),
        modified: meta.modified().ok(),
        content_type: "application/octet-stream",
        encoding: None,
    })
}

/// A strong validator for the file served: its modification time and size,
/// and its coding (different bytes need different strong tags).
fn etag(found: &Found) -> Option<String> {
    let since = found
        .modified?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?;
    let coding = found.encoding.map(|c| format!("-{c}")).unwrap_or_default();
    Some(format!(
        "\"{:x}.{:x}-{:x}{coding}\"",
        since.as_secs(),
        since.subsec_nanos(),
        found.len
    ))
}

/// Whether the entity tags of `name` (every field line) include `etag`, or
/// are `*`; None without the header. `weak` compares ignoring `W/`, else a
/// weak tag never matches. A malformed list matches nothing further.
fn tag_matches(
    headers: &HeaderMap,
    name: header::HeaderName,
    etag: Option<&str>,
    weak: bool,
) -> Option<bool> {
    let mut values = headers.get_all(name).iter().peekable();
    values.peek()?;
    Some(values.any(|value| {
        let Ok(mut rest) = value.to_str() else {
            return false;
        };
        loop {
            rest = rest.trim_start_matches([' ', '\t', ',']);
            if rest == "*" || rest.starts_with("*,") {
                return true;
            }
            let (is_weak, quoted) = match rest.strip_prefix("W/") {
                Some(r) => (true, r),
                None => (false, rest),
            };
            let Some(end) = quoted.strip_prefix('"').and_then(|inner| inner.find('"')) else {
                return false;
            };
            if etag == Some(&quoted[..end + 2]) && (weak || !is_weak) {
                return true;
            }
            rest = &quoted[end + 2..];
        }
    }))
}

async fn respond(method: &Method, headers: &HeaderMap, mut found: Found) -> Response {
    let etag = etag(&found);
    let modified = found.modified.map(|m| {
        // Whole seconds, as HTTP dates have them.
        let secs = m
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs)
    });
    let date = |name: header::HeaderName| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(http_date::parse)
    };
    // RFC 9110 §13.2.2's order: an entity-tag condition takes the place of
    // the date condition beside it.
    match tag_matches(headers, header::IF_MATCH, etag.as_deref(), false) {
        Some(false) => return status(StatusCode::PRECONDITION_FAILED),
        Some(true) => {}
        None => {
            if let (Some(modified), Some(since)) = (modified, date(header::IF_UNMODIFIED_SINCE))
                && modified > since
            {
                return status(StatusCode::PRECONDITION_FAILED);
            }
        }
    }
    let not_modified = tag_matches(headers, header::IF_NONE_MATCH, etag.as_deref(), true)
        .unwrap_or_else(|| {
            matches!((modified, date(header::IF_MODIFIED_SINCE)), (Some(m), Some(since)) if m <= since)
        });

    let mut response = wafi_http_types::Response::new(wafi_http::Body::empty());
    let out = response.headers_mut();
    out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(found.content_type),
    );
    out.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(modified) = modified
        && let Ok(value) = HeaderValue::from_str(&http_date::format(modified))
    {
        out.insert(header::LAST_MODIFIED, value);
    }
    if let Some(etag) = etag.as_deref()
        && let Ok(value) = HeaderValue::from_str(etag)
    {
        out.insert(header::ETAG, value);
    }
    if let Some(coding) = found.encoding {
        out.insert(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
        out.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
    if not_modified {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response.headers_mut().remove(header::CONTENT_TYPE);
        return response;
    }

    // One range, unless If-Range names another version (a strong tag, or
    // the exact date).
    let if_range_holds = match headers.get(header::IF_RANGE) {
        None => true,
        Some(v) => v.to_str().is_ok_and(|v| {
            let v = v.trim();
            if v.starts_with('"') || v.starts_with("W/") {
                etag.as_deref() == Some(v)
            } else {
                modified.is_some_and(|m| http_date::parse(v) == Some(m))
            }
        }),
    };
    let len = found.len;
    let (start, end) = match headers
        .get(header::RANGE)
        .filter(|_| if_range_holds)
        .and_then(|v| v.to_str().ok())
    {
        Some(range) => match byte_range(range, len) {
            Range::Whole => (0, len),
            Range::Part(start, end) => {
                *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                if let Ok(value) =
                    HeaderValue::from_str(&format!("bytes {start}-{}/{len}", end - 1))
                {
                    response.headers_mut().insert(header::CONTENT_RANGE, value);
                }
                (start, end)
            }
            Range::Unsatisfiable => {
                let mut response = status(StatusCode::RANGE_NOT_SATISFIABLE);
                if let Ok(value) = HeaderValue::from_str(&format!("bytes */{len}")) {
                    response.headers_mut().insert(header::CONTENT_RANGE, value);
                }
                return response;
            }
        },
        None => (0, len),
    };
    let count = end - start;
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    if *method == Method::HEAD || count == 0 {
        return response;
    }
    if start > 0
        && found
            .file
            .seek(std::io::SeekFrom::Start(start))
            .await
            .is_err()
    {
        return status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if count <= PIECE as u64 {
        let mut bytes = vec![0; count as usize];
        if found.file.read_exact(&mut bytes).await.is_err() {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        }
        *response.body_mut() = Bytes::from(bytes).into();
        return response;
    }
    *response.body_mut() = wafi_http::Body::from_stream(FileStream {
        file: Some(found.file),
        left: count,
        read: None,
    });
    response
}

/// A piece being read, with the file it is read from.
type PieceRead =
    std::pin::Pin<Box<dyn Future<Output = (tokio::fs::File, std::io::Result<Vec<u8>>)> + Send>>;

/// A file read in pieces, `left` bytes of it.
struct FileStream {
    file: Option<tokio::fs::File>,
    left: u64,
    read: Option<PieceRead>,
}

impl wafi_common::future::Stream for FileStream {
    type Item = std::io::Result<Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        if self.read.is_none() {
            if self.left == 0 {
                return Poll::Ready(None);
            }
            let Some(mut file) = self.file.take() else {
                return Poll::Ready(None);
            };
            let n = self.left.min(PIECE as u64) as usize;
            self.read = Some(Box::pin(async move {
                let mut piece = vec![0; n];
                let result = file.read_exact(&mut piece).await.map(|_| piece);
                (file, result)
            }));
        }
        let read = self.read.as_mut().expect("set above");
        let Poll::Ready((file, result)) = read.as_mut().poll(cx) else {
            return Poll::Pending;
        };
        self.read = None;
        match result {
            Ok(piece) => {
                self.left -= piece.len() as u64;
                self.file = Some(file);
                Poll::Ready(Some(Ok(Bytes::from(piece))))
            }
            Err(e) => {
                self.left = 0;
                Poll::Ready(Some(Err(e)))
            }
        }
    }
}

enum Range {
    Whole,
    Part(u64, u64),
    Unsatisfiable,
}

/// A `Range` header of one byte range, as `[start, end)` within `len`.
/// Several ranges, or another unit, are ignored (the whole file).
fn byte_range(header: &str, len: u64) -> Range {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Range::Whole;
    };
    if spec.contains(',') {
        return Range::Whole;
    }
    let Some((first, last)) = spec.trim().split_once('-') else {
        return Range::Whole;
    };
    let number = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    match (first.trim(), last.trim()) {
        ("", suffix) => match number(suffix) {
            Some(0) => Range::Unsatisfiable,
            Some(n) if len > 0 => Range::Part(len.saturating_sub(n), len),
            Some(_) => Range::Unsatisfiable,
            None => Range::Whole,
        },
        (start, "") => match number(start) {
            Some(start) if start < len => Range::Part(start, len),
            Some(_) => Range::Unsatisfiable,
            None => Range::Whole,
        },
        (start, end) => match (number(start), number(end)) {
            (Some(start), Some(end)) if start <= end && start < len => {
                Range::Part(start, end.saturating_add(1).min(len))
            }
            (Some(start), Some(end)) if start <= end => Range::Unsatisfiable,
            _ => Range::Whole,
        },
    }
}

/// The quality `Accept-Encoding` gives `coding` (its own entry, else `*`'s,
/// else 0).
pub(crate) fn quality(headers: &HeaderMap, coding: &str) -> f32 {
    let mut star = None;
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
        for entry in value.split(',') {
            let mut params = entry.split(';');
            let name = params.next().unwrap_or_default().trim();
            let q = params
                .find_map(|p| {
                    let (k, v) = p.split_once('=')?;
                    k.trim()
                        .eq_ignore_ascii_case("q")
                        .then(|| v.trim().parse::<f32>().ok())?
                })
                .unwrap_or(1.0);
            if name.eq_ignore_ascii_case(coding) {
                return q;
            }
            if name == "*" {
                star = Some(q);
            }
        }
    }
    star.unwrap_or(0.0)
}

fn status(code: StatusCode) -> Response {
    let mut response = wafi_http_types::Response::new(wafi_http::Body::empty());
    *response.status_mut() = code;
    response
}

fn redirect(location: &str) -> Response {
    if location.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return status(StatusCode::BAD_REQUEST);
    }
    let mut response = status(StatusCode::TEMPORARY_REDIRECT);
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

/// The media type for a file's extension (that of the file before `.br` or
/// `.gz` for pre-compressed ones is the caller's).
fn content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" | "text" | "log" => "text/plain; charset=utf-8",
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml",
        "yaml" | "yml" => "application/yaml",
        "toml" => "application/toml",
        "svg" | "svgz" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" | "jpe" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "br" => "application/x-brotli",
        "zst" => "application/zstd",
        "tar" => "application/x-tar",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "vtt" => "text/vtt; charset=utf-8",
        "ics" => "text/calendar; charset=utf-8",
        "rss" => "application/rss+xml",
        "atom" => "application/atom+xml",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_ranges() {
        let part = |h: &str, len: u64| match byte_range(h, len) {
            Range::Part(a, b) => Some((a, b)),
            Range::Whole => None,
            Range::Unsatisfiable => Some((u64::MAX, u64::MAX)),
        };
        assert_eq!(part("bytes=0-6", 20), Some((0, 7)));
        assert_eq!(part("bytes=5-", 20), Some((5, 20)));
        assert_eq!(part("bytes=-5", 20), Some((15, 20)));
        assert_eq!(part("bytes=-50", 20), Some((0, 20)));
        assert_eq!(part("bytes=10-100", 20), Some((10, 20)));
        assert_eq!(part("bytes=20-", 20), Some((u64::MAX, u64::MAX)));
        assert_eq!(part("bytes=-0", 20), Some((u64::MAX, u64::MAX)));
        assert_eq!(part("bytes=0-1,3-4", 20), None);
        assert_eq!(part("items=0-1", 20), None);
        assert_eq!(part("bytes=x-1", 20), None);
        assert_eq!(part("bytes=5-1", 20), None);
    }

    #[test]
    fn accept_encoding_qualities() {
        let headers = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
            h
        };
        assert!(quality(&headers("gzip, br"), "br") > 0.0);
        assert_eq!(quality(&headers("gzip;q=0, br"), "gzip"), 0.0);
        assert!(quality(&headers("*"), "zstd") > 0.0);
        assert_eq!(quality(&headers("*, br;q=0"), "br"), 0.0);
        assert_eq!(quality(&HeaderMap::new(), "gzip"), 0.0);
        assert_eq!(quality(&headers("gzip;q=0.5, br"), "gzip"), 0.5);
    }

    #[tokio::test]
    async fn stays_under_the_root() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-files");
        let root = dir.join("www");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), "inside").unwrap();
        std::fs::write(dir.join("secret.txt"), "outside").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("secret.txt"), root.join("link.txt")).unwrap();
        let files = Files::new(&root, false);
        let get = |path: &'static str| {
            let files = files.clone();
            async move {
                let r = files
                    .serve(&Method::GET, path, None, &HeaderMap::new())
                    .await;
                let status = r.status();
                let body = wafi_http_types::body::util::BodyExt::collect(r.into_body())
                    .await
                    .unwrap()
                    .to_bytes();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        assert_eq!(get("/a.txt").await, (StatusCode::OK, "inside".into()));
        for path in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/sub/..%2f..%2fsecret.txt",
            "/link.txt",
            "/a.txt%00",
            "/%ff",
        ] {
            assert_eq!(get(path).await.0, StatusCode::NOT_FOUND, "{path}");
        }
        let r = files
            .serve(&Method::GET, "/sub", Some("x=1"), &HeaderMap::new())
            .await;
        assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(r.headers()[header::LOCATION], "/sub/?x=1");

        // Protocol-relative leading slashes must never produce an open redirect.
        let r = files
            .serve(&Method::GET, "//sub", None, &HeaderMap::new())
            .await;
        assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(r.headers()[header::LOCATION], "/sub/");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn entity_tags_and_conditions() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-files-etag");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "plain text body").unwrap();
        std::fs::write(dir.join("a.txt.gz"), "gz").unwrap();
        std::fs::write(dir.join("a.txt.zst"), "zstd!").unwrap();
        let files = Files::new(&dir, false);
        let get = |headers: &[(&'static str, &str)]| {
            let mut map = HeaderMap::new();
            for (name, value) in headers {
                map.append(*name, HeaderValue::from_str(value).unwrap());
            }
            let files = files.clone();
            async move { files.serve(&Method::GET, "/a.txt", None, &map).await }
        };
        let plain = get(&[]).await;
        let tag = plain.headers()[header::ETAG].to_str().unwrap().to_owned();
        assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");

        // Each coding is a representation of its own, with its own tag; the
        // client's ranking picks, zstd before gzip when alike.
        let zst = get(&[("accept-encoding", "gzip, zstd")]).await;
        assert_eq!(zst.headers()[header::CONTENT_ENCODING], "zstd");
        assert_ne!(zst.headers()[header::ETAG].to_str().unwrap(), tag);
        let gz = get(&[("accept-encoding", "gzip, zstd;q=0.5")]).await;
        assert_eq!(gz.headers()[header::CONTENT_ENCODING], "gzip");
        assert_ne!(gz.headers()[header::ETAG], zst.headers()[header::ETAG]);

        let listed = format!("\"other\", W/{tag}");
        for value in [tag.as_str(), "*", listed.as_str()] {
            let r = get(&[("if-none-match", value)]).await;
            assert_eq!(r.status(), StatusCode::NOT_MODIFIED, "{value}");
            assert_eq!(r.headers()[header::ETAG], *tag);
        }
        // An entity tag takes the place of If-Modified-Since.
        let r = get(&[
            ("if-none-match", "\"old\""),
            ("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT"),
        ])
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        for (value, status) in [
            (tag.as_str(), StatusCode::OK),
            ("*", StatusCode::OK),
            ("\"old\"", StatusCode::PRECONDITION_FAILED),
            ("not-a-tag", StatusCode::PRECONDITION_FAILED),
        ] {
            assert_eq!(
                get(&[("if-match", value)]).await.status(),
                status,
                "{value}"
            );
        }
        let weak = format!("W/{tag}");
        assert_eq!(
            get(&[("if-match", &weak)]).await.status(),
            StatusCode::PRECONDITION_FAILED
        );
        let r = get(&[("range", "bytes=0-4"), ("if-range", &tag)]).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        for stale in [weak.as_str(), "\"old\""] {
            let r = get(&[("range", "bytes=0-4"), ("if-range", stale)]).await;
            assert_eq!(r.status(), StatusCode::OK, "{stale}");
        }

        // A rewritten file gets another tag.
        std::fs::write(dir.join("a.txt"), "another body, longer").unwrap();
        let r = get(&[("if-none-match", &tag)]).await;
        assert_eq!(r.status(), StatusCode::OK);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn large_files_stream_and_conditions_hold() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-files-big");
        std::fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.join("big.bin"), &data).unwrap();
        std::fs::write(dir.join("big.bin.gz"), b"gz").unwrap();
        let files = Files::new(&dir, false);
        let r = files
            .serve(&Method::GET, "/big.bin", None, &HeaderMap::new())
            .await;
        assert_eq!(r.headers()[header::CONTENT_LENGTH], "300000");
        let last_modified = r.headers()[header::LAST_MODIFIED].clone();
        let body = wafi_http_types::body::util::BodyExt::collect(r.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&body[..], &data[..]);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::RANGE,
            HeaderValue::from_static("bytes=100000-200001"),
        );
        let r = files.serve(&Method::GET, "/big.bin", None, &headers).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            r.headers()[header::CONTENT_RANGE],
            "bytes 100000-200001/300000"
        );
        let body = wafi_http_types::body::util::BodyExt::collect(r.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&body[..], &data[100_000..200_002]);

        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MODIFIED_SINCE, last_modified);
        let r = files.serve(&Method::GET, "/big.bin", None, &headers).await;
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);

        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let r = files.serve(&Method::HEAD, "/big.bin", None, &headers).await;
        assert_eq!(r.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(r.headers()[header::CONTENT_LENGTH], "2");
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
