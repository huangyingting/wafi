//! A site's own page for security refusals (`refusal_page`): an operator's
//! HTML file, served to a browser (`Accept: text/html`) instead of the
//! refusal's plain text, with `{{request_id}}` (the id in the logs) and
//! `{{status}}` filled in. Status and headers (`Retry-After`) stay; upstream
//! responses are never replaced, only what the gateway marked as its own
//! refusal.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use wafi_http::router::{Request, Response};
use wafi_http_types::{HeaderMap, HeaderValue, header};

use crate::site_rules::RequestId;

const MAX_PAGE: u64 = 64 * 1024;

#[derive(Clone, Debug)]
enum Part {
    Text(Box<str>),
    RequestId,
    Status,
}

/// A page template, read when the configuration is loaded.
#[derive(Clone, Debug)]
pub struct Page(Arc<[Part]>);

impl Page {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let at = || format!("refusal_page {}", path.display());
        let meta = std::fs::metadata(path).with_context(at)?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_PAGE,
            "{}: not a file of at most {MAX_PAGE} bytes",
            at()
        );
        Self::parse(&std::fs::read_to_string(path).with_context(at)?).with_context(at)
    }

    /// `{{name}}` with a name of letters and `_` is a placeholder; any other
    /// braces (styles, scripts) are text.
    fn parse(mut text: &str) -> anyhow::Result<Self> {
        let mut parts = Vec::new();
        let mut literal = String::new();
        while let Some(at) = text.find("{{") {
            let after = &text[at + 2..];
            let name_len = after
                .find(|c: char| !(c.is_ascii_alphabetic() || c == '_'))
                .unwrap_or(after.len());
            let (name, rest) = after.split_at(name_len);
            let Some(rest) = rest.strip_prefix("}}").filter(|_| !name.is_empty()) else {
                literal.push_str(&text[..at + 1]);
                text = &text[at + 1..];
                continue;
            };
            let part = match name {
                "request_id" => Part::RequestId,
                "status" => Part::Status,
                _ => bail!("unknown placeholder {{{{{name}}}}} (request_id, status)"),
            };
            literal.push_str(&text[..at]);
            parts.push(Part::Text(std::mem::take(&mut literal).into()));
            parts.push(part);
            text = rest;
        }
        literal.push_str(text);
        parts.push(Part::Text(literal.into()));
        Ok(Self(parts.into()))
    }

    fn render(&self, request_id: &str, status: u16) -> String {
        let mut out = String::new();
        for part in self.0.iter() {
            match part {
                Part::Text(text) => out.push_str(text),
                Part::RequestId => escape(request_id, &mut out),
                Part::Status => out.push_str(&status.to_string()),
            }
        }
        out
    }
}

fn escape(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

/// Marks a response the gateway made to refuse a request.
#[derive(Clone, Copy)]
struct Refusal;

pub(crate) fn mark(mut response: Response) -> Response {
    response.extensions_mut().insert(Refusal);
    response
}

/// Whether `Accept` names HTML: a browser loading a page.
fn takes_html(headers: &HeaderMap) -> bool {
    headers.get_all(header::ACCEPT).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value.split(',').any(|range| {
                let mut params = range.split(';').map(str::trim);
                params
                    .next()
                    .is_some_and(|t| t.eq_ignore_ascii_case("text/html"))
                    && !params.any(|p| matches!(p, "q=0" | "q=0.0" | "q=0.00" | "q=0.000"))
            })
        })
    })
}

/// The page for one request's refusal.
pub(crate) struct Branding {
    page: Page,
    request_id: Arc<str>,
}

/// Before the guard: whether this request's refusal gets its site's page.
/// It is given its request id if it has none, so that the page and the
/// logs name the same one.
pub(crate) fn prepare(sites: &crate::sites::Sites, req: &mut Request) -> Option<Branding> {
    if !sites.refusal_pages || !takes_html(req.headers()) {
        return None;
    }
    let site = sites.find(crate::sites::request_host(req).as_deref())?;
    let page = site.refusal_page.clone()?;
    let request_id = match req.extensions().get::<RequestId>() {
        Some(id) => id.0.clone(),
        None => {
            let id: Arc<str> = crate::edge_guard::request_id().into();
            req.extensions_mut().insert(RequestId(id.clone()));
            id
        }
    };
    Some(Branding { page, request_id })
}

impl Branding {
    /// `response`, with the page as its body if it is a refusal of the
    /// gateway's that is not a page already (the browser challenge).
    pub(crate) fn apply(self, mut response: Response) -> Response {
        let status = response.status();
        if response.extensions().get::<Refusal>().is_none()
            || !(status.is_client_error() || status.is_server_error())
            || response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|t| t.as_bytes().starts_with(b"text/html"))
        {
            return response;
        }
        let body = self.page.render(&self.request_id, status.as_u16());
        let headers = response.headers_mut();
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::CONTENT_ENCODING);
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        *response.body_mut() = wafi_http::Body::from(body);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_filled_escaped_and_typos_refused() {
        let page = Page::parse("<style>a{b:c}}</style>{{{{status}}}} {{request_id}}{x}").unwrap();
        assert_eq!(
            page.render("<\"&'>", 403),
            "<style>a{b:c}}</style>{{403}} &lt;&quot;&amp;&#39;&gt;{x}"
        );
        assert_eq!(
            Page::parse("no braces {{ }}").unwrap().render("i", 1),
            "no braces {{ }}"
        );
        assert!(Page::parse("{{requestid}}").is_err());
    }

    #[test]
    fn only_marked_refusals_are_replaced_and_only_for_browsers() {
        let page = Page::parse("id={{request_id}}").unwrap();
        let apply = |response: Response| {
            let branding = Branding {
                page: page.clone(),
                request_id: "r1".into(),
            };
            branding.apply(response)
        };
        let plain = |status: u16| {
            let mut r = Response::new(wafi_http::Body::from("blocked"));
            *r.status_mut() = wafi_http_types::StatusCode::from_u16(status).unwrap();
            r
        };
        let replaced = apply(mark(plain(403)));
        assert_eq!(replaced.status(), 403);
        assert_eq!(
            replaced.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        // An upstream's 403 is its own.
        assert!(
            !apply(plain(403))
                .headers()
                .contains_key(header::CONTENT_TYPE)
        );
        // The challenge page is a page already.
        let mut challenge = mark(plain(403));
        challenge
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert_eq!(
            apply(challenge).headers()[header::CONTENT_TYPE],
            "text/html"
        );

        let accepts = |value: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT, HeaderValue::from_str(value).unwrap());
            takes_html(&h)
        };
        assert!(accepts("text/html,application/xhtml+xml,*/*;q=0.8"));
        assert!(!accepts("*/*"));
        assert!(!accepts("application/json, text/html;q=0"));
        assert!(!takes_html(&HeaderMap::new()));
    }
}
