//! Request targets, and the checks of request and response headers.

use bytes::Bytes;
use wafi_http_types::header::{HeaderName, HeaderValue};
use wafi_http_types::{HeaderMap, StatusCode, Uri};

use crate::proto::h2::frame::ErrorCode;
use crate::semantics::{
    is_valid_field_value as is_valid_header_value,
    is_valid_lowercase_name as is_valid_regular_header_name,
};

use super::H2ClientError;
use super::pool::PoolKey;

// ---------------------------------------------------------------------------
// URI & Header Helpers
// ---------------------------------------------------------------------------

pub(super) struct RequestTarget {
    pub(super) scheme: String,
    pub(super) authority: String,
    pub(super) path: String,
}

fn format_authority(host: &str, port: u16, is_https: bool) -> String {
    let default_port = if is_https { 443 } else { 80 };
    let needs_brackets = host.contains(':') && !host.starts_with('[');
    if port == default_port {
        if needs_brackets {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else if needs_brackets {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(super) fn parse_client_uri(
    uri: &Uri,
) -> Result<(PoolKey, String, RequestTarget), H2ClientError> {
    let scheme_str = uri
        .scheme_str()
        .ok_or_else(|| H2ClientError::InvalidUri("missing URI scheme".to_string()))?;
    let is_https = if scheme_str.eq_ignore_ascii_case("https") {
        true
    } else if scheme_str.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(H2ClientError::InvalidUri(format!(
            "unsupported URI scheme: {scheme_str}"
        )));
    };

    let authority = uri
        .authority()
        .ok_or_else(|| H2ClientError::InvalidUri("missing URI authority".to_string()))?;
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err(H2ClientError::InvalidUri("empty URI host".to_string()));
    }
    let port = authority
        .port_u16()
        .unwrap_or(if is_https { 443 } else { 80 });
    let connect_host = strip_ipv6_brackets(raw_host).to_string();
    if connect_host.is_empty() {
        return Err(H2ClientError::InvalidUri("empty URI host".to_string()));
    }

    let formatted_authority = format_authority(raw_host, port, is_https);
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();

    let key = PoolKey {
        is_https,
        host: raw_host.to_ascii_lowercase(),
        port,
        address: None,
    };
    let target = RequestTarget {
        scheme: if is_https {
            "https".to_string()
        } else {
            "http".to_string()
        },
        authority: formatted_authority,
        path,
    };
    Ok((key, connect_host, target))
}

pub(super) fn extract_conn_request_target(
    uri: &Uri,
    headers: &HeaderMap,
    default_https: bool,
) -> Result<RequestTarget, H2ClientError> {
    if uri.scheme_str().is_some() || uri.authority().is_some() {
        let (_, _, target) = parse_client_uri(uri)?;
        return Ok(target);
    }

    let scheme = if default_https { "https" } else { "http" }.to_string();
    let authority = headers
        .get(wafi_http_types::header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost")
        .to_string();
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    Ok(RequestTarget {
        scheme,
        authority,
        path,
    })
}

#[inline]
fn is_hop_by_hop_request_header(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"transfer-encoding"
            | b"upgrade"
            | b"host"
    )
}

#[inline]
fn is_forbidden_response_header(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
            true
        }
        b"te" => !value.eq_ignore_ascii_case(b"trailers"),
        _ => false,
    }
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b == b' ' || b == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if b == b' ' || b == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

pub(super) fn sanitize_request_headers(headers: &HeaderMap) -> Vec<(Bytes, Bytes)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name_bytes = name.as_str().as_bytes();
        if is_hop_by_hop_request_header(name_bytes) {
            continue;
        }
        let val_bytes = trim_ows(value.as_bytes());
        if name_bytes == b"te" {
            if val_bytes.eq_ignore_ascii_case(b"trailers") {
                out.push((Bytes::from_static(b"te"), Bytes::from_static(b"trailers")));
            }
            continue;
        }
        if !is_valid_regular_header_name(name_bytes) || !is_valid_header_value(val_bytes) {
            continue;
        }
        out.push((
            Bytes::copy_from_slice(name_bytes),
            Bytes::copy_from_slice(val_bytes),
        ));
    }
    out
}

fn parse_status_code(val: &[u8]) -> Option<StatusCode> {
    if val.len() != 3 || !val.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code =
        ((val[0] - b'0') as u16) * 100 + ((val[1] - b'0') as u16) * 10 + ((val[2] - b'0') as u16);
    if !(100..=599).contains(&code) {
        return None;
    }
    StatusCode::from_u16(code).ok()
}

pub(super) fn parse_content_length(val: &[u8]) -> Option<u64> {
    if val.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in val {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

pub(super) struct ValidatedResponseHeaders {
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) content_length: Option<u64>,
}

pub(super) fn validate_response_headers(
    fields: &[(Bytes, Bytes)],
) -> Result<ValidatedResponseHeaders, ErrorCode> {
    let mut status: Option<StatusCode> = None;
    let mut seen_regular = false;
    let mut content_length: Option<u64> = None;
    let mut headers = HeaderMap::with_capacity(fields.len());

    for (name, value) in fields {
        if name.starts_with(b":") {
            if seen_regular {
                return Err(ErrorCode::ProtocolError);
            }
            if name.as_ref() != b":status" || status.is_some() {
                return Err(ErrorCode::ProtocolError);
            }
            let code = parse_status_code(value).ok_or(ErrorCode::ProtocolError)?;
            status = Some(code);
        } else {
            seen_regular = true;
            if !is_valid_regular_header_name(name) || !is_valid_header_value(value) {
                return Err(ErrorCode::ProtocolError);
            }
            if is_forbidden_response_header(name, value) {
                return Err(ErrorCode::ProtocolError);
            }
            if name.as_ref() == b"content-length" {
                let parsed = parse_content_length(value).ok_or(ErrorCode::ProtocolError)?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(ErrorCode::ProtocolError);
                }
                content_length = Some(parsed);
            }
            let hname = HeaderName::from_bytes(name).map_err(|_| ErrorCode::ProtocolError)?;
            let hval = HeaderValue::from_bytes(value).map_err(|_| ErrorCode::ProtocolError)?;
            headers.append(hname, hval);
        }
    }

    let status = status.ok_or(ErrorCode::ProtocolError)?;
    Ok(ValidatedResponseHeaders {
        status,
        headers,
        content_length,
    })
}

pub(super) fn validate_response_trailers(
    fields: &[(Bytes, Bytes)],
) -> Result<HeaderMap, ErrorCode> {
    let mut trailers = HeaderMap::with_capacity(fields.len());
    for (name, value) in fields {
        if name.starts_with(b":") {
            return Err(ErrorCode::ProtocolError);
        }
        if !is_valid_regular_header_name(name) || !is_valid_header_value(value) {
            return Err(ErrorCode::ProtocolError);
        }
        if is_forbidden_response_header(name, value) || crate::headers::is_forbidden_trailer(name) {
            return Err(ErrorCode::ProtocolError);
        }
        let hname = HeaderName::from_bytes(name).map_err(|_| ErrorCode::ProtocolError)?;
        let hval = HeaderValue::from_bytes(value).map_err(|_| ErrorCode::ProtocolError)?;
        trailers.append(hname, hval);
    }
    Ok(trailers)
}
