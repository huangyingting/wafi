//! Conversions between WaFi's own HTTP types (`http`, i.e. wafi-http-types)
//! and the `http` crate 1.x (`http1`) that third-party crates outside the
//! request path still speak: `instant-acme` (the ACME client). HTTP/3 is
//! WaFi's own (`wafi_http::server::h3`). Each conversion copies names and
//! values as bytes; anything the other side refuses is an error, never a
//! silent change.

use std::io;

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// Our header map from the `http` crate's.
pub fn headers_from_http1(map: &http1::HeaderMap) -> io::Result<http::HeaderMap> {
    let mut out = http::HeaderMap::with_capacity(map.len());
    for (name, value) in map {
        let name = http::HeaderName::from_bytes(name.as_str().as_bytes())
            .map_err(|_| invalid("header name"))?;
        let mut value =
            http::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| invalid("header value"))?;
        value.set_sensitive(map.get(name.as_str()).is_some_and(|v| v.is_sensitive()));
        out.append(name, value);
    }
    Ok(out)
}

/// The `http` crate's header map from ours.
pub fn headers_to_http1(map: &http::HeaderMap) -> io::Result<http1::HeaderMap> {
    let mut out = http1::HeaderMap::with_capacity(map.len());
    for (name, value) in map {
        let name = http1::HeaderName::from_bytes(name.as_str().as_bytes())
            .map_err(|_| invalid("header name"))?;
        let mut v = http1::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| invalid("header value"))?;
        v.set_sensitive(value.is_sensitive());
        out.append(name, v);
    }
    Ok(out)
}

pub fn method_from_http1(m: &http1::Method) -> io::Result<http::Method> {
    http::Method::from_bytes(m.as_str().as_bytes()).map_err(|_| invalid("method"))
}

pub fn method_to_http1(m: &http::Method) -> io::Result<http1::Method> {
    http1::Method::from_bytes(m.as_str().as_bytes()).map_err(|_| invalid("method"))
}

pub fn uri_from_http1(u: &http1::Uri) -> io::Result<http::Uri> {
    http::Uri::try_from(u.to_string()).map_err(|_| invalid("uri"))
}

pub fn uri_to_http1(u: &http::Uri) -> io::Result<http1::Uri> {
    http1::Uri::try_from(u.to_string()).map_err(|_| invalid("uri"))
}

pub fn version_from_http1(v: http1::Version) -> http::Version {
    match v {
        http1::Version::HTTP_09 => http::Version::HTTP_09,
        http1::Version::HTTP_10 => http::Version::HTTP_10,
        http1::Version::HTTP_2 => http::Version::HTTP_2,
        http1::Version::HTTP_3 => http::Version::HTTP_3,
        _ => http::Version::HTTP_11,
    }
}

pub fn version_to_http1(v: http::Version) -> http1::Version {
    match v {
        http::Version::HTTP_09 => http1::Version::HTTP_09,
        http::Version::HTTP_10 => http1::Version::HTTP_10,
        http::Version::HTTP_2 => http1::Version::HTTP_2,
        http::Version::HTTP_3 => http1::Version::HTTP_3,
        _ => http1::Version::HTTP_11,
    }
}

pub fn status_from_http1(s: http1::StatusCode) -> io::Result<http::StatusCode> {
    http::StatusCode::from_u16(s.as_u16()).map_err(|_| invalid("status"))
}

pub fn status_to_http1(s: http::StatusCode) -> io::Result<http1::StatusCode> {
    http1::StatusCode::from_u16(s.as_u16()).map_err(|_| invalid("status"))
}

/// A request head from the `http` crate's (no body, no extensions).
pub fn request_from_http1<B>(req: http1::Request<B>) -> io::Result<http::Request<B>> {
    let (parts, body) = req.into_parts();
    let mut out = http::Request::new(body);
    *out.method_mut() = method_from_http1(&parts.method)?;
    *out.uri_mut() = uri_from_http1(&parts.uri)?;
    *out.version_mut() = version_from_http1(parts.version);
    *out.headers_mut() = headers_from_http1(&parts.headers)?;
    Ok(out)
}

/// A response head for the `http` crate (no body, no extensions).
pub fn response_parts_to_http1(
    parts: &http::response::Parts,
) -> io::Result<http1::response::Parts> {
    let (mut out, ()) = http1::Response::new(()).into_parts();
    out.status = status_to_http1(parts.status)?;
    out.version = version_to_http1(parts.version);
    out.headers = headers_to_http1(&parts.headers)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_round_trip() {
        let req = http1::Request::builder()
            .method("PROPFIND")
            .uri("https://example.com/a/b?c=d")
            .version(http1::Version::HTTP_2)
            .header("x-one", "1")
            .header("x-one", "2")
            .header("authorization", "secret")
            .body(())
            .unwrap();
        let ours = request_from_http1(req).unwrap();
        assert_eq!(ours.method().as_str(), "PROPFIND");
        assert_eq!(ours.uri().to_string(), "https://example.com/a/b?c=d");
        assert_eq!(ours.version(), http::Version::HTTP_2);
        let ones: Vec<_> = ours.headers().get_all("x-one").iter().collect();
        assert_eq!(ones, ["1", "2"]);
        let back = headers_to_http1(ours.headers()).unwrap();
        assert_eq!(back.get_all("x-one").iter().count(), 2);
        let (mut parts, ()) = http::Response::new(()).into_parts();
        parts.status = http::StatusCode::IM_A_TEAPOT;
        parts
            .headers
            .insert("x-two", http::HeaderValue::from_static("2"));
        let out = response_parts_to_http1(&parts).unwrap();
        assert_eq!(out.status.as_u16(), 418);
        assert_eq!(out.headers["x-two"], "2");
    }
}
