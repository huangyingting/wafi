//! Catch-all routes (`/{name}/{*rest}`), whose captured rest is a path a
//! handler may join onto a directory: every spelling of a parent
//! directory, an empty segment, an encoded separator or NUL, or broken
//! percent-encoding is refused (400) or not matched, in the rest and in
//! the parameters before it; ordinary nested paths come through decoded.

use wafi_http::body::{Body, to_bytes};
use wafi_http::router::{Path, Request, Router, get};
use wafi_http_types::{Method, StatusCode};

fn app() -> Router {
    Router::new()
        .route(
            "/u/{user}/files/{*rest}",
            // `Path` extracts the first parameter: the user.
            get(|Path(user): Path<String>| async move { format!("{user}|") }),
        )
        .route(
            "/all/{*rest}",
            get(|Path(rest): Path<String>| async move { format!("all|{rest}") }),
        )
}

async fn get_path(path: &str) -> (StatusCode, String) {
    let req: Request = wafi_http_types::Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(Body::empty())
        .unwrap();
    let r = app().call(req).await;
    let status = r.status();
    let body = to_bytes(r.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn nested_paths_come_through_decoded() {
    assert_eq!(
        get_path("/u/ann/files/a/b.txt").await,
        (StatusCode::OK, "ann|".into())
    );
    assert_eq!(
        get_path("/u/ann/files/a/").await,
        (StatusCode::OK, "ann|".into())
    );
    assert_eq!(
        get_path("/u/ann%20b/files/x%20y/%C3%A9").await,
        (StatusCode::OK, "ann b|".into())
    );
    assert_eq!(
        get_path("/all/a/b/c").await,
        (StatusCode::OK, "all|a/b/c".into())
    );
    assert_eq!(
        get_path("/all/.hidden/..x").await,
        (StatusCode::OK, "all|.hidden/..x".into())
    );
}

#[tokio::test]
async fn traversal_and_ambiguous_segments_are_refused() {
    for path in [
        // Parent and current directory, plain and encoded, in the rest.
        "/all/..",
        "/all/a/..",
        "/all/a/../b",
        "/all/%2e%2e/etc/passwd",
        "/all/%2E%2E",
        "/all/.%2e/x",
        "/all/a/./b",
        "/all/%2e",
        // Encoded separators, backslash and NUL inside a segment.
        "/all/a%2fb",
        "/all/a%2Fb",
        "/all/..%2fetc",
        "/all/a%5cb",
        "/all/a\\b",
        "/all/a%00b",
        // Broken percent-encoding and overlong UTF-8 dots.
        "/all/%zz",
        "/all/a%2",
        "/all/a%",
        "/all/%c0%ae%c0%ae/x",
        // The same in the parameter before the rest.
        "/u/../files/x",
        "/u/%2e%2e/files/x",
        "/u/a%2fb/files/x",
        "/u/a%00/files/x",
        "/u/%zz/files/x",
    ] {
        let (status, body) = get_path(path).await;
        assert_ne!(status, StatusCode::OK, "{path}: {body}");
        assert!(!body.contains(".."), "{path}: {body}");
    }
    // Empty segments and an empty rest do not match the route at all.
    for path in [
        "/all//a",
        "/all/a//b",
        "/all/",
        "/all",
        "/u/ann/files/",
        "/u//files/x",
        "/",
    ] {
        let (status, body) = get_path(path).await;
        assert_ne!(status, StatusCode::OK, "{path}: {body}");
    }
}
