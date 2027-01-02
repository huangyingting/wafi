//! Route patterns (literal segments, `{param}`, `{*rest}`) and how a
//! request path is matched against one.

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Param(String),
    CatchAll(String),
}

#[derive(Clone, Debug)]
pub(super) struct RoutePattern {
    pub(super) raw: String,
    pub(super) static_path: Option<String>,
    segments: Vec<Segment>,
    trailing_slash: bool,
    has_catch_all: bool,
}

pub(super) enum MatchResult {
    NoMatch,
    Matched(Vec<(String, String)>),
    InvalidParam,
}

impl RoutePattern {
    pub(super) fn parse(pattern: &str) -> Self {
        assert!(
            pattern.starts_with('/'),
            "route pattern must start with '/': {pattern:?}"
        );
        let trailing_slash = pattern.len() > 1 && pattern.ends_with('/');
        let trimmed = pattern.trim_matches('/');
        let mut segments = Vec::new();
        let mut has_param = false;
        let mut has_catch_all = false;
        if !trimmed.is_empty() {
            let parts: Vec<&str> = trimmed.split('/').collect();
            for (idx, part) in parts.iter().enumerate() {
                if let Some(name) = part.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    assert!(
                        !name.is_empty(),
                        "empty path parameter in pattern: {pattern:?}"
                    );
                    has_param = true;
                    if let Some(rest_name) = name.strip_prefix('*') {
                        assert!(
                            !rest_name.is_empty(),
                            "empty catch-all parameter in pattern: {pattern:?}"
                        );
                        assert!(
                            idx + 1 == parts.len(),
                            "catch-all segment `{{*{rest_name}}}` must be the final segment in pattern: {pattern:?}"
                        );
                        has_catch_all = true;
                        segments.push(Segment::CatchAll(rest_name.to_string()));
                    } else {
                        segments.push(Segment::Param(name.to_string()));
                    }
                } else {
                    segments.push(Segment::Literal((*part).to_string()));
                }
            }
        }
        Self {
            raw: pattern.to_string(),
            static_path: (!has_param).then(|| pattern.to_string()),
            segments,
            trailing_slash,
            has_catch_all,
        }
    }

    /// Descending specificity key: exact/non-catch-all beats catch-all, more
    /// literal segments beat fewer, earlier literals beat earlier params.
    pub(super) fn specificity_key(&self) -> (u8, usize, usize, Vec<u8>) {
        let non_catch_all = u8::from(!self.has_catch_all);
        let literals = self
            .segments
            .iter()
            .filter(|s| matches!(s, Segment::Literal(_)))
            .count();
        let kinds = self
            .segments
            .iter()
            .map(|s| match s {
                Segment::Literal(_) => 2,
                Segment::Param(_) => 1,
                Segment::CatchAll(_) => 0,
            })
            .collect();
        (non_catch_all, literals, self.segments.len(), kinds)
    }

    /// Match a raw URL path strictly segment-by-segment without collapsing
    /// `..` or `//`. Checks segment count and all literal segments first so
    /// non-matching routes never reject a path intended for another route.
    pub(super) fn match_path(&self, path: &str) -> MatchResult {
        if !path.starts_with('/') {
            return MatchResult::NoMatch;
        }
        if self.has_catch_all {
            let prefix_len = self.segments.len() - 1;
            let catch_name = match self.segments.last() {
                Some(Segment::CatchAll(name)) => name,
                _ => return MatchResult::NoMatch,
            };
            let path_trailing = path.len() > 1 && path.ends_with('/');
            if path == "/" {
                return MatchResult::NoMatch;
            }
            let inner = &path[1..path.len() - usize::from(path_trailing)];
            if inner.is_empty() {
                return MatchResult::NoMatch;
            }
            let actual_segs: Vec<&str> = inner.split('/').collect();
            if actual_segs.len() <= prefix_len {
                return MatchResult::NoMatch;
            }
            for &actual in &actual_segs {
                if actual.is_empty() {
                    return MatchResult::NoMatch;
                }
            }
            for (seg, actual) in self.segments[..prefix_len].iter().zip(actual_segs.iter()) {
                if let Segment::Literal(lit) = seg
                    && actual != lit
                {
                    return MatchResult::NoMatch;
                }
            }
            let mut params = Vec::new();
            for (seg, actual) in self.segments[..prefix_len].iter().zip(actual_segs.iter()) {
                if let Segment::Param(name) = seg {
                    let Ok(decoded) = percent_decode_segment(actual) else {
                        return MatchResult::InvalidParam;
                    };
                    if decoded.is_empty() || decoded == "." || decoded == ".." {
                        return MatchResult::InvalidParam;
                    }
                    params.push((name.clone(), decoded));
                }
            }
            let mut rest_parts = Vec::with_capacity(actual_segs.len() - prefix_len);
            for actual in &actual_segs[prefix_len..] {
                let Ok(decoded) = percent_decode_segment(actual) else {
                    return MatchResult::InvalidParam;
                };
                if decoded.is_empty() || decoded == "." || decoded == ".." {
                    return MatchResult::InvalidParam;
                }
                rest_parts.push(decoded);
            }
            let mut rest = rest_parts.join("/");
            if path_trailing {
                rest.push('/');
            }
            params.push((catch_name.clone(), rest));
            return MatchResult::Matched(params);
        }

        let path_trailing = path.len() > 1 && path.ends_with('/');
        if path_trailing != self.trailing_slash {
            return MatchResult::NoMatch;
        }
        if self.segments.is_empty() {
            return if path == "/" {
                MatchResult::Matched(Vec::new())
            } else {
                MatchResult::NoMatch
            };
        }
        // Reject empty internal segments (`//`).
        let inner = &path[1..path.len() - usize::from(path_trailing)];
        let actual_segs: Vec<&str> = inner.split('/').collect();
        if actual_segs.len() != self.segments.len() {
            return MatchResult::NoMatch;
        }
        for (seg, actual) in self.segments.iter().zip(actual_segs.iter()) {
            if actual.is_empty() {
                return MatchResult::NoMatch;
            }
            if let Segment::Literal(lit) = seg
                && actual != lit
            {
                return MatchResult::NoMatch;
            }
        }
        let mut params = Vec::new();
        for (seg, actual) in self.segments.iter().zip(actual_segs.iter()) {
            if let Segment::Param(name) = seg {
                // Reject dot-segments, NUL, path separators, and malformed
                // percent-encoding so traversal payloads never bind as IDs.
                let Ok(decoded) = percent_decode_segment(actual) else {
                    return MatchResult::InvalidParam;
                };
                if decoded.is_empty() || decoded == "." || decoded == ".." {
                    return MatchResult::InvalidParam;
                }
                params.push((name.clone(), decoded));
            }
        }
        MatchResult::Matched(params)
    }
}

/// Strict percent-decoding for a single URL path parameter segment.
/// Rejects truncated/non-hex `%` escapes, NUL (`%00`), path separators
/// (`%2f`/`%5c`), and invalid UTF-8.
fn percent_decode_segment(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        if bytes.iter().any(|&b| b == 0 || b == b'/' || b == b'\\') {
            return Err(());
        }
        return Ok(input.to_string());
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            let b = (hi << 4) | lo;
            if b == 0 || b == b'/' || b == b'\\' {
                return Err(());
            }
            out.push(b);
            i += 3;
        } else {
            let b = bytes[i];
            if b == 0 || b == b'/' || b == b'\\' {
                return Err(());
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
