//! Path prefixes compared the way upstreams will see the path.

/// How a site's upstreams compare paths (`path_case` in `[[sites]]`):
/// as written (nginx, Apache, most servers), or without regard to ASCII
/// case (IIS, some Windows and Java servers), where `/Admin/x` is
/// `/admin/x`. The site's routes, rewrites, redirects and the security
/// policy's path conditions compare paths the same way, so a spelling the
/// upstream serves as a protected path gets that path's protection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathCase {
    #[default]
    Sensitive,
    Insensitive,
}

impl PathCase {
    /// `path` without `prefix`, when it starts with it.
    #[inline]
    pub fn strip_prefix<'a>(self, path: &'a str, prefix: &str) -> Option<&'a str> {
        match self {
            Self::Sensitive => path.strip_prefix(prefix),
            // Equal but for ASCII case: as long, and `prefix.len()` a
            // character boundary of `path` too.
            Self::Insensitive => path
                .get(..prefix.len())
                .filter(|head| head.eq_ignore_ascii_case(prefix))
                .map(|_| &path[prefix.len()..]),
        }
    }

    #[inline]
    pub fn starts_with(self, path: &str, prefix: &str) -> bool {
        self.strip_prefix(path, prefix).is_some()
    }

    /// `path` as this site compares it: ASCII-lowercased when the site
    /// ignores case, so two spellings of one path count, cache and purge as
    /// one.
    #[inline]
    pub fn fold(self, path: &str) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Insensitive if path.bytes().any(|b| b.is_ascii_uppercase()) => {
                std::borrow::Cow::Owned(path.to_ascii_lowercase())
            }
            _ => std::borrow::Cow::Borrowed(path),
        }
    }

    #[inline]
    pub fn same(self, a: &str, b: &str) -> bool {
        match self {
            Self::Sensitive => a == b,
            Self::Insensitive => a.eq_ignore_ascii_case(b),
        }
    }
}

/// Whether `raw_path` is one of `prefixes` or below one. Compared normalized
/// (decoded, dot segments resolved) on segment boundaries, so
/// `/public/../admin` is not under `/public`; paths with `;` (parameters some
/// servers strip, as in `/public/..;/admin`) are under none.
pub fn under_any(prefixes: &[String], raw_path: &str) -> bool {
    if prefixes.is_empty()
        || raw_path.contains(';')
        || raw_path
            .as_bytes()
            .windows(3)
            .any(|w| w.eq_ignore_ascii_case(b"%3b"))
    {
        return false;
    }
    let path = crate::security::policy::normalize_path(raw_path);
    prefixes.iter().any(|p| {
        let p = p.trim_end_matches('/');
        path == p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_follow_normalized_paths() {
        let prefixes = vec!["/public/".to_string(), "/healthz".to_string()];
        assert!(under_any(&prefixes, "/public/logo.png"));
        assert!(under_any(&prefixes, "/public"));
        assert!(under_any(&prefixes, "/healthz"));
        assert!(!under_any(&prefixes, "/healthzx"));
        assert!(!under_any(&prefixes, "/publicity"));
        assert!(!under_any(&prefixes, "/public/../admin"));
        assert!(!under_any(&prefixes, "/public/%2e%2e/admin"));
        assert!(!under_any(&prefixes, "/public/..%2Fadmin"));
        assert!(!under_any(&prefixes, "/public\\..\\admin"));
        assert!(!under_any(&prefixes, "/public/..;/admin"));
        assert!(!under_any(&prefixes, "/public/..%3b/admin"));
        assert!(!under_any(&prefixes, "/public/%3B/admin"));
        assert!(!under_any(&prefixes, "/admin"));
        assert!(!under_any(&[], "/public"));
    }

    #[test]
    fn path_case_folds_ascii_only() {
        let (s, i) = (PathCase::Sensitive, PathCase::Insensitive);
        assert_eq!(s.strip_prefix("/admin/x", "/admin"), Some("/x"));
        assert_eq!(s.strip_prefix("/Admin/x", "/admin"), None);
        assert_eq!(i.strip_prefix("/Admin/x", "/admin"), Some("/x"));
        assert_eq!(i.strip_prefix("/ADMIN", "/admin"), Some(""));
        assert_eq!(i.strip_prefix("/adm", "/admin"), None);
        // Non-ASCII is compared as written; a prefix ending inside a
        // character is no match.
        assert!(!i.starts_with("/É/x", "/é"));
        assert!(!i.starts_with("/é", "/x"));
        assert!(i.starts_with("/é/X", "/é/x"));
        assert!(i.same("/Login", "/login") && !s.same("/Login", "/login"));
    }
}
