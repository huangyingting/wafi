//! Where a request lands: its site (by name) and route (by path prefix), as
//! the router resolves it. Every per-site and per-route protection is chosen
//! by this key, never by matching the request's host or path again, so the
//! protection and the handler always agree on the route (#175).

use std::sync::Arc;

/// A site and, when one matched, the route within it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScopeKey {
    /// The site's `name`.
    pub site: Arc<str>,
    /// The matched route's `path`, `None` for the site's own handler.
    pub route: Option<Arc<str>>,
}

impl ScopeKey {
    pub fn site(site: impl Into<Arc<str>>) -> Self {
        Self {
            site: site.into(),
            route: None,
        }
    }

    pub fn route(site: impl Into<Arc<str>>, route: impl Into<Arc<str>>) -> Self {
        Self {
            site: site.into(),
            route: Some(route.into()),
        }
    }
}

impl std::fmt::Display for ScopeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.route {
            Some(route) => write!(f, "{} {}", self.site, route),
            None => f.write_str(&self.site),
        }
    }
}
