//! The admin API's bearer tokens: the admin token (`admin_token_file`,
//! everything) and scoped ones (`[[admin_tokens]]`: a role, and optionally
//! an expiry and the sites it is limited to). A token file is read again
//! when it changes, so tokens rotate without a restart; one that cannot be
//! read refuses its token. Wrong credentials are counted per address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::Context as _;
use serde::Deserialize;
use wafi_common::util::bearer_matches;

use crate::admin_auth::{Operator, Role};

/// Shortest scoped token accepted.
pub const MIN_TOKEN_LEN: usize = 16;
/// Wrong credentials an address may present in a minute before it is refused
/// for the rest of it.
const MAX_FAILURES: u32 = 20;
/// Addresses whose failures are counted at once.
const MAX_ADDRESSES: usize = 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTokenConfig {
    /// Names the token in the audit log (`token:<name>`).
    pub name: String,
    pub token_file: PathBuf,
    pub role: Role,
    /// RFC 3339; the token is refused from then on.
    pub expires: Option<String>,
    /// Only the routes that name one of these sites.
    #[serde(default)]
    pub sites: Vec<String>,
}

impl AdminTokenConfig {
    /// `expires` in Unix seconds.
    pub(crate) fn expiry(&self) -> anyhow::Result<Option<i64>> {
        self.expires
            .as_deref()
            .map(|t| {
                crate::acme_ari::rfc3339(t)
                    .with_context(|| format!("admin_tokens {}: expires {t:?}", self.name))
            })
            .transpose()
    }
}

/// What a credential allows: an operator, limited to `sites` when given.
#[derive(Clone, Debug)]
pub struct Identity {
    pub operator: Operator,
    pub sites: Option<Vec<String>>,
}

type Stamp = (u64, i64, i64, u64);

struct Source {
    file: Option<PathBuf>,
    min_len: usize,
    cached: Mutex<(Option<Stamp>, Option<String>)>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    std::fs::metadata(path)
        .ok()
        .map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
}

fn read_token(path: &Path, min_len: usize) -> anyhow::Result<String> {
    let token = wafi_common::util::read_secret(path)?;
    anyhow::ensure!(
        token.len() >= min_len,
        "{}: a token of at least {min_len} characters",
        path.display()
    );
    Ok(token)
}

impl Source {
    fn fixed(value: Option<String>) -> Self {
        Self {
            file: None,
            min_len: 0,
            cached: Mutex::new((None, value)),
        }
    }

    fn watched(file: PathBuf, min_len: usize, value: String) -> Self {
        let now = stamp(&file);
        Self {
            file: Some(file),
            min_len,
            cached: Mutex::new((now, Some(value))),
        }
    }

    fn matches(&self, presented: Option<&str>) -> bool {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(file) = &self.file {
            let now = stamp(file);
            if now != cached.0 {
                cached.1 = match read_token(file, self.min_len) {
                    Ok(token) => Some(token),
                    Err(e) => {
                        tracing::error!(error = %format!("{e:#}"), "admin token refused until its file is fixed");
                        None
                    }
                };
                cached.0 = now;
            }
        }
        cached
            .1
            .as_deref()
            .is_some_and(|token| bearer_matches(presented, token))
    }
}

struct Scoped {
    name: String,
    role: Role,
    expires: Option<i64>,
    sites: Option<Vec<String>>,
    source: Source,
}

pub struct AdminTokens {
    admin: Source,
    scoped: Vec<Scoped>,
    /// Address -> (minute, failures in it).
    failures: Mutex<HashMap<IpAddr, (u64, u32)>>,
}

impl AdminTokens {
    /// `admin` is the admin token in force (empty: refused). It follows
    /// `admin_file` when that holds it.
    pub fn new(
        admin: String,
        admin_file: &Path,
        scoped: &[AdminTokenConfig],
    ) -> anyhow::Result<Self> {
        let admin_source = if admin.is_empty() {
            Source::fixed(None)
        } else if read_token(admin_file, 1).is_ok_and(|held| held == admin) {
            Source::watched(admin_file.to_path_buf(), 1, admin.clone())
        } else {
            Source::fixed(Some(admin.clone()))
        };
        let scoped = scoped
            .iter()
            .map(|c| {
                let token = read_token(&c.token_file, MIN_TOKEN_LEN)
                    .with_context(|| format!("admin_tokens {}", c.name))?;
                anyhow::ensure!(
                    token != admin,
                    "admin_tokens {}: the admin token itself",
                    c.name
                );
                Ok(Scoped {
                    name: c.name.clone(),
                    role: c.role,
                    expires: c.expiry()?,
                    sites: (!c.sites.is_empty()).then(|| c.sites.clone()),
                    source: Source::watched(c.token_file.clone(), MIN_TOKEN_LEN, token),
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Self {
            admin: admin_source,
            scoped,
            failures: Default::default(),
        })
    }

    /// Whether `presented` (an `Authorization` value) is the admin token.
    pub fn is_admin(&self, presented: Option<&str>) -> bool {
        self.admin.matches(presented)
    }

    /// Whose token `presented` is, if one in force at `now`.
    pub fn authenticate(&self, presented: Option<&str>, now: i64) -> Option<Identity> {
        if self.is_admin(presented) {
            return Some(Identity {
                operator: Operator::token(),
                sites: None,
            });
        }
        let found = self
            .scoped
            .iter()
            .find(|t| t.source.matches(presented) && t.expires.is_none_or(|e| now < e))?;
        Some(Identity {
            operator: Operator {
                id: format!("token:{}", found.name),
                name: found.name.clone(),
                role: found.role,
            },
            sites: found.sites.clone(),
        })
    }

    /// Whether `ip` presented too many wrong credentials this minute.
    pub fn locked(&self, ip: IpAddr, now: u64) -> bool {
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures
            .get(&ip)
            .is_some_and(|&(minute, n)| minute == now / 60 && n >= MAX_FAILURES)
    }

    pub fn failed(&self, ip: IpAddr, now: u64) {
        let minute = now / 60;
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        if failures.len() >= MAX_ADDRESSES && !failures.contains_key(&ip) {
            failures.retain(|_, &mut (m, _)| m == minute);
            if failures.len() >= MAX_ADDRESSES {
                return;
            }
        }
        let entry = failures.entry(ip).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 == MAX_FAILURES {
            tracing::warn!(%ip, "admin API: too many wrong credentials; refused for a minute");
        }
    }
}

/// The admin API's routes that act on one site, named by `?site=`.
const SITE_ROUTES: &[&str] = &[
    "/admin/v1/security/events",
    "/admin/v1/security/analytics",
    "/admin/v1/security/client_scripts",
    "/admin/v1/security/client_scripts/summary",
    "/admin/v1/security/waf/suggestions",
    "/admin/v1/api/inventory",
    "/admin/v1/api/openapi",
    "/admin/v1/api/openapi/patch",
    "/admin/v1/api/contract",
    "/admin/v1/api/endpoints",
    "/admin/v1/cache",
];

/// Whether a token limited to `sites` may make this request: one that names
/// exactly one of them (`?site=`, or the login-protection path).
pub fn site_allowed(path: &str, query: Option<&str>, sites: &[String]) -> bool {
    if path == "/admin/v1/whoami" {
        return true;
    }
    let decode = |raw: &[u8], form: bool| {
        let bytes = if form {
            wafi_common::codec::percent::decode_form_part(raw).into_owned()
        } else {
            wafi_common::codec::percent::decode(raw).into_owned()
        };
        String::from_utf8(bytes).ok()
    };
    let site = if let Some(segment) = path.strip_prefix("/admin/v1/security/login_protection/") {
        (!segment.contains('/'))
            .then(|| decode(segment.as_bytes(), false))
            .flatten()
    } else if SITE_ROUTES.contains(&path) {
        let mut named = query.unwrap_or_default().split('&').filter_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(name.as_bytes(), true).as_deref() == Some("site"))
                .then(|| decode(value.as_bytes(), true))
        });
        match (named.next(), named.next()) {
            (Some(site), None) => site,
            _ => None,
        }
    } else {
        None
    };
    site.is_some_and(|s| sites.contains(&s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bearer(token: &str) -> Option<String> {
        Some(format!("Bearer {token}"))
    }

    fn config(name: &str, file: &Path) -> AdminTokenConfig {
        AdminTokenConfig {
            name: name.into(),
            token_file: file.to_path_buf(),
            role: Role::Reader,
            expires: None,
            sites: Vec::new(),
        }
    }

    /// Replace `file` as a rotation does (a new inode).
    fn rotate(file: &Path, value: &str) {
        let next = file.with_extension("next");
        std::fs::write(&next, value).unwrap();
        std::fs::rename(next, file).unwrap();
    }

    #[test]
    fn tokens_rotate_and_expire() {
        let dir = wafi_common::scratch::Scratch::dir("wafi-admin-tokens");
        let admin = dir.join("admin");
        let ci = dir.join("ci");
        std::fs::write(&admin, "admin-token-0123456789\n").unwrap();
        std::fs::write(&ci, "ci-token-0123456789").unwrap();
        let mut scoped = config("ci", &ci);
        scoped.expires = Some("2030-01-01T00:00:00Z".into());
        scoped.sites = vec!["shop".into()];
        let tokens = AdminTokens::new("admin-token-0123456789".into(), &admin, &[scoped]).unwrap();
        let who = |t: &str| tokens.authenticate(bearer(t).as_deref(), 1_800_000_000);
        assert_eq!(who("admin-token-0123456789").unwrap().operator.id, "token");
        let ci_identity = who("ci-token-0123456789").unwrap();
        assert_eq!(ci_identity.operator.id, "token:ci");
        assert_eq!(ci_identity.operator.role, Role::Reader);
        assert_eq!(ci_identity.sites, Some(vec!["shop".to_string()]));
        assert!(
            tokens
                .authenticate(bearer("ci-token-0123456789").as_deref(), 1_900_000_000)
                .is_none()
        );

        rotate(&admin, "admin-token-rotated-1");
        assert!(who("admin-token-0123456789").is_none());
        assert!(who("admin-token-rotated-1").is_some());
        // An unreadable or too short file refuses the token.
        rotate(&ci, "short");
        assert!(who("short").is_none());
        assert!(who("ci-token-0123456789").is_none());
        std::fs::remove_file(&admin).unwrap();
        assert!(who("admin-token-rotated-1").is_none());
    }

    #[test]
    fn a_token_not_from_the_file_stays() {
        let tokens = AdminTokens::new("given".into(), Path::new("/nonexistent"), &[]).unwrap();
        assert!(tokens.is_admin(bearer("given").as_deref()));
        let none = AdminTokens::new(String::new(), Path::new("/nonexistent"), &[]).unwrap();
        assert!(!none.is_admin(bearer("").as_deref()));
    }

    #[test]
    fn wrong_credentials_lock_an_address_for_a_minute() {
        let tokens = AdminTokens::new("t".into(), Path::new("/nonexistent"), &[]).unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!tokens.locked(ip, 600));
            tokens.failed(ip, 600);
        }
        assert!(tokens.locked(ip, 659));
        assert!(!tokens.locked(ip, 660));
        assert!(!tokens.locked("192.0.2.2".parse().unwrap(), 600));
        for i in 0..3000u32 {
            tokens.failed(IpAddr::from(std::net::Ipv4Addr::from(i)), 600);
        }
        assert!(tokens.failures.lock().unwrap().len() <= MAX_ADDRESSES);
    }

    #[test]
    fn a_site_token_names_one_of_its_sites() {
        let sites = vec!["shop".to_string()];
        let ok = |p: &str, q: Option<&str>| site_allowed(p, q, &sites);
        assert!(ok("/admin/v1/security/events", Some("site=shop&limit=5")));
        assert!(ok("/admin/v1/cache", Some("site=sh%6Fp")));
        assert!(ok("/admin/v1/security/login_protection/shop", None));
        assert!(ok("/admin/v1/whoami", None));
        assert!(!ok("/admin/v1/security/events", None));
        assert!(!ok("/admin/v1/security/events", Some("site=other")));
        assert!(!ok("/admin/v1/cache", Some("site=shop&site=other")));
        assert!(!ok("/admin/v1/cache", Some("site=shop&sit%65=other")));
        assert!(!ok("/admin/v1/security/bans", Some("site=shop")));
        assert!(!ok("/admin/v1/api/inventory/block", Some("site=shop")));
        assert!(!ok("/admin/v1/security/login_protection/shop/x", None));
    }
}
