//! Rule hit statistics and WAF exclusion suggestions: the loop that turns
//! false positives into tuning. Every WAF rule and policy rule that matches
//! is counted (blocked or only detected), with the sites, paths and — for
//! CRS rules — the variables it matched, and a few request IDs to look up.
//! Hits grouped by rule, site, route and variable become exclusions to
//! paste into the policy (`[[sites.<name>.waf.exclusions]]`, or the
//! route's: an exclusion for some paths is the route's that serves them).

use std::collections::{BTreeMap, VecDeque};

use wafi_common::json;
use wafi_common::json::Value;
use wafi_common::sharded::ShardedMap;

const KEEP: usize = 20;
const SAMPLES: usize = 5;
/// Places kept per rule, and paths kept per place.
const PLACES: usize = 4 * KEEP;
const PLACE_PATHS: usize = 3;
/// Bytes kept of a text the client chose (a path, a variable, the host of a
/// request no site took). With the counts here a rule holds under 150 KB
/// whatever is sent, and the rules are the policy's, not the client's.
const MAX_TEXT: usize = 256;

/// Where a variable matched: site, route (empty for none), variable.
type Place = (String, String, String);

#[derive(Default)]
struct Entry {
    hits: u64,
    blocked: u64,
    detected: u64,
    last: u64,
    sites: BTreeMap<String, u64>,
    paths: BTreeMap<String, u64>,
    variables: BTreeMap<String, u64>,
    /// (site, route, variable) for suggestions, with the paths seen.
    places: BTreeMap<Place, (u64, BTreeMap<String, u64>)>,
    samples: VecDeque<String>,
}

fn clip(text: &str) -> &str {
    &text[..text.floor_char_boundary(MAX_TEXT)]
}

fn count(map: &mut BTreeMap<String, u64>, key: &str, keep: usize) {
    if let Some(n) = map.get_mut(key) {
        *n += 1;
    } else if map.len() < keep {
        map.insert(key.to_string(), 1);
    }
}

fn top(map: &BTreeMap<String, u64>) -> Value {
    let mut list: Vec<(&String, &u64)> = map.iter().collect();
    list.sort_by(|a, b| b.1.cmp(a.1));
    json!(
        list.into_iter()
            .take(10)
            .map(|(k, n)| json!({"value": k, "hits": n}))
            .collect::<Vec<_>>()
    )
}

/// One hit.
pub struct Hit<'a> {
    pub site: &'a str,
    /// The route of the site the request landed on (its `path`).
    pub route: Option<&'a str>,
    pub path: &'a str,
    pub blocked: bool,
    pub request_id: &'a str,
    /// Variables matched (CRS rules).
    pub variables: &'a [&'a str],
}

#[derive(Default)]
pub struct RuleStats {
    rules: ShardedMap<(String, String), Entry>,
}

impl RuleStats {
    /// Count a hit of a rule (`kind`: waf, rule).
    pub fn record(&self, kind: &str, rule: &str, hit: &Hit<'_>) {
        // The console shows the paths: without their session IDs.
        let path = super::audit::redacted_path(clip(hit.path));
        let path = clip(&path);
        let site = clip(hit.site);
        let mut e = self
            .rules
            .entry((kind.to_string(), rule.to_string()))
            .or_default();
        e.hits += 1;
        if hit.blocked {
            e.blocked += 1;
        } else {
            e.detected += 1;
        }
        e.last = wafi_common::util::unix_now() as u64;
        count(&mut e.sites, site, KEEP);
        count(&mut e.paths, path, KEEP);
        for variable in hit.variables {
            let variable = clip(variable);
            count(&mut e.variables, variable, KEEP);
            let place = (
                site.to_string(),
                hit.route.unwrap_or_default().to_string(),
                variable.to_string(),
            );
            if let Some((n, paths)) = e.places.get_mut(&place) {
                *n += 1;
                count(paths, path, PLACE_PATHS);
            } else if e.places.len() < PLACES {
                e.places
                    .insert(place, (1, BTreeMap::from([(path.to_string(), 1)])));
            }
        }
        if !hit.request_id.is_empty() {
            if e.samples.len() == SAMPLES {
                e.samples.pop_front();
            }
            e.samples.push_back(hit.request_id.to_string());
        }
    }

    /// Every rule that matched, most hits first.
    pub fn list(&self) -> Value {
        let mut all: Vec<Value> = self
            .rules
            .iter()
            .map(|e| {
                let ((kind, rule), v) = (e.key(), e.value());
                json!({
                    "kind": kind,
                    "rule": rule,
                    "hits": v.hits,
                    "blocked": v.blocked,
                    "detected": v.detected,
                    "last": v.last,
                    "sites": top(&v.sites),
                    "paths": top(&v.paths),
                    "variables": top(&v.variables),
                    "samples": v.samples,
                })
            })
            .collect();
        all.sort_by(|a, b| b["hits"].as_u64().cmp(&a["hits"].as_u64()));
        json!({"rules": all})
    }

    /// Exclusions for WAF hits (on a site, if given), most hits first: what
    /// to paste into the policy if those hits are false positives — the
    /// route's where the hits came through one, else the site's.
    pub fn suggestions(&self, site: Option<&str>) -> Vec<Value> {
        // (site, route, variable) -> (rules, hits, paths)
        type Group = (Vec<String>, u64, BTreeMap<String, u64>);
        let mut groups: BTreeMap<(String, String, String), Group> = BTreeMap::new();
        for e in self.rules.iter() {
            let ((kind, rule), v) = (e.key(), e.value());
            if kind != "waf" {
                continue;
            }
            for ((s, route, variable), (n, paths)) in &v.places {
                // A name the client chose that no exclusion can name (a
                // quote, a space), or that one would read as more than that
                // name (`/.*/`), is not offered, nor written into TOML.
                if site.is_some_and(|wanted| wanted != s)
                    || super::waf_tuning::target(variable).is_err()
                    || !super::waf_tuning::names_one_key(variable)
                {
                    continue;
                }
                let group = groups
                    .entry((s.clone(), route.clone(), variable.clone()))
                    .or_default();
                if !group.0.contains(rule) {
                    group.0.push(rule.clone());
                }
                group.1 += n;
                for (path, n) in paths {
                    *group.2.entry(path.clone()).or_default() += n;
                }
            }
        }
        let mut out: Vec<Value> = groups
            .into_iter()
            .map(|((site, route, variable), (mut rules, hits, paths))| {
                rules.sort();
                let quoted: Vec<String> = rules.iter().map(|r| format!("\"{r}\"")).collect();
                let at = if route.is_empty() {
                    format!("sites.{site}")
                } else {
                    format!("sites.{site}.routes.{route:?}")
                };
                let toml = format!(
                    "[[{at}.waf.exclusions]]\nrules = [{}]\ntarget = \"{variable}\"\n",
                    quoted.join(", ")
                );
                json!({
                    "site": site,
                    "route": (!route.is_empty()).then_some(route),
                    "paths": top(&paths),
                    "variable": variable,
                    "rules": rules,
                    "hits": hits,
                    "toml": toml,
                })
            })
            .collect();
        out.sort_by(|a, b| b["hits"].as_u64().cmp(&a["hits"].as_u64()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_kept_without_their_secrets() {
        let stats = RuleStats::default();
        stats.record(
            "waf",
            "942100",
            &Hit {
                site: "app",
                route: None,
                path: "/a;jsessionid=S3CR3T/b",
                blocked: true,
                request_id: "r1",
                variables: &["ARGS:q"],
            },
        );
        for listed in [
            stats.list().to_string(),
            json!(stats.suggestions(None)).to_string(),
        ] {
            assert!(listed.contains("/a;jsessionid=[redacted]/b"), "{listed}");
            assert!(!listed.contains("S3CR3T"), "{listed}");
        }
    }

    #[test]
    fn a_suggestion_names_only_what_an_exclusion_can() {
        let stats = RuleStats::default();
        let hit = |variables| Hit {
            site: "app",
            route: None,
            path: "/",
            blocked: true,
            request_id: "r1",
            variables,
        };
        stats.record(
            "waf",
            "942100",
            &hit(&[
                "ARGS:q",
                "ARGS:a\"\nmode=\"off",
                "ARGS:with space",
                // The engine reads these as more, or other, than the name.
                "ARGS:/.*/",
                "REQUEST_COOKIES:/./",
                "ARGS:'q'",
                "ARGS:'/.*/'",
            ]),
        );
        let suggestions = stats.suggestions(None);
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0]["variable"], "ARGS:q");
    }

    #[test]
    fn a_flood_of_long_names_and_paths_leaves_little() {
        let stats = RuleStats::default();
        for i in 0..2_000 {
            let path = format!("/{i}/{}", "\u{e9}".repeat(15_000));
            let site = format!("{}.{}", i % 40, "h".repeat(8_000));
            let variable = format!("ARGS:{}{}", i % 80, "n".repeat(8_000));
            stats.record(
                "waf",
                "942100",
                &Hit {
                    site: &site,
                    route: None,
                    path: &path,
                    blocked: true,
                    request_id: "req_0123456789abcdef",
                    variables: &[&variable],
                },
            );
        }
        let text = |map: &BTreeMap<String, u64>| map.keys().map(String::capacity).sum::<usize>();
        let held: usize = stats
            .rules
            .iter()
            .map(|e| {
                let places: usize = e
                    .places
                    .iter()
                    .map(|((site, route, variable), (_, paths))| {
                        site.capacity() + route.capacity() + variable.capacity() + text(paths)
                    })
                    .sum();
                let samples: usize = e.samples.iter().map(String::capacity).sum();
                text(&e.sites) + text(&e.paths) + text(&e.variables) + places + samples
            })
            .sum();
        assert!(held < 128 << 10, "{held}");
        assert_eq!(stats.list()["rules"][0]["hits"], 2_000);
    }

    #[test]
    fn hits_are_counted_and_grouped() {
        let stats = RuleStats::default();
        for i in 0..3 {
            stats.record(
                "waf",
                "942100",
                &Hit {
                    site: "app",
                    route: Some("/search/"),
                    path: "/search/x",
                    blocked: i == 0,
                    request_id: &format!("req_{i}"),
                    variables: &["ARGS:q"],
                },
            );
        }
        stats.record(
            "waf",
            "942200",
            &Hit {
                site: "app",
                route: Some("/search/"),
                path: "/search/y",
                blocked: false,
                request_id: "req_9",
                variables: &["ARGS:q"],
            },
        );
        stats.record(
            "rule",
            "no-admin",
            &Hit {
                site: "app",
                route: None,
                path: "/admin",
                blocked: true,
                request_id: "",
                variables: &[],
            },
        );
        stats.record(
            "waf",
            "941100",
            &Hit {
                site: "app",
                route: None,
                path: "/comments",
                blocked: true,
                request_id: "",
                variables: &["ARGS:html"],
            },
        );
        let list = stats.list();
        let first = &list["rules"][0];
        assert_eq!(first["rule"], "942100");
        assert_eq!(first["hits"], 3);
        assert_eq!(first["blocked"], 1);
        assert_eq!(first["detected"], 2);
        assert_eq!(first["variables"][0]["value"], "ARGS:q");
        assert_eq!(first["samples"].as_array().unwrap().len(), 3);
        // The route's where the hits came through one, else the site's;
        // each parses as the policy reads it.
        let suggestions = stats.suggestions(Some("app"));
        assert_eq!(suggestions.len(), 2);
        assert_eq!(suggestions[0]["rules"], json!(["942100", "942200"]));
        assert_eq!(suggestions[0]["hits"], 4);
        assert_eq!(suggestions[0]["paths"][0]["value"], "/search/x");
        assert_eq!(
            suggestions[0]["toml"],
            "[[sites.app.routes.\"/search/\".waf.exclusions]]\nrules = [\"942100\", \"942200\"]\ntarget = \"ARGS:q\"\n"
        );
        assert_eq!(
            suggestions[1]["toml"],
            "[[sites.app.waf.exclusions]]\nrules = [\"941100\"]\ntarget = \"ARGS:html\"\n"
        );
        for s in &suggestions {
            let file = super::super::policy::Policy::parse(s["toml"].as_str().unwrap()).unwrap();
            assert!(file.sites["app"].waf.is_some() || !file.sites["app"].routes.is_empty());
        }
        assert!(stats.suggestions(Some("other")).is_empty());
    }
}
