//! Rule hit statistics and WAF exclusion suggestions: the loop that turns
//! false positives into tuning. Every WAF rule and policy rule that matches
//! is counted (blocked or only detected), with the sites, paths and — for
//! CRS and semantic rules — the variables it matched, and a few request IDs
//! to look up.
//! Hits grouped by site, route and variable become exclusions (by rule ID, a
//! semantic finding's by its attack class) to
//! paste into the policy (`[[sites.<name>.waf.exclusions]]`, or the
//! route's: an exclusion for some paths is the route's that serves them).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
struct Seen {
    hits: u64,
    paths: BTreeMap<String, u64>,
    /// The attack classes of semantic findings there.
    classes: BTreeSet<&'static str>,
}

#[derive(Default)]
struct Entry {
    hits: u64,
    blocked: u64,
    detected: u64,
    last: u64,
    sites: BTreeMap<String, u64>,
    paths: BTreeMap<String, u64>,
    variables: BTreeMap<String, u64>,
    /// (site, route, variable) for suggestions.
    places: BTreeMap<Place, Seen>,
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
    /// Variables matched (CRS and semantic rules).
    pub variables: &'a [&'a str],
    /// The attack class of each semantic finding: variable, tag.
    pub classes: &'a [(&'a str, &'static str)],
}

/// A name this long may have been cut short (findings and log data keep
/// 200 bytes of one).
const CUT: usize = 197;

/// The target of an exclusion for a value at `variable`, and whether it is
/// broader: the collection, for a name no exclusion can be written with, or
/// would read as more than that name (`/.*/`): the client chose it.
fn exclusion_target(variable: &str) -> Option<(&str, bool)> {
    if variable.len() < CUT
        && super::waf_tuning::target(variable).is_ok()
        && super::waf_tuning::names_one_key(variable)
    {
        return Some((variable, false));
    }
    let (collection, _) = variable.split_once(':')?;
    super::waf_tuning::target(collection).ok()?;
    Some((collection, true))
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
            if e.places.len() >= PLACES && !e.places.contains_key(&place) {
                continue;
            }
            let seen = e.places.entry(place).or_default();
            seen.hits += 1;
            count(&mut seen.paths, path, PLACE_PATHS);
            seen.classes.extend(
                hit.classes
                    .iter()
                    .filter(|(found, _)| clip(found) == variable)
                    .map(|(_, class)| *class),
            );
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
        #[derive(Default)]
        struct Group {
            rules: Vec<String>,
            tags: BTreeSet<&'static str>,
            hits: u64,
            paths: BTreeMap<String, u64>,
        }
        // By site, route, target, and whether broader than what matched.
        let mut groups: BTreeMap<(Place, bool), Group> = BTreeMap::new();
        for e in self.rules.iter() {
            let ((kind, rule), v) = (e.key(), e.value());
            if kind != "waf" {
                continue;
            }
            for ((s, route, variable), seen) in &v.places {
                if site.is_some_and(|wanted| wanted != s) {
                    continue;
                }
                // A name the client chose that no exclusion can be written
                // with (a quote, a space) is never written into TOML.
                let Some((target, broader)) = exclusion_target(variable) else {
                    continue;
                };
                let place = (s.clone(), route.clone(), target.to_string());
                let group = groups.entry((place, broader)).or_default();
                // Excluding a semantic inspection rule would turn every
                // language off: its finding's class is enough.
                if !seen.classes.is_empty() {
                    group.tags.extend(&seen.classes);
                } else if !group.rules.contains(rule) {
                    group.rules.push(rule.clone());
                }
                group.hits += seen.hits;
                for (path, n) in &seen.paths {
                    *group.paths.entry(path.clone()).or_default() += n;
                }
            }
        }
        let mut out: Vec<Value> = groups
            .into_iter()
            .map(|(((site, route, variable), broader), mut group)| {
                group.rules.sort();
                let list = |names: &mut dyn Iterator<Item = &str>| {
                    names
                        .map(|name| format!("\"{name}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let at = if route.is_empty() {
                    format!("sites.{site}")
                } else {
                    format!("sites.{site}.routes.{route:?}")
                };
                let mut toml = format!("[[{at}.waf.exclusions]]\n");
                if broader {
                    toml.push_str("# broader than what matched: its names cannot be written\n");
                }
                if !group.rules.is_empty() {
                    let rules = list(&mut group.rules.iter().map(String::as_str));
                    toml.push_str(&format!("rules = [{rules}]\n"));
                }
                if !group.tags.is_empty() {
                    let tags = list(&mut group.tags.iter().copied());
                    toml.push_str(&format!("tags = [{tags}]\n"));
                }
                toml.push_str(&format!("target = \"{variable}\"\n"));
                json!({
                    "site": site,
                    "route": (!route.is_empty()).then_some(route),
                    "paths": top(&group.paths),
                    "variable": variable,
                    "broader": broader,
                    "rules": group.rules,
                    "tags": group.tags.iter().copied().collect::<Vec<_>>(),
                    "hits": group.hits,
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
                classes: &[],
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
            classes: &[],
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
        // Nor for a semantic finding's attack class.
        stats.record(
            "waf",
            "210002",
            &Hit {
                classes: &[("ARGS:/.*/", "attack-sqli")],
                ..hit(&["ARGS:/.*/"])
            },
        );
        let suggestions = stats.suggestions(None);
        // A name no exclusion reads literally gives only its collection.
        let mut targets: Vec<_> = suggestions
            .iter()
            .map(|s| (s["variable"].as_str().unwrap(), s["broader"] == true))
            .collect();
        targets.sort();
        assert_eq!(
            targets,
            [("ARGS", true), ("ARGS:q", false), ("REQUEST_COOKIES", true)]
        );
        for s in &suggestions {
            let toml = s["toml"].as_str().unwrap();
            assert!(
                !toml.contains("/.") && !toml.contains('\'') && !toml.contains("off"),
                "{toml}"
            );
        }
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
                    classes: &[(&variable, "attack-sqli")],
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
                    .map(|((site, route, variable), seen)| {
                        site.capacity() + route.capacity() + variable.capacity() + text(&seen.paths)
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
                    classes: &[],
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
                classes: &[],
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
                classes: &[],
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
                classes: &[],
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
