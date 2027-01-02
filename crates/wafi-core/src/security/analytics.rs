//! Security events of the last 24 hours, for the console: counts per minute
//! by action, source, rule, path prefix and country (by site), and a sample
//! of the events themselves, up to a fixed number a minute chosen at random
//! from all of them. Everything is bounded: distinct values a minute, values
//! kept in total, and the sample's events and bytes. Longer histories and
//! every event go to a SIEM.

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use wafi_common::json;
use wafi_common::json::Value;

use super::audit::SecurityEvent;

const MINUTES: u64 = 24 * 60;
/// Distinct values counted per site and dimension in a minute; the rest
/// count as `(other)`.
const VALUES_PER_MINUTE: u16 = 50;
const MAX_VALUE_BYTES: usize = 64;
const MAX_RULES_PER_EVENT: usize = 16;
/// Counts kept over all minutes; the oldest minutes go first.
const MAX_COUNTS: usize = 200_000;
const SAMPLE_PER_MINUTE: usize = 20;
const MAX_SAMPLES: usize = 20_000;
const MAX_SAMPLE_BYTES: usize = 32 << 20;
const OTHER: &str = "(other)";
/// Points in the series a report returns, at most.
const SERIES_POINTS: u64 = 96;
const TOP: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Dim {
    Action,
    Source,
    Rule,
    Path,
    Country,
}

impl Dim {
    const ALL: [(Dim, &'static str); 5] = [
        (Dim::Action, "action"),
        (Dim::Source, "source"),
        (Dim::Rule, "rule"),
        (Dim::Path, "path"),
        (Dim::Country, "country"),
    ];
}

type Site = Option<Arc<str>>;

/// A count's key, borrowed, so that a count already kept is found without
/// making its key.
trait CountKey {
    fn parts(&self) -> (&Site, Dim, &str);
}

impl CountKey for (Site, Dim, String) {
    fn parts(&self) -> (&Site, Dim, &str) {
        (&self.0, self.1, &self.2)
    }
}

impl CountKey for (&Site, Dim, &str) {
    fn parts(&self) -> (&Site, Dim, &str) {
        (self.0, self.1, self.2)
    }
}

impl<'a> Borrow<dyn CountKey + 'a> for (Site, Dim, String) {
    fn borrow(&self) -> &(dyn CountKey + 'a) {
        self
    }
}

// Hashed as the owned key is, which `Borrow` requires.
impl Hash for dyn CountKey + '_ {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (site, dim, value) = self.parts();
        site.hash(state);
        dim.hash(state);
        value.hash(state);
    }
}

impl PartialEq for dyn CountKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for dyn CountKey + '_ {}

#[derive(Default)]
struct Minute {
    at: u64,
    counts: HashMap<(Site, Dim, String), u32>,
    values: HashMap<(Site, Dim), u16>,
}

#[derive(Default)]
pub struct Analytics {
    minutes: VecDeque<Minute>,
    counts: usize,
    sites: Vec<Arc<str>>,
    /// The sample of past minutes, oldest first, with each event's size.
    samples: VecDeque<(Arc<SecurityEvent>, usize)>,
    sample_bytes: usize,
    /// The current minute's sample and how many events it is drawn from.
    current: Vec<Arc<SecurityEvent>>,
    seen: u64,
}

fn clip(text: &str) -> &str {
    &text[..text.floor_char_boundary(MAX_VALUE_BYTES)]
}

/// The first two segments of a path.
fn path_prefix(path: &str) -> &str {
    let end = path
        .match_indices('/')
        .nth(2)
        .map_or(path.len(), |(i, _)| i);
    clip(&path[..end])
}

/// The bytes a sampled event holds, roughly. Every field is named, so that
/// one added is counted or the code does not build.
fn size(event: &SecurityEvent) -> usize {
    let SecurityEvent {
        ts: _,
        request_id,
        action,
        source,
        rule,
        waf_rules,
        waf_findings,
        status: _,
        client_ip,
        country,
        asn: _,
        site,
        route,
        profile,
        host,
        method,
        path,
        query,
        user_agent,
        ja4,
        h2,
        operator,
        headers,
        detail,
        tap: _,
    } = event;
    let text = [request_id, action, source, client_ip, host, method, path]
        .iter()
        .map(|s| s.len())
        .sum::<usize>();
    let optional = [
        rule, country, site, route, profile, query, user_agent, ja4, h2, operator, detail,
    ]
    .iter()
    .map(|s| s.as_ref().map_or(0, String::len))
    .sum::<usize>();
    let findings = waf_findings
        .iter()
        .map(|f| {
            std::mem::size_of_val(f)
                + f.rule.len()
                + f.variable.len()
                + f.construct.len()
                + f.decode.len()
        })
        .sum::<usize>();
    512 + text
        + optional
        + findings
        + headers
            .iter()
            .map(|(k, v)| 64 + k.len() + v.len())
            .sum::<usize>()
        + waf_rules.iter().map(|r| 32 + r.len()).sum::<usize>()
}

impl Analytics {
    pub fn add(&mut self, event: &Arc<SecurityEvent>) {
        let at = (event.ts.max(0.0) as u64) / 60;
        if self.minutes.back().is_none_or(|m| at > m.at) {
            self.turn(at);
        }
        let site: Site =
            event
                .site
                .as_deref()
                .map(|name| match self.sites.iter().find(|s| ***s == *name) {
                    Some(s) => s.clone(),
                    None => {
                        let s: Arc<str> = name.into();
                        self.sites.push(s.clone());
                        s
                    }
                });
        // The action, source, path, country and rules: no more than this.
        let mut values = [(Dim::Action, ""); 4 + MAX_RULES_PER_EVENT];
        let mut n = 0;
        let mut push = |value| {
            values[n] = value;
            n += 1;
        };
        push((Dim::Action, event.action.as_str()));
        push((Dim::Source, event.source.as_str()));
        if !event.path.is_empty() {
            push((Dim::Path, path_prefix(&event.path)));
        }
        if let Some(country) = &event.country {
            push((Dim::Country, country));
        }
        let mut rules: [&str; MAX_RULES_PER_EVENT] = [""; MAX_RULES_PER_EVENT];
        let mut seen_rules = 0;
        for rule in event
            .rule
            .iter()
            .chain(&event.waf_rules)
            .take(MAX_RULES_PER_EVENT)
        {
            let rule = clip(rule);
            if !rules[..seen_rules].contains(&rule) {
                rules[seen_rules] = rule;
                seen_rules += 1;
                push((Dim::Rule, rule));
            }
        }
        let Some(minute) = self.minutes.back_mut() else {
            return;
        };
        for &(dim, value) in &values[..n] {
            let value = clip(value);
            if let Some(count) = minute.counts.get_mut(&(&site, dim, value) as &dyn CountKey) {
                *count = count.saturating_add(1);
                continue;
            }
            let used = minute.values.entry((site.clone(), dim)).or_insert(0);
            let value = if *used >= VALUES_PER_MINUTE {
                OTHER
            } else {
                *used += 1;
                value
            };
            let count = minute
                .counts
                .entry((site.clone(), dim, value.to_string()))
                .or_insert_with(|| {
                    self.counts += 1;
                    0
                });
            *count = count.saturating_add(1);
        }
        while self.counts > MAX_COUNTS && self.minutes.len() > 1 {
            self.drop_oldest();
        }
        // A uniform sample of the minute's events.
        self.seen += 1;
        if self.current.len() < SAMPLE_PER_MINUTE {
            self.current.push(event.clone());
        } else {
            let j = wafi_common::rand::u64(..self.seen) as usize;
            if let Some(slot) = self.current.get_mut(j) {
                *slot = event.clone();
            }
        }
    }

    fn drop_oldest(&mut self) {
        if let Some(old) = self.minutes.pop_front() {
            self.counts -= old.counts.len();
        }
    }

    /// Start minute `at`: file the sample of the last one and drop what is
    /// over a day old.
    fn turn(&mut self, at: u64) {
        let mut done = std::mem::take(&mut self.current);
        done.sort_by(|a, b| a.ts.total_cmp(&b.ts));
        for event in done {
            let bytes = size(&event);
            self.sample_bytes += bytes;
            self.samples.push_back((event, bytes));
        }
        self.seen = 0;
        self.minutes.push_back(Minute {
            at,
            ..Default::default()
        });
        let oldest = at.saturating_sub(MINUTES - 1);
        while self.minutes.front().is_some_and(|m| m.at < oldest) {
            self.drop_oldest();
        }
        while self.samples.front().is_some_and(|(e, _)| {
            self.samples.len() > MAX_SAMPLES
                || self.sample_bytes > MAX_SAMPLE_BYTES
                || (e.ts as u64) / 60 < oldest
        }) {
            if let Some((_, bytes)) = self.samples.pop_front() {
                self.sample_bytes -= bytes;
            }
        }
    }

    /// The sampled events `keep` keeps, newest first.
    pub fn sampled(
        &self,
        now: f64,
        limit: usize,
        keep: impl Fn(&SecurityEvent) -> bool,
    ) -> Vec<SecurityEvent> {
        let since = now - (MINUTES * 60) as f64;
        let mut current: Vec<&SecurityEvent> = self.current.iter().map(|e| &**e).collect();
        current.sort_by(|a, b| b.ts.total_cmp(&a.ts));
        current
            .into_iter()
            .chain(self.samples.iter().rev().map(|(e, _)| &**e))
            .filter(|e| e.ts >= since && keep(e))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Counts over the last `hours` (1 to 24) before `now`: a series by
    /// action, and the top values of each dimension and of sites.
    pub fn report(&self, now: f64, hours: u64, site: Option<&str>) -> Value {
        let hours = hours.clamp(1, 24);
        let now = (now.max(0.0) as u64) / 60;
        let from = now.saturating_sub(hours * 60 - 1);
        let step = (hours * 60).div_ceil(SERIES_POINTS).max(1);
        let mut series: BTreeMap<u64, BTreeMap<&str, u64>> = BTreeMap::new();
        let mut top: HashMap<&str, HashMap<&str, u64>> = HashMap::new();
        for minute in self.minutes.iter().filter(|m| m.at >= from && m.at <= now) {
            for ((s, dim, value), &n) in &minute.counts {
                if site.is_some_and(|wanted| s.as_deref() != Some(wanted)) {
                    continue;
                }
                let n = u64::from(n);
                let name = Dim::ALL
                    .iter()
                    .find(|(d, _)| d == dim)
                    .map_or("", |(_, name)| name);
                *top.entry(name).or_default().entry(value).or_default() += n;
                if *dim == Dim::Action {
                    let t = (from + (minute.at - from) / step * step) * 60;
                    *series.entry(t).or_default().entry(value).or_default() += n;
                    if let Some(s) = s {
                        *top.entry("site").or_default().entry(s).or_default() += n;
                    }
                }
            }
        }
        let series: Vec<Value> = series
            .into_iter()
            .map(|(t, actions)| json!({"t": t, "actions": actions}))
            .collect();
        let mut tops = wafi_common::json::Map::new();
        for (_, name) in Dim::ALL.into_iter().chain([(Dim::Action, "site")]) {
            let mut values: Vec<(&str, u64)> =
                top.remove(name).unwrap_or_default().into_iter().collect();
            values.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            values.truncate(TOP);
            let values: Vec<Value> = values
                .into_iter()
                .map(|(value, count)| json!({"value": value, "count": count}))
                .collect();
            tops.insert(name.to_string(), Value::Array(values));
        }
        json!({"hours": hours, "step_secs": step * 60, "series": series, "top": tops})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(ts: f64, action: &str, site: &str, path: &str) -> Arc<SecurityEvent> {
        Arc::new(SecurityEvent {
            ts,
            action: action.into(),
            source: "waf".into(),
            site: Some(site.into()),
            path: path.into(),
            waf_rules: vec!["942100".into(), "942100".into()],
            ..Default::default()
        })
    }

    fn top<'a>(report: &'a Value, dim: &str) -> Vec<(&'a str, u64)> {
        report["top"][dim]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (v["value"].as_str().unwrap(), v["count"].as_u64().unwrap()))
            .collect()
    }

    #[test]
    fn counts_by_dimension_and_site() {
        let mut a = Analytics::default();
        let now = 6_000_000.0;
        a.add(&event(now - 7200.0, "block", "shop", "/api/users/1"));
        a.add(&event(now - 60.0, "block", "shop", "/api/users/2"));
        a.add(&event(now, "detect", "blog", "/x"));
        let all = a.report(now, 24, None);
        assert_eq!(top(&all, "action"), [("block", 2), ("detect", 1)]);
        assert_eq!(top(&all, "path"), [("/api/users", 2), ("/x", 1)]);
        assert_eq!(top(&all, "rule"), [("942100", 3)]);
        assert_eq!(top(&all, "site"), [("shop", 2), ("blog", 1)]);
        assert_eq!(all["step_secs"], 900);
        assert_eq!(all["series"].as_array().unwrap().len(), 2);
        let shop = a.report(now, 1, Some("shop"));
        assert_eq!(top(&shop, "action"), [("block", 1)]);
        assert_eq!(a.sampled(now, 10, |e| e.action == "block").len(), 2);
        assert_eq!(a.sampled(now, 10, |_| true)[0].action, "detect");
    }

    /// Counting as it was first written, a key made for every value.
    fn counted(
        counts: &mut HashMap<(Option<String>, Dim, String), u32>,
        used: &mut HashMap<(Option<String>, Dim), u16>,
        e: &SecurityEvent,
    ) {
        let mut values: Vec<(Dim, &str)> = vec![(Dim::Action, &e.action), (Dim::Source, &e.source)];
        if !e.path.is_empty() {
            values.push((Dim::Path, path_prefix(&e.path)));
        }
        if let Some(country) = &e.country {
            values.push((Dim::Country, country));
        }
        for rule in e.rule.iter().chain(&e.waf_rules).take(MAX_RULES_PER_EVENT) {
            if !values.contains(&(Dim::Rule, clip(rule))) {
                values.push((Dim::Rule, clip(rule)));
            }
        }
        for (dim, value) in values {
            let mut key = (e.site.clone(), dim, clip(value).to_string());
            if !counts.contains_key(&key) {
                let used = used.entry((e.site.clone(), dim)).or_insert(0);
                if *used >= VALUES_PER_MINUTE {
                    key.2 = OTHER.into();
                } else {
                    *used += 1;
                }
            }
            *counts.entry(key).or_insert(0) += 1;
        }
    }

    #[test]
    fn counts_are_as_when_every_key_was_made() {
        let mut a = Analytics::default();
        let (mut counts, mut used) = (HashMap::new(), HashMap::new());
        let mut seed = 0x0123_4567_89ab_cdefu64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let long = "é".repeat(100);
        for _ in 0..20_000 {
            let mut text = |prefix: &str, n: usize| match next(40) {
                0 => format!("{prefix}{long}"),
                1 => OTHER.to_string(),
                _ => format!("{prefix}{}", next(n)),
            };
            let (action, source) = (text("a", 4), text("s", 3));
            let path = text("/p/", 200);
            let rules: Vec<String> = (0..next(20)).map(|_| format!("9{}", next(120))).collect();
            let event = Arc::new(SecurityEvent {
                ts: 6_000_000.0,
                action,
                source,
                path: if next(9) == 0 { String::new() } else { path },
                country: (next(3) > 0).then(|| format!("C{}", next(80))),
                rule: (next(4) == 0).then(|| format!("r{}", next(90))),
                waf_rules: rules,
                site: (next(5) > 0).then(|| format!("site{}", next(4))),
                ..Default::default()
            });
            a.add(&event);
            counted(&mut counts, &mut used, &event);
        }
        let kept: HashMap<(Option<String>, Dim, String), u32> = a
            .minutes
            .iter()
            .flat_map(|m| &m.counts)
            .map(|((s, d, v), n)| ((s.as_deref().map(str::to_string), *d, v.clone()), *n))
            .collect();
        assert_eq!(a.minutes.len(), 1);
        assert_eq!(kept, counts);
        assert_eq!(a.counts, counts.len());
        assert!(counts.keys().any(|(_, _, v)| v == OTHER));
    }

    #[test]
    fn stays_bounded() {
        let mut a = Analytics::default();
        let start = 6_000_000.0;
        for i in 0..2000 {
            a.add(&event(start, "block", "shop", &format!("/p{i}")));
        }
        let report = a.report(start, 1, None);
        assert_eq!(top(&report, "path")[0], (OTHER, 1950));
        assert_eq!(
            a.sampled(start, usize::MAX, |_| true).len(),
            SAMPLE_PER_MINUTE
        );
        // A day and more of minutes.
        for m in 0..2000 {
            a.add(&event(start + f64::from(m) * 60.0, "block", "shop", "/"));
        }
        assert!(a.minutes.len() as u64 <= MINUTES);
        assert_eq!(
            a.counts,
            a.minutes.iter().map(|m| m.counts.len()).sum::<usize>()
        );
        assert!(a.samples.len() <= MAX_SAMPLES);
    }

    #[test]
    fn the_sample_stays_within_its_bytes_with_semantic_findings() {
        let finding = |i: usize| crate::waf::Finding {
            rule: "210011".into(),
            variable: format!("ARGS:{}{i}", "a".repeat(190)),
            construct: "sqli.union_select".into(),
            language: "sql",
            class: "attack-sqli",
            decode: "url,".repeat(40),
        };
        let mut a = Analytics::default();
        // A day of minutes, each with a full sample.
        for m in 0..MINUTES {
            for _ in 0..SAMPLE_PER_MINUTE {
                let mut event =
                    (*event(6_000_000.0 + m as f64 * 60.0, "block", "shop", "/")).clone();
                event.waf_findings = (0..8).map(finding).collect();
                a.add(&Arc::new(event));
            }
        }
        let held: usize = a
            .samples
            .iter()
            .flat_map(|(e, _)| &e.waf_findings)
            .map(|f| f.rule.len() + f.variable.len() + f.construct.len() + f.decode.len())
            .sum();
        assert!(held <= MAX_SAMPLE_BYTES, "{held} bytes of findings held");
        assert!(a.sample_bytes <= MAX_SAMPLE_BYTES);
        assert!(
            a.samples.len() < MAX_SAMPLES,
            "bounded by bytes, not number"
        );
    }
}
