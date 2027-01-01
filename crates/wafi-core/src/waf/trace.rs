//! What the rules make of one request, rule by rule (`wafi-gateway waf
//! test`): the gateway's own rules and the scope's preset, over a request the
//! operator supplies. Request phases only; nothing is logged.

use std::fmt::{self, Write as _};

use wafi_modsec::engine::{SetVarChange, Transaction};

use super::{Finding, RequestHead, Verdict, Waf};

/// A rule that matched.
#[derive(Debug, Default)]
pub struct Matched {
    pub id: String,
    pub phase: u8,
    pub msg: Option<String>,
    pub data: Option<String>,
    /// The first value it matched: variable, value after transformations.
    pub value: Option<(String, String)>,
    /// What it did to variables: `tx.inbound_anomaly_score_pl1 +5`.
    pub changes: Vec<String>,
}

impl Matched {
    /// Whether the rule says or scores anything, as opposed to setting up
    /// and steering other rules.
    fn telling(&self) -> bool {
        self.msg.is_some()
            || self
                .changes
                .iter()
                .any(|c| c.contains("score") || c.starts_with("tx.semantic_"))
    }
}

/// What a request met.
#[derive(Debug)]
pub struct Trace {
    /// Every rule that matched, in order.
    pub rules: Vec<Matched>,
    pub findings: Vec<Finding>,
    /// The CRS's anomaly scores and threshold at the end.
    pub scores: Vec<(String, String)>,
    /// What the gateway would act on, by the scope's `waf.mode`.
    pub verdict: Option<Verdict>,
}

/// A value as a line shows it: escaped, and clipped.
fn shown(value: &str) -> String {
    let clipped = &value[..value.floor_char_boundary(200)];
    let more = if clipped.len() < value.len() {
        "..."
    } else {
        ""
    };
    format!("{clipped:?}{more}")
}

impl Trace {
    /// The rules and scores as text; `all` lists the rules that only set up
    /// or steer others too.
    pub fn render(&self, all: bool) -> String {
        let mut out = String::new();
        self.write(&mut out, all).expect("writing to a string");
        out
    }

    fn write(&self, out: &mut String, all: bool) -> fmt::Result {
        let mut phase = 0;
        let mut quiet = 0;
        for rule in &self.rules {
            if !all && !rule.telling() {
                quiet += 1;
                continue;
            }
            if rule.phase != phase {
                phase = rule.phase;
                writeln!(out, "phase {phase}:")?;
            }
            write!(out, "  {}", rule.id)?;
            if let Some(msg) = &rule.msg {
                write!(out, "  {}", shown(msg))?;
            }
            writeln!(out)?;
            if let Some((variable, value)) = &rule.value {
                writeln!(out, "      {variable} = {}", shown(value))?;
            }
            if let Some(data) = &rule.data {
                writeln!(out, "      data: {}", shown(data))?;
            }
            for change in &rule.changes {
                writeln!(out, "      {change}")?;
            }
        }
        if quiet > 0 {
            writeln!(
                out,
                "({quiet} rules that only set up others; --all lists them)"
            )?;
        }
        if self.rules.is_empty() {
            writeln!(out, "no rule matched")?;
        }
        for finding in &self.findings {
            writeln!(out, "semantic finding: {finding}")?;
        }
        for (name, value) in &self.scores {
            writeln!(out, "{name}: {value}")?;
        }
        Ok(())
    }
}

/// The rules `tx` matched from the `from`th on, in `phase`.
fn matched(tx: &Transaction, from: usize, phase: u8, out: &mut Vec<Matched>) {
    for id in tx.matched_rule_ids(from) {
        if out.iter().any(|rule| rule.id == id) {
            continue;
        }
        let mine = |rule: &Option<String>| rule.as_deref() == Some(id);
        let message = tx.messages().iter().find(|m| mine(&m.rule_id));
        let value = tx
            .matched_data()
            .iter()
            .find(|d| mine(&d.rule_id))
            .map(|d| (d.variable.clone(), d.value.clone()));
        let changes = tx
            .setvar_effects()
            .iter()
            .filter(|e| e.rule_id == id)
            .map(|e| {
                let name = format!("{}.{}", e.collection, e.key);
                match &e.op {
                    SetVarChange::Set(value) => format!("{name} = {}", shown(value)),
                    SetVarChange::Increment(n) => format!("{name} +{n}"),
                    SetVarChange::Decrement(n) => format!("{name} -{n}"),
                    _ => format!("{name} removed"),
                }
            })
            .collect();
        out.push(Matched {
            id: id.to_string(),
            phase,
            msg: message.and_then(|m| m.msg.clone()),
            data: message.and_then(|m| m.data.clone()),
            value,
            changes,
        });
    }
}

impl Waf {
    /// Phases 1 and 2 of a request, with what each matched rule did.
    pub fn trace(&self, head: &RequestHead<'_>, body: &[u8]) -> Result<Trace, String> {
        let mut tx = self.transaction_with(head, |tx| tx.set_record_setvar_effects(true))?;
        let mut rules = Vec::new();
        matched(&tx, 0, 1, &mut rules);
        let head_rules = tx.matched_rule_ids(0).count();
        if tx.intervention().is_none() {
            tx.append_request_body(body).map_err(|e| e.to_string())?;
            tx.process_request_body().map_err(|e| e.to_string())?;
            matched(&tx, head_rules, 2, &mut rules);
        }
        let verdict = self.verdict(&tx);
        use wafi_modsec::variables::Collection;
        let scores = [
            "blocking_inbound_anomaly_score",
            "detection_inbound_anomaly_score",
            "inbound_anomaly_score_threshold",
        ]
        .into_iter()
        .filter_map(|name| {
            let value = tx.tx().get(name)?.first()?.to_string();
            Some((name.to_string(), value))
        })
        .collect();
        Ok(Trace {
            rules,
            findings: verdict
                .as_ref()
                .map_or_else(Vec::new, |v| v.findings.clone()),
            scores,
            verdict,
        })
    }
}
