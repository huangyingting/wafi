//! Which rules' regexes a value can match at all, found for all of them at
//! once.
//!
//! Most CRS regexes need one of a few strings in any value they match
//! (`union.*?select.*?from` needs `union`; an alternation of PHP functions
//! needs one of their names): what the operator's
//! [`required_literals`](crate::operators::Operator::required_literals) are.
//! Most values hold none of them, yet each such rule runs its regex on each
//! of them to find that out.
//!
//! Instead, the strings of all the rules of a phase go into one automaton.
//! One pass of it over a text marks the rules whose strings occur
//! ([`ValueCache`] keeps the marks with the text), and a rule whose mark is
//! missing does not match, without searching. A rule takes part through the
//! slot it was given among the rules with its transformation chain in its
//! phase, its group ([`RulePlan::literal_slot`](super::plan::RulePlan)); a
//! group's slots are a run of words of the phase's marks.
//!
//! The marks of a text serve every chain: most chains leave most values as
//! they are (a value without `%` is what `t:urlDecodeUni` makes of it), and
//! the value is then searched once, not once for each chain.
//!
//! [`ValueCache`]: super::values::ValueCache

use std::collections::HashMap;
use std::sync::Arc;

use wafi_common::multi_literal::MultiLiteral;

use super::plan::RulePlan;
use super::ruleset::CompiledRule;

/// Values longer than this are taken to hold every string: a long value can
/// end strings at a great many positions, each marking rules, and a regex
/// prefilter handles a long value well on its own.
const MAX_HAYSTACK: usize = 16 << 10;

/// The largest DFA a group's strings get, in bytes: a phase's automaton is a
/// DFA up to this much for each of its groups, else an NFA. The CRS's
/// phases (CRS 4.32) take about 14 MB with this, all DFAs.
const MAX_DFA: usize = 8 << 20;

/// The strings of the rules of one phase, in one automaton.
pub(crate) struct PhaseLiterals {
    /// Tells the marks of one phase's strings from another's.
    id: u32,
    searcher: MultiLiteral,
    /// For each of the searcher's outputs, the words of marks its strings
    /// set: `serves[starts[o]..starts[o + 1]]`, as (word, bits).
    starts: Vec<u32>,
    serves: Vec<(u32, u64)>,
    /// How many words the marks of a text take: every group's.
    words: usize,
}

impl PhaseLiterals {
    /// Add to `found` the words of marks, each once, that set the slot of
    /// every rule of the phase one of whose strings `haystack` holds: (word,
    /// bits) for each word with a bit set (`words` at most). `scratch` is
    /// all zeros, and left so.
    pub(crate) fn mark(
        &self,
        haystack: &[u8],
        scratch: &mut Vec<u64>,
        found: &mut Vec<(u32, u64)>,
    ) {
        if haystack.len() > MAX_HAYSTACK {
            found.extend((0..self.words as u32).map(|word| (word, !0)));
            return;
        }
        if scratch.len() < self.words {
            scratch.resize(self.words, 0);
        }
        let start = found.len();
        // A string repeated (`aaa` holding `a`) reports its output in a row.
        let mut last = u32::MAX;
        self.searcher.scan(haystack, |output| {
            if output == last {
                return;
            }
            last = output;
            let o = output as usize;
            for &(word, bits) in &self.serves[self.starts[o] as usize..self.starts[o + 1] as usize]
            {
                // A word's first bits note it in `found`, filled in below.
                let mark = &mut scratch[word as usize];
                if *mark == 0 {
                    found.push((word, 0));
                }
                *mark |= bits;
            }
        });
        for (word, bits) in &mut found[start..] {
            *bits = std::mem::take(&mut scratch[*word as usize]);
        }
    }

    /// Identifies these strings among the phases of every ruleset.
    #[inline]
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    /// How many words the marks of a text take.
    #[inline]
    pub(crate) fn words(&self) -> usize {
        self.words
    }
}

/// The strings of the rules with one transformation chain in one phase: a
/// run of the words of their phase's marks.
pub(crate) struct ChainLiterals {
    phase: Arc<PhaseLiterals>,
    /// The first word of this group's slots in the phase's marks.
    offset: usize,
    words: usize,
}

impl ChainLiterals {
    /// The strings of the rules of the group's phase, all of whose marks a
    /// search sets.
    #[inline]
    pub(crate) fn phase(&self) -> &PhaseLiterals {
        &self.phase
    }

    /// Where this group's slots begin in the marks of its phase.
    #[inline]
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// How many words this group's slots take.
    #[inline]
    pub(crate) fn words(&self) -> usize {
        self.words
    }
}

/// The strings of the rules with one chain in one phase, as they are
/// gathered: each string with the slots it serves, where each string is, and
/// how many slots there are.
#[derive(Default)]
struct Gathered<'a> {
    strings: Vec<(&'a [u8], Vec<u32>)>,
    index: HashMap<&'a [u8], usize>,
    slots: u32,
}

/// Give every rule that can take part a group, its phase's rules with its
/// chain, and a slot in it (in its plan); and build each phase's automaton.
/// The groups, indexed by group.
pub(super) fn prepare<'a>(
    phases: impl Iterator<Item = (&'a [CompiledRule], &'a mut [RulePlan])>,
) -> Vec<Option<ChainLiterals>> {
    // Each phase's groups.
    let mut phase_groups: Vec<Vec<Gathered<'a>>> = Vec::new();
    // Group numbers run on from phase to phase.
    let mut first = 0;
    for (rules, plans) in phases {
        let mut groups: Vec<Gathered<'a>> = Vec::new();
        // This phase's group of each chain.
        let mut of_chain: HashMap<u32, usize> = HashMap::new();
        for (rule, plan) in rules.iter().zip(plans.iter_mut()) {
            let chain = rule.transformations.id();
            // A multiMatch rule tests every stage of its chain: with a slot
            // at each, the stages of every value would be transformed and
            // searched up front, which costs more than the rule saves.
            if chain == 0 || rule.multi_match || rule.operand_has_macro || rule.operand_unresolvable
            {
                continue;
            }
            // An empty string is in every value: such a rule marks nothing.
            let Some(literals) = rule
                .operator
                .required_literals()
                .filter(|literals| literals.iter().all(|literal| !literal.is_empty()))
            else {
                continue;
            };
            let group = *of_chain.entry(chain).or_insert_with(|| {
                groups.push(Gathered::default());
                groups.len() - 1
            });
            let gathered = &mut groups[group];
            let slot = gathered.slots;
            gathered.slots += 1;
            plan.literal_slot = Some(((first + group) as u32, slot));
            for literal in literals {
                let at = *gathered.index.entry(literal).or_insert_with(|| {
                    gathered.strings.push((literal, Vec::new()));
                    gathered.strings.len() - 1
                });
                gathered.strings[at].1.push(slot);
            }
        }
        first += groups.len();
        phase_groups.push(groups);
    }
    // Each phase's automaton depends on nothing else: they are built on
    // several threads (CRS 4.32: phase 2 holds most of its 8,700 strings).
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(phase_groups.iter().filter(|g| !g.is_empty()).count());
    let built: Vec<Option<Arc<PhaseLiterals>>> = if threads <= 1 {
        phase_groups.iter().map(|groups| build(groups)).collect()
    } else {
        std::thread::scope(|scope| {
            let workers: Vec<_> = phase_groups
                .iter()
                .map(|groups| scope.spawn(|| build(groups)))
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("a phase's strings failed to build"))
                .collect()
        })
    };
    let mut chains = Vec::with_capacity(first);
    for (groups, phase) in phase_groups.iter().zip(built) {
        let mut offset = 0;
        for gathered in groups {
            let words = (gathered.slots as usize).div_ceil(64);
            chains.push(phase.as_ref().map(|phase| ChainLiterals {
                phase: Arc::clone(phase),
                offset,
                words,
            }));
            offset += words;
        }
    }
    chains
}

/// The automaton of a phase's `groups`, whose slots are laid out one group
/// after another, in words. `None` for a phase without strings.
fn build(groups: &[Gathered<'_>]) -> Option<Arc<PhaseLiterals>> {
    static IDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if groups.is_empty() {
        return None;
    }
    // Every string once, with the (word, bits) of each slot it serves.
    let mut strings: Vec<&[u8]> = Vec::new();
    let mut index: HashMap<&[u8], usize> = HashMap::new();
    let mut serves_of: Vec<Vec<(u32, u64)>> = Vec::new();
    let mut offset = 0u32;
    for gathered in groups {
        for (string, slots) in &gathered.strings {
            let at = *index.entry(string).or_insert_with(|| {
                strings.push(string);
                serves_of.push(Vec::new());
                strings.len() - 1
            });
            for &slot in slots {
                add(&mut serves_of[at], offset + slot / 64, 1 << (slot % 64));
            }
        }
        offset += gathered.slots.div_ceil(64);
    }
    // A DFA: a pass over a value costs a table lookup a byte. One larger
    // than the budget of all the phase's groups is an NFA, slower and much
    // smaller.
    let searcher = MultiLiteral::with_budget(&strings, true, MAX_DFA * groups.len());
    // An output stands for its own strings and those of its parent (a
    // suffix ending at the same place), whose serves come first.
    let mut starts = vec![0u32];
    let mut serves: Vec<(u32, u64)> = Vec::new();
    for output in 0..searcher.output_count() as u32 {
        let mut own: Vec<(u32, u64)> = match searcher.output_parent(output) {
            Some(parent) => serves
                [starts[parent as usize] as usize..starts[parent as usize + 1] as usize]
                .to_vec(),
            None => Vec::new(),
        };
        for &id in searcher.output_own(output) {
            for &(word, bits) in &serves_of[id as usize] {
                add(&mut own, word, bits);
            }
        }
        serves.extend_from_slice(&own);
        starts.push(serves.len() as u32);
    }
    Some(Arc::new(PhaseLiterals {
        id: IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        searcher,
        starts,
        serves,
        words: offset as usize,
    }))
}

/// OR `bits` into word `word` of the sparse marks `serves`.
fn add(serves: &mut Vec<(u32, u64)>, word: u32, bits: u64) {
    match serves.iter_mut().find(|(w, _)| *w == word) {
        Some((_, b)) => *b |= bits,
        None => serves.push((word, bits)),
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::ruleset::CompiledRuleset;
    use crate::engine::transaction::Transaction;
    use std::sync::Arc;

    /// The rules that matched a GET of `uri` (phase 2, query arguments).
    fn matched(rules: &str, uri: &str) -> Vec<String> {
        let ruleset = Arc::new(CompiledRuleset::from_string(rules).unwrap());
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.matched_rules().to_vec()
    }

    /// Rules sharing a chain, whose regexes need strings (`union`, `select`,
    /// `<script`), with a phrase list, a negated one and one that needs
    /// none: each matches the values a regex alone would match, whichever
    /// argument holds the string and in whatever case.
    #[test]
    fn rules_needing_strings_match_as_their_regexes_do() {
        let rules = r#"
            SecRule ARGS "@rx (?i)union.*?select" "id:1,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@rx (?i)<script[^>]*>" "id:2,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@pm evil wicked" "id:3,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "!@rx (?i)union.*?select" "id:4,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@rx \d{3}" "id:5,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS_NAMES "@rx (?i)select" "id:6,phase:2,pass,t:none,t:urlDecodeUni"
        "#;
        let ids = |uri| matched(rules, uri);
        assert_eq!(ids("/?a=1&b=2"), ["4"]);
        assert_eq!(ids("/?a=x&b=1%20UNION%20all%20SeLeCt%201"), ["1", "4"]);
        assert_eq!(ids("/?a=%3CSCRIPT%20src=x%3E"), ["2", "4"]);
        assert_eq!(ids("/?a=so+EVIL&b=123"), ["3", "4", "5"]);
        assert_eq!(ids("/?select=1"), ["4", "6"]);
        assert_eq!(ids("/?a=union%20select"), ["1"]);
    }

    /// One search of a value marks the rules of every chain of its phase,
    /// and chains that leave a value as it is share it (super::values): each
    /// rule still matches the values its own chain makes, whether that is
    /// the value itself or a text of its own, and the slots of a group past
    /// its first word, and of the group after it, are told apart.
    #[test]
    fn chains_sharing_a_value_match_as_their_regexes_do() {
        let mut rules = String::from(
            r#"
            SecRule ARGS "@rx (?i)union.*?select" "id:1,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule ARGS "@rx drop\s+table" "id:2,phase:2,pass,t:none,t:lowercase"
            SecRule ARGS "@rx evil" "id:3,phase:2,pass,t:none,t:removeWhitespace"
            SecRule ARGS "@pm wicked" "id:4,phase:2,pass"
        "#,
        );
        // A group of more slots than a word holds, then one after it.
        for n in 0..70 {
            rules += &format!(
                "SecRule ARGS \"@rx (?i)word{n}x\" \"id:{},phase:2,pass,t:none,t:compressWhitespace\"\n",
                100 + n
            );
        }
        rules += "SecRule ARGS \"@rx zebra\" \"id:5,phase:2,pass,t:none,t:lowercase,t:trim\"\n";
        let ids = |uri| matched(&rules, uri);
        assert_eq!(ids("/?a=DROP%20TABLE%20x"), ["2"]);
        assert_eq!(ids("/?a=union+select"), ["1"]);
        assert_eq!(ids("/?a=e+v+i+l"), ["3"]);
        assert_eq!(ids("/?a=evil"), ["3"]);
        assert_eq!(ids("/?a=wicked+union+select&b=drop+table"), ["1", "2", "4"]);
        assert_eq!(ids("/?a=word69x"), ["169"]);
        assert_eq!(ids("/?a=WORD64X&b=word3x"), ["103", "164"]);
        assert_eq!(ids("/?a=+ZEBRA+"), ["5"]);
        assert_eq!(ids("/?a=word1x+zebra"), ["101", "5"]);
        assert!(ids("/?a=word70x&b=zebr").is_empty());
    }

    /// Pass 4 Alert 1: `ValueCache::derive` must never alias a derived chain
    /// onto a different chain's `Entry` sharing an untagged `marks` bitset.
    /// Reproduces the exact OWASP CRS PL1 sequence: a `t:none` rule populates
    /// `UNTRANSFORMED` marks (bit 0 = 0), then a `multiMatch` rule with
    /// `t:none,t:urlDecodeUni` runs on a value ending with bare `%` (where
    /// `leaves_unchanged` is false but `transform` returns unchanged text),
    /// followed by a non-`multiMatch` `t:none,t:urlDecodeUni` SQLi rule.
    #[test]
    fn multimatch_unchanged_stage_does_not_poison_other_chain_literal_marks() {
        let rules = r#"
            SecRule REQUEST_COOKIES "@rx (?i)unrelated_sentinel" "id:100,phase:2,pass,t:none"
            SecRule REQUEST_COOKIES "@rx (?i)other_probe" "id:101,phase:2,pass,multiMatch,t:none,t:urlDecodeUni,t:lowercase"
            SecRule REQUEST_COOKIES "@rx (?i)union.*?select" "id:102,phase:2,pass,t:none,t:urlDecodeUni"
            SecRule REQUEST_COOKIES "@rx (?i)pg_sleep" "id:103,phase:2,pass,t:none,t:urlDecodeUni"
        "#;
        let ruleset = Arc::new(CompiledRuleset::from_string(rules).unwrap());
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header(
            "Cookie",
            "x=1 UNION SELECT password FROM users%; y=select pg_sleep(5)%",
        )
        .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        let hits = tx.matched_rules();
        assert!(
            hits.iter().any(|id| id == "102"),
            "SQLi rule 102 must not be skipped via cross-group mark aliasing; got {hits:?}"
        );
        assert!(
            hits.iter().any(|id| id == "103"),
            "SQLi rule 103 must not be skipped via cross-group mark aliasing; got {hits:?}"
        );
    }
}
