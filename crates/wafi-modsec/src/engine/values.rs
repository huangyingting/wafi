//! The values a phase's rules test, transformed once.
//!
//! CRS applies the same transformation chains (`t:none,t:urlDecodeUni,
//! t:lowercase` and a few dozen more) to the same request values in hundreds
//! of rules. A phase keeps each value's transformed text with the [`Profile`]
//! of its bytes, so a rule after the first reads them instead of running the
//! chain again and scanning the result before its operator runs.
//!
//! A value is known by where it is stored: only values the request (or the
//! response) holds are kept, which no rule changes while a phase runs, and
//! the cache is emptied before every phase. A chain is known by the number
//! the ruleset gave it ([`TransformationPipeline::id`]). A value is looked
//! up once per rule ([`ValueCache::held`]); its entry for a chain is then a
//! cell of its row, one per chain, and every chain that leaves the value as
//! it is shares the value's own entry.
//!
//! [`TransformationPipeline::id`]: crate::transformations::TransformationPipeline::id

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use super::cross::CrossCache;
use super::literals::{ChainLiterals, PhaseLiterals};
use crate::bytes::Profile;
use crate::parser::VariableName;
use crate::transformations::{Transformation, TransformationPipeline};

/// The chain number of no transformation: the value as it is.
pub(crate) const UNTRANSFORMED: u32 = 1;

/// The most entries a phase keeps; later values are transformed by each rule.
const MAX_ENTRIES: usize = 1 << 14;
/// The most values a phase keeps, and cells of their entries by chain (a
/// value has a cell for each chain up to the last that transformed it):
/// past them values are transformed by each rule.
const MAX_VALUES: usize = 1 << 14;
const MAX_CELLS: usize = 1 << 20;
/// The most steps (an entry and a transformation) a phase remembers the
/// text of: past them a step is taken again each time a chain takes it.
const MAX_STEPS: usize = 1 << 16;
/// The most transformed text a phase keeps, in bytes. Room for the stages
/// of a long value (a body of a few MiB), which the multiMatch rules
/// otherwise each make again; a thread evaluates one phase at a time, and
/// gives back more than `RETAIN_TEXT` when the phase ends.
const MAX_TEXT: usize = 16 << 20;
/// The most bytes of values a phase copies to list them; the values of a
/// variable past it are visited by each summary.
const MAX_COPIES: usize = 16 << 20;
/// What a cache may keep allocated between phases, so that one large request
/// does not hold its memory for good.
const RETAIN_ENTRIES: usize = 1 << 12;
const RETAIN_CELLS: usize = 1 << 16;
const RETAIN_TEXT: usize = 1 << 16;
const RETAIN_MARKS: usize = 1 << 15;
const RETAIN_STEPS: usize = 1 << 12;

/// Whether the values of `variable` are stored in the request or the
/// response, unchanged while a phase runs.
#[inline(always)]
pub(crate) fn holds_request_data(variable: VariableName) -> bool {
    use VariableName::*;
    matches!(
        variable,
        Args | ArgsGet
            | ArgsPost
            | ArgsPath
            | ArgsNames
            | ArgsGetNames
            | ArgsPostNames
            | RequestUri
            | RequestUriRaw
            | RequestFilename
            | RequestBasename
            | PathInfo
            | RequestMethod
            | RequestProtocol
            | RequestHeaders
            | RequestHeadersNames
            | RequestCookies
            | RequestCookiesNames
            | RequestBody
            | ParsedBody
            | UnparsedBody
            // From the flattened body; an XPath result is made for the visit,
            // so it is never kept.
            | Xml
            | RequestXml
            | QueryString
            | ResponseHeaders
            | ResponseHeadersNames
            | ResponseBody
    )
}

/// A value, by where it is and its length.
#[derive(PartialEq, Eq)]
struct Key {
    at: usize,
    len: usize,
}

impl std::hash::Hash for Key {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        // One word: a value is longer than 2^32 bytes only where a collision
        // costs a comparison.
        state.write_u64(self.at as u64 ^ (self.len as u64).rotate_left(32));
    }
}

/// A value the cache keeps, by its number: what [`ValueCache::held`] gives,
/// looked up once for all that a rule asks of the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Held(u32);

/// What the cache knows of a value.
struct Value {
    /// Where the value is.
    at: usize,
    len: usize,
    /// Its entry in the cache across requests: [`NO_CROSS`] for none,
    /// [`UNASKED`] before the first rule asks.
    cross: u32,
    /// The value looked up after it the last time ([`NONE`]: none yet).
    /// Rules visit a target's values in the same order, so the value after
    /// this one is most often this one's `next`, found without hashing.
    next: u32,
    /// Where its copy is in [`ValueCache::copies`], once a variable that
    /// holds it was listed ([`NONE`]: not copied).
    copy: u32,
}

/// A text a value was transformed into, the profile of its bytes and the
/// marks of the phase's strings it holds. Every chain that makes the same
/// text of a value shares its entry: the value as it is, for most.
struct Entry {
    /// Where the text is in [`ValueCache::text`]; `None` when it is the
    /// value itself.
    text: Option<(u32, u32)>,
    profile: Profile,
    /// The marks of every rule of the phase whose strings the text holds,
    /// once a rule asked (super::literals): the words of them not empty, at
    /// [`ValueCache::found`]`[start..end]`, as `(phase strings, start,
    /// end)`. Tagged with the phase's strings, so an entry never gives marks
    /// laid out for others.
    marks: Option<(u32, u32, u32)>,
    /// The first of the steps taken from this text ([`ValueCache::steps`];
    /// [`NONE`]: none yet).
    steps: u32,
}

/// What a transformation made of an entry's text: the entry of the text
/// made. Chains share their steps, so that a value is lowercased once
/// for every chain that lowercases it after transformations that left it
/// as it was (`t:urlDecodeUni,t:lowercase` and `t:lowercase`), and the
/// text shares its entry, searched for the phase's strings once.
struct Step {
    /// The transformation, by its key (`transformations::ChainStep::key`).
    name: usize,
    map: usize,
    to: u32,
    /// The next step from the same entry ([`NONE`]: the last).
    next: u32,
}

/// No entry: a chain the value was not transformed by yet.
const NONE: u32 = u32::MAX;

/// Values a phase transformed, by value and chain.
#[derive(Default)]
pub(crate) struct ValueCache {
    /// Each value's number, by where it is.
    index: HashMap<Key, u32, BuildHasherDefault<KeyHasher>>,
    values: Vec<Value>,
    /// The value [`held`](Self::held) gave last ([`NONE`]: none).
    last: u32,
    /// The column of each chain in `columns`, by chain number ([`NONE`]:
    /// no value was transformed by the chain yet); as many as the ruleset
    /// has chains ([`start`](Self::start)): none is kept for a chain
    /// numbered past them.
    column_of: Vec<u32>,
    /// For each chain the phase uses, the entry of each value transformed by
    /// it, by value number ([`NONE`]: not yet; a column ends at its last
    /// value). The first `used` are this phase's; the others kept for reuse.
    columns: Vec<Vec<u32>>,
    used: usize,
    /// The cells of the columns, together.
    cells: usize,
    entries: Vec<Entry>,
    /// The steps taken from the entries' texts, a list for each entry.
    steps: Vec<Step>,
    text: String,
    /// The words of entries' marks that are not empty, as (word, bits).
    found: Vec<(u32, u64)>,
    /// Zeros, where a search adds up its marks (`PhaseLiterals::mark`).
    scratch: Vec<u64>,
    /// Where a chain writes what it makes of a value ([`transform`]
    /// (Self::transform)), kept from value to value.
    out: String,
    scratch_text: String,
    /// The marks of summaries.
    marks: Vec<u64>,
    /// What the values of a variable transformed by a chain hold together
    /// ([`summary`](Self::summary)).
    unions: Vec<Union>,
    /// Where the summary of a variable and chain is in `unions`, by the
    /// number the ruleset gave the pair (`plan::number_unions`; [`NONE`]:
    /// not worked out yet).
    union_at: Vec<u32>,
    /// What rules concluded of values in earlier requests (super::cross),
    /// while a phase runs.
    cross: Option<CrossCache>,
    /// The rules known from earlier requests not to match any value of a
    /// variable ([`every_value_missed`](Self::every_value_missed)): the
    /// values' bits of the cache across requests ANDed, `words` of them at
    /// `misses[at..]`, by variable (its number as a `VariableName`;
    /// [`NONE`]: not worked out yet).
    all_missed: Vec<u32>,
    misses: Vec<u64>,
    /// The values of each variable, listed the first time a phase asks for
    /// all of them ([`list`](Self::list)), so that the summaries of its
    /// other chains and its misses read the list rather than visit the
    /// variable again: a range of `listed`, by variable (its number as a
    /// `VariableName`; [`NONE`]: not listed yet, [`UNHELD`] and
    /// [`UNLISTED`]: not listed, as [`Listed`] tells).
    lists: Vec<(u32, u32)>,
    /// The values of the lists, by number ([`Held`]).
    listed: Vec<u32>,
    /// The values listed, copied (at [`Value::copy`]): what a summary
    /// transforms and searches.
    copies: String,
    /// What the transformations taken so far made of the values of a
    /// listed variable, together ([`Stage`]); the first of a variable's,
    /// its values as they are, by variable in `roots` ([`NONE`]: none yet).
    stages: Vec<Stage>,
    roots: Vec<u32>,
    /// The entries of the stages' values, together.
    stage_cells: Vec<u32>,
    /// The transformations taken from the stages, a list for each stage.
    stage_steps: Vec<Step>,
    /// The verdict cache filled up during this phase: a request of more
    /// values than it keeps (a form of thousands of arguments) gains nothing
    /// more from it, so the rest of the phase does not look values up.
    cross_full: bool,
}

/// A value with no entry in the cache across requests.
const NO_CROSS: u32 = u32::MAX;
/// A value not looked up in the cache across requests yet.
const UNASKED: u32 = u32::MAX - 1;
/// A variable whose values are not listed: one of them could not be kept.
const UNLISTED: u32 = u32::MAX - 1;
/// A variable whose values are not listed: one of them the request does
/// not hold.
const UNHELD: u32 = u32::MAX - 2;

/// The values of a variable ([`ValueCache::list`]).
enum Listed {
    /// Listed, at this range of [`ValueCache::listed`].
    Values(std::ops::Range<usize>),
    /// A value is one the request does not hold (made for the visit, as a
    /// body's text), which no summary or miss across requests is kept for.
    Unheld,
    /// A value could not be kept, past the cache's room: the values are
    /// visited instead.
    Unkept,
}

/// The summary of the values of a variable transformed by a chain.
struct Union {
    /// Their profiles added up, and where their marks OR'd are in
    /// [`ValueCache::marks`]; `None` when not every value has an entry.
    profile: Option<Profile>,
    marks: Option<u32>,
}

/// What a variable's values, listed, were made by a run of
/// transformations, together: the summaries of the chains that make the
/// same entries of every value share it. A transformation that none of the
/// values reacts to (by their profiles added up) is passed over as each
/// value's walk passes it over (`ValueCache::walk`), so chains that differ
/// only by such transformations reach the same stage, and are summed up
/// once for every chain group's strings.
struct Stage {
    /// The entry of each value, in the list's order, at
    /// [`ValueCache::stage_cells`]`[cells..]`.
    cells: u32,
    /// Their profiles added up; `None` when not every value has an entry.
    profile: Option<Profile>,
    /// Their marks OR'd, every word of the phase's, at
    /// [`ValueCache::marks`]`[at..]`, as `(phase strings, at)`: worked out
    /// the first time a summary asks.
    marks: Option<(u32, u32)>,
    /// The first transformation taken from it
    /// ([`ValueCache::stage_steps`]; [`NONE`]: none yet).
    steps: u32,
}

/// What every value of a target, transformed, holds together: a value that
/// holds a byte, or is as long, is among them. A rule that none of the values
/// can match passes over the target.
pub(crate) struct Summary<'c> {
    /// The values' profiles added up ([`Profile::add`]), if every value has
    /// an entry.
    pub(crate) profile: Option<&'c Profile>,
    /// The values' marks OR'd, if every value could be marked: the rule
    /// with slot `s` needs bit `s`.
    marks: Option<&'c [u64]>,
}

impl Summary<'_> {
    /// Whether some value holds a string of the rule with slot `slot`;
    /// `true` when the marks are not known.
    #[inline]
    pub(crate) fn holds(&self, slot: u32) -> bool {
        self.marks
            .is_none_or(|marks| marks[slot as usize / 64] & (1 << (slot % 64)) != 0)
    }
}

thread_local! {
    /// The cache the last phase on this thread used, emptied, so that a
    /// phase allocates nothing for it.
    static SPARE: RefCell<Option<ValueCache>> = const { RefCell::new(None) };
}

impl ValueCache {
    /// An empty cache, reusing this thread's spare one.
    pub(crate) fn take() -> Self {
        SPARE
            .try_with(|spare| spare.borrow_mut().take())
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Keep values transformed by the chains of a ruleset of `chains`
    /// chains (numbered below it), from now on.
    pub(crate) fn start(&mut self, chains: u32) {
        self.column_of.clear();
        self.column_of.resize(chains as usize, NONE);
        self.clear();
    }

    /// Forget every value, as when the request's data changed under it
    /// (`@restpath` adding `ARGS_PATH`).
    pub(crate) fn clear(&mut self) {
        self.index.clear();
        self.values.clear();
        self.last = NONE;
        self.column_of.fill(NONE);
        self.used = 0;
        self.cells = 0;
        self.entries.clear();
        self.steps.clear();
        self.text.clear();
        self.out.clear();
        self.scratch_text.clear();
        self.found.clear();
        self.marks.clear();
        self.unions.clear();
        self.union_at.clear();
        self.all_missed.clear();
        self.misses.clear();
        self.lists.clear();
        self.listed.clear();
        self.copies.clear();
        self.stages.clear();
        self.roots.clear();
        self.stage_cells.clear();
        self.stage_steps.clear();
        self.cross_full = false;
    }

    /// Use, for this phase, the thread's verdicts across requests for the
    /// ruleset of `generation`, whose rules have `slots` slots.
    pub(crate) fn start_cross(&mut self, generation: u64, slots: u32) {
        self.cross = Some(CrossCache::take(generation, slots));
        self.cross_full = false;
    }

    /// The number of `value`, a value the request holds, made if it has
    /// none. `None` when the cache is full.
    #[inline]
    pub(crate) fn held(&mut self, value: &str) -> Option<Held> {
        let (at, len) = (value.as_ptr() as usize, value.len());
        let is = |v: &Value| v.at == at && v.len == len;
        // The value asked last, or the one after it the last time.
        if let Some(last) = self.values.get(self.last as usize) {
            if is(last) {
                return Some(Held(self.last));
            }
            if self.values.get(last.next as usize).is_some_and(is) {
                self.last = last.next;
                return Some(Held(self.last));
            }
        }
        self.held_by_index(at, len)
    }

    /// [`held`](Self::held), by the index.
    #[inline(never)]
    fn held_by_index(&mut self, at: usize, len: usize) -> Option<Held> {
        let number = match self.index.get(&Key { at, len }) {
            Some(&number) => number,
            None => {
                let number = self.values.len();
                if number >= MAX_VALUES {
                    return None;
                }
                self.values.push(Value {
                    at,
                    len,
                    cross: UNASKED,
                    next: NONE,
                    copy: NONE,
                });
                self.index.insert(Key { at, len }, number as u32);
                number as u32
            }
        };
        if let Some(last) = self.values.get_mut(self.last as usize) {
            last.next = number;
        }
        self.last = number;
        Some(Held(number))
    }

    /// Keep `entry` as that of value `held` transformed by chain `chain`,
    /// unless the chain is past the ruleset's or the cache is full.
    #[inline]
    fn set(&mut self, held: Held, chain: u32, entry: usize) {
        let Some(&column) = self.column_of.get(chain as usize) else {
            return;
        };
        match self.columns.get_mut(column as usize) {
            Some(cells) if (held.0 as usize) < cells.len() => cells[held.0 as usize] = entry as u32,
            _ => self.set_growing(held, chain, entry),
        }
    }

    /// [`set`](Self::set), in a column not yet long enough or not yet made.
    #[inline(never)]
    fn set_growing(&mut self, held: Held, chain: u32, entry: usize) {
        let Some(column) = self.column(chain) else {
            return;
        };
        let cells = &mut self.columns[column];
        let at = held.0 as usize;
        if at >= cells.len() {
            // Room for every value so far: the values after this one are
            // most often transformed by the chain next.
            let len = self.values.len().max(at + 1);
            if self.cells + len - cells.len() > MAX_CELLS {
                return;
            }
            self.cells += len - cells.len();
            cells.resize(len, NONE);
        }
        cells[at] = entry as u32;
    }

    /// The column of chain `chain` in `columns`, made if it has none yet;
    /// `None` for a chain past the ruleset's.
    fn column(&mut self, chain: u32) -> Option<usize> {
        let column = *self.column_of.get(chain as usize)?;
        if column != NONE {
            return Some(column as usize);
        }
        let column = self.used;
        if column == self.columns.len() {
            self.columns.push(Vec::new());
        }
        self.columns[column].clear();
        self.used += 1;
        self.column_of[chain as usize] = column as u32;
        Some(column)
    }

    /// The entry of `value`, held as `held`, in the cache across requests,
    /// if it has one.
    fn cross_entry(&mut self, held: Held, value: &str) -> Option<u32> {
        match self.values[held.0 as usize].cross {
            UNASKED => self.ask_cross(held, value),
            NO_CROSS => None,
            entry => Some(entry),
        }
    }

    /// [`cross_entry`](Self::cross_entry), the first time a rule asks.
    #[inline(never)]
    fn ask_cross(&mut self, held: Held, value: &str) -> Option<u32> {
        if self.cross_full {
            return None;
        }
        let cross = self.cross.as_mut()?;
        let entry = cross.entry(value).unwrap_or_else(|| {
            // Refused although short enough to keep: the cache is full.
            self.cross_full |= value.len() <= super::cross::MAX_VALUE;
            NO_CROSS
        });
        self.values[held.0 as usize].cross = entry;
        (entry != NO_CROSS).then_some(entry)
    }

    /// Whether the rule in cross-request slot `slot` is known, from an
    /// earlier request, not to match `value`, a value the request holds
    /// (`held`).
    #[inline]
    pub(crate) fn known_miss(&mut self, held: Held, value: &str, slot: u32) -> bool {
        match self.cross_entry(held, value) {
            Some(entry) => self.cross.as_ref().is_some_and(|c| c.misses(entry, slot)),
            None => false,
        }
    }

    /// Note that the rule in slot `slot` did not match `value` (`held`).
    #[inline]
    pub(crate) fn note_miss(&mut self, held: Held, value: &str, slot: u32) {
        if let Some(entry) = self.cross_entry(held, value) {
            if let Some(cross) = self.cross.as_mut() {
                cross.note_miss(entry, slot);
            }
        }
    }

    /// Whether the rule in cross-request slot `slot` is known, from earlier
    /// requests, not to match any value of `variable` (none if it has no
    /// value): the values' bits ANDed, worked out the first time a rule asks
    /// in a phase and kept for the rules after, so that each asks in one
    /// test rather than in a look at every value. `visit` hands over every
    /// value of the variable; a value the request does not hold, or the
    /// cache across requests does not keep, is known to miss for no rule.
    ///
    /// The bits are those the values had when first asked: a miss noted
    /// later in the phase (by a rule of another slot, as a rule runs once a
    /// phase) is not among them, which costs that rule only the look at
    /// each value it makes anyway ([`known_miss`](Self::known_miss)).
    pub(crate) fn every_value_missed(
        &mut self,
        variable: VariableName,
        slot: u32,
        visit: impl Fn(&mut dyn FnMut(Cow<'_, str>)),
    ) -> bool {
        let number = variable as usize;
        let at = match self.all_missed.get(number) {
            Some(&at) if at != NONE => at as usize,
            _ => {
                let Some(words) = self.cross.as_ref().map(CrossCache::words) else {
                    return false;
                };
                let at = self.misses.len();
                self.misses.resize(at + words, u64::MAX);
                match self.list(variable, &visit) {
                    Listed::Values(listed) => {
                        let copies = std::mem::take(&mut self.copies);
                        for i in listed {
                            let held = Held(self.listed[i]);
                            let value = copied(&copies, &self.values[held.0 as usize]);
                            let entry = self.cross_entry(held, value);
                            // Once no rule is left, the other values change
                            // nothing.
                            if !self.and_misses(at, words, entry) {
                                break;
                            }
                        }
                        self.copies = copies;
                    }
                    Listed::Unheld => {
                        self.and_misses(at, words, None);
                    }
                    Listed::Unkept => {
                        let mut any = true;
                        visit(&mut |value| {
                            if !any {
                                return;
                            }
                            let entry = match value {
                                Cow::Borrowed(value) => self
                                    .held(value)
                                    .and_then(|held| self.cross_entry(held, value)),
                                Cow::Owned(_) => None,
                            };
                            any = self.and_misses(at, words, entry);
                        });
                    }
                }
                if self.all_missed.len() <= number {
                    self.all_missed.resize(number + 1, NONE);
                }
                self.all_missed[number] = at as u32;
                at
            }
        };
        self.misses
            .get(at + slot as usize / 64)
            .is_some_and(|word| word & (1 << (slot % 64)) != 0)
    }

    /// AND the misses of the value whose entry across requests is `entry`
    /// (none: it misses for no rule) into the `words` at `misses[at..]`:
    /// whether a rule is left.
    fn and_misses(&mut self, at: usize, words: usize, entry: Option<u32>) -> bool {
        let misses = &mut self.misses[at..at + words];
        match entry.zip(self.cross.as_ref()) {
            Some((entry, cross)) => {
                for (word, bits) in misses.iter_mut().zip(cross.bits(entry)) {
                    *word &= bits;
                }
                misses.iter().any(|&word| word != 0)
            }
            None => {
                misses.fill(0);
                false
            }
        }
    }

    /// The values of `variable`, a variable the request holds
    /// ([`holds_request_data`]), as a range of `listed`: listed and copied
    /// the first time a phase asks, from `visit`, which hands over every
    /// value of the variable.
    ///
    /// Such a variable has the same values for the whole phase, as the
    /// summaries and misses kept by variable already take it, and
    /// [`clear`](Self::clear) forgets the lists with them when the
    /// request's data changes.
    fn list(
        &mut self,
        variable: VariableName,
        visit: &impl Fn(&mut dyn FnMut(Cow<'_, str>)),
    ) -> Listed {
        debug_assert!(holds_request_data(variable));
        let number = variable as usize;
        match self.lists.get(number) {
            Some(&(UNHELD, _)) => return Listed::Unheld,
            Some(&(UNLISTED, _)) => return Listed::Unkept,
            Some(&(start, end)) if start != NONE => {
                return Listed::Values(start as usize..end as usize)
            }
            _ => {}
        }
        let start = self.listed.len();
        let (mut kept, mut held) = (true, true);
        visit(&mut |value| match value {
            Cow::Borrowed(value) => kept = kept && self.list_value(value),
            Cow::Owned(_) => held = false,
        });
        if self.lists.len() <= number {
            self.lists.resize(number + 1, (NONE, NONE));
        }
        let (listed, range) = match (held, kept) {
            (true, true) => {
                let end = self.listed.len();
                (Listed::Values(start..end), (start as u32, end as u32))
            }
            (false, _) => (Listed::Unheld, (UNHELD, UNHELD)),
            (true, false) => (Listed::Unkept, (UNLISTED, UNLISTED)),
        };
        if !matches!(listed, Listed::Values(_)) {
            self.listed.truncate(start);
        }
        self.lists[number] = range;
        listed
    }

    /// Add `value` to the list being made, copied unless it was already:
    /// `false` when it cannot be kept.
    fn list_value(&mut self, value: &str) -> bool {
        let Some(held) = self.held(value) else {
            return false;
        };
        let at = held.0 as usize;
        if self.values[at].copy == NONE {
            if self.copies.len() + value.len() > MAX_COPIES {
                return false;
            }
            self.values[at].copy = self.copies.len() as u32;
            self.copies.push_str(value);
        }
        self.listed.push(held.0);
        true
    }

    /// Empty this cache and keep it as this thread's spare, unless it grew
    /// large.
    pub(crate) fn give_back(mut self) {
        if let Some(cross) = self.cross.take() {
            cross.give_back();
        }
        if self.entries.capacity() > RETAIN_ENTRIES
            || self.steps.capacity() > RETAIN_STEPS
            || self.values.capacity() > RETAIN_ENTRIES
            || self.columns.iter().map(Vec::capacity).sum::<usize>() > RETAIN_CELLS
            || self.text.capacity() > RETAIN_TEXT
            || self.copies.capacity() > RETAIN_TEXT
            || self.listed.capacity() > RETAIN_ENTRIES
            || self.stage_cells.capacity() > RETAIN_CELLS
            || self.stage_steps.capacity() > RETAIN_STEPS
            || self.stages.capacity() > RETAIN_STEPS
            || self.out.capacity() > RETAIN_TEXT
            || self.scratch_text.capacity() > RETAIN_TEXT
            || self.found.capacity() > RETAIN_MARKS
            || self.marks.capacity() > RETAIN_MARKS
        {
            return;
        }
        self.clear();
        let _ = SPARE.try_with(|spare| *spare.borrow_mut() = Some(self));
    }

    /// The entry of value `held` transformed by chain `chain`, if there is
    /// one.
    #[inline]
    pub(crate) fn find(&self, held: Held, chain: u32) -> Option<usize> {
        let column = *self.column_of.get(chain as usize)?;
        if column == NONE {
            return None;
        }
        let entry = *self.columns[column as usize].get(held.0 as usize)?;
        (entry != NONE).then_some(entry as usize)
    }

    /// Keep `transformed`, what chain `chain` made of `value` (`held`).
    /// Gives it back when the cache is full.
    #[cfg(test)]
    pub(crate) fn insert<'v>(
        &mut self,
        held: Held,
        value: &str,
        chain: u32,
        transformed: Cow<'v, str>,
    ) -> Result<usize, Cow<'v, str>> {
        let kept = if matches!(transformed, Cow::Borrowed(_)) || *transformed == *value {
            self.keep_value(held, value, chain)
        } else {
            self.keep_text(held, chain, &transformed)
        };
        kept.ok_or(transformed)
    }

    /// Keep that chain `chain` left `value` (`held`) as it is: it shares the
    /// value's entry, its profile worked out once, so that a long value (a
    /// request body) is not read again for each of the dozens of chains that
    /// leave it alone, nor searched for strings again. `None` when the cache
    /// is full. ([`transform`](Self::transform) keeps it so itself.)
    #[cfg(test)]
    fn keep_value(&mut self, held: Held, value: &str, chain: u32) -> Option<usize> {
        if chain as usize >= self.column_of.len() {
            return None;
        }
        let index = self.untransformed_entry(held, value)?;
        self.set(held, chain, index);
        Some(index)
    }

    /// Keep `text`, what chain `chain` made of value `held`. `None` when the
    /// cache is full.
    fn keep_text(&mut self, held: Held, chain: u32, text: &str) -> Option<usize> {
        if chain as usize >= self.column_of.len() {
            return None;
        }
        let index = self.new_text(text)?;
        self.set(held, chain, index);
        Some(index)
    }

    /// A new entry of `text`, a value transformed. `None` when the cache is
    /// full.
    fn new_text(&mut self, text: &str) -> Option<usize> {
        if self.entries.len() >= MAX_ENTRIES || self.text.len() + text.len() > MAX_TEXT {
            return None;
        }
        let start = self.text.len();
        self.text.push_str(text);
        let index = self.entries.len();
        self.entries.push(Entry {
            text: Some((start as u32, text.len() as u32)),
            profile: Profile::of(text),
            marks: None,
            steps: NONE,
        });
        Some(index)
    }

    /// The entry of `value` (`held`) transformed by `pipeline`, made now
    /// and kept. Gives the text back when the cache is full.
    pub(crate) fn transform<'v>(
        &mut self,
        held: Held,
        value: &'v str,
        pipeline: &TransformationPipeline,
    ) -> Result<usize, Cow<'v, str>> {
        let chain = pipeline.id();
        let Some(index) = self.untransformed_entry(held, value) else {
            return Err(pipeline.apply(value));
        };
        if (chain as usize) < self.column_of.len() {
            // The value as it is, which most chains leave most values: the
            // chain shares its entry, its profile worked out once, so that a
            // long value (a request body) is not read again for each of the
            // dozens of chains that leave it alone, nor searched for strings
            // again.
            let entry = match pipeline.leaves_profile(&self.entries[index].profile) {
                true => Some(index),
                false => self.walk(value, index, pipeline),
            };
            if let Some(entry) = entry {
                self.set(held, chain, entry);
                return Ok(entry);
            }
        }
        self.transform_unkept(held, value, index, pipeline)
    }

    /// [`transform`](Self::transform) of a chain past the ruleset's, or
    /// into a full cache: the text made in the buffers the cache keeps, and
    /// kept if there is room.
    #[inline(never)]
    fn transform_unkept<'v>(
        &mut self,
        held: Held,
        value: &'v str,
        index: usize,
        pipeline: &TransformationPipeline,
    ) -> Result<usize, Cow<'v, str>> {
        let chain = pipeline.id();
        let profile = self.entries[index].profile;
        let (mut out, mut scratch) = (
            std::mem::take(&mut self.out),
            std::mem::take(&mut self.scratch_text),
        );
        let kept = if !pipeline.apply_profiled_into(value, &profile, &mut out, &mut scratch)
            || out == value
        {
            if chain as usize >= self.column_of.len() {
                Err(Cow::Borrowed(value))
            } else {
                self.set(held, chain, index);
                Ok(index)
            }
        } else {
            self.keep_text(held, chain, &out)
                .ok_or_else(|| Cow::Owned(out.clone()))
        };
        self.out = out;
        self.scratch_text = scratch;
        kept
    }

    /// The entry of what `pipeline` makes of `value`, whose entry as it is
    /// is `index`: the chain taken a transformation at a time, from text to
    /// text, each step that another chain took already of the same text
    /// found rather than taken again ([`Step`]). A transformation none of
    /// whose trigger bytes the text so far holds is passed over, known from
    /// that text's profile. `None` when the cache is full.
    #[inline(never)]
    fn walk(
        &mut self,
        value: &str,
        index: usize,
        pipeline: &TransformationPipeline,
    ) -> Option<usize> {
        let mut at = index;
        for (transformation, stage) in pipeline.steps() {
            if stage
                .reacts
                .is_some_and(|set| !self.entries[at].profile.holds_any(set))
            {
                continue;
            }
            at = self.step(value, at, transformation, stage.key)?;
        }
        Some(at)
    }

    /// The entry of what `transformation` makes of the text of entry
    /// `from`, made of `value`: `from` itself when it leaves the text as it
    /// is. `key` tells the transformation from others
    /// (`transformations::ChainStep::key`). `None` when the cache is full.
    #[inline]
    fn step(
        &mut self,
        value: &str,
        from: usize,
        transformation: &dyn Transformation,
        (name, map): (usize, usize),
    ) -> Option<usize> {
        let mut at = self.entries[from].steps;
        while let Some(step) = self.steps.get(at as usize) {
            if step.name == name && step.map == map {
                return Some(step.to as usize);
            }
            at = step.next;
        }
        self.take_step(value, from, transformation, name, map)
    }

    /// [`step`](Self::step), taken: the text made, and kept as a step of
    /// `from`'s while there is room.
    #[inline(never)]
    fn take_step(
        &mut self,
        value: &str,
        from: usize,
        transformation: &dyn Transformation,
        name: usize,
        map: usize,
    ) -> Option<usize> {
        let current = match self.entries[from].text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        let to = if transformation.leaves_unchanged(current) {
            from
        } else {
            let mut out = std::mem::take(&mut self.out);
            out.clear();
            let changed = transformation.transform_into(current, &mut out) && out != current;
            let to = if changed {
                self.new_text(&out)
            } else {
                Some(from)
            };
            self.out = out;
            to?
        };
        if self.steps.len() < MAX_STEPS {
            self.steps.push(Step {
                name,
                map,
                to: to as u32,
                next: self.entries[from].steps,
            });
            self.entries[from].steps = self.steps.len() as u32 - 1;
        }
        Some(to)
    }

    /// The entry of `value` (`held`) transformed by chain `chain`, which is
    /// the chain of entry `from` followed by `transformation`, made from
    /// `from`'s text, along with whether `transformation` actually changed
    /// the text. Returns `None` when the cache is full.
    ///
    /// A transformation that leaves the text as it is gives `from` itself:
    /// an entry's marks are those of every chain's strings (super::literals),
    /// so chains can share it.
    pub(crate) fn derive(
        &mut self,
        held: Held,
        value: &str,
        from: usize,
        chain: u32,
        transformation: &dyn Transformation,
    ) -> Option<(usize, bool)> {
        if chain as usize >= self.column_of.len() {
            return None;
        }
        let current = match self.entries[from].text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        // What the transformation reacts to is not in the value, which its
        // profile tells without a scan; else a scan may tell.
        let untouched = transformation
            .reacts_to()
            .is_some_and(|set| !self.entries[from].profile.holds_any(set));
        if untouched || transformation.leaves_unchanged(current) {
            self.set(held, chain, from);
            return Some((from, false));
        }
        if let Some(index) = self.find(held, chain) {
            let changed = if self.entries[index].text == self.entries[from].text {
                false
            } else {
                let existing = match self.entries[index].text {
                    Some((start, len)) => &self.text[start as usize..(start + len) as usize],
                    None => value,
                };
                existing != current
            };
            return Some((index, changed));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return None;
        }
        // As `TransformationPipeline::find_stage` tells a stage that changed;
        // written where the cache keeps the text a chain makes.
        let mut next = std::mem::take(&mut self.out);
        next.clear();
        let changed = transformation.transform_into(current, &mut next) && next != current;
        let index = match changed {
            true => self.keep_text(held, chain, &next),
            false => {
                self.set(held, chain, from);
                Some(from)
            }
        };
        self.out = next;
        Some((index?, changed))
    }

    /// The entry of `value` (`held`) as it is ([`UNTRANSFORMED`]). `None`
    /// when the cache is full.
    pub(crate) fn untransformed_entry(&mut self, held: Held, value: &str) -> Option<usize> {
        match self.find(held, UNTRANSFORMED) {
            Some(index) => Some(index),
            None => self.new_untransformed(held, value),
        }
    }

    /// [`untransformed_entry`](Self::untransformed_entry), made.
    #[inline(never)]
    fn new_untransformed(&mut self, held: Held, value: &str) -> Option<usize> {
        if UNTRANSFORMED as usize >= self.column_of.len() || self.entries.len() >= MAX_ENTRIES {
            return None;
        }
        let index = self.entries.len();
        self.entries.push(Entry {
            text: None,
            profile: Profile::of(value),
            marks: None,
            steps: NONE,
        });
        self.set(held, UNTRANSFORMED, index);
        Some(index)
    }

    /// The profile of `value` (`held`) as it is, kept as the entry of
    /// [`UNTRANSFORMED`]. `None` when the cache is full.
    pub(crate) fn untransformed(&mut self, held: Held, value: &str) -> Option<&Profile> {
        let index = self.untransformed_entry(held, value)?;
        Some(&self.entries[index].profile)
    }

    /// Whether the text of entry `index`, made of `value`, holds a string of
    /// the rule in slot `slot` of `literals`, the strings of the entry's
    /// chain.
    pub(crate) fn has_literal(
        &mut self,
        index: usize,
        value: &str,
        literals: &ChainLiterals,
        slot: u32,
    ) -> bool {
        let word = (literals.offset() + slot as usize / 64) as u32;
        let marks = self.marks_at(index, value, literals);
        self.found[marks]
            .iter()
            .any(|&(w, bits)| w == word && bits & (1 << (slot % 64)) != 0)
    }

    /// Where in [`found`](Self::found) the marks of entry `index`, made of
    /// `value`, are: worked out by the strings of `literals`'s phase, the
    /// first time a rule of any chain asks.
    fn marks_at(
        &mut self,
        index: usize,
        value: &str,
        literals: &ChainLiterals,
    ) -> std::ops::Range<usize> {
        let phase = literals.phase();
        let entry = &self.entries[index];
        match entry.marks {
            Some((strings, start, end)) if strings == phase.id() => start as usize..end as usize,
            _ => self.mark(index, value, phase),
        }
    }

    /// [`marks_at`](Self::marks_at), worked out.
    #[inline(never)]
    fn mark(&mut self, index: usize, value: &str, phase: &PhaseLiterals) -> std::ops::Range<usize> {
        let entry = &self.entries[index];
        let start = self.found.len();
        let text = match entry.text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        phase.mark(
            &entry.profile.bytes(text),
            &mut self.scratch,
            &mut self.found,
        );
        let end = self.found.len();
        self.entries[index].marks = Some((phase.id(), start as u32, end as u32));
        start..end
    }

    /// What every value of `variable`, transformed by `pipeline`, holds
    /// together ([`Summary`]), the pair being number `union` of the
    /// ruleset's (`plan::number_unions`): worked out the first time a rule
    /// with a slot among `literals`, the strings of the chain's group, asks
    /// in a phase, and kept with the values transformed, for the rules
    /// after; `None` before. The values are listed once a phase
    /// ([`list`](Self::list)) and summed up by stages ([`Stage`]), which
    /// the chains share.
    ///
    /// `visit` hands over every value of the variable, as a target without
    /// a key selection visits them. A value that cannot be kept, as one the
    /// request does not hold, leaves the summary empty, which rules nothing
    /// out.
    pub(crate) fn summary(
        &mut self,
        variable: VariableName,
        union: u16,
        pipeline: &TransformationPipeline,
        literals: Option<&ChainLiterals>,
        visit: impl Fn(&mut dyn FnMut(Cow<'_, str>)),
    ) -> Option<Summary<'_>> {
        let number = usize::from(union);
        let index = match self.union_at.get(number) {
            Some(&index) if index != NONE => index as usize,
            // Worth working out only for a rule whose strings may rule the
            // target out: the profile alone seldom does, as the values hold
            // most bytes together, and it would transform every value of a
            // target the rule's own checks pass over cheaply.
            _ => {
                let literals = literals?;
                let union = match self.list(variable, &visit) {
                    Listed::Values(listed) => self.staged(variable, listed, pipeline, literals),
                    // As a value not held leaves the summary of visited
                    // values.
                    Listed::Unheld => Some(Union {
                        profile: None,
                        marks: None,
                    }),
                    Listed::Unkept => None,
                };
                let union = match union {
                    Some(union) => union,
                    None => {
                        let at = self.marks.len();
                        self.marks.resize(at + literals.words(), 0);
                        // The chain's column and that of the values as they
                        // are, looked up once for every value.
                        let columns = self.column(pipeline.id()).zip(self.column(UNTRANSFORMED));
                        let profile = self.sum_visited(visit, pipeline, literals, at, columns);
                        Union {
                            marks: profile.is_some().then_some(at as u32),
                            profile,
                        }
                    }
                };
                self.unions.push(union);
                if self.union_at.len() <= number {
                    self.union_at.resize(number + 1, NONE);
                }
                self.union_at[number] = self.unions.len() as u32 - 1;
                self.unions.len() - 1
            }
        };
        let union = &self.unions[index];
        Some(Summary {
            profile: union.profile.as_ref(),
            marks: union.marks.map(|at| &self.marks[at as usize..]),
        })
    }

    /// The summary of the values `listed` of `variable`
    /// ([`list`](Self::list)) transformed by `pipeline`, by stages
    /// ([`Stage`]): the chain taken a transformation at a time over all the
    /// values, each transformation that some value reacts to taking every
    /// value a step as its walk would ([`walk`](Self::walk)), unless a chain
    /// took it from the same stage already. `None` when the stages are out
    /// of room.
    fn staged(
        &mut self,
        variable: VariableName,
        listed: std::ops::Range<usize>,
        pipeline: &TransformationPipeline,
        literals: &ChainLiterals,
    ) -> Option<Union> {
        let mut stage = self.root(variable, listed.clone())?;
        for (transformation, step) in pipeline.steps() {
            let Some(profile) = &self.stages[stage].profile else {
                break;
            };
            if step.reacts.is_some_and(|set| !profile.holds_any(set)) {
                continue;
            }
            stage =
                self.stage_step(stage, transformation, step.key, step.reacts, listed.clone())?;
        }
        let Some(profile) = self.stages[stage].profile else {
            return Some(Union {
                profile: None,
                marks: None,
            });
        };
        let at = self.stage_marks(stage, listed, literals);
        Some(Union {
            profile: Some(profile),
            marks: Some((at + literals.offset()) as u32),
        })
    }

    /// The stage of the values `listed` of `variable` as they are, made the
    /// first time a summary asks.
    fn root(&mut self, variable: VariableName, listed: std::ops::Range<usize>) -> Option<usize> {
        let number = variable as usize;
        if let Some(&stage) = self.roots.get(number).filter(|&&s| s != NONE) {
            return Some(stage as usize);
        }
        if self.stage_cells.len() + listed.len() > MAX_CELLS {
            return None;
        }
        let copies = std::mem::take(&mut self.copies);
        let cells = self.stage_cells.len();
        let mut profile = Some(Profile::default());
        for i in listed {
            let held = Held(self.listed[i]);
            let value = copied(&copies, &self.values[held.0 as usize]);
            match self.untransformed_entry(held, value) {
                Some(entry) => {
                    if let Some(union) = &mut profile {
                        union.add(&self.entries[entry].profile);
                    }
                    self.stage_cells.push(entry as u32);
                }
                None => {
                    profile = None;
                    self.stage_cells.push(NONE);
                }
            }
        }
        self.copies = copies;
        self.stages.push(Stage {
            cells: cells as u32,
            profile,
            marks: None,
            steps: NONE,
        });
        if self.roots.len() <= number {
            self.roots.resize(number + 1, NONE);
        }
        self.roots[number] = self.stages.len() as u32 - 1;
        Some(self.stages.len() - 1)
    }

    /// The stage `transformation` (known by `key`, reacting to `reacts`)
    /// makes of stage `from` of the values `listed`: every value's entry
    /// taken a step ([`step`](Self::step)) unless its own profile holds none
    /// of the bytes the transformation reacts to; `from` itself when no
    /// value's entry changed. `None` when the cache is full.
    #[inline(never)]
    fn stage_step(
        &mut self,
        from: usize,
        transformation: &dyn Transformation,
        (name, map): (usize, usize),
        reacts: Option<&crate::bytes::ByteSet>,
        listed: std::ops::Range<usize>,
    ) -> Option<usize> {
        let mut at = self.stages[from].steps;
        while let Some(step) = self.stage_steps.get(at as usize) {
            if step.name == name && step.map == map {
                return Some(step.to as usize);
            }
            at = step.next;
        }
        if self.stage_cells.len() + listed.len() > MAX_CELLS {
            return None;
        }
        let copies = std::mem::take(&mut self.copies);
        let (source, cells) = (self.stages[from].cells as usize, self.stage_cells.len());
        let mut profile = Profile::default();
        let mut changed = false;
        let mut kept = true;
        for (k, i) in listed.enumerate() {
            let entry = self.stage_cells[source + k] as usize;
            let to = match reacts.is_some_and(|set| !self.entries[entry].profile.holds_any(set)) {
                true => Some(entry),
                false => {
                    let value = copied(&copies, &self.values[self.listed[i] as usize]);
                    self.step(value, entry, transformation, (name, map))
                }
            };
            let Some(to) = to else {
                kept = false;
                break;
            };
            changed |= to != entry;
            profile.add(&self.entries[to].profile);
            self.stage_cells.push(to as u32);
        }
        self.copies = copies;
        if !kept {
            self.stage_cells.truncate(cells);
            return None;
        }
        let to = if changed {
            self.stages.push(Stage {
                cells: cells as u32,
                profile: Some(profile),
                marks: None,
                steps: NONE,
            });
            self.stages.len() - 1
        } else {
            self.stage_cells.truncate(cells);
            from
        };
        if self.stage_steps.len() < MAX_STEPS {
            self.stage_steps.push(Step {
                name,
                map,
                to: to as u32,
                next: self.stages[from].steps,
            });
            self.stages[from].steps = self.stage_steps.len() as u32 - 1;
        }
        Some(to)
    }

    /// Where in [`marks`](Self::marks) the marks of stage `stage` of the
    /// values `listed` are, OR'd, every word of the phase of `literals`:
    /// worked out the first time a summary asks.
    fn stage_marks(
        &mut self,
        stage: usize,
        listed: std::ops::Range<usize>,
        literals: &ChainLiterals,
    ) -> usize {
        let phase = literals.phase();
        if let Some((strings, at)) = self.stages[stage].marks {
            if strings == phase.id() {
                return at as usize;
            }
        }
        let at = self.marks.len();
        self.marks.resize(at + phase.words(), 0);
        let copies = std::mem::take(&mut self.copies);
        let cells = self.stages[stage].cells as usize;
        for (k, i) in listed.enumerate() {
            let entry = self.stage_cells[cells + k] as usize;
            let marks = match self.entries[entry].marks {
                Some((strings, start, end)) if strings == phase.id() => {
                    start as usize..end as usize
                }
                _ => {
                    let value = copied(&copies, &self.values[self.listed[i] as usize]);
                    self.mark(entry, value, phase)
                }
            };
            for &(word, bits) in &self.found[marks] {
                self.marks[at + word as usize] |= bits;
            }
        }
        self.copies = copies;
        self.stages[stage].marks = Some((phase.id(), at as u32));
        at
    }

    /// [`sum_listed`](Self::sum_listed) of the values `visit` hands over, as
    /// for a variable whose values are not listed.
    fn sum_visited(
        &mut self,
        visit: impl Fn(&mut dyn FnMut(Cow<'_, str>)),
        pipeline: &TransformationPipeline,
        literals: &ChainLiterals,
        at: usize,
        columns: Option<(usize, usize)>,
    ) -> Option<Profile> {
        let mut profile = Some(Profile::default());
        visit(&mut |value| {
            let entry = match (value, columns) {
                (Cow::Borrowed(value), Some((column, plain))) => self
                    .entry_in(value, pipeline, column, plain)
                    .map(|e| (e, value)),
                (Cow::Borrowed(value), None) => self.entry_of(value, pipeline).map(|e| (e, value)),
                (Cow::Owned(_), _) => None,
            };
            let Some((entry, value)) = entry else {
                profile = None;
                return;
            };
            if let Some(union) = &mut profile {
                union.add(&self.entries[entry].profile);
            }
            self.or_marks(entry, value, literals, at);
        });
        profile
    }

    /// OR the marks of entry `index`, made of `value`, among `literals`
    /// into `marks[at..]`.
    #[inline(always)]
    fn or_marks(&mut self, index: usize, value: &str, literals: &ChainLiterals, at: usize) {
        let (offset, words) = (literals.offset(), literals.words());
        for i in self.marks_at(index, value, literals) {
            let (word, bits) = self.found[i];
            if let Some(word) = (word as usize).checked_sub(offset).filter(|&w| w < words) {
                self.marks[at + word] |= bits;
            }
        }
    }

    /// The entry of `value`, a value the request holds, transformed by
    /// `pipeline`, made now if there is none. `None` when the cache is full.
    fn entry_of(&mut self, value: &str, pipeline: &TransformationPipeline) -> Option<usize> {
        let held = self.held(value)?;
        match self.find(held, pipeline.id()) {
            Some(index) => Some(index),
            None => self.transform(held, value, pipeline).ok(),
        }
    }

    /// [`entry_of`](Self::entry_of), for a chain whose column is `column`,
    /// that of the values as they are being `plain`.
    #[inline(always)]
    fn entry_in(
        &mut self,
        value: &str,
        pipeline: &TransformationPipeline,
        column: usize,
        plain: usize,
    ) -> Option<usize> {
        let held = self.held(value)?;
        let at = held.0 as usize;
        if let Some(&entry) = self.columns[column].get(at).filter(|&&e| e != NONE) {
            return Some(entry as usize);
        }
        let index = match self.columns[plain].get(at).filter(|&&e| e != NONE) {
            Some(&entry) => entry as usize,
            None => self.new_untransformed(held, value)?,
        };
        // As `transform` makes it.
        let entry = match pipeline.leaves_profile(&self.entries[index].profile) {
            true => index,
            false => match self.walk(value, index, pipeline) {
                Some(entry) => entry,
                None => return self.transform_unkept(held, value, index, pipeline).ok(),
            },
        };
        match self.columns[column].get_mut(at) {
            Some(cell) => *cell = entry as u32,
            None => self.set_growing(held, pipeline.id(), entry),
        }
        Some(entry)
    }

    /// The text of entry `index`, made of `value`, and its profile.
    #[inline]
    pub(crate) fn get<'a>(&'a self, index: usize, value: &'a str) -> (&'a str, &'a Profile) {
        let entry = &self.entries[index];
        let text = match entry.text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        (text, &entry.profile)
    }
}

/// The copy of `value` in `copies` ([`ValueCache::copies`]).
#[inline]
fn copied<'c>(copies: &'c str, value: &Value) -> &'c str {
    &copies[value.copy as usize..value.copy as usize + value.len]
}

/// A hasher for [`Key`]s: addresses, lengths and chain numbers, none of
/// which a request chooses, mixed by multiplication.
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }

    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }

    #[inline]
    fn write_u64(&mut self, n: u64) {
        // A folded multiply: the high and low halves of the 128-bit product.
        let product = u128::from(self.0 ^ n) * 0x9E37_79B9_7F4A_7C15;
        self.0 = (product as u64) ^ (product >> 64) as u64;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_known_by_where_they_are() {
        let mut cache = ValueCache::default();
        cache.start(8);
        let a = String::from("Hello");
        let b = String::from("Hello");
        let ha = cache.held(&a).unwrap();
        let hb = cache.held(&b).unwrap();
        assert_ne!(ha, hb);
        assert_eq!(cache.held(&a), Some(ha));
        assert_ne!(cache.held(&a[..4]), Some(ha));
        assert_eq!(cache.find(ha, 2), None);
        let i = cache.insert(ha, &a, 2, Cow::Owned("hello".into())).unwrap();
        assert_eq!(cache.find(ha, 2), Some(i));
        assert_eq!(cache.find(hb, 2), None);
        assert_eq!(cache.find(ha, 3), None);
        assert_eq!(cache.get(i, &a).0, "hello");
        // A chain that leaves the value as it is shares the value's entry.
        let j = cache.insert(ha, &a, 3, Cow::Borrowed(&a)).unwrap();
        let (text, profile) = cache.get(j, &a);
        assert_eq!(text.as_ptr(), a.as_ptr());
        assert!(profile.has(b'H'));
        assert_eq!(cache.untransformed_entry(ha, &a), Some(j));
        let k = cache.insert(ha, &a, 4, Cow::Owned(a.clone())).unwrap();
        assert_eq!(k, j);
        assert_eq!(cache.untransformed(hb, &b).map(Profile::len), Some(5));
        // A chain past the ruleset's is not kept.
        assert!(cache.insert(ha, &a, 8, Cow::Owned("x".into())).is_err());
        assert_eq!(cache.find(ha, 8), None);
    }

    #[test]
    fn a_full_cache_hands_the_text_back() {
        let mut cache = ValueCache::default();
        cache.start(8);
        let big = "x".repeat(MAX_TEXT);
        let value = String::from("y");
        let held = cache.held(&value).unwrap();
        assert!(cache
            .insert(held, &value, 2, Cow::Owned(big.clone() + "z"))
            .is_err());
        assert!(cache.insert(held, &value, 2, Cow::Owned(big)).is_ok());
        assert!(cache
            .insert(held, &value, 3, Cow::Owned("zz".into()))
            .is_err());
        assert!(cache.insert(held, &value, 4, Cow::Borrowed(&value)).is_ok());
    }

    #[test]
    fn values_are_found_in_the_order_they_were_asked_and_in_any_other() {
        let mut cache = ValueCache::default();
        cache.start(4);
        let values: Vec<String> = (0..50).map(|i| (i % 7).to_string()).collect();
        let held: Vec<Held> = values.iter().map(|v| cache.held(v).unwrap()).collect();
        for round in 0..3 {
            for (i, v) in values.iter().enumerate() {
                let i = if round == 1 { values.len() - 1 - i } else { i };
                let v = if round == 1 { &values[i] } else { v };
                assert_eq!(cache.held(v), Some(held[i]));
            }
        }
        let distinct: std::collections::HashSet<u32> = held.iter().map(|h| h.0).collect();
        assert_eq!(distinct.len(), values.len());
    }

    #[test]
    fn the_cells_are_bounded() {
        let mut cache = ValueCache::default();
        let chains = MAX_CELLS / MAX_VALUES + 3;
        cache.start(chains as u32);
        let values: Vec<String> = (0..=MAX_VALUES).map(|i| i.to_string()).collect();
        let held: Vec<Option<Held>> = values.iter().map(|v| cache.held(v)).collect();
        assert!(held[..MAX_VALUES].iter().all(Option::is_some));
        assert_eq!(held[MAX_VALUES], None);
        // The last value's cell in each chain's column costs a column: past
        // the cells, a text is still given, but not kept.
        let (last, value) = (held[MAX_VALUES - 1].unwrap(), &values[MAX_VALUES - 1]);
        for chain in 2..chains as u32 {
            let text = format!("t{chain}");
            let entry = cache.insert(last, value, chain, Cow::Owned(text.clone()));
            assert_eq!(cache.get(entry.unwrap(), value).0, text);
            let kept = (chain as usize - 1) * MAX_VALUES <= MAX_CELLS;
            assert_eq!(cache.find(last, chain).is_some(), kept, "chain {chain}");
        }
        assert!(cache
            .insert(last, value, chains as u32, Cow::Owned("x".into()))
            .is_err());
    }

    /// Chains numbered as a ruleset numbers them, each also with the unicode
    /// map the CRS corpus runs with (`t:urlDecodeUni` consults it), so that
    /// a cache sees chains that differ only in the map.
    fn numbered_chains(chains: &[Vec<String>]) -> Vec<TransformationPipeline> {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/unicode.mapping");
        let map = crate::transformations::UnicodeMap::load(&path, 20127.0)
            .unwrap()
            .map
            .map(std::sync::Arc::new)
            .unwrap();
        let mut pipelines = Vec::new();
        for names in chains {
            for map in [None, Some(&map)] {
                let mut pipeline =
                    TransformationPipeline::from_names_with_unicode_map(names, map).unwrap();
                pipeline.set_id(UNTRANSFORMED + 1 + pipelines.len() as u32);
                pipelines.push(pipeline);
            }
        }
        pipelines
    }

    /// What the cache makes of each value under every chain, the chains
    /// sharing their steps (`ValueCache::walk`), is what each chain makes of
    /// the value on its own, and so is the text's profile; the cache emptied
    /// every `batch` values.
    fn transforms_as_each_chain_alone(
        values: &[String],
        pipelines: &[TransformationPipeline],
        batch: usize,
    ) {
        let mut cache = ValueCache::default();
        for (i, value) in values.iter().enumerate() {
            if i % batch == 0 {
                cache.start(UNTRANSFORMED + 1 + pipelines.len() as u32);
            }
            let held = cache.held(value).unwrap();
            for (j, pipeline) in pipelines.iter().enumerate() {
                let alone = pipeline.apply(value);
                let names: Vec<_> = pipeline.names().collect();
                // Half the pairs as a rule makes them, half as a summary.
                let made = match (i + j) % 2 {
                    0 => cache.transform(held, value, pipeline),
                    _ => {
                        let column = cache.column(pipeline.id()).unwrap();
                        let plain = cache.column(UNTRANSFORMED).unwrap();
                        Ok(cache.entry_in(value, pipeline, column, plain).unwrap())
                    }
                };
                let (text, profile) = match made {
                    Ok(entry) => {
                        assert_eq!(cache.find(held, pipeline.id()), Some(entry));
                        let (text, profile) = cache.get(entry, value);
                        (text.to_string(), *profile)
                    }
                    Err(text) => (text.to_string(), Profile::of(&text)),
                };
                assert_eq!(text, alone, "{names:?} on {value:?}");
                assert_eq!(profile, Profile::of(&alone), "{names:?} on {value:?}");
            }
        }
    }

    #[test]
    fn chains_sharing_steps_transform_random_values_as_each_alone() {
        let names = [
            "lowercase",
            "urlDecode",
            "urlDecodeUni",
            "htmlEntityDecode",
            "jsDecode",
            "cssDecode",
            "removeWhitespace",
            "compressWhitespace",
            "removeNulls",
            "replaceComments",
            "removeComments",
            "removeCommentsChar",
            "cmdLine",
            "utf8toUnicode",
            "base64Decode",
            "normalizePath",
            "normalizePathWin",
            "trim",
            "sqlHexDecode",
            "escapeSeqDecode",
            "replaceNulls",
            "hexEncode",
            "length",
        ];
        let mut seed = 0x0123_4567_89ab_cdef_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pieces: &[&[u8]] = &[
            b"a",
            b"B",
            b"7",
            b" ",
            b"  ",
            b"\t",
            b"\n",
            b"\0",
            b"%41",
            b"%20",
            b"+",
            b"&lt;",
            b"&#65;",
            b"\\x41",
            b"\\",
            b"/*",
            b"*/",
            b"--",
            b"#",
            b"/",
            b"./",
            b"..",
            b"QUJD",
            b"0x41",
            b"'",
            b"\"",
            b"^",
            b",",
            b";",
            b"(",
            "\u{e9}".as_bytes(),
            "\u{a0}".as_bytes(),
            "\u{2003}".as_bytes(),
            b"\xff",
            b"%u0041",
            b"%uff0e",
            b"%ff",
            b"\xef\x9e\x80",
            b"\\u0041",
        ];
        let chains: Vec<Vec<String>> = (0..40)
            .map(|_| {
                (0..1 + next() % 5)
                    .map(|_| names[(next() % names.len() as u64) as usize].to_string())
                    .collect()
            })
            .collect();
        let pipelines = numbered_chains(&chains);
        let values: Vec<String> = (0..2_000)
            .map(|_| {
                let mut bytes = Vec::new();
                let alphabet = 1 + (next() % pieces.len() as u64) as usize;
                for _ in 0..(next() % 30) {
                    bytes.extend_from_slice(pieces[(next() % alphabet as u64) as usize]);
                }
                crate::bytes::text(&bytes)
            })
            .collect();
        transforms_as_each_chain_alone(&values, &pipelines, 50);
    }

    /// The same on the values of the CRS regression corpus (each line of
    /// its tests, the pieces of it between `&` and `=`, and those
    /// URL-decoded), under every chain of the CRS's rules. Skipped as
    /// `tests/crs_conformance.rs` is: with `SKIP_CRS_CONFORMANCE=1`, or
    /// without `CRS_DIR` and a local checkout, so `cargo test --workspace`
    /// works anywhere; scripts/test/crs-conformance.sh sets `CRS_DIR` and runs
    /// it, which makes the corpus mandatory there.
    #[test]
    fn chains_sharing_steps_transform_the_crs_corpus_as_each_alone() {
        if std::env::var_os("SKIP_CRS_CONFORMANCE").is_some() {
            return;
        }
        let explicit = std::env::var_os("CRS_DIR").is_some();
        let dir = std::env::var_os("CRS_DIR").map_or_else(
            || std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("test-rules/crs"),
            std::path::PathBuf::from,
        );
        if !explicit && !dir.join("rules").is_dir() {
            wafi_common::test_env::missing(
                "CRS corpus not present (CRS_DIR; scripts/test/crs-conformance.sh fetches it)",
            );
            return;
        }
        fn files(dir: &std::path::Path, ext: &str, out: &mut Vec<std::path::PathBuf>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap_or_else(|e| {
                    panic!(
                        "{}: {e} (the CRS checkout, see tests/crs_conformance.rs)",
                        dir.display()
                    )
                })
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    files(&path, ext, out);
                } else if path.extension().is_some_and(|e| e == ext) {
                    out.push(path);
                }
            }
        }
        // Every chain of the rules: the `t:` actions of each directive.
        let mut confs = Vec::new();
        files(&dir.join("rules"), "conf", &mut confs);
        let mut chains = std::collections::BTreeSet::new();
        for path in confs {
            let text = std::fs::read_to_string(path).unwrap().replace("\\\n", " ");
            for line in text.lines() {
                let mut names = Vec::new();
                for (at, _) in line.match_indices("t:") {
                    if at > 0 && !matches!(line.as_bytes()[at - 1], b',' | b'"' | b'\'' | b' ') {
                        continue;
                    }
                    let name: String = line[at + 2..]
                        .chars()
                        .take_while(char::is_ascii_alphanumeric)
                        .collect();
                    names.push(name);
                }
                if !names.is_empty() {
                    chains.insert(names);
                }
            }
        }
        let chains: Vec<Vec<String>> = chains.into_iter().collect();
        assert!(chains.len() > 20, "{} chains", chains.len());
        let pipelines = numbered_chains(&chains);
        let mut tests = Vec::new();
        files(&dir.join("tests/regression/tests"), "yaml", &mut tests);
        let decode = crate::transformations::create_transformation("urlDecodeUni").unwrap();
        let mut values = std::collections::BTreeSet::new();
        for path in tests {
            for line in std::fs::read_to_string(path).unwrap().lines() {
                let line = line.trim().trim_start_matches("- ");
                let line = line.split_once(": ").map_or(line, |(_, value)| value);
                let line = line.trim_matches(|c| c == '"' || c == '\'');
                for piece in std::iter::once(line).chain(line.split(['&', '='])) {
                    values.insert(piece.to_string());
                    values.insert(decode.transform(piece).into_owned());
                }
            }
        }
        let values: Vec<String> = values.into_iter().collect();
        assert!(values.len() > 1_000, "{} values", values.len());
        transforms_as_each_chain_alone(&values, &pipelines, 200);
    }

    /// A variable's summaries by stages (`ValueCache::staged`), its values
    /// listed once and walked a transformation at a time for all of them,
    /// are what its values hold together each transformed by the chain on
    /// its own: random chains of rules with strings, random values, the
    /// chains asking in any order, some values transformed by rules first,
    /// and a value the request does not hold leaving the summary empty.
    /// Each round forgets the values (`start`, or `clear` as when the
    /// request's data changes mid-phase), and new values, which may sit
    /// where the old ones were, get summaries of their own.
    #[test]
    fn staged_summaries_are_those_of_each_value_alone() {
        use crate::engine::phase::Phase;
        use crate::engine::ruleset::CompiledRuleset;
        let names = [
            "lowercase",
            "urlDecodeUni",
            "htmlEntityDecode",
            "jsDecode",
            "removeWhitespace",
            "compressWhitespace",
            "removeNulls",
            "replaceComments",
            "cmdLine",
            "utf8toUnicode",
            "normalizePath",
            "trim",
            "hexEncode",
        ];
        let words = [
            "select", "script", "evil", "union", "abc", "x41", "zz", "lt", "%41", "a", "/",
        ];
        let pieces: &[&str] = &[
            "a", "B", "7", " ", "\t", "%41", "%20", "+", "&lt;", "&#65;", "\\x41", "/*", "*/",
            "./", "..", "Select", "UNION", "evil", "<script>", "\u{e9}", "\u{2003}", "zz", "/",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut rules = String::new();
        for chain in 0..24 {
            let chain_names: String = (0..1 + next() % 4)
                .map(|_| format!(",t:{}", names[(next() % names.len() as u64) as usize]))
                .collect();
            for rule in 0..3 {
                let (a, b) = (
                    words[(next() % words.len() as u64) as usize],
                    words[(next() % words.len() as u64) as usize],
                );
                rules += &format!(
                    "SecRule ARGS \"@pm {a} {b}\" \"id:{},phase:2,pass,t:none{chain_names}\"\n",
                    1000 + chain * 3 + rule
                );
            }
        }
        let ruleset = CompiledRuleset::from_string(&rules).unwrap();
        let asks: Vec<(&TransformationPipeline, &ChainLiterals)> = ruleset
            .rules_for_phase(Phase::RequestBody)
            .iter()
            .zip(ruleset.plans_for_phase(Phase::RequestBody))
            .filter_map(|(rule, plan)| {
                let (group, _) = plan.literal_slot?;
                Some((&rule.transformations, ruleset.chain_literals(group)?))
            })
            .collect();
        assert!(asks.len() > 40, "{} rules with strings", asks.len());
        let mut cache = ValueCache::default();
        let mut scratch = Vec::new();
        for round in 0..200 {
            if round % 2 == 0 {
                cache.start(ruleset.chains());
            } else {
                cache.clear();
            }
            let values: Vec<String> = (0..next() % 14)
                .map(|_| {
                    (0..next() % 8)
                        .map(|_| pieces[(next() % pieces.len() as u64) as usize])
                        .collect::<String>()
                })
                .collect();
            let unheld = round % 9 == 4 && !values.is_empty();
            let visit = |visit: &mut dyn FnMut(Cow<'_, str>)| {
                for (i, value) in values.iter().enumerate() {
                    match unheld && i == 0 {
                        true => visit(Cow::Owned(value.clone())),
                        false => visit(Cow::Borrowed(value)),
                    }
                }
            };
            // Some values transformed as a rule transforms them first.
            if round % 3 == 0 {
                for value in &values {
                    let held = cache.held(value).unwrap();
                    let (pipeline, _) = asks[(next() % asks.len() as u64) as usize];
                    let _ = cache.transform(held, value, pipeline);
                }
            }
            let start = (next() % asks.len() as u64) as usize;
            for k in 0..asks.len() {
                let (pipeline, literals) = asks[(start + k) % asks.len()];
                let words = literals.words();
                let mut profile = Some(Profile::default());
                let mut marks = vec![0u64; words];
                for (i, value) in values.iter().enumerate() {
                    let text = pipeline.apply(value);
                    let of = Profile::of(&text);
                    let mut found = Vec::new();
                    literals
                        .phase()
                        .mark(&of.bytes(&text), &mut scratch, &mut found);
                    for (word, bits) in found {
                        if let Some(word) = (word as usize)
                            .checked_sub(literals.offset())
                            .filter(|&w| w < words)
                        {
                            marks[word] |= bits;
                        }
                    }
                    match unheld && i == 0 {
                        true => profile = None,
                        false => profile.iter_mut().for_each(|p| p.add(&of)),
                    }
                }
                let names: Vec<_> = pipeline.names().collect();
                let summary = cache
                    .summary(
                        VariableName::Args,
                        pipeline.id() as u16,
                        pipeline,
                        Some(literals),
                        visit,
                    )
                    .unwrap();
                assert_eq!(summary.profile, profile.as_ref(), "{names:?} on {values:?}");
                match profile {
                    Some(_) => assert_eq!(
                        &summary.marks.unwrap()[..words],
                        &marks[..],
                        "{names:?} on {values:?}"
                    ),
                    None => assert!(summary.marks.is_none()),
                }
            }
        }
    }

    #[test]
    fn give_back_drops_oversized_scratch_buffers_and_clear_empties_them() {
        // Ensure a small cache clears `out` and `scratch_text` before pooling.
        let mut small = ValueCache::default();
        small.out.push_str("secret-payload");
        small.scratch_text.push_str("secret-scratch");
        small.give_back();
        let taken = ValueCache::take();
        assert!(taken.out.is_empty());
        assert!(taken.scratch_text.is_empty());

        // Oversized `out` or `scratch_text` (even with `text.capacity() == 0`)
        // must NOT be retained in thread-local `SPARE`.
        for grow_scratch in [false, true] {
            let mut cache = ValueCache::default();
            assert_eq!(cache.text.capacity(), 0);
            if grow_scratch {
                cache.scratch_text.reserve(RETAIN_TEXT + 4096);
                cache.scratch_text.push_str("large-scratch");
            } else {
                cache.out.reserve(RETAIN_TEXT + 4096);
                cache.out.push_str("large-out");
            }
            cache.give_back();
            let fresh = ValueCache::take();
            assert!(
                fresh.out.capacity() <= RETAIN_TEXT && fresh.scratch_text.capacity() <= RETAIN_TEXT,
                "give_back retained oversized scratch buffer (out={}, scratch={})",
                fresh.out.capacity(),
                fresh.scratch_text.capacity()
            );
        }
    }
}
