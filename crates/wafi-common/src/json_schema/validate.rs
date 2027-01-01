//! Going through the graph: an instance's validation, lean and reporting.

use super::compile::escape;
use super::{
    ANY, Check, Error, Graph, INTEGER, INTEGER_LITERAL, Kinds, Map, NUMBER, Node, NodeId, OBJECT,
    Of, STRING, Type, Value, cmp_keys, formats, kind, same, tag,
};

/// A step of the path to a value in the instance.
#[derive(Clone, Copy)]
enum Seg<'v> {
    Key(&'v str),
    Index(usize),
}

pub(super) struct Ctx<'v> {
    /// The dynamic scope: resources entered, outermost first (kept only
    /// when the graph has dynamic references).
    scope: Vec<usize>,
    /// Where in the instance (kept only while reporting).
    path: Vec<Seg<'v>>,
    pub(super) errors: Vec<Error>,
    limit: usize,
}

impl Ctx<'_> {
    pub(super) fn new(limit: usize) -> Self {
        Ctx {
            scope: Vec::new(),
            path: Vec::new(),
            errors: Vec::new(),
            limit,
        }
    }

    /// Records a failure (its message made only then, out of line: the
    /// checks stay small).
    #[inline]
    fn fail(&mut self, report: bool, message: &dyn Fn() -> String) {
        if report && self.errors.len() < self.limit {
            self.record(message());
        }
    }

    #[cold]
    #[inline(never)]
    fn record(&mut self, message: String) {
        let mut path = String::new();
        for seg in &self.path {
            path.push('/');
            match seg {
                Seg::Key(k) => path.push_str(&escape(k)),
                Seg::Index(i) => path.push_str(&i.to_string()),
            }
        }
        self.errors.push(Error { path, message });
    }

    fn full(&self) -> bool {
        self.errors.len() >= self.limit
    }
}

/// A set of places (of an object's members, an array's items): the
/// first 64 in a word, the rest allocated.
#[derive(Default)]
struct Places(u64, Vec<u64>);

impl Places {
    fn insert(&mut self, i: usize) {
        if i < 64 {
            self.0 |= 1 << i;
            return;
        }
        let word = i / 64 - 1;
        if self.1.len() <= word {
            self.1.resize(word + 1, 0);
        }
        self.1[word] |= 1 << (i % 64);
    }

    fn contains(&self, i: usize) -> bool {
        if i < 64 {
            return self.0 & (1 << i) != 0;
        }
        self.1
            .get(i / 64 - 1)
            .is_some_and(|w| w & (1 << (i % 64)) != 0)
    }

    fn extend(&mut self, other: Places) {
        self.0 |= other.0;
        if self.1.len() < other.1.len() {
            self.1.resize(other.1.len(), 0);
        }
        for (w, o) in self.1.iter_mut().zip(other.1) {
            *w |= o;
        }
    }
}

/// What subschemas that passed evaluated (for `unevaluated*`): members
/// and items by place. Tracked only below a schema that has them, through
/// the subschemas of the same instance (`allOf`, `$ref`, ...).
#[derive(Default)]
pub(super) struct Eval {
    all_props: bool,
    props: Places,
    all_items: bool,
    items: Places,
}

impl Eval {
    fn merge(&mut self, other: Eval) {
        self.all_props |= other.all_props;
        self.all_items |= other.all_items;
        self.props.extend(other.props);
        self.items.extend(other.items);
    }
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.len() > 60 {
        format!("{}…", &s[..s.floor_char_boundary(60)])
    } else {
        s
    }
}

/// JSON equality, numbers by value (1 equals 1.0).
fn equal(a: &Value, b: &Value) -> bool {
    a == b
}

/// Whether no two items are [`equal`] (`uniqueItems`): linear on average.
/// Items are bucketed by a hash that equal values share (numbers by value,
/// object members in any order), keyed per process so a request cannot
/// aim collisions; only items in one bucket are compared.
fn all_distinct(items: &[Value]) -> bool {
    use std::hash::{BuildHasher, Hasher};
    // Few items (the usual): compared pairwise, cheaper than hashing.
    if items.len() <= 16 {
        return !items
            .iter()
            .enumerate()
            .any(|(i, a)| items[i + 1..].iter().any(|b| equal(a, b)));
    }
    static KEYS: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    fn feed(v: &Value, keys: &std::collections::hash_map::RandomState, h: &mut impl Hasher) {
        match v {
            Value::Null => h.write_u8(0),
            Value::Bool(b) => h.write_u8(1 + u8::from(*b)),
            Value::Number(n) => {
                h.write_u8(3);
                n.hash_exact(h);
            }
            Value::String(s) => {
                h.write_u8(4);
                h.write(s.as_bytes());
                h.write_u8(0xff);
            }
            Value::Array(items) => {
                h.write_u8(5);
                h.write_usize(items.len());
                for item in items {
                    feed(item, keys, h);
                }
            }
            Value::Object(map) => {
                // Order-free: a sum of the members' own hashes.
                h.write_u8(6);
                h.write_usize(map.len());
                let mut sum = 0u64;
                for (key, value) in map.iter() {
                    let mut member = keys.build_hasher();
                    member.write(key.as_bytes());
                    member.write_u8(0xff);
                    feed(value, keys, &mut member);
                    sum = sum.wrapping_add(member.finish());
                }
                h.write_u64(sum);
            }
        }
    }
    let mut seen: std::collections::HashMap<u64, Vec<usize>> =
        std::collections::HashMap::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let mut h = keys.build_hasher();
        feed(item, keys, &mut h);
        let bucket = seen.entry(h.finish()).or_default();
        if bucket.iter().any(|&j| equal(&items[j], item)) {
            return false;
        }
        bucket.push(i);
    }
    true
}

/// A name's length and its first and last eight bytes (or four, or all):
/// names of up to 16 bytes are equal when these are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Head {
    len: usize,
    first: u64,
    last: u64,
}

impl Head {
    #[inline(always)]
    fn of(name: &[u8]) -> Head {
        let len = name.len();
        let word = |i: usize| u64::from_le_bytes(name[i..i + 8].try_into().expect("8 bytes"));
        let half = |i: usize| {
            u64::from(u32::from_le_bytes(
                name[i..i + 4].try_into().expect("4 bytes"),
            ))
        };
        let (first, last) = if len >= 8 {
            (word(0), word(len - 8))
        } else if len >= 4 {
            (half(0), half(len - 4))
        } else {
            let packed = name
                .iter()
                .enumerate()
                .fold(0, |p, (i, b)| p | u64::from(*b) << (8 * i));
            (packed, 0)
        };
        Head { len, first, last }
    }

    #[inline]
    fn slot(self, mask: usize) -> usize {
        let h = (self.first ^ self.last.rotate_left(29) ^ self.len as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (h >> 40) as usize & mask
    }
}

/// Names (a schema's, fixed), and where each is among them, found by
/// [`Head`] in an open table at most half full (one probe, mostly: unlike
/// comparing a few names in turn, no branch that values vary).
#[derive(Clone, Debug)]
pub(super) struct Names {
    names: Vec<String>,
    slots: Box<[(Head, u32)]>,
}

impl Names {
    const EMPTY: u32 = u32::MAX;

    pub(super) fn new(names: Vec<String>) -> Self {
        let size = (names.len() * 2).next_power_of_two().max(4);
        let empty = (
            Head {
                len: 0,
                first: 0,
                last: 0,
            },
            Self::EMPTY,
        );
        let mut slots = vec![empty; size].into_boxed_slice();
        for (i, name) in names.iter().enumerate() {
            let head = Head::of(name.as_bytes());
            let mut at = head.slot(size - 1);
            while slots[at].1 != Self::EMPTY {
                at = (at + 1) & (size - 1);
            }
            slots[at] = (head, i as u32);
        }
        Names { names, slots }
    }

    /// The place of `name`.
    #[inline(always)]
    pub(super) fn find(&self, name: &str) -> Option<usize> {
        let head = Head::of(name.as_bytes());
        let mask = self.slots.len() - 1;
        let mut at = head.slot(mask);
        loop {
            let (h, i) = self.slots[at];
            if i == Self::EMPTY {
                return None;
            }
            if h == head && (head.len <= 16 || self.names[i as usize] == name) {
                return Some(i as usize);
            }
            at = (at + 1) & mask;
        }
    }
}

/// A [`Check::Object`] on an object: its members to their subschemas
/// (`check` says whether one passes), the required counted on the way.
#[inline(always)]
fn object<'v>(
    names: &Names,
    props: &[(NodeId, Kinds, bool)],
    required: usize,
    additional: Option<NodeId>,
    map: &'v Map,
    mut check: impl FnMut(NodeId, Option<Kinds>, &'v Value) -> bool,
) -> bool {
    let mut found = 0;
    for (name, value) in map {
        let ok = match names.find(name) {
            Some(i) => {
                let (id, kinds, is_required) = props[i];
                found += usize::from(is_required);
                check(id, Some(kinds), value)
            }
            None => match additional {
                Some(id) => check(id, None, value),
                None => continue,
            },
        };
        if !ok {
            return false;
        }
    }
    found == required
}

/// The places of an object's members `names` has, and theirs there, in
/// the members' order.
fn named<'a>(map: &'a Map, names: &'a Names) -> impl Iterator<Item = (usize, usize)> + 'a {
    map.keys()
        .enumerate()
        .filter_map(|(at, name)| names.find(name).map(|n| (at, n)))
}

impl Graph {
    /// Whether `instance` passes node `id`, by the lean path: nothing
    /// reported, tracked or scoped (a graph without dynamic references;
    /// below a schema with `unevaluated*`, the general one).
    #[inline(always)]
    pub(super) fn valid(&self, id: NodeId, instance: &Value) -> bool {
        self.valid_as(id, instance, kind(instance))
    }

    /// [`Graph::valid`] of a value of kind `kind` (known already).
    #[inline(always)]
    fn valid_as(&self, id: NodeId, instance: &Value, kind: u8) -> bool {
        self.valid_with(id, self.kinds[id], instance, kind)
    }

    /// [`Graph::valid_as`] with what is known of the node at hand.
    #[inline(always)]
    fn valid_with(&self, id: NodeId, kinds: Kinds, instance: &Value, kind: u8) -> bool {
        if kinds.trivial & kind != 0 {
            return true;
        }
        if kinds.possible & kind == 0 {
            return false;
        }
        if kinds.none {
            return true;
        }
        if kinds.leaf {
            // (The usual one-check nodes, inline: an enum of strings, a
            // bound.)
            match &*self.lean[id] {
                [Check::Strings(names)] => {
                    return matches!(instance, Value::String(s) if names.find(s).is_some());
                }
                [Check::Minimum(Value::Number(l), exclusive)] => {
                    return !matches!(instance, Value::Number(n)
                        if n.cmp_value(l).then(if *exclusive {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Greater
                        }).is_lt());
                }
                [Check::Maximum(Value::Number(l), exclusive)] => {
                    return !matches!(instance, Value::Number(n)
                        if n.cmp_value(l).then(if *exclusive {
                            std::cmp::Ordering::Greater
                        } else {
                            std::cmp::Ordering::Less
                        }).is_gt());
                }
                _ => return self.valid_leaves(id, instance),
            }
        }
        if kinds.one {
            return self.valid_check(&self.lean[id][0], instance);
        }
        self.valid_node(id, instance)
    }

    /// A node of checks of the value alone, by the lean path.
    #[inline(never)]
    fn valid_leaves(&self, id: NodeId, instance: &Value) -> bool {
        // (One, the usual, without a loop: what a loop sets up costs more.)
        match &*self.lean[id] {
            [check] => holds(check, instance),
            checks => checks.iter().all(|check| holds(check, instance)),
        }
    }

    fn valid_node(&self, id: NodeId, instance: &Value) -> bool {
        if self.kinds[id].cyclic {
            return self.once(id, instance, || self.valid_node_once(id, instance));
        }
        self.valid_node_once(id, instance)
    }

    fn valid_node_once(&self, id: NodeId, instance: &Value) -> bool {
        let checks = match &self.nodes[id] {
            Node::Bool(b) => return *b,
            Node::Checks {
                unevaluated: true, ..
            } => return self.valid_tracked_once(id, instance, &mut Eval::default()),
            Node::Checks { .. } => &self.lean[id],
        };
        match &**checks {
            [check] => self.valid_check(check, instance),
            checks => checks.iter().all(|check| self.valid_check(check, instance)),
        }
    }

    #[inline(never)]
    fn valid_check(&self, check: &Check, instance: &Value) -> bool {
        match check {
            Check::Object {
                names,
                props,
                required,
                additional,
            } => {
                let Value::Object(map) = instance else {
                    return true;
                };
                // (As `object` does, written out: a closure there stays
                // a call.)
                let mut found = 0;
                for (name, value) in map {
                    let ok = match names.find(name) {
                        Some(i) => {
                            let (id, kinds, is_required) = props[i];
                            found += usize::from(is_required);
                            self.valid_with(id, kinds, value, kind(value))
                        }
                        None => match additional {
                            Some(id) => self.valid(*id, value),
                            None => continue,
                        },
                    };
                    if !ok {
                        return false;
                    }
                }
                found == *required
            }
            Check::Items { from, schema } => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let kinds = self.kinds[*schema];
                let items = items.get(*from..).unwrap_or_default();
                if kinds.trivial == ANY {
                    true
                } else if kinds.trivial == kinds.possible
                    && kinds.trivial & (NUMBER | INTEGER | INTEGER_LITERAL) == 0
                {
                    // A type alone (not a number's): the items' tags.
                    // (Eight at a time without a branch each.)
                    let all = |is: fn(&Value) -> bool| {
                        items
                            .chunks(8)
                            .all(|eight| eight.iter().fold(true, |ok, item| ok & is(item)))
                    };
                    match kinds.trivial {
                        STRING => all(|item| matches!(item, Value::String(_))),
                        OBJECT => all(|item| matches!(item, Value::Object(_))),
                        mask => items.iter().all(|item| mask & tag(item) != 0),
                    }
                } else if let (true, [Check::Strings(names)]) = (kinds.leaf, &*self.lean[*schema]) {
                    // An enum of strings: each looked up, nothing else.
                    items
                        .iter()
                        .all(|item| matches!(item, Value::String(s) if names.find(s).is_some()))
                } else {
                    items.iter().all(|item| self.valid(*schema, item))
                }
            }
            // (The value's kind once for all the subschemas.)
            Check::AllOf(nodes) => {
                let kind = kind(instance);
                nodes
                    .iter()
                    .all(|node| self.valid_as(*node, instance, kind))
            }
            Check::AnyOf(nodes) => {
                let kind = kind(instance);
                nodes
                    .iter()
                    .any(|node| self.valid_as(*node, instance, kind))
            }
            Check::OneOf(nodes) => {
                let kind = kind(instance);
                let mut passing = nodes
                    .iter()
                    .filter(|node| self.valid_as(**node, instance, kind));
                passing.next().is_some() && passing.next().is_none()
            }
            Check::Of(of, nodes) => {
                let kind = kind(instance);
                let mut passing = nodes
                    .iter()
                    .filter(|(id, kinds)| self.valid_with(*id, *kinds, instance, kind));
                match of {
                    Of::All => passing.count() == nodes.len(),
                    Of::Any => passing.next().is_some(),
                    Of::One => passing.next().is_some() && passing.next().is_none(),
                }
            }
            Check::Ref(node) => self.valid(*node, instance),
            Check::DynamicRef { .. }
            | Check::UnevaluatedItems(_)
            | Check::UnevaluatedProperties(_) => unreachable!("not on the lean path"),
            Check::Prefix(_)
            | Check::Properties(..)
            | Check::PatternProperties(_)
            | Check::Additional { .. }
            | Check::Contains { .. }
            | Check::DependentSchemas(_)
            | Check::PropertyNames(_)
            | Check::Not(_)
            | Check::If { .. } => self.valid_rare(check, instance),
            _ => holds_call(check, instance),
        }
    }

    /// The lean path where what is evaluated is tracked (a node with
    /// `unevaluated*`, and the subschemas of its value): into `e`, which
    /// the caller drops if the node fails.
    fn valid_tracked(&self, id: NodeId, instance: &Value, e: &mut Eval) -> bool {
        if self.kinds[id].cyclic {
            return self.once(id, instance, || self.valid_tracked_once(id, instance, e));
        }
        self.valid_tracked_once(id, instance, e)
    }

    fn valid_tracked_once(&self, id: NodeId, instance: &Value, e: &mut Eval) -> bool {
        let kinds = self.kinds[id];
        let kind = kind(instance);
        // (Kinds passed whatever are passed without annotations.)
        if kinds.trivial & kind != 0 {
            return true;
        }
        if kinds.possible & kind == 0 {
            return false;
        }
        let checks = match &self.nodes[id] {
            Node::Bool(b) => return *b,
            Node::Checks { checks, .. } => checks,
        };
        // (The type is known to hold: `possible` says so.)
        checks.iter().all(|check| {
            matches!(check, Check::Types { .. }) || self.valid_check_tracked(check, instance, e)
        })
    }

    /// A subschema of the value, tracked apart: merged if it passes.
    fn valid_apart(&self, id: NodeId, instance: &Value, e: &mut Eval) -> bool {
        let mut own = Eval::default();
        let passed = self.valid_tracked(id, instance, &mut own);
        if passed {
            e.merge(own);
        }
        passed
    }

    #[inline(never)]
    fn valid_check_tracked(&self, check: &Check, instance: &Value, e: &mut Eval) -> bool {
        match check {
            Check::Prefix(nodes) => instance.as_array().is_none_or(|items| {
                for (i, (node, item)) in nodes.iter().zip(items).enumerate() {
                    if !self.valid(*node, item) {
                        return false;
                    }
                    e.items.insert(i);
                }
                true
            }),
            Check::Items { .. } | Check::Additional { .. } => {
                let ok = self.valid_check(check, instance);
                if ok {
                    match check {
                        Check::Items { .. } if instance.is_array() => e.all_items = true,
                        Check::Additional { .. } if instance.is_object() => e.all_props = true,
                        _ => {}
                    }
                }
                ok
            }
            Check::Contains {
                schema,
                min,
                max,
                annotates,
            } => instance.as_array().is_none_or(|items| {
                let mut matched = 0u64;
                for (i, item) in items.iter().enumerate() {
                    if self.valid(*schema, item) {
                        matched += 1;
                        if *annotates {
                            e.items.insert(i);
                        }
                    }
                }
                matched >= *min && max.is_none_or(|m| matched <= m)
            }),
            Check::Properties(nodes, names) => instance.as_object().is_none_or(|map| {
                for (at, (name, value)) in map.iter().enumerate() {
                    if let Some(n) = names.find(name) {
                        if !self.valid(nodes[n].1, value) {
                            return false;
                        }
                        e.props.insert(at);
                    }
                }
                true
            }),
            Check::PatternProperties(nodes) => instance.as_object().is_none_or(|map| {
                for (at, (name, value)) in map.iter().enumerate() {
                    for (re, node) in nodes {
                        if re.is_match(name) {
                            if !self.valid(*node, value) {
                                return false;
                            }
                            e.props.insert(at);
                        }
                    }
                }
                true
            }),
            // Subschemas of the value: each subschema evaluates in its own
            // annotation scope (`valid_apart`) so parent keywords and earlier
            // siblings never leak into a nested `unevaluatedProperties` /
            // `unevaluatedItems` check.
            Check::AllOf(nodes) => nodes.iter().all(|n| self.valid_apart(*n, instance, e)),
            Check::Ref(node) => self.valid_apart(*node, instance, e),
            Check::DependentSchemas(deps) => instance.as_object().is_none_or(|map| {
                deps.iter()
                    .all(|(name, n)| !map.contains_key(name) || self.valid_apart(*n, instance, e))
            }),
            Check::AnyOf(nodes) => {
                // Every passing branch counts for annotations.
                let mut ok = false;
                for n in nodes {
                    ok |= self.valid_apart(*n, instance, e);
                }
                ok
            }
            Check::OneOf(nodes) => {
                let mut passed = 0;
                let mut kept = Eval::default();
                for n in nodes {
                    let mut own = Eval::default();
                    if self.valid_tracked(*n, instance, &mut own) {
                        passed += 1;
                        kept = own;
                        if passed > 1 {
                            return false;
                        }
                    }
                }
                if passed == 1 {
                    e.merge(kept);
                }
                passed == 1
            }
            Check::If {
                test,
                then,
                otherwise,
            } => {
                if self.valid_apart(*test, instance, e) {
                    then.is_none_or(|t| self.valid_apart(t, instance, e))
                } else {
                    otherwise.is_none_or(|o| self.valid_apart(o, instance, e))
                }
            }
            Check::UnevaluatedItems(node) => {
                let Value::Array(items) = instance else {
                    return true;
                };
                if e.all_items {
                    return true;
                }
                let ok = items
                    .iter()
                    .enumerate()
                    .all(|(i, item)| e.items.contains(i) || self.valid(*node, item));
                e.all_items |= ok;
                ok
            }
            Check::UnevaluatedProperties(node) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                if e.all_props {
                    return true;
                }
                let ok = map
                    .values()
                    .enumerate()
                    .all(|(at, value)| e.props.contains(at) || self.valid(*node, value));
                e.all_props |= ok;
                ok
            }
            // No annotations.
            _ => self.valid_check(check, instance),
        }
    }

    /// [`Graph::valid_check`] for the less used checks (out of line, so
    /// the usual ones take little stack).
    #[inline(never)]
    fn valid_rare(&self, check: &Check, instance: &Value) -> bool {
        match check {
            Check::Prefix(nodes) => instance.as_array().is_none_or(|items| {
                nodes
                    .iter()
                    .zip(items)
                    .all(|(node, item)| self.valid(*node, item))
            }),
            Check::Properties(nodes, names) => instance.as_object().is_none_or(|map| {
                named(map, names).all(|(at, n)| self.valid(nodes[n].1, map.value(at)))
            }),
            Check::PatternProperties(nodes) => instance.as_object().is_none_or(|map| {
                map.iter().all(|(name, value)| {
                    nodes
                        .iter()
                        .all(|(re, node)| !re.is_match(name) || self.valid(*node, value))
                })
            }),
            Check::Additional {
                schema,
                named,
                patterns,
            } => instance.as_object().is_none_or(|map| {
                map.iter().all(|(name, value)| {
                    named.binary_search(name).is_ok()
                        || patterns.iter().any(|p| p.is_match(name))
                        || self.valid(*schema, value)
                })
            }),
            Check::Contains {
                schema, min, max, ..
            } => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut matched = 0u64;
                for item in items {
                    if self.valid(*schema, item) {
                        matched += 1;
                        // Enough, and no upper bound to pass.
                        if max.is_none() && matched >= *min {
                            return true;
                        }
                    }
                }
                matched >= *min && max.is_none_or(|m| matched <= m)
            }
            Check::DependentSchemas(deps) => instance.as_object().is_none_or(|map| {
                deps.iter()
                    .all(|(name, node)| !map.contains_key(name) || self.valid(*node, instance))
            }),
            Check::PropertyNames(node) => instance.as_object().is_none_or(|map| {
                map.keys()
                    .all(|name| self.valid(*node, &Value::String(name.clone())))
            }),
            Check::Not(node) => !self.valid(*node, instance),
            Check::If {
                test,
                then,
                otherwise,
            } => {
                if self.valid(*test, instance) {
                    then.is_none_or(|t| self.valid(t, instance))
                } else {
                    otherwise.is_none_or(|e| self.valid(e, instance))
                }
            }
            _ => unreachable!("not a rare check"),
        }
    }

    /// Whether `instance` passes node `id`; with `report`, failures are
    /// recorded (up to the limit); with `eval`, what it evaluated is added
    /// there. Kinds of value a node passes whatever they are (`trivial`)
    /// cost no call.
    #[inline(always)]
    pub(super) fn eval<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        // Unreported and untracked, the lean path (without dynamic
        // references, which it does not keep a scope for).
        if !report && eval.is_none() && !self.dynamic {
            return self.valid(id, instance);
        }
        let kind = kind(instance);
        let kinds = self.kinds[id];
        if kinds.trivial & kind != 0 {
            return true;
        }
        // (Failing without a look is for when nothing is reported.)
        if !report && kinds.possible & kind == 0 {
            return false;
        }
        if kinds.leaf {
            return self.leaves(id, instance, ctx, report);
        }
        self.node(id, instance, ctx, report, eval)
    }

    fn node<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        if self.kinds[id].cyclic {
            return self.once(id, instance, || {
                self.node_once(id, instance, ctx, report, eval)
            });
        }
        self.node_once(id, instance, ctx, report, eval)
    }

    /// Evaluates `f`, node `id` on `instance`, unless it is being evaluated
    /// on it already (further out on this thread): a cycle that consumed
    /// nothing of the value, which then passes (as with the `jsonschema`
    /// crate). Only nodes on such cycles ([`cyclic`]) come here.
    #[cold]
    fn once(&self, id: NodeId, instance: &Value, f: impl FnOnce() -> bool) -> bool {
        thread_local! {
            static VISITING: std::cell::RefCell<Vec<(NodeId, usize)>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }
        /// Leaves the node, even on unwinding.
        struct Leave;
        impl Drop for Leave {
            fn drop(&mut self) {
                VISITING.with(|v| v.borrow_mut().pop());
            }
        }
        // (The value by its address: alive while it is on the stack.)
        let key = (id, std::ptr::from_ref(instance) as usize);
        let again = VISITING.with(|v| {
            let mut v = v.borrow_mut();
            let again = v.contains(&key);
            if !again {
                v.push(key);
            }
            again
        });
        if again {
            return true;
        }
        let _leave = Leave;
        f()
    }

    fn node_once<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        let (resource, checks, unevaluated) = match &self.nodes[id] {
            Node::Bool(true) => return true,
            Node::Bool(false) => {
                ctx.fail(report, &|| {
                    format!("{} is not allowed here", short(instance))
                });
                return false;
            }
            Node::Checks {
                resource,
                checks,
                unevaluated,
            } => (*resource, checks, *unevaluated),
        };
        // Reuse the current cycle frame instead of re-entering `node`/`once`
        // when this node is both cyclic and tracks `unevaluated*`.
        let mut own = Eval::default();
        let mut eval = if unevaluated && eval.is_none() {
            Some(&mut own)
        } else {
            eval
        };
        let checks = if !report && eval.is_none() {
            &self.lean[id]
        } else {
            checks.as_slice()
        };
        let entered = self.dynamic && ctx.scope.last() != Some(&resource);
        if entered {
            ctx.scope.push(resource);
        }
        let mut valid = true;
        for check in checks {
            if !self.check(check, instance, ctx, report, eval.as_deref_mut()) {
                valid = false;
                if !report || ctx.full() {
                    break;
                }
            }
        }
        if entered {
            ctx.scope.pop();
        }
        valid
    }

    /// [`Graph::eval`], tracking what it evaluates: into `parent` if it
    /// passes, or for the node's own `unevaluated*` (out of line, so the
    /// usual recursion carries no [`Eval`]).
    #[inline(never)]
    fn tracked<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        parent: Option<&mut Eval>,
    ) -> bool {
        let mut e = Eval::default();
        let passed = self.node(id, instance, ctx, report, Some(&mut e));
        if passed && let Some(parent) = parent {
            parent.merge(e);
        }
        passed
    }

    /// A subschema of a value inside the instance (at `seg`): its
    /// annotations are that value's, not the instance's.
    #[inline(always)]
    fn child<'v>(
        &self,
        id: NodeId,
        value: &'v Value,
        seg: Seg<'v>,
        ctx: &mut Ctx<'v>,
        report: bool,
    ) -> bool {
        if !report {
            return self.eval(id, value, ctx, false, None);
        }
        ctx.path.push(seg);
        let passed = self.eval(id, value, ctx, true, None);
        ctx.path.pop();
        passed
    }

    /// A subschema of the instance itself: its annotations merged when it
    /// passed (if they are tracked).
    #[inline(always)]
    fn sub<'v>(
        &self,
        id: NodeId,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        eval: Option<&mut Eval>,
    ) -> bool {
        match eval {
            Some(parent) if self.kinds[id].trivial & kind(instance) == 0 => {
                self.tracked(id, instance, ctx, report, Some(parent))
            }
            _ => self.eval(id, instance, ctx, report, None),
        }
    }

    fn check<'v>(
        &self,
        check: &Check,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        mut eval: Option<&mut Eval>,
    ) -> bool {
        match check {
            Check::Prefix(nodes) => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut ok = true;
                for (i, (node, item)) in nodes.iter().zip(items).enumerate() {
                    if self.child(*node, item, Seg::Index(i), ctx, report) {
                        if let Some(e) = eval.as_deref_mut() {
                            e.items.insert(i);
                        }
                    } else {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::Items { from, schema } => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut ok = true;
                let trivial = self.kinds[*schema].trivial;
                if trivial == ANY {
                    // (`true`, `{}`)
                } else {
                    for (i, item) in items.iter().enumerate().skip(*from) {
                        if trivial & kind(item) == 0
                            && !self.child(*schema, item, Seg::Index(i), ctx, report)
                        {
                            ok = false;
                            if !report || ctx.full() {
                                break;
                            }
                        }
                    }
                }
                if ok && let Some(e) = eval {
                    e.all_items = true;
                }
                ok
            }
            Check::Properties(nodes, names) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let members = map.members();
                let mut ok = true;
                for (at, n) in named(map, names) {
                    let (name, value) = &members[at];
                    if self.child(nodes[n].1, value, Seg::Key(name), ctx, report) {
                        if let Some(e) = eval.as_deref_mut() {
                            e.props.insert(at);
                        }
                    } else {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::Additional {
                schema,
                named,
                patterns,
            } => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                // `named` is sorted, as the members are: one walk.
                let mut j = 0;
                let search = named.len() > 8 * map.len();
                for (name, value) in map {
                    if search {
                        j += named[j..].partition_point(|n| cmp_keys(n, name).is_lt());
                    } else {
                        while named.get(j).is_some_and(|n| cmp_keys(n, name).is_lt()) {
                            j += 1;
                        }
                    }
                    if named
                        .get(j)
                        .is_some_and(|n| same(n.as_bytes(), name.as_bytes()))
                        || patterns.iter().any(|p| p.is_match(name))
                    {
                        continue;
                    }
                    if !self.eval(*schema, value, ctx, false, None) {
                        if matches!(self.nodes[*schema], Node::Bool(false)) {
                            ctx.fail(report, &|| {
                                format!("additional property {name:?} is not allowed")
                            });
                        } else {
                            self.child(*schema, value, Seg::Key(name), ctx, report);
                        }
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                if ok && let Some(e) = eval {
                    e.all_props = true;
                }
                ok
            }
            Check::Object {
                names,
                props,
                required,
                additional,
            } => instance.as_object().is_none_or(|map| {
                object(names, props, *required, *additional, map, |id, _, v| {
                    self.eval(id, v, ctx, false, None)
                })
            }),
            Check::AllOf(nodes) => {
                let mut ok = true;
                for node in nodes {
                    if !self.sub(*node, instance, ctx, report, eval.as_deref_mut()) {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::AnyOf(nodes) => {
                let mut ok = false;
                for node in nodes {
                    // Every passing branch counts for annotations.
                    if self.sub(*node, instance, ctx, false, eval.as_deref_mut()) {
                        ok = true;
                        if eval.is_none() {
                            break;
                        }
                    }
                }
                if !ok {
                    ctx.fail(report, &|| {
                        format!("{} is not valid under any of the schemas", short(instance))
                    });
                }
                ok
            }
            Check::OneOf(nodes) => {
                let passed = match eval {
                    Some(e) => self.one_of_tracked(nodes, instance, ctx, e),
                    None => {
                        let mut passed = 0;
                        for node in nodes {
                            if self.eval(*node, instance, ctx, false, None) {
                                passed += 1;
                                if passed > 1 {
                                    break;
                                }
                            }
                        }
                        passed
                    }
                };
                match passed {
                    1 => true,
                    0 => {
                        ctx.fail(report, &|| {
                            format!("{} is not valid under any of the schemas", short(instance))
                        });
                        false
                    }
                    _ => {
                        ctx.fail(report, &|| {
                            format!(
                                "{} is valid under more than one of the schemas",
                                short(instance)
                            )
                        });
                        false
                    }
                }
            }
            // (Unreported, untracked: as `allOf`, `anyOf`, `oneOf` are.)
            Check::Of(of, nodes) => {
                let mut passing = 0;
                for (id, _) in nodes {
                    if self.eval(*id, instance, ctx, false, None) {
                        passing += 1;
                        if matches!(of, Of::Any) || (matches!(of, Of::One) && passing > 1) {
                            break;
                        }
                    } else if matches!(of, Of::All) {
                        return false;
                    }
                }
                match of {
                    Of::All => true,
                    Of::Any => passing > 0,
                    Of::One => passing == 1,
                }
            }
            Check::Ref(node) => self.sub(*node, instance, ctx, report, eval),
            Check::If {
                test,
                then,
                otherwise,
            } => {
                if self.sub(*test, instance, ctx, false, eval.as_deref_mut()) {
                    then.is_none_or(|t| self.sub(t, instance, ctx, report, eval))
                } else {
                    otherwise.is_none_or(|e| self.sub(e, instance, ctx, report, eval))
                }
            }
            Check::Contains { .. }
            | Check::PatternProperties(_)
            | Check::DependentSchemas(_)
            | Check::PropertyNames(_)
            | Check::Not(_)
            | Check::DynamicRef { .. }
            | Check::UnevaluatedItems(_)
            | Check::UnevaluatedProperties(_) => self.rare(check, instance, ctx, report, eval),
            _ => self.leaf_call(check, instance, ctx, report),
        }
    }

    /// How many of `nodes` pass (counting to two), the annotations of the
    /// one that does added to `eval`.
    #[inline(never)]
    fn one_of_tracked<'v>(
        &self,
        nodes: &[NodeId],
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        eval: &mut Eval,
    ) -> usize {
        let mut passed = 0;
        let mut kept = Eval::default();
        for node in nodes {
            let mut e = Eval::default();
            if self.eval(*node, instance, ctx, false, Some(&mut e)) {
                passed += 1;
                kept = e;
                if passed > 1 {
                    break;
                }
            }
        }
        if passed == 1 {
            eval.merge(kept);
        }
        passed
    }

    /// The less used checks with subschemas, out of line (as
    /// [`Graph::leaf`]).
    #[inline(never)]
    fn rare<'v>(
        &self,
        check: &Check,
        instance: &'v Value,
        ctx: &mut Ctx<'v>,
        report: bool,
        mut eval: Option<&mut Eval>,
    ) -> bool {
        match check {
            Check::Contains {
                schema,
                min,
                max,
                annotates,
            } => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let mut matched = 0u64;
                for (i, item) in items.iter().enumerate() {
                    if self.eval(*schema, item, ctx, false, None) {
                        matched += 1;
                        if *annotates && let Some(e) = eval.as_deref_mut() {
                            e.items.insert(i);
                        }
                    }
                }
                let ok = matched >= *min && max.is_none_or(|m| matched <= m);
                if !ok {
                    ctx.fail(report, &|| {
                        format!(
                            "{matched} items match `contains` (wanted {min}{})",
                            max.map_or(String::new(), |m| format!(" to {m}"))
                        )
                    });
                }
                ok
            }
            Check::PatternProperties(nodes) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                for (at, (name, value)) in map.iter().enumerate() {
                    for (re, node) in nodes {
                        if !re.is_match(name) {
                            continue;
                        }
                        if self.child(*node, value, Seg::Key(name), ctx, report) {
                            if let Some(e) = eval.as_deref_mut() {
                                e.props.insert(at);
                            }
                        } else {
                            ok = false;
                            if !report || ctx.full() {
                                return false;
                            }
                        }
                    }
                }
                ok
            }
            Check::DependentSchemas(deps) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let mut ok = true;
                for (name, node) in deps {
                    if map.contains_key(name)
                        && !self.sub(*node, instance, ctx, report, eval.as_deref_mut())
                    {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ok
            }
            Check::PropertyNames(node) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                // The names as values, checked in the same dynamic scope.
                let names: Vec<Value> = map.keys().map(|k| Value::String(k.clone())).collect();
                let mut inner = Ctx::new(0);
                inner.scope = std::mem::take(&mut ctx.scope);
                let mut ok = true;
                for name in &names {
                    if !self.eval(*node, name, &mut inner, false, None) {
                        let name = name.as_str().expect("a name");
                        ctx.fail(report, &|| format!("property name {name:?} is not allowed"));
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                ctx.scope = inner.scope;
                ok
            }
            Check::Not(node) => {
                let ok = !self.eval(*node, instance, ctx, false, None);
                if !ok {
                    ctx.fail(report, &|| {
                        format!(
                            "{} should not be valid under the `not` schema",
                            short(instance)
                        )
                    });
                }
                ok
            }
            Check::DynamicRef {
                target,
                name,
                recursive,
            } => {
                let mut node = *target;
                if *recursive {
                    // $recursiveRef: if the target's resource has
                    // $recursiveAnchor, the outermost such resource in scope.
                    if self
                        .resource_of(*target)
                        .is_some_and(|r| self.resources[r].recursive)
                        && let Some(outer) =
                            ctx.scope.iter().find(|r| self.resources[**r].recursive)
                        && let Some(root) = self.resources[*outer].root
                    {
                        node = root;
                    }
                } else if let Some(name) = name
                    && let Some(found) = ctx.scope.iter().find_map(|r| {
                        self.resources[*r]
                            .dynamic
                            .iter()
                            .find(|(n, _)| n == name)
                            .map(|(_, id)| *id)
                    })
                {
                    node = found;
                }
                self.sub(node, instance, ctx, report, eval)
            }
            Check::UnevaluatedItems(node) => {
                let Value::Array(items) = instance else {
                    return true;
                };
                let e = eval.expect("tracked where unevaluated* is");
                if e.all_items {
                    return true;
                }
                let mut ok = true;
                for (i, item) in items.iter().enumerate() {
                    if e.items.contains(i) {
                        continue;
                    }
                    if !self.child(*node, item, Seg::Index(i), ctx, report) {
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                if ok {
                    e.all_items = true;
                }
                ok
            }
            Check::UnevaluatedProperties(node) => {
                let Value::Object(map) = instance else {
                    return true;
                };
                let e = eval.expect("tracked where unevaluated* is");
                if e.all_props {
                    return true;
                }
                let mut ok = true;
                for (at, (name, value)) in map.iter().enumerate() {
                    if e.props.contains(at) {
                        continue;
                    }
                    if !self.eval(*node, value, ctx, false, None) {
                        ctx.fail(report, &|| {
                            format!("unevaluated property {name:?} is not allowed")
                        });
                        ok = false;
                        if !report || ctx.full() {
                            break;
                        }
                    }
                }
                if ok {
                    e.all_props = true;
                }
                ok
            }
            _ => unreachable!("not a rare check"),
        }
    }

    /// A node of [`Graph::leaf`] checks only.
    #[inline(never)]
    fn leaves(&self, id: NodeId, instance: &Value, ctx: &mut Ctx<'_>, report: bool) -> bool {
        let Node::Checks { checks, .. } = &self.nodes[id] else {
            unreachable!("a node of checks")
        };
        let mut valid = true;
        for check in checks {
            if !self.leaf(check, instance, ctx, report) {
                valid = false;
                if !report || ctx.full() {
                    break;
                }
            }
        }
        valid
    }

    #[inline(never)]
    fn leaf_call(&self, check: &Check, instance: &Value, ctx: &mut Ctx<'_>, report: bool) -> bool {
        self.leaf(check, instance, ctx, report)
    }

    /// The checks of a value alone (no subschemas), out of line: they
    /// would make every level of [`Graph::eval`]'s recursion bigger.
    #[inline(always)]
    fn leaf(&self, check: &Check, instance: &Value, ctx: &mut Ctx<'_>, report: bool) -> bool {
        let ok = holds(check, instance);
        if !ok && report {
            explain(check, instance, ctx);
        }
        ok
    }

    fn resource_of(&self, node: NodeId) -> Option<usize> {
        match &self.nodes[node] {
            Node::Checks { resource, .. } => Some(*resource),
            Node::Bool(_) => None,
        }
    }
}

/// Whether a check of the value alone ([`Check::is_leaf`]) holds.
#[inline(always)]
fn holds(check: &Check, instance: &Value) -> bool {
    // On the check first (a jump), then the value.
    match check {
        Check::Types { mask, .. } => mask & kind(instance) != 0,
        Check::Enum(values) => match instance {
            // Strings, the usual: lengths first.
            Value::String(s) => {
                for v in values {
                    if let Value::String(t) = v
                        && same(t.as_bytes(), s.as_bytes())
                    {
                        return true;
                    }
                }
                false
            }
            _ => values.iter().any(|v| equal(v, instance)),
        },
        Check::Const(value) => equal(value, instance),
        Check::Strings(names) => matches!(instance, Value::String(s) if names.find(s).is_some()),
        Check::Maximum(limit, exclusive) | Check::Minimum(limit, exclusive) => {
            let (Value::Number(n), Value::Number(l)) = (instance, limit) else {
                return true;
            };
            match n.cmp_value(l) {
                std::cmp::Ordering::Equal => !exclusive,
                o => o.is_lt() == matches!(check, Check::Maximum(..)),
            }
        }
        // No more characters than bytes.
        Check::MaxLength(n) => match instance {
            Value::String(s) => s.len() as u64 <= *n || s.chars().count() as u64 <= *n,
            _ => true,
        },
        Check::MinLength(n) => match instance {
            Value::String(s) => s.len() as u64 >= *n && s.chars().count() as u64 >= *n,
            _ => true,
        },
        Check::MaxItems(n) => instance.as_array().is_none_or(|a| a.len() as u64 <= *n),
        Check::MinItems(n) => instance.as_array().is_none_or(|a| a.len() as u64 >= *n),
        Check::Required(names) => instance
            .as_object()
            .is_none_or(|map| names.iter().all(|n| map.contains_key(n))),
        Check::MultipleOf(_)
        | Check::Pattern(_)
        | Check::Content { .. }
        | Check::Format(_)
        | Check::Unique
        | Check::DependentRequired(_) => holds_rare(check, instance),
        Check::MaxProperties(n) => instance.as_object().is_none_or(|m| m.len() as u64 <= *n),
        Check::MinProperties(n) => instance.as_object().is_none_or(|m| m.len() as u64 >= *n),
        _ => unreachable!("not a leaf check"),
    }
}

/// [`holds`], out of line.
#[inline(never)]
fn holds_call(check: &Check, instance: &Value) -> bool {
    holds(check, instance)
}

/// [`holds`] for the checks that do more (out of line: what they need
/// would weigh on every check).
#[inline(never)]
fn holds_rare(check: &Check, instance: &Value) -> bool {
    match check {
        Check::MultipleOf(m) => match (instance, m) {
            (Value::Number(n), Value::Number(m)) => n.is_multiple_of(m),
            _ => true,
        },
        Check::Pattern(re) => instance.as_str().is_none_or(|s| re.is_match(s)),
        Check::Content { base64, json } => {
            let Value::String(s) = instance else {
                return true;
            };
            let bytes = if *base64 {
                match crate::base64::decode(s) {
                    Ok(b) => std::borrow::Cow::Owned(b),
                    Err(_) => return false,
                }
            } else {
                std::borrow::Cow::Borrowed(s.as_bytes())
            };
            !*json || Value::parse_bytes(&bytes).is_ok()
        }
        Check::Format(format) => instance.as_str().is_none_or(|s| formats::valid(format, s)),
        Check::Unique => instance.as_array().is_none_or(|items| all_distinct(items)),
        Check::DependentRequired(deps) => instance.as_object().is_none_or(|map| {
            deps.iter().all(|(name, needs)| {
                !map.contains_key(name) || needs.iter().all(|n| map.contains_key(n))
            })
        }),
        _ => unreachable!("not a rare leaf check"),
    }
}

/// Records why a check of the value alone failed.
#[cold]
#[inline(never)]
fn explain(check: &Check, instance: &Value, ctx: &mut Ctx<'_>) {
    let report = true;
    match (check, instance) {
        (Check::Types { types, .. }, _) => ctx.fail(report, &|| {
            let names: Vec<&str> = types
                .iter()
                .map(|t| match t {
                    Type::Null => "null",
                    Type::Boolean => "boolean",
                    Type::Object => "object",
                    Type::Array => "array",
                    Type::Number => "number",
                    Type::Integer => "integer",
                    Type::String => "string",
                })
                .collect();
            format!("{} is not of type {}", short(instance), names.join(" or "))
        }),
        (Check::Enum(_) | Check::Strings(_), _) => ctx.fail(report, &|| {
            format!("{} is not one of the allowed values", short(instance))
        }),
        (Check::Const(value), _) => ctx.fail(report, &|| {
            format!("{} is not {}", short(instance), short(value))
        }),
        (Check::Maximum(l, exclusive) | Check::Minimum(l, exclusive), Value::Number(n)) => {
            let relation = match (matches!(check, Check::Maximum(..)), exclusive) {
                (true, false) => "at most",
                (true, true) => "less than",
                (false, false) => "at least",
                (false, true) => "greater than",
            };
            ctx.fail(report, &|| format!("{n} is not {relation} {l}"));
        }
        (Check::MaxLength(n) | Check::MinLength(n), _) => {
            let what = if matches!(check, Check::MaxLength(_)) {
                "longer"
            } else {
                "shorter"
            };
            ctx.fail(report, &|| {
                format!("{} is {what} than {n} characters", short(instance))
            });
        }
        (Check::MaxItems(n) | Check::MinItems(n), Value::Array(items)) => {
            let len = items.len();
            let what = if matches!(check, Check::MaxItems(_)) {
                "more"
            } else {
                "fewer"
            };
            ctx.fail(report, &|| format!("{len} items, {what} than {n}"));
        }
        (Check::Required(names), Value::Object(map)) => {
            for name in names.iter().filter(|n| !map.contains_key(n)) {
                ctx.fail(report, &|| format!("{name:?} is a required property"));
            }
        }
        (Check::MultipleOf(m), Value::Number(n)) => {
            ctx.fail(report, &|| format!("{n} is not a multiple of {m}"))
        }
        (Check::Pattern(re), _) => ctx.fail(report, &|| {
            format!("{} does not match {:?}", short(instance), re.as_str())
        }),
        (Check::Content { base64, .. }, Value::String(s)) => {
            if *base64 && crate::base64::decode(s).is_err() {
                ctx.fail(report, &|| format!("{} is not base64", short(instance)));
            } else {
                ctx.fail(report, &|| {
                    format!("{} is not a JSON document", short(instance))
                });
            }
        }
        (Check::Format(format), _) => ctx.fail(report, &|| {
            format!("{} is not a valid {format:?}", short(instance))
        }),
        (Check::Unique, _) => ctx.fail(report, &|| "items are not unique".into()),
        (Check::DependentRequired(deps), Value::Object(map)) => {
            for (name, needs) in deps.iter().filter(|(name, _)| map.contains_key(name)) {
                for need in needs.iter().filter(|n| !map.contains_key(n)) {
                    ctx.fail(report, &|| {
                        format!("{need:?} is required when {name:?} is present")
                    });
                }
            }
        }
        (Check::MaxProperties(n) | Check::MinProperties(n), Value::Object(map)) => {
            let len = map.len();
            let what = if matches!(check, Check::MaxProperties(_)) {
                "more"
            } else {
                "fewer"
            };
            ctx.fail(report, &|| format!("{len} properties, {what} than {n}"));
        }
        _ => unreachable!("a leaf check that failed"),
    }
}
