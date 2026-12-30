//! The JSON request body processor: flattens a body into `ARGS_POST` while it
//! is parsed.
//!
//! Every scalar becomes one argument named by its path, prefixed with `json.`
//! and joined with `.`, with array indices as path segments, the naming
//! libmodsecurity uses, so CRS exclusions written as `ARGS:json.user.name`
//! keep working:
//!
//! ```text
//! {"user": {"name": "bob"}, "tags": ["a", "b"]}
//!   -> json.user.name = bob
//!      json.tags.0    = a
//!      json.tags.1    = b
//! ```
//!
//! **Arguments are added as they are parsed.** libmodsecurity v3 parses with
//! yajl's callbacks and adds each scalar as yajl reaches it
//! (`src/request_body_processor/json.cc`), so a body that turns out to be
//! malformed keeps every complete key and value before the error, and
//! `REQBODY_ERROR` is still set. A body cut short by
//! `SecRequestBodyLimitAction ProcessPartial` or by a proxy's inspection
//! limit is the common case: parsing the whole document first and flattening
//! it afterwards left `ARGS_POST` empty for it, and every `ARGS` rule had
//! nothing to inspect. A string cut off at the end is not added, as in v3.
//!
//! **Duplicate keys are all kept.** A JSON value stores objects in a map, so `{"a":"<payload>","a":"safe"}` would collapse to `a = safe`, while
//! an origin application whose parser keeps the first occurrence receives the
//! payload. Keys arrive here as a stream, so every value sent is inspected,
//! in document order.

use std::fmt::{self, Write as _};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use super::budget::ArgumentBudget;
use super::collection::HashMapCollection;

/// Deepest JSON nesting the processor descends.
///
/// The JSON reader refuses to parse beyond its own recursion limit (127
/// levels); this lower limit is reported as a processing limit.
pub const MAX_JSON_DEPTH: usize = 64;

/// Flatten the JSON document `body` into `args`.
///
/// Returns the reason the body could not be processed in full. The arguments
/// added before that point stay in `args`.
/// At most `room` arguments are added (SecArgumentsLimit); one more stops
/// the parse, an error, as in v3.
pub fn flatten_json_body(
    body: &[u8],
    args: &mut HashMapCollection,
    v2_names: bool,
    room: usize,
    max_depth: Option<usize>,
) -> Result<(), String> {
    let mut budget = ArgumentBudget::new(body.len());
    let mut pass2_budget = ArgumentBudget::new(body.len());
    let mut over_room = false;
    flatten_json_body_with_budget(
        body,
        args,
        "json",
        v2_names,
        room,
        max_depth,
        &mut budget,
        Some(&mut pass2_budget),
        &mut over_room,
    )
}

/// Flatten one JSON document with a caller-supplied root prefix (e.g.
/// `"json"` or `"ndjson.0"`) and shared [`ArgumentBudget`]s so multi-document
/// processors (NDJSON) enforce one `SecArgumentsLimit` and one byte budget
/// across the whole body. With `salvage` (its own budget), a document the
/// strict parse refuses is also read leniently ([`salvage_json_body`]);
/// without, the strict parse's arguments are all there is.
#[allow(clippy::too_many_arguments)]
pub(crate) fn flatten_json_body_with_budget(
    body: &[u8],
    args: &mut HashMapCollection,
    root_prefix: &str,
    v2_names: bool,
    room: usize,
    max_depth: Option<usize>,
    budget: &mut ArgumentBudget,
    salvage: Option<&mut ArgumentBudget>,
    over_room_out: &mut bool,
) -> Result<(), String> {
    // The arguments a body may build are bounded by bytes, as in v3.0.19
    // (super::budget), not by count: an embedding request's token ids are
    // thousands of short values, and a short body with a long parent key
    // builds huge names from few values. Going over is a body processor
    // error rather than a silent cut, since a partially inspected body is
    // not a safe body.
    let budget_before_doc = budget.used();
    let mut flattener = Flattener {
        root_prefix,
        path: String::from(root_prefix),
        args,
        budget,
        room,
        over_room: false,
        max_depth: max_depth.unwrap_or(MAX_JSON_DEPTH),
        depth_hit: false,
        v2: v2_names.then(V2Path::default),
        name: String::new(),
        emitted: 0,
    };
    let parsed = wafi_common::json::from_slice_seed(
        body,
        Node {
            flattener: &mut flattener,
            depth: 0,
        },
    );

    let res = match parsed {
        Ok(()) => Ok(()),
        Err(_) if flattener.over_room => {
            Err("JSON parsing error: SecArgumentsLimit exceeded".into())
        }
        Err(_) if flattener.budget.exceeded() => Err(format!(
            "JSON parsing error: {}",
            flattener.budget.message()
        )),
        // v3's message ends so (`json_depth_limit_exceeded_msg`). Still
        // salvage scalars inside and after the over-deep subtree for defense
        // in depth while preserving the exact strict error so `REQBODY_ERROR`
        // stays 1.
        Err(_) if flattener.depth_hit => {
            if let Some(pass2_budget) = salvage {
                salvage_json_body(body, &mut flattener, pass2_budget, budget_before_doc);
            }
            Err(format!(
                "JSON parsing error: more than {} nested arrays and objects. Parsing depth \
                 limit exceeded",
                flattener.max_depth
            ))
        }
        Err(e) => {
            // Leniently salvage scalars that permissive backend JSON parsers
            // accept (e.g. NUL/control bytes around or inside keys, BOM,
            // comments, single quotes, unquoted keys, lone surrogates, invalid
            // UTF-8, trailing commas, concatenated roots) while still
            // returning the strict parse error so `REQBODY_ERROR` stays 1.
            if let Some(pass2_budget) = salvage {
                salvage_json_body(body, &mut flattener, pass2_budget, budget_before_doc);
            }
            Err(format!("JSON parsing error: {e}"))
        }
    };
    *over_room_out |= flattener.over_room;
    res
}

/// What is shared while one body is flattened.
struct Flattener<'a> {
    /// Root argument prefix (`"json"` for JSON, `"ndjson.<line>"` for NDJSON).
    root_prefix: &'a str,
    /// The path of the value being parsed. Restored after each value, so one
    /// buffer serves the whole document.
    path: String,
    args: &'a mut HashMapCollection,
    budget: &'a mut ArgumentBudget,
    /// How many more arguments SecArgumentsLimit allows
    room: usize,
    /// Whether parsing stopped there
    over_room: bool,
    /// Most nested arrays and objects: `SecRequestBodyJsonDepthLimit`, or
    /// [`MAX_JSON_DEPTH`]
    max_depth: usize,
    /// Whether parsing stopped there.
    depth_hit: bool,
    /// ModSecurity v2 naming (`SecJsonArgNames V2`), when selected.
    v2: Option<V2Path>,
    /// The name of the scalar being added, built here for v2 names.
    name: String,
    /// Number of scalars already added during the strict parse pass, used so
    /// [`salvage_json_body`] skips the already-emitted prefix without
    /// duplicating arguments.
    emitted: usize,
}

/// ModSecurity v2's argument names (`apache2/msc_json.c`): no `json.`
/// prefix; a nested hash or an array pushes its key, and an array's values
/// reuse the array's key, so `{"a":{"b":1},"r":["x"],}` gives `a.b` and
/// `r.r`; a top-level array is labelled `array`.
///
/// Keys are stored as `Rc<str>` so deeply nested arrays/objects beneath a
/// large key push `O(1)` refcounted pointers instead of duplicating the key
/// string on every nesting level.
#[derive(Default)]
pub struct V2Names {
    /// Keys of the open containers (the top-level hash is not one).
    stack: Vec<std::rc::Rc<str>>,
    pub current: Option<std::rc::Rc<str>>,
}

impl V2Names {
    pub fn stack(&self) -> &[std::rc::Rc<str>] {
        &self.stack
    }

    /// Exact byte length of [`Self::name`] without allocating.
    pub fn name_len(&self) -> usize {
        let key_len = self.current.as_deref().map_or(0, str::len);
        if self.stack.is_empty() {
            key_len
        } else {
            self.stack
                .iter()
                .fold(0usize, |acc, s| {
                    acc.saturating_add(s.len()).saturating_add(1)
                })
                .saturating_add(key_len)
        }
    }

    pub fn name(&self) -> String {
        let key = self.current.as_deref().unwrap_or("");
        if self.stack.is_empty() {
            key.to_string()
        } else {
            let total = self.stack.iter().map(|s| s.len() + 1).sum::<usize>() + key.len();
            let mut out = String::with_capacity(total);
            for seg in &self.stack {
                out.push_str(seg);
                out.push('.');
            }
            out.push_str(key);
            out
        }
    }

    /// A hash opens; returns whether it was pushed (top-level ones are not).
    pub fn start_map(&mut self) -> bool {
        match self.current.clone() {
            Some(key) => {
                self.stack.push(key);
                true
            }
            None => false,
        }
    }

    pub fn start_array(&mut self) {
        let key = self
            .current
            .get_or_insert_with(|| std::rc::Rc::from("array"))
            .clone();
        self.stack.push(key);
    }

    /// A container closes: back to its key.
    pub fn end(&mut self) {
        if let Some(key) = self.stack.pop() {
            self.current = Some(key);
        }
    }
}

/// [`V2Names`] for the flattener: the keys of the open containers are
/// ranges of one buffer that holds each key once, so a key costs no
/// allocation of its own and a deep array under a long key adds no copies
/// of it. A name is built only for a scalar, once the budget allows it.
#[derive(Default)]
struct V2Path {
    /// The keys on the stack, then the current key.
    keys: String,
    /// Keys of the open containers (the top-level hash is not one), as
    /// ranges of `keys`; each ends at or before the next one's end.
    stack: Vec<(usize, usize)>,
    current: Option<(usize, usize)>,
}

impl V2Path {
    fn key(&self, (start, end): (usize, usize)) -> &str {
        &self.keys[start..end]
    }

    /// A key of the innermost hash arrives: it takes the place of the
    /// hash's previous key, which no container refers to.
    fn set_key(&mut self, key: &str) {
        let base = self.stack.last().map_or(0, |&(_, end)| end);
        self.keys.truncate(base);
        self.keys.push_str(key);
        self.current = Some((base, self.keys.len()));
    }

    /// [`V2Names::name_len`].
    fn name_len(&self) -> usize {
        let key_len = self.current.map_or(0, |(start, end)| end - start);
        if self.stack.is_empty() {
            key_len
        } else {
            self.stack
                .iter()
                .fold(0usize, |acc, (start, end)| {
                    acc.saturating_add(end - start).saturating_add(1)
                })
                .saturating_add(key_len)
        }
    }

    /// Append [`V2Names::name`] to `out`.
    fn push_name(&self, out: &mut String) {
        for &segment in &self.stack {
            out.push_str(self.key(segment));
            out.push('.');
        }
        if let Some(current) = self.current {
            out.push_str(self.key(current));
        }
    }

    /// [`V2Names::start_map`].
    fn start_map(&mut self) -> bool {
        match self.current {
            Some(key) => {
                self.stack.push(key);
                true
            }
            None => false,
        }
    }

    /// [`V2Names::start_array`].
    fn start_array(&mut self) {
        if self.current.is_none() {
            self.set_key("array");
        }
        self.stack.extend(self.current);
    }

    /// [`V2Names::end`].
    fn end(&mut self) {
        if let Some(key) = self.stack.pop() {
            self.current = Some(key);
        }
    }
}

/// Write the v2 `name` under `root_prefix` into `out`.
fn push_v2_name(v2: &V2Path, root_prefix: &str, out: &mut String) {
    if root_prefix != "json" {
        out.push_str(root_prefix);
        if v2.name_len() == 0 {
            return;
        }
        out.push('.');
    }
    v2.push_name(out);
}

impl Flattener<'_> {
    fn current_name_len(&self) -> usize {
        match &self.v2 {
            Some(v2) => {
                let len = v2.name_len();
                if self.root_prefix == "json" {
                    len
                } else if len == 0 {
                    self.root_prefix.len()
                } else {
                    self.root_prefix.len().saturating_add(1).saturating_add(len)
                }
            }
            None => self.path.len(),
        }
    }

    fn current_name(&self) -> String {
        match &self.v2 {
            Some(v2) => {
                let mut name = String::new();
                push_v2_name(v2, self.root_prefix, &mut name);
                name
            }
            None => self.path.clone(),
        }
    }

    /// Add the scalar at the current path. `null` adds an empty value rather
    /// than nothing, so a rule testing for the presence of a key still sees it.
    fn push<E: de::Error>(&mut self, value: String) -> Result<(), E> {
        if self.room == 0 {
            self.over_room = true;
            return Err(E::custom("SecArgumentsLimit exceeded"));
        }
        let name_len = self.current_name_len();
        if !self.budget.charge(name_len, value.len()) {
            return Err(E::custom("JSON argument budget exceeded"));
        }
        self.room -= 1;
        self.emitted += 1;
        // The name is copied only when it is a new one.
        match &self.v2 {
            Some(v2) => {
                self.name.clear();
                push_v2_name(v2, self.root_prefix, &mut self.name);
                self.args.add_ref(&self.name, value);
            }
            None => self.args.add_ref(&self.path, value),
        }
        Ok(())
    }

    fn limit<E: de::Error>(&mut self) -> E {
        self.depth_hit = true;
        E::custom("JSON depth limit reached")
    }
}

/// One value of the document, at `depth` (the document itself is at 0).
struct Node<'f, 'a> {
    flattener: &'f mut Flattener<'a>,
    depth: usize,
}

impl<'a> Node<'_, 'a> {
    /// The node for a child of this one, whose path segment has been pushed.
    fn child(&mut self) -> Node<'_, 'a> {
        Node {
            flattener: &mut *self.flattener,
            depth: self.depth + 1,
        }
    }

    fn scalar<E: de::Error>(self, value: String) -> Result<(), E> {
        self.flattener.push(value)
    }

    /// An array or object opens here: it is the `depth + 1`th nested one,
    /// over the limit as v3 counts (`m_current_depth > m_max_depth`).
    fn open<E: de::Error>(&mut self) -> Result<(), E> {
        if self.depth + 1 > self.flattener.max_depth {
            return Err(self.flattener.limit());
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.scalar(String::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.scalar(String::new())
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    // Numbers keep their exact value: integers do not go through f64.
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    // The request's own text (crate::bytes), before the budget counts it
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        self.scalar(crate::bytes::text_str(v).into_owned())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<(), E> {
        self.scalar(crate::bytes::text_string(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.open()?;
        if let Some(v2) = self.flattener.v2.as_mut() {
            v2.start_array();
        }
        let mut index = 0usize;
        loop {
            let restore = self.flattener.path.len();
            let _ = write!(self.flattener.path, ".{index}");
            let next = seq.next_element_seed(self.child());
            self.flattener.path.truncate(restore);
            if next?.is_none() {
                if let Some(v2) = self.flattener.v2.as_mut() {
                    v2.end();
                }
                return Ok(());
            }
            index += 1;
        }
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        self.open()?;
        let pushed = self.flattener.v2.as_mut().is_some_and(V2Path::start_map);
        // Each key arrives on its own, so a duplicated key adds every value
        // under the same name.
        loop {
            let restore = self.flattener.path.len();
            if map.next_key_seed(Key(&mut *self.flattener))?.is_none() {
                break;
            }
            let value = map.next_value_seed(self.child());
            self.flattener.path.truncate(restore);
            value?;
        }
        if pushed {
            if let Some(v2) = self.flattener.v2.as_mut() {
                v2.end();
            }
        }
        Ok(())
    }
}

/// An object's key, written after the path (and as the v2 key) where it is
/// read rather than copied out first.
struct Key<'f, 'a>(&'f mut Flattener<'a>);

impl<'de> DeserializeSeed<'de> for Key<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Key<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    // The request's own text (crate::bytes), as for a value
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        let key = crate::bytes::text_str(v);
        if let Some(v2) = self.0.v2.as_mut() {
            v2.set_key(&key);
        }
        self.0.path.push('.');
        self.0.path.push_str(&key);
        Ok(())
    }
}

/// Iterative, single-pass `O(N)` lenient JSON flattener invoked only after
/// strict RFC 8259 parsing fails.
///
/// Extracts scalars that permissive backend JSON parsers accept (raw NUL /
/// control bytes around or inside keys and strings, NUL terminating a key
/// before `:`, leading UTF-8 BOM, `//` and `/* */` comments, single-quoted
/// strings, unquoted object keys, lone UTF-16 surrogates, `\xHH` / non-standard
/// escapes, invalid UTF-8 bytes, trailing/extra commas, and concatenated
/// top-level values) while honoring `room`, `ArgumentBudget`, and `max_depth`.
///
/// Unterminated strings at EOF are deliberately NOT emitted so bodies cut off
/// by `SecRequestBodyLimitAction ProcessPartial` preserve v3 behavior.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NulColonMode {
    Disabled,
    DetectOnly,
    Truncate,
}

fn salvage_json_body<'a>(
    body: &[u8],
    flattener: &mut Flattener<'a>,
    mut salvage_pass2_budget: &'a mut ArgumentBudget,
    budget_before_doc: usize,
) {
    // Record the strict-parsed prefix count before Pass 1 so Pass 1 skips
    // already-emitted scalars (including strict-normalized floats like `0.0`
    // -> `"0"`). Pass 1 returns the scalar index before the first `\x00:` key.
    let strict_emitted = flattener.emitted;
    let initial_room = flattener.room;
    let first_nul_colon_seen = salvage_json_body_pass(
        body,
        flattener,
        NulColonMode::DetectOnly,
        strict_emitted,
        None,
        None,
    );
    if let Some(skip_before_nul) = first_nul_colon_seen {
        // Also run a C-string `\x00:`-truncating pass with its own room and
        // dedicated Pass-2 ArgumentBudget (body-wide for NDJSON). Every scalar
        // strictly before the first `\x00:` key is skipped in O(1) without
        // charging Pass-2 budget; duplicates after the first `\x00:` key are
        // bounded by `dedup_rem` (this document's Pass-1 emitted bytes) rather
        // than draining `pass2_budget`.
        let mut existing: std::collections::HashMap<String, std::collections::HashSet<String>> =
            std::collections::HashMap::new();
        for (k, v) in flattener.args.iter() {
            existing
                .entry(k.to_string())
                .or_default()
                .insert(v.to_string());
        }
        let mut dedup_rem = flattener.budget.used().saturating_sub(budget_before_doc);
        let pass1_over_room = flattener.over_room;
        flattener.room = initial_room;
        std::mem::swap(&mut flattener.budget, &mut salvage_pass2_budget);
        let _ = salvage_json_body_pass(
            body,
            flattener,
            NulColonMode::Truncate,
            skip_before_nul,
            Some(&existing),
            Some(&mut dedup_rem),
        );
        std::mem::swap(&mut flattener.budget, &mut salvage_pass2_budget);
        flattener.over_room |= pass1_over_room;
    }
}

fn salvage_json_body_pass(
    body: &[u8],
    flattener: &mut Flattener<'_>,
    nul_colon_mode: NulColonMode,
    skip_existing: usize,
    existing: Option<&std::collections::HashMap<String, std::collections::HashSet<String>>>,
    mut dedup_rem: Option<&mut usize>,
) -> Option<usize> {
    enum ObjState {
        KeyOrEnd,
        Colon,
        Value,
        CommaOrEnd,
    }
    enum Frame {
        Obj {
            expect: ObjState,
            key_restore: Option<usize>,
            v2_pushed: bool,
        },
        Arr {
            index: usize,
            elem_restore: Option<usize>,
            expect_value: bool,
        },
    }

    let mut seen = 0usize;
    let mut saw_nul_colon = false;
    let mut first_nul_colon_seen: Option<usize> = None;

    // Reset path/v2 state left dirty by the failed strict parse (or Pass 1).
    flattener.path.clear();
    flattener.path.push_str(flattener.root_prefix);
    if let Some(v2) = flattener.v2.as_mut() {
        *v2 = V2Path::default();
    }

    let mut pos = if body.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    let mut stack: Vec<Frame> = Vec::new();

    let mut emit_scalar =
        |flattener: &mut Flattener<'_>, seen: &mut usize, value: String| -> bool {
            if *seen < skip_existing {
                *seen += 1;
                return true;
            }
            if flattener.room == 0 {
                flattener.over_room = true;
                return false;
            }
            let name_len = flattener.current_name_len();
            if let Some(map) = existing {
                // Skip Pass-1 duplicates using `dedup_rem` (capped by Pass-1's
                // emitted bytes for this document) so they neither allocate
                // unboundedly nor starve `pass2_budget` before later `\x00:`
                // truncated keys.
                let cost = name_len.saturating_add(value.len());
                let prebuilt_name = if let Some(rem) = dedup_rem.as_deref_mut()
                    && cost <= *rem
                {
                    let name = flattener.current_name();
                    if map
                        .get(name.as_str())
                        .is_some_and(|vals| vals.contains(value.as_str()))
                    {
                        *rem -= cost;
                        *seen += 1;
                        return true;
                    }
                    Some(name)
                } else {
                    None
                };
                if !flattener.budget.charge(name_len, value.len()) {
                    return false;
                }
                let name = prebuilt_name.unwrap_or_else(|| flattener.current_name());
                flattener.room -= 1;
                flattener.args.add(name, value);
                *seen += 1;
                return true;
            }
            if !flattener.budget.charge(name_len, value.len()) {
                return false;
            }
            let name = flattener.current_name();
            flattener.room -= 1;
            flattener.args.add(name, value);
            *seen += 1;
            true
        };

    let finish_value = |stack: &mut [Frame], flattener: &mut Flattener<'_>| match stack.last_mut() {
        Some(Frame::Obj {
            expect,
            key_restore,
            ..
        }) => {
            if let Some(r) = key_restore.take() {
                flattener.path.truncate(r);
            }
            *expect = ObjState::CommaOrEnd;
        }
        Some(Frame::Arr {
            index,
            elem_restore,
            expect_value,
        }) => {
            if let Some(r) = elem_restore.take() {
                flattener.path.truncate(r);
            }
            *index += 1;
            *expect_value = false;
        }
        None => {}
    };

    let mut overflow_depth = 0usize;

    loop {
        skip_json_trivia(body, &mut pos);
        if pos >= body.len() {
            break;
        }
        let b = body[pos];

        // Inside an over-deep container (`depth > max_depth`): track nesting
        // in O(1) stack space without growing `stack` or `flattener.path`,
        // extract string values within `room`/`budget`, and resume normal
        // parent parsing once the over-deep subtree closes.
        if overflow_depth > 0 {
            match b {
                b'{' | b'[' => {
                    overflow_depth += 1;
                    pos += 1;
                }
                b'}' | b']' => {
                    overflow_depth -= 1;
                    pos += 1;
                    if overflow_depth == 0 {
                        finish_value(&mut stack, flattener);
                    }
                }
                b'"' | b'\'' => {
                    let mut ignored = false;
                    let Some(val) = parse_lenient_json_string(
                        body,
                        &mut pos,
                        NulColonMode::Disabled,
                        &mut ignored,
                    ) else {
                        break;
                    };
                    skip_json_trivia(body, &mut pos);
                    if body.get(pos) == Some(&b':') {
                        pos += 1;
                    } else if !emit_scalar(flattener, &mut seen, val) {
                        break;
                    }
                }
                _ => {
                    pos += 1;
                }
            }
            continue;
        }

        // Object key / colon / comma handling before reading a value.
        if let Some(Frame::Obj {
            expect,
            key_restore,
            ..
        }) = stack.last_mut()
        {
            match expect {
                ObjState::KeyOrEnd => {
                    if b == b'}' {
                        pos += 1;
                        if let Some(Frame::Obj {
                            key_restore,
                            v2_pushed,
                            ..
                        }) = stack.pop()
                        {
                            if let Some(r) = key_restore {
                                flattener.path.truncate(r);
                            }
                            if v2_pushed {
                                if let Some(v2) = flattener.v2.as_mut() {
                                    v2.end();
                                }
                            }
                        }
                        finish_value(&mut stack, flattener);
                        continue;
                    }
                    if b == b',' {
                        pos += 1;
                        continue;
                    }
                    let key = if b == b'"' || b == b'\'' {
                        let parsed = parse_lenient_json_string(
                            body,
                            &mut pos,
                            nul_colon_mode,
                            &mut saw_nul_colon,
                        );
                        if saw_nul_colon && first_nul_colon_seen.is_none() {
                            first_nul_colon_seen = Some(seen);
                        }
                        match parsed {
                            Some(k) => k,
                            None => break,
                        }
                    } else if b == b'{' || b == b'[' {
                        let restore = flattener.path.len();
                        flattener.path.push('.');
                        *key_restore = Some(restore);
                        *expect = ObjState::Value;
                        continue;
                    } else if b == b']' || b == b':' {
                        pos += 1;
                        continue;
                    } else {
                        let start = pos;
                        while pos < body.len()
                            && body[pos] > 0x20
                            && !matches!(
                                body[pos],
                                b':' | b',' | b'}' | b']' | b'{' | b'[' | b'"' | b'\''
                            )
                        {
                            pos += 1;
                        }
                        crate::bytes::text(&body[start..pos])
                    };
                    if let Some(v2) = flattener.v2.as_mut() {
                        v2.set_key(&key);
                    }
                    let restore = flattener.path.len();
                    flattener.path.push('.');
                    flattener.path.push_str(&key);
                    *key_restore = Some(restore);
                    *expect = ObjState::Colon;
                    continue;
                }
                ObjState::Colon => {
                    if b == b':' {
                        pos += 1;
                        *expect = ObjState::Value;
                    } else if b == b'{' || b == b'[' {
                        *expect = ObjState::Value;
                    } else if b == b',' {
                        pos += 1;
                        if let Some(r) = key_restore.take() {
                            flattener.path.truncate(r);
                        }
                        *expect = ObjState::KeyOrEnd;
                    } else if b == b'}' {
                        if let Some(r) = key_restore.take() {
                            flattener.path.truncate(r);
                        }
                        *expect = ObjState::KeyOrEnd;
                    } else {
                        pos += 1;
                    }
                    continue;
                }
                ObjState::CommaOrEnd => {
                    if b == b',' {
                        pos += 1;
                        *expect = ObjState::KeyOrEnd;
                    } else if b == b'}' {
                        pos += 1;
                        if let Some(Frame::Obj { v2_pushed, .. }) = stack.pop() {
                            if v2_pushed {
                                if let Some(v2) = flattener.v2.as_mut() {
                                    v2.end();
                                }
                            }
                        }
                        finish_value(&mut stack, flattener);
                    } else if b == b'"'
                        || b == b'\''
                        || b.is_ascii_alphabetic()
                        || b == b'_'
                        || b == b'$'
                    {
                        *expect = ObjState::KeyOrEnd;
                    } else if b == b'{' || b == b'[' {
                        *expect = ObjState::Value;
                    } else {
                        pos += 1;
                    }
                    continue;
                }
                ObjState::Value => {
                    if b == b'}' {
                        if let Some(r) = key_restore.take() {
                            flattener.path.truncate(r);
                        }
                        *expect = ObjState::KeyOrEnd;
                        continue;
                    }
                    if b == b',' {
                        pos += 1;
                        if let Some(r) = key_restore.take() {
                            flattener.path.truncate(r);
                        }
                        *expect = ObjState::KeyOrEnd;
                        continue;
                    }
                    if b == b']' || b == b':' {
                        pos += 1;
                        continue;
                    }
                }
            }
        } else if let Some(Frame::Arr {
            index,
            elem_restore,
            expect_value,
        }) = stack.last_mut()
        {
            if b == b']' {
                pos += 1;
                if let Some(Frame::Arr { elem_restore, .. }) = stack.pop() {
                    if let Some(r) = elem_restore {
                        flattener.path.truncate(r);
                    }
                    if let Some(v2) = flattener.v2.as_mut() {
                        v2.end();
                    }
                }
                finish_value(&mut stack, flattener);
                continue;
            }
            if !*expect_value {
                if b == b',' {
                    pos += 1;
                    *expect_value = true;
                } else if matches!(b, b'{' | b'[' | b'"' | b'\'' | b'-' | b'0'..=b'9')
                    || b.is_ascii_alphabetic()
                {
                    *expect_value = true;
                } else {
                    pos += 1;
                }
                continue;
            }
            if b == b',' {
                pos += 1;
                continue;
            }
            if b == b'}' || b == b':' {
                pos += 1;
                continue;
            }
            if elem_restore.is_none() {
                let restore = flattener.path.len();
                flattener.path.push('.');
                flattener.path.push_str(&index.to_string());
                *elem_restore = Some(restore);
            }
        }

        // Now parse one JSON value (object, array, string, or primitive).
        match b {
            b'{' => {
                if stack.len() >= flattener.max_depth {
                    overflow_depth = 1;
                    pos += 1;
                    continue;
                }
                pos += 1;
                let v2_pushed = flattener.v2.as_mut().is_some_and(V2Path::start_map);
                stack.push(Frame::Obj {
                    expect: ObjState::KeyOrEnd,
                    key_restore: None,
                    v2_pushed,
                });
            }
            b'[' => {
                if stack.len() >= flattener.max_depth {
                    overflow_depth = 1;
                    pos += 1;
                    continue;
                }
                pos += 1;
                if let Some(v2) = flattener.v2.as_mut() {
                    v2.start_array();
                }
                stack.push(Frame::Arr {
                    index: 0,
                    elem_restore: None,
                    expect_value: true,
                });
            }
            b'"' | b'\'' => {
                let mut ignored = false;
                let Some(val) =
                    parse_lenient_json_string(body, &mut pos, NulColonMode::Disabled, &mut ignored)
                else {
                    break;
                };
                if !emit_scalar(flattener, &mut seen, val) {
                    break;
                }
                finish_value(&mut stack, flattener);
            }
            b',' | b'}' | b']' | b':' => {
                pos += 1;
            }
            _ => {
                let start = pos;
                while pos < body.len()
                    && body[pos] > 0x20
                    && !matches!(
                        body[pos],
                        b',' | b'}' | b']' | b':' | b'{' | b'[' | b'"' | b'\''
                    )
                {
                    if body[pos] == b'/' && matches!(body.get(pos + 1), Some(b'/') | Some(b'*')) {
                        break;
                    }
                    pos += 1;
                }
                if pos == start {
                    pos += 1;
                    continue;
                }
                let raw = &body[start..pos];
                if stack.is_empty()
                    && !matches!(raw, b"true" | b"false" | b"null")
                    && !raw
                        .first()
                        .is_some_and(|&c| c.is_ascii_digit() || c == b'-')
                {
                    continue;
                }
                let val = if raw == b"null" {
                    String::new()
                } else {
                    crate::bytes::text(raw)
                };
                if !emit_scalar(flattener, &mut seen, val) {
                    break;
                }
                finish_value(&mut stack, flattener);
            }
        }
    }
    first_nul_colon_seen
}

/// Skip whitespace, raw control bytes (`0x00..=0x20`), UTF-8 BOMs, and `//` /
/// `/* */` comments in one linear pass.
fn skip_json_trivia(body: &[u8], pos: &mut usize) {
    while *pos < body.len() {
        let b = body[*pos];
        if b <= 0x20 {
            *pos += 1;
        } else if body[*pos..].starts_with(b"\xEF\xBB\xBF") {
            *pos += 3;
        } else if b == b'/' && body.get(*pos + 1) == Some(&b'/') {
            *pos += 2;
            match wafi_common::find::byte(b'\n', &body[*pos..]) {
                Some(i) => *pos += i + 1,
                None => *pos = body.len(),
            }
        } else if b == b'/' && body.get(*pos + 1) == Some(&b'*') {
            *pos += 2;
            let mut closed = false;
            while *pos + 1 < body.len() {
                if body[*pos] == b'*' && body[*pos + 1] == b'/' {
                    *pos += 2;
                    closed = true;
                    break;
                }
                *pos += 1;
            }
            if !closed {
                *pos = body.len();
            }
        } else {
            break;
        }
    }
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    }
}

fn parse_hex4(body: &[u8], pos: usize) -> Option<u16> {
    let bytes = body.get(pos..pos + 4)?;
    let d0 = hex_val(bytes[0])?;
    let d1 = hex_val(bytes[1])?;
    let d2 = hex_val(bytes[2])?;
    let d3 = hex_val(bytes[3])?;
    Some(((d0 << 12) | (d1 << 8) | (d2 << 4) | d3) as u16)
}

/// Parse a double- or single-quoted JSON string leniently.
///
/// Returns `None` if the string reaches EOF without a closing quote (matching
/// v3's `ProcessPartial` behavior). In key position (`NulColonMode::Truncate`),
/// a NUL byte followed only by control/whitespace bytes and `:` terminates the
/// key before `:`, matching C-string-terminating backend parsers; in
/// `NulColonMode::DetectOnly` it records `*saw_nul_colon = true` without
/// truncating so quote parity is preserved; every byte is visited at most once
/// so NUL runs remain strictly `O(N)`.
fn parse_lenient_json_string(
    body: &[u8],
    pos: &mut usize,
    nul_colon_mode: NulColonMode,
    saw_nul_colon: &mut bool,
) -> Option<String> {
    let quote = body[*pos];
    *pos += 1;
    let mut out = String::new();
    while *pos < body.len() {
        let b = body[*pos];
        if b == quote {
            *pos += 1;
            return Some(out);
        }
        if b == 0 && nul_colon_mode != NulColonMode::Disabled {
            let mut j = *pos + 1;
            while j < body.len() && body[j] <= 0x20 {
                j += 1;
            }
            if body.get(j) == Some(&b':') {
                *saw_nul_colon = true;
                if nul_colon_mode == NulColonMode::Truncate {
                    *pos = j;
                    return Some(out);
                }
            }
            out.push_str(&crate::bytes::text_cow(&body[*pos..j]));
            *pos = j;
            continue;
        }
        if b == b'\\' {
            *pos += 1;
            if *pos >= body.len() {
                return None;
            }
            let esc = body[*pos];
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\'' => out.push('\''),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{08}'),
                b'f' => out.push('\u{0C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'0' => out.push('\0'),
                b'u' => {
                    if let Some(code) = parse_hex4(body, *pos) {
                        *pos += 4;
                        if (0xD800..=0xDBFF).contains(&code)
                            && body.get(*pos..*pos + 2) == Some(b"\\u")
                        {
                            if let Some(low) = parse_hex4(body, *pos + 2) {
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    *pos += 6;
                                    let cp = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(c) = char::from_u32(cp) {
                                        out.push(c);
                                        continue;
                                    }
                                }
                            }
                        }
                        if (0xD800..=0xDFFF).contains(&code) {
                            out.push('\u{FFFD}');
                        } else if let Some(c) = char::from_u32(code as u32) {
                            out.push(c);
                        }
                    } else {
                        out.push('u');
                    }
                }
                b'x' => {
                    if let (Some(hi), Some(lo)) = (
                        body.get(*pos).copied().and_then(hex_val),
                        body.get(*pos + 1).copied().and_then(hex_val),
                    ) {
                        *pos += 2;
                        let byte = ((hi << 4) | lo) as u8;
                        out.push_str(&crate::bytes::text_cow(&[byte]));
                    } else {
                        out.push('x');
                    }
                }
                other => out.push_str(&crate::bytes::text_cow(&[other])),
            }
            continue;
        }
        let chunk_start = *pos;
        *pos += 1;
        while *pos < body.len() {
            let c = body[*pos];
            if c == quote || c == b'\\' || (nul_colon_mode != NulColonMode::Disabled && c == 0) {
                break;
            }
            *pos += 1;
        }
        out.push_str(&crate::bytes::text_cow(&body[chunk_start..*pos]));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The arguments `body` gives, in order, and whether it was processed in
    /// full.
    fn flatten(body: &str) -> (Vec<(String, String)>, Result<(), String>) {
        let mut args = HashMapCollection::new();
        let result = flatten_json_body(body.as_bytes(), &mut args, false, usize::MAX, None);
        let args = args
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        (args, result)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_document_is_flattened_by_path() {
        let (args, result) =
            flatten(r#"{"user":{"name":"bob"},"tags":["a","b"],"n":null,"t":true}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(
            args,
            pairs(&[
                ("json.user.name", "bob"),
                ("json.tags.0", "a"),
                ("json.tags.1", "b"),
                ("json.n", ""),
                ("json.t", "true"),
            ])
        );
    }

    #[test]
    fn duplicate_keys_are_all_kept_in_order() {
        let (args, result) = flatten(r#"{"a":"first","a":"second"}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(args, pairs(&[("json.a", "first"), ("json.a", "second")]));
    }

    #[test]
    fn numbers_keep_their_value() {
        let (args, _) = flatten(r#"{"big":9007199254740993,"neg":-7,"f":1.5}"#);
        assert_eq!(
            args,
            pairs(&[
                ("json.big", "9007199254740993"),
                ("json.neg", "-7"),
                ("json.f", "1.5"),
            ])
        );
    }

    /// The v2 names of `body` under `root`, the strict parse's and those of
    /// the lenient one (a parse that failed at once).
    fn v2_names(body: &str, root: &str) -> (Vec<String>, Vec<String>) {
        let names = |body: &str| {
            let mut args = HashMapCollection::new();
            let (mut budget, mut pass2, mut over) = (
                ArgumentBudget::new(body.len()),
                ArgumentBudget::new(body.len()),
                false,
            );
            let _ = flatten_json_body_with_budget(
                body.as_bytes(),
                &mut args,
                root,
                true,
                usize::MAX,
                None,
                &mut budget,
                Some(&mut pass2),
                &mut over,
            );
            args.iter().map(|(k, _)| k.to_string()).collect::<Vec<_>>()
        };
        (names(body), names(&format!("/**/{body}")))
    }

    #[test]
    fn v2_names_are_modsecurity_v2s() {
        // `apache2/msc_json.c`: a nested hash or an array pushes its key, an
        // array's values reuse it, a top-level array is `array`.
        let body = r#"{"a":{"b":1,"e":{},"c":[2,[3],{"d":4}]},"r":["x","y"],"z":5}"#;
        let expected = ["a.b", "a.c.c", "a.c.c.c", "a.c.c.d", "r.r", "r.r", "z"];
        let (strict, lenient) = v2_names(body, "json");
        assert_eq!(strict, expected);
        assert_eq!(lenient, expected);
        let (strict, lenient) = v2_names(r#"[1,{"k":[2]},[]]"#, "json");
        assert_eq!(strict, ["array.array", "array.array.k.k"]);
        assert_eq!(lenient, strict);
        let (strict, _) = v2_names(r#"{"k":1}"#, "ndjson.3");
        assert_eq!(strict, ["ndjson.3.k"]);
        assert_eq!(v2_names("7", "ndjson.3").0, ["ndjson.3"]);
    }

    #[test]
    fn a_v2_key_is_held_once_however_deep_its_arrays() {
        // `{"<long key>":[[[[...` names its values with the key repeated at
        // each level; the open containers refer to one copy of it.
        let mut v2 = V2Path::default();
        v2.set_key(&"k".repeat(1000));
        for _ in 0..60 {
            v2.start_array();
        }
        assert_eq!(v2.keys.len(), 1000);
        assert_eq!(v2.name_len(), 61 * 1000 + 60);
    }

    #[test]
    fn a_scalar_document_is_one_argument() {
        assert_eq!(flatten(r#""x""#).0, pairs(&[("json", "x")]));
    }

    /// The case of zentinelproxy/zentinel-modsec#188: a body cut short keeps
    /// what was complete before the cut, and is still an error.
    #[test]
    fn a_truncated_body_keeps_the_values_before_the_cut() {
        let (args, result) = flatten(r#"{"payload":"' OR '1'='1","nested":{"a":[1,2"#);
        assert!(result.unwrap_err().starts_with("JSON parsing error"));
        assert_eq!(
            args,
            pairs(&[
                ("json.payload", "' OR '1'='1"),
                ("json.nested.a.0", "1"),
                ("json.nested.a.1", "2"),
            ]),
            "a number at the end of the input is complete, as \
             `yajl_complete_parse` flushes it in v3"
        );
    }

    #[test]
    fn a_string_cut_off_at_the_end_is_not_added() {
        let (args, result) = flatten(r#"{"q":"' OR '1'='1","pad":"aaaa"#);
        assert!(result.is_err());
        assert_eq!(args, pairs(&[("json.q", "' OR '1'='1")]));
    }

    #[test]
    fn trailing_garbage_keeps_the_document_and_is_an_error() {
        let (args, result) = flatten(r#"{"q":"x"} junk"#);
        assert!(result.unwrap_err().starts_with("JSON parsing error"));
        assert_eq!(args, pairs(&[("json.q", "x")]));
    }

    #[test]
    fn the_argument_budget_keeps_the_first_arguments() {
        // A long parent key repeated in every name
        let body = format!(
            "{{\"{}\":{{{}}}}}",
            "k".repeat(1000),
            vec![r#""a":1"#; 100].join(",")
        );
        let (args, result) = flatten(&body);
        assert_eq!(
            result.unwrap_err(),
            format!(
                "JSON parsing error: Argument names and values exceed the limit of 65536 \
                 bytes for a {} byte request body",
                body.len()
            )
        );
        // `json.` + key + `.a`, and the value: 1008 bytes each
        assert_eq!(args.len(), 65536 / 1008);
    }

    #[test]
    fn many_short_values_are_not_capped_by_count() {
        // Token ids, as embedding clients send them
        let ids: Vec<String> = (0..20_000)
            .map(|i| (i * 7919 % 100_000).to_string())
            .collect();
        let body = format!(r#"{{"input":[[{}]]}}"#, ids.join(","));
        let (args, result) = flatten(&body);
        assert_eq!(result, Ok(()));
        assert_eq!(args.len(), 20_000);
    }

    #[test]
    fn the_depth_limit_is_a_processing_limit() {
        let at_limit = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert_eq!(flatten(&at_limit).1, Ok(()));

        let over = format!(
            "[\"x\",{}1{}]",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        let (args, result) = flatten(&over);
        assert!(
            result
                .unwrap_err()
                .ends_with("Parsing depth limit exceeded")
        );
        assert_eq!(args, pairs(&[("json.0", "x")]));
    }

    #[test]
    fn pass38_salvage_pass2_prefix_duplicates_do_not_starve_trailing_nul_colon_key() {
        // Alert #12: A large prefix (~95% of Pass-2 ArgumentBudget) followed by
        // a raw `\0:`-truncated payload must NOT exhaust Pass-2's budget on
        // already-emitted duplicates — both when the prefix precedes the first
        // `\0:` key (O(1) skip via `first_nul_colon_seen`) and when an early
        // dummy `\0:` key forces Pass 2 to traverse the prefix (`dedup_rem`).
        let long_key = "k".repeat(1020);
        let prefix = vec![r#""a":"v""#; 63].join(",");
        let payload = format!("UNION SELECT 1 {}", "x".repeat(900));

        let case_a = format!("{{\"{long_key}\":{{{prefix}}},\"evil\0:\"{payload}\"}}");
        let (args_a, res_a) = flatten(&case_a);
        assert!(res_a.is_err());
        assert!(
            args_a
                .iter()
                .any(|(k, v)| k == "json.evil" && v == &payload),
            "Pass-2 strict-prefix skip failed to reach trailing \\0: key; got {} args",
            args_a.len()
        );

        let case_b =
            format!("{{\"d\0:\":\"x\",\"{long_key}\":{{{prefix}}},\"evil\0:\"{payload}\"}}");
        let (args_b, res_b) = flatten(&case_b);
        assert!(res_b.is_err());
        assert!(
            args_b
                .iter()
                .any(|(k, v)| k == "json.evil" && v == &payload),
            "Pass-2 dedup_rem failed to skip prefix duplicates before trailing \\0: key; got {} args",
            args_b.len()
        );
    }

    #[test]
    fn pass39_unclosed_nul_colon_key_still_triggers_salvage_pass2() {
        // Alert #7: When Pass 1 (`DetectOnly`) sees `\0:` inside a key whose
        // opening quote never closes before EOF, `parse_lenient_json_string`
        // returns `None`, yet Pass 2 (`Truncate`) must still run to extract
        // the smuggled nested object.
        let body = "{'a\0:{\"x\":\"<script>alert(1)</script>\"}}";
        let (args, res) = flatten(body);
        assert!(res.is_err());
        assert!(
            args.iter()
                .any(|(k, v)| k == "json.a.x" && v == "<script>alert(1)</script>"),
            "Pass 2 failed to run on unclosed \\0: key; got {args:?}"
        );
    }

    #[test]
    fn batch5d_json_depth_limit_and_brace_delimiter_salvage() {
        // Alert 7: Exceeding strict depth_limit must still return the exact v3
        // error string while salvaging both deep strings AND sibling keys after
        // the deep subtree.
        let depth = 20;
        let deep = format!(
            r#"{{"deep":{}"DEEP_SQLI"{},"after":"SIBLING_SQLI"}}"#,
            "[".repeat(depth),
            "]".repeat(depth),
        );
        let mut args = HashMapCollection::new();
        let res = flatten_json_body(deep.as_bytes(), &mut args, false, usize::MAX, Some(8));
        let args: Vec<(String, String)> = args
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(
            res,
            Err("JSON parsing error: more than 8 nested arrays and objects. Parsing depth limit exceeded".to_string())
        );
        assert!(
            args.iter().any(|(_, v)| v == "DEEP_SQLI"),
            "Alert 7: deep string value not salvaged past depth limit: {args:?}"
        );
        assert!(
            args.iter()
                .any(|(k, v)| k == "json.after" && v == "SIBLING_SQLI"),
            "Alert 7: sibling key after deep subtree not salvaged: {args:?}"
        );

        // Alert 6B: Unquoted keys/primitives abutting `{` or `[` without colon
        // or whitespace must not swallow the nested object/array payload.
        for body in [
            r#"{foo{"k":"' OR 1=1--"}}"#,
            r#"[true{"k":"' OR 1=1--"}]"#,
            r#"{"a":1{"k":"' OR 1=1--"}}"#,
            r#"{"a":foo["' OR 1=1--"]}"#,
        ] {
            let (args, res) = flatten(body);
            assert!(res.is_err(), "{body}");
            assert!(
                args.iter().any(|(_, v)| v == "' OR 1=1--"),
                "Alert 6B: `{body}` failed to salvage nested payload; got {args:?}"
            );
        }
    }
}
