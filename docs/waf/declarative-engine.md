# A declarative, grammar-driven semantic engine (design and pilot)

This document describes `crates/wafi-grammar`, an engine that reads an
injection language as data (a "spec" of tokens, contexts and rules)
instead of as hand-written Rust, and the pilot that describes LDAP and
XPath with it. It is for readers who know what the semantic engine does
([waf/semantic-engine.md](semantic-engine.md)) and want to know how
a language could be added or changed as a text file, how that stays
linear in time and free of silent passes, and why the pilot is not yet
used for requests.

**Status (2027-01-01): a frozen pilot.** The gateway runs the
hand-written LDAP and XPath analysers
(`crates/wafi-semantic/src/ldap.rs`, `xpath.rs`). The spec analysers
(`crates/wafi-semantic/src/declarative.rs`) run only in tests, in the
parity tool that compares them with the hand-written ones, and in the cost
tool. Measured again on wafi-datasets, they flag benign requests the
hand-written XPath analyser passes and cost more CPU per value on request
data, so no language is switched or added (§9).

## Contents

1. [The model](#1-the-model)
2. [Where it plugs in](#2-where-it-plugs-in)
3. [Security properties](#3-security-properties)
4. [Performance targets](#4-performance-targets)
5. [Migration plan](#5-migration-plan)
6. [Risks](#6-risks)
7. [Pilot results (2026-12-30, retired Dev corpus)](#7-pilot-results-2026-12-30-retired-dev-corpus)
8. [Conclusion and recommendation](#8-conclusion-and-recommendation)
9. [Re-measured on wafi-datasets: frozen (2027-01-01)](#9-re-measured-on-wafi-datasets-frozen-2027-01-01)

## Why

`crates/wafi-semantic` has 13 hand-written analysers (`sql/`, `shell/`,
`xss`, `path`, `lookup`, `template/`, `nosql/`, `ssrf`, `xml/`, `deser`,
`ldap`, `xpath`, `code`): about 24,000 lines of Rust, each with its own
lexer, parser, budgets, exemptions and tests. Every new language or
dialect is another few hundred to two thousand lines of security-critical
code, and every engine-wide rule has to be proved again in each of them:
linear time on any input, no budget that ends inspection silently, no
exemption an attacker can forge, one decoding of a value shared by every
language (waf/semantic-engine.md §3). An engine written once, that reads
each language as data, would carry those properties for every language
it reads.

## 1. The model

### 1.1 The injection criterion

Su and Wassermann ("The essence of command injection attacks", POPL 2006):
an input is an injection when, placed where the application puts it, it
does not stay inside the syntactic unit it was meant to fill. A value meant
to be a string literal must lex as part of that one string token; a value
meant to be an LDAP assertion value must stay inside its `(attr=` ... `)`.
SafeLine's semantic engine applies the same idea per language.

The criterion alone flags `O'Brien` in a quoted context (it ends the
string), so the engine splits the decision in two, both data:

1. **Escape.** For each *context* the language declares (inside `'...'`,
   inside an LDAP assertion value, bare), lex the value as if the context's
   opening had been written before it. The value *escapes* when a token
   closes a group the context opened (the quote, the `(` of the item, the
   `[` of a predicate). A value that never escapes is confined, and in that
   context it is no injection by construction.
2. **Structure after the escape.** The spec's rules are patterns over the
   token stream (and its bracket tree). A rule anchored at the escape (`@`)
   says what the value must build after breaking out to count as an attack
   and at which tier: `admin)(&)` builds an RFC 4526 absolute filter,
   `O'Brien` builds nothing. The bare context (the value as a whole query)
   has unanchored rules for standalone fragments.

```mermaid
flowchart LR
    S["spec text<br/>specs/ldap.wsg"] --> C["compile, once<br/>Spec::compile"]
    C --> LX["lexer DFA per mode"]
    C --> PA["pattern automaton<br/>all rules"]
    C --> PF["derived prefilters<br/>byte classes, literals, tokens"]
    V["value"] --> G{"prefilters:<br/>can any rule match?"}
    PF --> G
    G -->|"no"| N["no finding"]
    G -->|"yes"| L["lex per context<br/>find the escape"]
    LX --> L
    L --> D{"token DFA:<br/>may a rule match?"}
    D -->|"no"| N
    D -->|"yes"| VM["Pike VM over the tokens"]
    PA --> VM
    VM --> F["finding: tier, construct,<br/>context, span"]
    L --> I["incomplete: scan, token<br/>or depth limit"]
```

### 1.2 What a language spec contains

A spec is a text file (`crates/wafi-semantic/specs/<lang>.wsg`). The
shipped specs are built into the binary and compiled once, on first use
(`declarative::spec_set`); their tests compile them, so a spec that does
not load fails the tests, never a request. A spec holds:

| Section | Meaning |
| --- | --- |
| `language`, `limit` | name; per-window scan bytes, token budget, group depth |
| `set` | named word sets (`known_attr`, function names), optionally case-insensitive (`ci`) |
| `mode` + `token` | the lexer: token definitions per lexer mode, as literals or regular expressions; a token may open or close a named group (`open paren`, `close squote`), switch mode (`-> value`) or be skipped (`skip`, whitespace) |
| `context` | where a value can land: a start mode and the groups already open (`context squote mode sq stack bracket squote`) |
| `def` | named sub-patterns (`<item>`), expanded at compile time, no recursion |
| `rule` | `rule <tier> <construct> in <contexts> [where <conditions>] = <pattern>` |
| `expect` | the spec's own test corpus: attack samples with their tier and construct, benign samples with `none`; run by the generic test and used as fuzz seeds |

Pattern elements, matched over the token stream of one context:

| Element | Matches |
| --- | --- |
| `kind` | one token of that kind |
| `kind:set` | one token of that kind whose text is in the set |
| `"text"` | one token whose text is `text` (ASCII case-insensitive) |
| `.`, `...` | any one token; any run of tokens (lazy) |
| `{kind}` | a whole balanced group that starts with an open token of `kind` (jumps to after its close; an unclosed group runs to the end) |
| `{kind P}` | such a group whose interior matches `P` exactly (a query on the bracket tree) |
| `@`, `^`, `$` | the escape token; the first token; the end of the stream |
| `( )`, `\|`, `?`, `*`, `+` | grouping, alternation, repetition |
| `<name>` | a `def` |

Rule conditions (after `where`): `whole` (the match covers the whole
stream), `balanced` (no group left open or closed twice), `bytes "..."`
(the value contains one of these bytes; a cheap presence test).

### 1.3 Worked example (from `specs/ldap.wsg`)

An excerpt; the file has 17 rules and 41 corpus lines.

```
language ldap
limit scan 262144
limit tokens 65536
limit depth 32

set known_attr ci uid cn sn ou dc dn o c mail email objectclass userpassword
...

# Inside an assertion value, up to the `)` that ends the item (RFC 4515).
mode value
token rparen ")"                    close paren -> filter
token vbad   "("
token star   "*"
token nul    /\x00|%00|\\x00|\\00/
token hex    /\\[0-9A-Fa-f][0-9A-Fa-f]/
token space  /[ \t]+/
...

# Filter syntax: `(`, `)`, `&`, `|`, `!`, attribute, filter type.
mode filter
token lparen "("                    open paren
token rparen ")"                    close paren
token and    "&"
token or     "|"
token not    "!"
token op     /[~<>:]?=/             -> value
...

context bare  mode filter               # the value is a whole filter
context value mode value stack paren    # the value lands in `(attr=` ... `)`

# An RFC 4526 absolute true/false filter after breaking out of the item:
# `admin)(&)`, `*)(&`, `)(|)`, `*)(!(|))`.
rule high ldap.filter_injection in value = @ ... rparen lparen? (lparen (and | or | not))* lparen (and | or) (rparen | $)
# A complete, plain directory query: what a search box sends.
rule medium ldap.filter_standalone in bare where whole, balanced = lparen (and | not) lparen (lparen | rparen | and | not | <attrx> op <cval>)*
...
expect high ldap.filter_injection "admin)(&(password=*))"
expect none "hello (world)"
```

In context `value`, `admin)(&)` lexes as a value word, then `)`, which
closes the `paren` group the context opened: that `)` is the escape, and
the rule above matches what follows. `hello (world)` never closes the
group in `value` (its `(` is a value byte) and builds no filter in
`bare`, so it is no finding.

### 1.4 Compilation

At load, per spec (`crates/wafi-grammar/src/compile.rs`):

1. **Lexer.** Each mode's token patterns become one DFA over byte
   equivalence classes (Thompson NFA, subset construction, earliest rule
   wins among the longest matches: lex/re2c semantics). Tables: a
   256-entry byte-to-class map and a `states x classes` transition table
   per mode.
2. **Linear-time proof.** Longest-match lexing re-scans after a failed
   longer match; a token set like `/\*.*\*/` makes that quadratic
   (`/*/*/*...`). The compiler requires the non-accepting DFA states to
   form a DAG and records its longest path `K`; then each token over-scans
   at most `K` bytes and lexing is `O(N * (1 + K))`. A spec that violates
   it does not load (the error names the mode and says to add an
   unterminated alternative such as `/\*.*(\*\/)?/`). At the pilot's
   measurement, `K` was 4 bytes for LDAP (59 lexer states, 1,137 pattern
   states) and 2 for XPath (123 and 375).
3. **Patterns.** Every rule (and every `{kind P}` interior) becomes a
   Thompson NFA over token predicates, all rules of a language in one
   automaton with one accepting state per rule.
4. **Prefilters, derived.** All computed from the rules, never written by
   hand, so none can drop a value a rule would match (the fuzz targets
   compare every verdict with and without them):
   - *Byte classes.* For each rule, the token kinds every match must
     contain, mapped to the bytes that can start them and the bytes every
     token of the kind contains (`=` for LDAP's filter types, the letters
     all of a set's words share); a rule needs one byte of each set,
     folded into one mask test for the single classes. Checked against a
     64-bit presence of byte classes (`Presence`: NUL, controls, `\t`,
     `\n`, `\r`, space, each ASCII punctuation byte, digits, non-ASCII,
     letters in case pairs), one table lookup a byte, shared by every
     spec. A rule in a context that opens groups also needs a byte that
     can start the escape.
   - *Literals.* For each rule, the strings every match must contain: a
     kind whose tokens are all literals or a finite regular expression
     (`(`, `//`, the axis names), a set's words, a pattern text, and, in
     a spec with no skipped tokens (consecutive tokens are consecutive
     bytes), the concatenation of consecutive such elements (`)(&`,
     `))`). At most 127 strings an automaton; one Aho-Corasick pass
     (case-insensitive, which only finds more) tells which occur
     (`literal.rs`). The automaton's states that end a string are
     numbered last and its rows are indexed by a `u16`, so a byte costs a
     class lookup, a transition and one comparison, with no bounds check.
   - *Flattened* (`gate.rs`). The (context, rule) requirements of every
     spec are deduplicated into checks, a check that a weaker one of the
     same pairs implies is dropped, and up to 64 checks are decided
     together by eight lookups on the presence and one lookup per string
     the scan found. The result names the (context, rule) pairs that can
     match.
   - *Tokens.* Per rule, the token kinds and set words every match must
     contain; after lexing a context, the matcher runs only when the
     tokens seen cover those of some rule the other prefilters let
     through.
   - *Bounded lexing.* When the only rules of a context that can match
     start at the escape and read at most `n` tokens (no repetition, `...`
     or group, no `whole` or `balanced`), lexing stops `n` tokens after the
     escape (XPath's `' or ...` rules).
   - A `SpecSet` judges several specs together: one presence gate and one
     literal scan per value for all of them
     (`wafi_semantic::declarative::inspect_all`).
5. **Search plan.** Rules are split by where a match can start: anywhere,
   at the escape (`@ x`), at the first token (`^ x`), or at any token from
   the escape on (`@ ... x`, rewritten so no thread carries the `...`).
   For the unanchored ones the compiler lists, per token kind, the first
   automaton states that can take a token of that kind and the set words
   such a token needs (dispatch); a token no rule can start at is skipped
   with one table lookup. A `whole` rule starts at the first token only,
   and one ending in `...` is compiled without it (its match reaches the
   end once the rest matches from the first token).
6. **Lexer acceleration.** A DFA state that loops on itself for 16 or more
   byte values (identifier bodies, string bodies, value words) scans its
   run in a tight loop, eight bytes at a time.
7. **Checks.** Unknown kinds, sets, defs, modes or groups, recursive defs,
   rules that can match without a token (`...` alone, `a?`), DFA state caps
   and pattern size caps are load errors. Every `expect` line is run by the
   generic test.

### 1.5 Matching, per value

1. Prefilters: the byte-class presence (shared by all specs), then the
   literal scan (shared by the specs of a `SpecSet`) when some rule's byte
   classes are present.
2. Per context whose rules can still match: lex from the context's mode and
   group stack. Tokens carry kind, byte span, the bits of the sets and
   texts their text is in (looked up once a token), and, for open tokens,
   where their group ends. The first token that pops a group the context
   opened is the escape. Contexts with a prefix and no escape stop here.
3. A lazy token DFA (`dfa.rs`, built per thread and context, one table
   lookup a token; the first token, the escape and the end have tables of
   their own) reads a superset of the rules' language (`{kind}` as
   `kind ...`; `whole`, `balanced` and `bytes` left out) and tells whether
   any rule may match. Only then a Pike VM runs all rules of the context in
   one pass over the tokens: threads are NFA states, deduplicated per
   token, so the cost is `O(tokens x pattern states)`. `{kind}` jumps to
   after the group's close (a pending-thread queue ordered by token
   index); `{kind P}` is decided once per group (memoised) by a nested run
   of `P` over the interior.
4. Judge: in each context the first rule (spec order) that matches gives
   the finding; across contexts the highest tier wins, earlier contexts
   first.

### 1.6 Budgets and incomplete inspection

The engine follows the semantic engine's rule that no budget ends
inspection silently (waf/semantic-engine.md §3):

- `limit scan` bytes per window: a longer value is inspected as a head and
  a tail window of that size each, and `scan_bytes_truncated` is reported.
  The pilot's limit is 256 KiB (the hand-written LDAP and XPath analysers
  read 16 KiB windows, the source of most of their incomplete notices on
  benign traffic).
- `limit tokens` per window and context: past it the rest of that window is
  not matched and `token_budget` is reported; the end of the window (as
  many bytes as the token limit) is then read again on its own, so a
  payload behind many cheap tokens is still seen.
- `limit depth`: deeper groups are counted but not recorded; reported as
  `depth_budget`.
- Memory: one reusable scratch per thread, at most `limit tokens` tokens
  of 32 bytes (2 MiB at the pilot's 65,536) plus the VM's thread lists
  (pattern states) and one byte per token per `{kind P}` pattern.
- No other cap exists: the lexer and the VM are linear, so nothing needs a
  silent "first N" bound. Every reason reaches `IncompleteInspection` with
  the language, so `@detectSemantic incomplete=...` would treat it like
  any other analyser's.

### 1.7 Evidence

A finding carries the tier, the construct, the context (`value`,
`squote`, `bare`, ...) and the byte span of the match in the analysed
value (first to last matched token): exact, rather than the whole value.
The decode path is added by the semantic engine as for any analyser.

### 1.8 Plugin hook

For the corners regular tokens and modes cannot describe, a token may be
`plugin NAME`: the lexer calls a registered Rust function at that position
with the input and the previous token's text, and the function returns the
token's length (or none). Its contract: look at most at the bytes it
consumes plus a constant, so linearity holds. Intended uses: shell
here-document delimiters and quote removal, PostgreSQL `$tag$` strings,
MySQL `/*!50000` version comments, JavaScript regex-versus-division and
automatic semicolon insertion. LDAP and XPath need none.

## 2. Where it plugs in

- **`wafi-semantic`.** `declarative::SpecAnalyser` implements the
  semantic engine's `Analyser` trait (`maybe_matches`,
  `inspect_with_profile`), so a spec language can replace a hand-written
  one by changing its entry in the engine's analyser table
  (`ALL_ANALYSERS` in `crates/wafi-semantic/src/lib.rs`); the attribution
  order, `@detectSemantic langs=`, the single-language operators
  (`@detectLDAP`, `@detectXPath`), the `TX.0`–`TX.5` captures and the
  `incomplete=` policy do not change. Not done yet: the table still holds
  the hand-written `LdapAnalyser` and `XPathAnalyser`.
- **`wafi-inspect` stages** (planned). The semantic stage would read
  values from the request model and decode them with the semantic
  engine's own decoder. The byte-class presence would join the model's per-value
  profile, computed once and shared by every spec language, and
  `Stage::cost` could use the derived prefilter (a value that no rule's
  bytes allow costs nothing). Findings map one-to-one: kind = construct,
  tier and evidence span
  ([performance/architecture.md](../performance/architecture.md) §4 and §9).
- **Crate layout.** The engine is a crate of its own, `crates/wafi-grammar`:
  language-agnostic, no dependencies, `#![forbid(unsafe_code)]`. Keeping it
  out of `wafi-semantic` enforces the point of the design (no language code
  in the engine), lets other inspectors use it (response-side leak grammars,
  LLM tool-call arguments), and gives it fuzz targets of its own. The specs
  and the adapter live in `wafi-semantic`, which depends on it.

| File | Holds |
| --- | --- |
| `crates/wafi-grammar/src/spec.rs` | the spec parser |
| `crates/wafi-grammar/src/regex.rs` | token regular expressions to NFA and DFA |
| `crates/wafi-grammar/src/compile.rs` | lexer tables, the pattern automaton, the linear-time check, the search plan |
| `crates/wafi-grammar/src/literal.rs` | the literal prefilter (Aho-Corasick) |
| `crates/wafi-grammar/src/gate.rs` | the flattened byte-class and literal gate |
| `crates/wafi-grammar/src/dfa.rs` | the lazy token DFA in front of the Pike VM |
| `crates/wafi-grammar/src/lib.rs` | `Spec`, `SpecSet`, matching, windows and budgets |
| `crates/wafi-semantic/src/declarative.rs` | the adapter (`SpecAnalyser`, `inspect_all`) |
| `crates/wafi-semantic/specs/ldap.wsg`, `xpath.wsg` | the pilot's specs |

## 3. Security properties

1. **Linear time, proved at load.** Lexing is `O(N(1+K))` with `K`
   checked at compile time; matching is `O(T x S)` (`S` pattern states, at
   most a few hundred); `{kind P}` interiors are decided once per group per
   pattern. Group depth is bounded and iterative; nothing recurses on the
   input. `crates/wafi-grammar/tests/engine.rs` and
   `crates/wafi-semantic/tests/it/declarative.rs` check on pathological
   inputs, on a 2 MiB stack, that twice the input takes at most 3.5 times
   the time (linear, with room for timing noise), and the spec compiler is
   fuzzed.
2. **No silent pass.** The only caps are the three `limit`s, each reported
   (§1.6). The prefilters are derived from the rules, never written by
   hand.
3. **No forgeable exemption.** The engine has no notion of "this looks
   like telemetry / binary / a header": a value is benign in a context
   because its tokens never escape, or because what follows the escape does
   not form a rule's structure. Both are properties of the bytes the
   attacker would have to send to attack, so padding or wrappers cannot
   turn an attack into a pass: a wrapper either leaves the attacking tokens
   intact (still matched) or changes the structure (no longer an attack in
   that language).
4. **Specs are trusted, values are not.** Specs ship with the binary; a
   malformed spec is a load error, never a panic at request time. The spec
   compiler is still fuzzed, because a future per-site spec would make it
   an input.

## 4. Performance targets

Per AGENTS.md §2, a replacement must be no slower in every measured case:
instructions per value (callgrind, portable path) at most the hand-written
analyser's on attack values and on hard benign values, including the
prefilter pass. The design's levers: the derived prefilter rejects most
values with a few mask tests; the lexer is one table lookup per byte; the
VM only runs on values that pass; scratch buffers are reused across values
(no allocation per value once warm). Contexts multiply lexing (C contexts
read the value C times), so specs should keep contexts few, and the
derived prefilter is computed per context as well.

## 5. Migration plan

Order by benefit (lines of Rust retired and recall/FPR at stake) against
risk (how much is context-sensitive):

1. **LDAP, XPath** (the pilot; `ldap.rs` and `xpath.rs`, 1,041 lines).
2. **NoSQL query operators, template engines** (`template/` is about
   2,200 lines over 13 dialects: dialects are where data wins most),
   **code** (PHP, Python, ... call forms).
3. **SQL** (`sql/`, about 2,100 lines): dialects as spec overlays (MySQL,
   PostgreSQL, MSSQL, Oracle, SQLite), plugins for `$tag$` and `/*!`
   comments.
4. **Shell** (`shell/`, about 4,800 lines) and **XSS/JS** (`xss/` and
   `js/`, about 5,500 lines): the HTML5 tokenizer as modes; plugins for
   here-documents, quote removal and semicolon insertion.

(Line counts with comments and tests in the files, 2026-12-30.)
5. Not grammar problems, kept hand-written: `path` (normalisation),
   `ssrf` (URL parse and IP spellings), `deser` (binary format sniffing),
   `decode`, `context`.

Gate per language, on tuning data only (never a locked holdout): recall on
the language's attack rows at least the hand-written analyser's; requests
flagged on `benign_hard` and `benign_full` at most the hand-written's;
instructions per value at most; the analyser's existing tests and the
padding and exemption invariants (`tests/it/budget_and_exemption_invariants.rs`) pass against
the spec; 10 minutes of fuzzing clean; disagreements listed and read.
Then detect mode (shadow, waf/semantic-engine.md §6.3) before the
hand-written code is deleted.

## 6. Risks

- **Expressiveness.** The hand-written analysers hold many tuned
  heuristics (symbol-soup checks, value length caps, first-occurrence
  scans). A spec can express token shapes, sets, contexts and tree
  queries, not arbitrary counting; some heuristics will not carry over and
  the FPR must be won back structurally. The pilot measures exactly this.
- **DFA size.** Case-insensitive keyword sets and `.*` can blow up subset
  construction; the compiler caps states per mode and reports.
- **Constant factor.** The VM costs `S` per token; large languages (SQL,
  JS) need rule indexing by first token (one table lookup decides which
  rules may start at a token) before they can beat the hand-written code.
- **Spec bugs are silent misses.** Mitigated by the `expect` corpus in
  every spec, the derived prefilter, the parity gate and fuzzing.
- **Context-sensitive corners** (shell, SQL dialects, JS) need plugins;
  if plugins grow large, the gain shrinks. The pilot does not test this.

## 7. Pilot results (2026-12-30, retired Dev corpus)

These figures were measured on the Dev slices of the retired Dev/Holdout
corpus (waf/semantic-engine.md §11.1), with the specs as they were then
(commits 3b45b3d to b431d2c); the specs have been hardened since. The
current baseline of the semantic engine, on wafi-datasets `val`, is in
[evaluation.md](../benchmarks/evaluation.md), "Baseline on wafi-datasets"; the pilot
has not been measured there.

### 7.1 What was built

| Part | Where | Size at the pilot | Size now |
| --- | --- | --- | --- |
| Engine | `crates/wafi-grammar` | 3,400 lines of code, written once; `tests/engine.rs` | 4,888 lines with comments (`dfa.rs` and `gate.rs` added by the CPU work) |
| LDAP | `crates/wafi-semantic/specs/ldap.wsg` | 137 lines: 13 rules, 28 corpus lines | 161 lines: 17 rules, 41 corpus lines |
| XPath | `crates/wafi-semantic/specs/xpath.wsg` | 125 lines: 12 rules, 25 corpus lines | 170 lines: 13 rules, 55 corpus lines |
| Adapter | `crates/wafi-semantic/src/declarative.rs` | 120 lines, shared by every spec | 291 lines with tests |
| Checks | `crates/wafi-semantic/tests/it/declarative.rs`; fuzz targets `grammar_spec`, `grammar_match` | | |
| Tools | `crates/wafi-semantic/examples/spec_cost.rs` (callgrind per value), `crates/wafi-modsec/examples/semantic_spec_parity.rs` (parity on a corpus) | | |

The hand-written analysers are 574 (`ldap.rs`) and 467 (`xpath.rs`)
lines of Rust. The specs replace them with 60 (LDAP) and 80 (XPath) lines
of grammar and rules, not counting comments and the test corpus; nothing in
the engine knows either language.

### 7.2 Detection: pilot against the hand-written analysers

`semantic_spec_parity` runs both analysers on exactly the same inputs:
every field `semantic_eval` extracts with the production request parser,
raw and decoded (`wafi_semantic::decode`, default budgets). A request
counts when any value has a finding at Medium or above. Dev only, final
pilot specs, on the build VM (an Azure Xeon 8370C, docs/development/build-and-rigs.md),
2026-12-30:

| Dev slice | requests | LDAP hand-written (M+ / H) | LDAP pilot | XPath hand-written | XPath pilot |
| --- | ---: | ---: | ---: | ---: | ---: |
| `attacks_in_scope` | 176,660 | 49 / 49 | 49 / 49 (the same 49) | 0 / 0 | 2,406 / 2,406 |
| `attacks_out_of_scope` | 23,449 | 27 / 26 | **34 / 33** (+7, none lost) | 18 / 16 | **41 / 39** (+23, none lost) |
| `benign_hard` | 272,340 | 4 / 4 | **3 / 3** (all also hand-written) | 1 / 1 | **0 / 0** |
| `benign_full` | 876,585 | 4 / 4 | **3 / 3** (all also hand-written) | 2 / 2 | **1 / 1** (also hand-written) |
| incomplete, no finding: `benign_hard` | | 1,345 | 242 | 1,659 | 108 |
| incomplete, no finding: `benign_full` | | 3,128 | 391 | 3,624 | 169 |

Rows labelled for the language (`orig_class` LDAP or XPath, in
`attacks_out_of_scope`) and the PayloadsAllTheThings LDAP payloads
(`patt-ldap.txt`):

| Set | n | hand-written | pilot |
| --- | ---: | ---: | ---: |
| LDAP-labelled requests | 42 | 23 | **26** |
| XPath-labelled requests | 27 | 17 | **26** |
| PayloadsAllTheThings LDAP payloads | 46 | 17 | 17 |

What the differences are:

- **LDAP, gained:** seven requests, six of them CVE-2024-37393 (SecurEnvoy,
  `USERID:*)(sAMAccountName=*\nMEMBEROF:Domain Users`). The hand-written
  analyser refuses a newline inside an assertion value; RFC 4515 allows
  it, and the spec follows the RFC. The seventh is an Active Directory
  extensible match, `*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))`,
  which the spec reads as RFC 4515 writes it (`attr:rule:=value`).
- **XPath, gained:** 23 requests. Two are `x' or name()='username' or
  'x'='y`: the hand-written rule (`or name()=`) would match it, but the
  analyser's hand-written prefilter needs a `/`, `:` or bracket in the
  value and drops it first, the kind of silent miss a derived prefilter
  cannot have. The rest are breakouts from a string the hand-written
  analyser has no rule for, found by the quoted contexts' rules (after the
  escape: `or`/`and` and a library function, a path or a string
  comparison, or a predicate): `' or '1'='1`, `" or "x"="x`,
  `' or number(//user[1]/id)>0 or 'a'='b`,
  `admin'[not(contains(.,'")) or 'a'='a`, an injected JWT `kid`. Of the 27
  XPath-labelled values, 26 are found alone; the 27th is entity-encoded and
  found once decoded. The string-comparison rule also matches 2,406 SQL
  injection requests of `attacks_in_scope` (`' or '1'='1` is an XPath
  injection too); the semantic engine names them SQL by its attribution
  order (`DETECT_ORDER`).
- **False positives:** every pilot-only benign hit in the first runs was
  telemetry symbol soup (Akamai `sensor_data`) or a decoded binary value.
  Each was removed by a rule about the language, not about the traffic:
  LDAP values are UTF-8 (binary data is no filter); a NUL truncation needs
  two `)` (with one, what remains of the host filter no longer parses); an
  attribute description ends in a letter, digit or hyphen (RFC 4512:
  `IdBoc;` is none); an injected wildcard item that closes itself holds at
  most a few other punctuation bytes a word (such a value asserts a string
  no entry holds); XPath functions come from the XPath function library. A
  rule that flagged any complete item after a breakout (`x)(adminCount=1)`)
  found two more attacks but ten soup values and was dropped.
- **Incomplete notices** (requests with no finding but an incomplete
  inspection) fall by an order of magnitude: the analysers read 16 KiB
  windows, the specs 256 KiB, and lexing is linear.

### 7.3 The analysers' tests and the invariants

`tests/it/declarative.rs`, against the pilot:

- every LDAP and XPath row of `tests/it/framework.rs` and
  `tests/it/robustness.rs` (detected and benign), and the soup rows of
  `telemetry_soup_is_rejected_by_structure` (`tests/it/budget_and_exemption_invariants.rs`):
  all pass;
- padding: six samples x 15 paddings x 17 lengths (0 to 300 KB) are never
  a silent clean pass (padding glued to a word that changes the sample, as
  `aancestor::*`, is skipped as in `tests/it/budget_and_exemption_invariants.rs`);
- forged exemptions: PDF/ZIP/PNG/GZIP headers, control bytes, symbol soup
  on one or both sides, CSP text in front of a High sample leave it High.
  The one skip: `*))%00` behind bytes that are not UTF-8, where the
  truncation no longer bypasses anything (as a path behind a NUL is no
  traversal);
- 21 pathological inputs at 64 and 128 KiB on a 2 MiB stack: twice the
  input takes at most 3.5 times the time.

### 7.4 CPU: instructions per value

`spec_cost` under callgrind on the build VM's toolchain (portable path;
two passes minus one, so loading is excluded). The `req_*` sets are every
value and decoded variant of the first 3,000 requests of each Dev slice
(what the engine sees per request); `benign_hard values` is a
syntax-heavy set (the first 20,000 Dev values with attack-like syntax, up
to 16 KiB each). The hand-written analysers read a `ByteProfile` and the
pilot a byte-class `Presence`; each is computed once per value and shared
by every language, so it is listed apart:

| Values | n | LDAP hand-written | LDAP pilot | XPath hand-written | XPath pilot | `ByteProfile` | `Presence` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `req_benign_full` | 8,258 | 53 | 507 | 632 | 1,283 | 213 | 186 |
| `req_benign_hard` | 35,704 | 43 | 215 | 194 | 1,123 | 170 | 149 |
| `req_attacks_in_scope` | 14,649 | 85 | 342 | 208 | 1,754 | 117 | 96 |
| `benign_hard` values (syntax-heavy) | 20,000 | 7,282 | 41,139 | 45,415 | 191,256 | 3,759 | 3,428 |
| `by_lang` attack values (all languages) | 84,283 | 658 | 902 | 1,557 | 11,410 | 480 | 354 |

The pilot cost more on every set: 1.4 to 10 times the hand-written
analyser per value. In absolute terms it is small next to the engine:
LDAP and XPath together cost about 1,800 instructions per realistic
`benign_full` value against 685 (a request has 2.75 values on average),
where the whole `semantic_eval` evaluator (request parsing and all 13
analysers) spends about 240,000 per `benign_hard` request. Where it went,
from callgrind's function profiles:

- The hand-written analysers reject almost every value from the byte
  profile alone (LDAP needs a parenthesis together with `=`, a letter
  and one of `|&!*%\` or NUL, or similar), then scan for a two-byte
  trigger (`)(`, `(&(`) and parse only there.
- The pilot's byte-class prefilter cannot express adjacency, so it
  passes more often (a parenthesis and a `%` let the NUL-truncation rule
  through), and the literal prefilter's pass (`)(`, `))`, `(&(`, the
  XPath function names) runs on about a third of realistic values: about
  220 of LDAP's 500 instructions, the per-rule checks most of the rest.
- A value that passes both is lexed whole, once per context: XPath has
  three (bare, inside `'`, inside `"`), and the common function names
  (`name`, `count`, `true`) let most JSON and script values through. On
  the syntax-heavy set, lexing was a third of the cost and the Pike VM
  two thirds.

On the way from 76 times to these figures (the first complete pilot cost
162,000 instructions per attack value for LDAP and XPath together), the
changes kept were: rules split by where they start, first-step dispatch
by token kind and set word, the `@ ...` rewrite, set membership looked up
once per token, DFA run acceleration, the literal prefilter (with finite
token patterns, case folding and a first-byte skip), bytes every token of
a kind contains, per-rule checks folded into one mask, and a 64-class
presence (it costs less than the `ByteProfile`). The spec's 256 KiB
window against the analysers' 16 KiB makes no difference on these sets
(their values are shorter); it only removes incomplete notices.

#### 7.4.1 After the CPU work (2026-12-30, same harness)

`spec_cost` under callgrind on the same value sets (local toolchain,
portable path; about 2% run-to-run spread from the token DFA's hash
seeds). "Together" is both languages through `declarative::inspect_all`
(one gate and one literal scan per value, as the engine would run them);
"alone" each language with its own gate and scan. Hand-written as in
§7.4; per request is per value times the set's values per request (2.75,
11.9 and 4.88):

| Values | hand-written LDAP+XPath | pilot LDAP+XPath | now, together | now, LDAP alone | now, XPath alone |
| --- | ---: | ---: | ---: | ---: | ---: |
| `req_benign_full` | 681 | 1,790 | **532** | 434 | 629 |
| `req_benign_hard` | 238 | 1,338 | 465 | 240 | 557 |
| `req_attacks_in_scope` | 291 | 2,096 | 855 | 309 | 881 |
| `benign_hard` values (syntax-heavy) | 52,694 | 232,395 | 128,594 | 38,276 | 95,426 |
| `by_lang` attack values | 2,132 | 12,312 | 4,082 | 741 | 4,111 |
| per `benign_full` request | 1,875 | 4,928 | **1,464** | | |
| per `benign_hard` request | 2,832 | 15,922 | 5,534 | | |
| per `attacks_in_scope` request | 1,421 | 10,235 | 4,175 | | |

What did it, in order of effect: the lazy token DFA in front of the Pike
VM (the VM had cost about 800 instructions a token on the `...` rules);
the flattened gate (eight table lookups for up to 64 checks, one lookup
per string found); one literal scan for both languages on a branch-light
automaton; `whole` rules anchored at the first token; the per-rule token
gate; lexing that stops a few tokens after the escape when only
escape-anchored bounded rules can match (XPath's `' or ...`); lexer runs
found eight bytes at a time.

Verdicts: every finding (tier, construct, context, span) was the same as
the pilot's on all six value sets, per spec and together, and
`semantic_spec_parity` on the four Dev slices (through `inspect_all`)
gave the §7.2 table exactly, request for request; the only change was two
fewer incomplete notices without a finding on `benign_full` XPath (169 to
167): values whose only possible rules were read to their end a few
tokens after the escape, so the token budget was no longer reached.

Not reached: `req_benign_hard` and `req_attacks_in_scope` are about 2x
and 3x the hand-written analysers, the syntax-heavy set 2.4x and the
attack values 1.9x. Where it goes on `req_benign_hard` (465): the gate
about 90 and the literal scan about 110 (8 instructions a byte on the
quarter of values whose byte classes pass); lexing and the token DFA
about 255. On the syntax-heavy set lexing is about half: the three XPath
contexts each lex most values whole (the unanchored rules pass their
literal prefilter on most script and JSON values), at 10 to 15
instructions a byte plus 30 to 60 a token. The hand-written analysers
reject from the `ByteProfile` and then scan for a two-byte trigger,
which is cheaper than any lexing.

### 7.5 Fuzzing

`fuzz/run.sh` on the build VM, 600 s per target with 4 processes each,
on the final pilot code: `grammar_spec` (the spec compiler on any text,
then the compiled spec on a value) 392,358 runs, `grammar_match` (the
shipped specs on any bytes) 1,403,729 runs, no failure. Both compare
every verdict with and without the derived prefilters and check spans;
`grammar_match` also checks the padding invariant. The one failure found
was in the target: it applied the padding invariant to the
PayloadsAllTheThings probe `*()|&'`, a rule anchored at the value's start
that no padded value can match (fixed as in `tests/it/budget_and_exemption_invariants.rs`: a
sample counts only if it is still found behind a short padding).

After the CPU work (§7.4.1), on a shared 8-core machine (3 processes a
target, 600 s each): `grammar_match` 594,000 and `grammar_spec` 530,000
runs before the per-rule gate, 128,000 and 110,000 runs on the final
code; no failure. `grammar_match` now also checks that both languages
together find what each finds alone with the VM only (no prefilter, no
token DFA). Its first run stopped on two values that differed only in an
incomplete notice (a depth-budget value no rule can match, reported by
the VM-alone run and not by the gated one): a false alarm of the new
check, which now compares findings.

The linear-time check rejected one of the pilot's own token patterns
while it was written: an extensible-match operator
`(:dn)?(:[0-9A-Za-z.-]+)?:=` reads `:aaaa...` to the end without a match;
split into a `:` token and the `:=` operator, it loads.

## 8. Conclusion and recommendation

| Question | Answer (pilot, Dev) |
| --- | --- |
| Recall | Matches or beats: no attack request lost on any Dev slice, LDAP +7 and XPath +23 requests on `attacks_out_of_scope`, 26 of 27 labelled XPath values alone. |
| False positives | Better: `benign_hard` LDAP 4 to 3 and XPath 1 to 0 requests, `benign_full` LDAP 4 to 3 and XPath 2 to 1; no benign request is flagged by the pilot alone. |
| CPU | Not yet: after the CPU work (§7.4.1) both languages together cost less on realistic `benign_full` values (532 against 681 instructions a value, 1,464 against 1,875 a request) but still 1.9 to 3 times as much on the other sets. AGENTS.md §2 asks a replacement to be no slower anywhere. |
| Cost of a language | 60 to 80 lines of grammar and rules and a corpus per language, against 470–570 lines of Rust; every rule change was a spec edit, and the linear-time check, the derived prefilters, the incomplete reporting and the evidence spans came with the engine. |

**Recommendation: go for the engine, no-go yet for migrating languages.**
The model holds: the Su-Wassermann contexts found real attacks the
hand-written code missed, every false positive was removed by a rule
about the language, and a new language costs a spec instead of a parser.
But the CPU gate is not met. Before the next language, in this order:

1. One literal scan for all spec languages together and the per-rule
   byte-class checks of all languages flattened into a few mask tests, so
   a value no rule of any language can match costs a few instructions.
   **Done** (`SpecSet`, `gate.rs`; §7.4.1).
2. Lex only where a match can be: spec-declared synchronisation points
   (tokens after which the lexer state is known, such as LDAP's `)(` in
   filter mode), so a context is lexed in windows around literal hits
   rather than whole. On the syntax-heavy set, the 890 of 20,000 values
   with an LDAP literal hold 5.97 MB; windows of 64 bytes before and 256
   after each hit hold 0.45 MB, 13 times less to lex. XPath's contexts
   need it most, and its quote parity makes a sync point hard to declare.
3. A lazy token-level DFA for the unanchored rules instead of the Pike VM.
   **Done** as a filter in front of the VM (`dfa.rs`; §7.4.1); the VM
   still decides the values the DFA lets through.
4. A cheaper literal scan (fewer, rarer strings: most of XPath's are
   common words such as `name`, `count`, `true`) and a lexer table layout
   with premultiplied states and accept/acceleration by state range.
5. The `Presence` in the `wafi-inspect` request model next to the
   `ByteProfile` (or replacing it), computed once per value.

Gate for each step: instructions per value on the `req_*` sets at most
the hand-written analysers'. Then template engines (13 dialects in about
2,200 lines of Rust: the most code per detected construct) as the first
migration, with the gates of §5.

## 9. Re-measured on wafi-datasets: frozen (2027-01-01)

The §5 gate, applied with today's hand-written analysers as the baseline,
on the `val` split of wafi-datasets snapshot `20261230_v2.1` (the revision
in `scripts/waf/baseline.json`). This replaces the recommendation of §8.

### 9.1 Detection

`semantic_spec_parity`: requests with a finding at Medium or above.

| `val` slice | requests | LDAP hand-written | LDAP pilot | XPath hand-written | XPath pilot |
| --- | ---: | ---: | ---: | ---: | ---: |
| `attacks_in_scope` | 30,889 | 51 | 51 (the same) | 25 | 784 (all 25, and 759 more) |
| `attacks_out_of_scope` | 3,383 | 1 | 5 | 0 | 9 |
| `benign_hard` | 34,217 | 0 | 0 | 0 | **23** |
| `benign_full` | 106,525 | 0 | 0 | 0 | **30** |
| incomplete, no finding: `benign_full` | | 289 | 12 | 370 | 20 |

Of the labelled rows in `attacks_in_scope`, LDAP finds 30 of 35 either way;
XPath 14 of 20 hand-written and 15 with the pilot. The 759 extra XPath
hits sampled are quote break-outs of SQL injections
(`' or '5902'='5902'`), which the engine already reports as SQL.

The 30 benign requests only the XPath pilot flags are false positives:
support tickets that quote `' OR 1=1--` in prose, telemetry blobs
(`sensor_data`-like symbol soup) and a regular expression inside
configuration JSON.

### 9.2 Instructions per value

`spec_cost` under callgrind, `WAFI_SIMD=portable`, two passes minus one.
The `req_*` sets are every value and decoded variant of the first 3,000
requests of each slice; the syntax-heavy set is 20,000 `benign_hard` values
of up to 16 KiB holding at least two bracket, quote or operator bytes.
"Both" is the two languages as the engine would run them.

| Values | n | LDAP hand / pilot | XPath hand / pilot | Both hand / pilot |
| --- | ---: | ---: | ---: | ---: |
| `req_benign_full` | 414,778 | 181 / 286 | 531 / 2,628 | 713 / 2,544 |
| `req_benign_hard` | 418,560 | 180 / 285 | 534 / 2,677 | 716 / 2,593 |
| `req_attacks_in_scope` | 80,367 | 75 / 239 | 276 / 1,050 | 352 / 972 |
| syntax-heavy | 20,000 | 2,049 / 1,626 | 7,052 / 29,275 | 9,104 / 29,257 |

The pilot's `Presence` (288 to 298 on the `req_*` sets) would be computed
beside the `ByteProfile` (314 to 341), which the other analysers still need.

### 9.3 Decision

**Freeze.**

- XPath fails both gates: benign requests flagged that the hand-written
  analyser passes, and 3.8 to 5 times the instructions.
- LDAP passes the detection gate (nothing lost, 4 more on
  `attacks_out_of_scope`, no false positive) and fails the CPU gate: 1.6
  times the instructions on benign request values and 3.2 times on attack
  values, cheaper only on the syntax-heavy set. It is not switched
  (AGENTS.md §2: no slower in any measured case).

The crate, the two specs, their tests and the fuzz targets stay and keep
passing; no further language is migrated, and new attack classes are
written by hand. Reopen when a spec is at or below the hand-written cost on
every set of 9.2 with no new false positive.

