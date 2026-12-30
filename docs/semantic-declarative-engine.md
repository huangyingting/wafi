# A declarative, grammar-driven semantic engine (design and pilot)

`crates/wafi-semantic` has 13 hand-written analysers (`sql/`, `shell/`,
`xss`, `path`, `lookup`, `template/`, `nosql/`, `ssrf`, `xml/`, `deser`,
`ldap`, `xpath`, `code`): about 24,000 lines of Rust, each with its own
lexer, parser, budgets, exemptions and tests. Every new language or dialect
is another few hundred to two thousand lines of security-critical code, and
every engine-wide rule (#157 linear time, #158 no silent budget, #159 no
forgeable exemption, #161/#167 one decoding) has to be re-proved in each of
them. This document proposes one engine, written once, that reads each
language as data, and reports on a pilot that implements it for LDAP and
XPath beside the hand-written analysers.

Related: [waf-semantic-engine.md](waf-semantic-engine.md) (the current
engine), [performance-architecture.md](performance-architecture.md) §4 and
§9 (`wafi-inspect` IR, stages, cascade), issues #156–#167, #171, #116.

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

### 1.2 What a language spec contains

A spec is a text file (`crates/wafi-semantic/specs/<lang>.wsg`), compiled
when the engine starts. It holds:

| Section | Meaning |
| --- | --- |
| `language`, `limit` | name; per-window scan bytes, token budget, group depth |
| `set` | named word sets (`known_attr`, function names), optionally case-insensitive |
| `mode` + `token` | the lexer: token definitions per lexer mode, as literals or regular expressions; a token may open or close a named group (`open paren`, `close squote`), switch mode (`-> value`) or be skipped (whitespace) |
| `context` | where a value can land: a start mode and the groups already open (`context squote mode sq stack bracket squote`) |
| `def` | named sub-patterns (`<item>`), expanded at compile time, no recursion |
| `rule` | tier, construct name, contexts, optional conditions, and a pattern |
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

Rule conditions: `whole` (the match covers the whole stream),
`balanced` (no group left open or closed twice), `bytes "..."` (the value
contains one of these bytes; a cheap presence test).

### 1.3 Worked example (from `specs/ldap.wsg`)

```
language ldap
limit scan 262144
limit tokens 65536
limit depth 32

set known_attr ci uid cn sn ou dc dn o c mail email objectclass userpassword ...

# Inside an assertion value: up to the `)` that ends the item (RFC 4515).
mode value
token rparen ")"                       close paren -> filter
token vbad   "("
token star   "*"
token nul    /\x00|%00|\\x00|\\00/i
token hex    /\\[0-9A-Fa-f][0-9A-Fa-f]/
token space  / +/
token vword  /[^()*\\\x00 %]+|%|\\/

mode filter
token lparen "("                        open paren
token rparen ")"                        close paren
token and "&"
token or "|"
token not "!"
token op /[~<>:]?=/                     -> value
token attr /[A-Za-z][A-Za-z0-9;.\-]*|[0-9]+\.[0-9]+(\.[0-9]+)+/
...

context value mode value stack paren    # the value lands in `(attr=` ... `)`
context bare  mode filter               # the value is a whole filter

def v     = (vword | star | hex | space)*
def item  = lparen attr op <v> (rparen | $)

# RFC 4526 absolute filter after breaking out of the item: `admin)(&)`, `*)(&`.
rule high ldap.filter_injection in value = @ ... rparen lparen (and | or) (rparen | $)
...
expect high ldap.filter_injection "admin)(&)"
expect none "hello (world)"
```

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
   unterminated alternative such as `/\*.*(\*\/)?/`). K is 4 bytes
   for the pilot's LDAP spec (59 lexer states, 1,137 pattern states) and
   2 for XPath (123 and 375).
3. **Patterns.** Every rule (and every `{kind P}` interior) becomes a
   Thompson NFA over token predicates, all rules of a language in one
   automaton with one accepting state per rule.
4. **Prefilters, derived.** Two, both computed from the rules, never
   written by hand, so neither can drop a value a rule would match (the
   fuzz targets compare every verdict with and without them):
   - *Byte classes.* For each rule, the token kinds every match must
     contain, mapped to the bytes that can start them and the bytes every
     token of the kind contains (`=` for LDAP's filter types, the letters
     all of a set's words share); a rule needs one byte of each set,
     folded into one mask test for the single classes. Checked against a 64-bit presence of byte classes
     (NUL, controls, `\t`, `\n`, `\r`, space, each ASCII punctuation
     byte, digits, non-ASCII, letters in case pairs), one table lookup a
     byte, shared by every spec. A rule in a context that opens groups
     also needs a byte that can start the escape.
   - *Literals.* For each rule, the strings every match must contain: a
     kind whose tokens are all literals or a finite regular expression
     (`(`, `//`, the axis names), a set's words, a pattern text, and, in
     a spec with no skipped tokens (consecutive tokens are consecutive
     bytes), the concatenation of consecutive such elements (`)(&`,
     `))`). At most 127 strings an automaton; one Aho-Corasick pass
     (case-insensitive, which only finds more) tells which occur. The
     automaton's states that end a string are numbered last and its rows
     are indexed by a `u16`, so a byte costs a class lookup, a transition
     and one comparison, with no bounds check.
   - *Flattened.* The (context, rule) requirements of every spec are
     deduplicated into checks, a check that a weaker one of the same
     (context, rule) pairs implies is dropped, and up to 64 checks are
     decided together by eight lookups on the presence (per presence
     byte: the checks one of whose classes it lacks, and per class set the
     checks it has none of) and one lookup per string the scan found. The
     result names the (context, rule) pairs that can match.
   - *Tokens.* Per rule, the token kinds and set words every match must
     contain; after lexing a context, the VM runs only when the tokens
     seen cover those of some rule the other prefilters let through.
   - *Bounded.* When the only rules of a context that can match start at
     the escape and read at most `n` tokens (no repetition, `...` or
     group, no `whole` or `balanced`), lexing stops `n` tokens after the
     escape (XPath's `' or ...` rules).
   - A `SpecSet` judges several specs together: one presence gate and
     one literal scan per value for all of them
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
   run in a tight loop.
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
   any rule may match. Only then:
   a Pike VM runs all rules of the context in one pass over the tokens:
   threads are NFA states, deduplicated per token, so the cost is
   `O(tokens x pattern states)`. `{kind}` jumps to after the group's close
   (a pending-thread queue ordered by token index); `{kind P}` is decided
   once per group (memoised) by a nested run of `P` over the interior.
4. Judge: in each context the first rule (spec order) that matches gives
   the finding; across contexts the highest tier wins, earlier contexts
   first.

### 1.6 Budgets and incomplete inspection (#158)

- `limit scan` bytes per window: a longer value is inspected as a head and
  a tail window of that size each, and `scan_bytes_truncated` is reported.
  The pilot's limit is 256 KiB (the hand-written LDAP/XPath read 16 KiB,
  which is where most of `benign_hard`'s incomplete notices come from, see
  waf-semantic-engine.md).
- `limit tokens` per window and context: past it the rest of that window is
  not matched and `token_budget` is reported.
- `limit depth`: deeper groups are counted but not recorded; reported as
  `depth_budget`.
- Memory: one reusable scratch per thread, at most `limit tokens` tokens
  of 32 bytes (2 MiB at the pilot's 65,536) plus the VM's thread lists
  (pattern states) and one byte per token per `{kind P}` pattern.
- No other cap exists: the lexer and the VM are linear, so nothing needs a
  silent "first N" bound. Every reason reaches `IncompleteInspection` with
  the language, so `@detectSemantic incomplete=...` treats it like any
  other analyser's.

### 1.7 Evidence

A finding carries the tier, the construct, the context (`value`,
`squote`, `bare`, ...) and the byte span of the match in the analysed
value (first to last matched token). The span is exact rather than
"the whole value", which #167 asked for; the decode path is added by the
existing engine as today.

### 1.8 Plugin hook

For the corners regular tokens and modes cannot describe, a token may be
`plugin NAME`: the lexer calls a registered Rust function at that position
with the input and the previous token's text, and the function returns the
token's length (or none). Its contract: look at most at the bytes it
consumes plus a constant, so linearity holds. Intended uses: shell here-doc
delimiters and quote removal, PostgreSQL `$tag$` strings, MySQL `/*!50000`
version comments, JavaScript regex-versus-division and ASI. LDAP and
XPath need none.

## 2. Where it plugs in

- **`wafi-semantic`.** `declarative::SpecAnalyser` implements the existing
  `Analyser` trait (`maybe_matches`, `inspect_with_profile`), so a spec
  language is a drop-in for the `ALL_ANALYSERS` table, `DETECT_ORDER`,
  `@detectSemantic langs=` and the single-language operators
  (`@detectLDAP`, `@detectXPath`). Migrating a language changes one table
  entry; the operators, `TX.0..TX.5` captures and `incomplete=` policy do
  not change.
- **`wafi-inspect` stages.** The semantic stage reads values and their
  decoded variants from the IR (one decoding, #161/#167). The byte-class
  presence joins the IR's per-value profile, computed once and shared by every spec
  language; `Stage::cost` can use the derived prefilter (a value that no
  rule's bytes allow costs nothing). Findings map one-to-one: kind =
  construct, tier, evidence span and decode path.
- **Crate layout.** The engine is a crate of its own, `crates/wafi-grammar`:
  language-agnostic, no dependencies, `#![forbid(unsafe_code)]`. Keeping it
  out of `wafi-semantic` enforces the point of the design (no language code
  in the engine), lets other inspectors use it (response-side leak grammars,
  LLM tool-call arguments), and gives it fuzz targets of its own. The specs
  and the adapter live in `wafi-semantic`, which depends on it.

## 3. Security properties

1. **Linear time, proved at load.** Lexing is `O(N(1+K))` with K checked at
   compile time; matching is `O(T x S)` (`S` pattern states, at most a
   few hundred); `{kind P}` interiors are decided once per group per
   pattern. Group depth is bounded and iterative; nothing recurses on the
   input. `wafi-grammar/tests/engine.rs` and
   `wafi-semantic/tests/declarative.rs` check 2x growth on pathological
   inputs on a 2 MiB stack, and the spec compiler is fuzzed.
2. **No silent pass.** The only caps are the three `limit`s, each reported
   (§1.6). The prefilter is derived from the rules, never written by hand.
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
analyser's on Dev attack values and on `benign_hard` values, including the
prefilter pass. The design's levers: the derived prefilter rejects most
values with a few mask tests; the lexer is one table lookup per byte; the
VM only runs on values that pass; scratch buffers are reused across values
(no allocation per value once warm). Contexts multiply lexing (C contexts
read the value C times), so specs should keep contexts few and the
derived prefilter is computed per context as well.

## 5. Migration plan

Order by benefit (lines of Rust retired and recall/FPR at stake) against
risk (how much is context-sensitive):

1. **LDAP, XPath** (pilot; 1,037 lines of Rust).
2. **NoSQL query operators, template engines** (`template/` is 1,959 lines
   over 13 dialects: dialects are where data wins most), **code** (PHP,
   Python, ... call forms).
3. **SQL** (2,004 lines): dialects as spec overlays (MySQL, PostgreSQL,
   MSSQL, Oracle, SQLite), plugins for `$tag$` and `/*!` comments.
4. **Shell** (3,309 lines) and **XSS/JS** (3,946 lines): the HTML5
   tokenizer as modes; plugins for here-docs, quote removal, ASI.
5. Not grammar problems, kept hand-written: `path` (normalisation),
   `ssrf` (WHATWG URL parse and IP spellings), `deser` (binary format
   sniffing), `decode`, `context`.

Gate per language, all on Dev only: recall on the language's attack rows
at least the hand-written analyser's; requests flagged on `benign_hard`
and `benign_full` at most the hand-written's; instructions per value at
most; the analyser's existing tests and the #158/#159 invariants pass
against the spec; 10 minutes of fuzzing clean; disagreements listed and
read. Then shadow mode (#118) before the hand-written code is deleted.

## 6. Risks

- **Expressiveness.** The hand-written analysers hold many tuned
  heuristics (symbol-soup checks, value length caps, first-occurrence
  scans). A spec can express token shapes, sets, contexts and tree
  queries, not arbitrary counting; some heuristics will not carry over and
  the FPR must be won back structurally. The pilot measures exactly this.
- **DFA size.** Case-insensitive keyword sets and `.*` can blow up subset
  construction; the compiler caps states per mode and reports.
- **Constant factor.** The VM costs `S` per token; large languages (SQL,
  JS) will need rule indexing by first token (one table lookup decides
  which rules may start at a token) before they can beat the hand-written
  code.
- **Spec bugs are silent misses.** Mitigated by the `expect` corpus in
  every spec, the derived prefilter, the parity gate and fuzzing.
- **Context-sensitive corners** (shell, SQL dialects, JS) need plugins;
  if plugins grow large, the gain shrinks. The pilot does not test this.

## 7. Pilot results (2026-12-30, Dev only)

These figures were measured on the retired Dev/Holdout slices; the current baseline,
on wafi-datasets `train` and `val`, is in docs/evaluation.md ("Baseline on wafi-datasets").

### 7.1 What was built

| Part | Where | Size |
| --- | --- | --- |
| Engine | `crates/wafi-grammar` (`spec.rs`, `regex.rs`, `compile.rs`, `literal.rs`, `lib.rs`) | 3,400 lines of code, written once; `tests/engine.rs` |
| LDAP | `crates/wafi-semantic/specs/ldap.wsg` | 137 lines: 55 of tokens, contexts, defs and 13 rules; 28 corpus lines |
| XPath | `crates/wafi-semantic/specs/xpath.wsg` | 125 lines: 68 of tokens, contexts, defs and 12 rules; 25 corpus lines |
| Adapter | `wafi-semantic/src/declarative.rs` (`SpecAnalyser: Analyser`) | 120 lines, shared by every spec |
| Checks | `wafi-semantic/tests/declarative.rs`; fuzz `grammar_spec`, `grammar_match` | |
| Tools | `wafi-semantic/examples/spec_cost.rs` (callgrind per value), `wafi-modsec/examples/semantic_spec_parity.rs` (Dev parity) | |

The hand-written analysers are 570 (`ldap.rs`) and 467 (`xpath.rs`)
lines of Rust (492 and 417 without comments and blank lines). The specs
replace each with about 60 lines of grammar and rules plus their test
corpus; nothing in the engine knows either language.

### 7.2 Detection: pilot against the hand-written analysers

`semantic_spec_parity` runs both analysers on exactly the same inputs:
every field `semantic_eval` extracts with the production request parser,
raw and decoded (`wafi_semantic::decode`, default budgets). A request
counts when any value has a finding at Medium or above. Dev only. Final
specs, build VM, 2026-12-30:

| Dev slice | requests | LDAP hand-written (M+ / H) | LDAP pilot | XPath hand-written | XPath pilot |
| --- | ---: | ---: | ---: | ---: | ---: |
| `attacks_in_scope` | 176,660 | 49 / 49 | 49 / 49 (the same 49) | 0 / 0 | 2,406 / 2,406 |
| `attacks_out_of_scope` | 23,449 | 27 / 26 | **34 / 33** (+7, none lost) | 18 / 16 | **41 / 39** (+23, none lost) |
| `benign_hard` | 272,340 | 4 / 4 | **3 / 3** (all also hand-written) | 1 / 1 | **0 / 0** |
| `benign_full` | 876,585 | 4 / 4 | **3 / 3** (all also hand-written) | 2 / 2 | **1 / 1** (also hand-written) |
| incomplete, no finding: `benign_hard` | | 1,345 | 242 | 1,659 | 108 |
| incomplete, no finding: `benign_full` | | 3,128 | 391 | 3,624 | 169 |

Rows labelled for the language (`orig_class` LDAP or XPath, in
`attacks_out_of_scope`) and the E9 LDAP payloads (PayloadsAllTheThings,
`patt-ldap.txt`):

| Set | n | hand-written | pilot |
| --- | ---: | ---: | ---: |
| LDAP-labelled requests | 42 | 23 | **26** |
| XPath-labelled requests | 27 | 17 | **26** |
| E9 LDAP payloads (`patt-ldap.txt`) | 46 | 17 | 17 |

What the differences are:

- **LDAP, gained:** seven requests, six of them CVE-2024-37393 (SecurEnvoy,
  `USERID:*)(sAMAccountName=*\nMEMBEROF:Domain Users`), from
  nuclei-cves and modsec30d. The hand-written analyser refuses a newline
  inside an assertion value; RFC 4515 allows it, and the spec follows the
  RFC. The seventh is an Active Directory extensible match,
  `*)(!(userAccountControl:1.2.840.113556.1.4.803:=2))`, which the spec
  reads as RFC 4515 writes it (`attr:rule:=value`).
- **XPath, gained:** 23 requests. Two are `x' or name()='username' or
  'x'='y`: the hand-written rule (`or name()=`) would match it, but the
  analyser's hand-written prefilter needs a `/`, `:` or bracket in the
  value and drops it first, the kind of silent miss a derived prefilter
  cannot have. The rest are breakouts from a string the hand-written
  analyser has no rule for, found by the Su-Wassermann rules of the
  quoted contexts (after the escape: `or`/`and` and a library function,
  a path or a string comparison, or a predicate): `' or '1'='1`,
  `" or "x"="x`, `' or number(//user[1]/id)>0 or 'a'='b`,
  `admin'[not(contains(.,'")) or 'a'='a`, an injected JWT `kid`. Of the
  27 XPath-labelled values, 26 are found alone; the 27th is
  entity-encoded and found once decoded. The string-comparison rule also
  matches 2,406 SQL-injection requests of `attacks_in_scope`
  (`' or '1'='1` is an XPath injection too); attribution stays with SQL
  (`DETECT_ORDER`).
- **False positives:** every pilot-only benign hit in the first runs was
  telemetry symbol soup (Akamai `sensor_data`) or a decoded binary
  value. Each was removed by a rule about the language, not about the
  traffic: LDAP values are UTF-8 (binary data is no filter); a NUL
  truncation needs two `)` (with one, what remains of the host filter no
  longer parses); an attribute description ends in a letter, digit or
  hyphen (RFC 4512: `IdBoc;` is none); an injected wildcard item that
  closes itself holds at most two other punctuation bytes a word (such a
  value asserts a string no entry holds); XPath functions come from the
  XPath function library. A rule that flagged any complete item after a
  breakout (`x)(adminCount=1)`) found two more attacks but ten soup
  values and was dropped.
- **Incomplete notices** (requests with no finding but an incomplete
  inspection) fall by an order of magnitude: the analysers read 16 KiB
  windows, the specs 256 KiB, and lexing is linear.

### 7.3 The analysers' tests and the #158/#159 invariants

`tests/declarative.rs`, against the pilot:

- every LDAP and XPath row of `tests/framework.rs` and
  `tests/robustness.rs` (detected and benign), and the
  `telemetry_soup_is_rejected_by_structure` soup rows: all pass;
- #158: six samples x 15 paddings x 17 lengths (0 to 300 KB): never a
  silent clean (padding glued to a word that changes the sample, as
  `aancestor::*`, is skipped as in `tests/p0_invariants.rs`);
- #159: forged PDF/ZIP/PNG/GZIP headers, control bytes, symbol soup on
  one or both sides, CSP text: a High sample stays High. The one skip:
  `*))%00` behind bytes that are not UTF-8, where the truncation no
  longer bypasses anything (as a path behind a NUL is no traversal);
- 21 pathological units at 64 and 128 KiB on a 2 MiB stack: 2x the input
  is at most 3.5x the time.

### 7.4 CPU: instructions per value

`spec_cost` under callgrind on the build machine's toolchain (portable
path; two passes minus one, so loading is excluded). The `req_*` sets
are every value and decoded variant of the first 3,000 requests of each
Dev slice (what the engine sees per request); `benign_hard values` is
the syntax-heavy `value_slices` set (first 20,000 Dev values, up to
16 KiB each). The hand-written analysers read a `ByteProfile` and the
pilot a byte-class `Presence`; each is computed once per value and
shared by every language, so it is listed apart:

| Values | n | LDAP hand-written | LDAP pilot | XPath hand-written | XPath pilot | `ByteProfile` | `Presence` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `req_benign_full` | 8,258 | 53 | 507 | 632 | 1,283 | 213 | 186 |
| `req_benign_hard` | 35,704 | 43 | 215 | 194 | 1,123 | 170 | 149 |
| `req_attacks_in_scope` | 14,649 | 85 | 342 | 208 | 1,754 | 117 | 96 |
| `benign_hard` values (syntax-heavy) | 20,000 | 7,282 | 41,139 | 45,415 | 191,256 | 3,759 | 3,428 |
| `by_lang` attack values (all languages) | 84,283 | 658 | 902 | 1,557 | 11,410 | 480 | 354 |

The pilot costs more on every set: 1.4 to 10 times the hand-written
analyser per value. In absolute terms it is small next to the engine:
LDAP and XPath together cost about 1,800 instructions per realistic
`benign_full` value against 685 (a request has 2.75 values on average),
where the whole `semantic_eval` evaluator (request parsing and all 13
analysers) spends about 240,000 per `benign_hard` request
(waf-semantic-engine.md, #171). Where it goes, from callgrind's
function profiles:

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
  the syntax-heavy set, lexing is a third of the cost and the Pike VM
  two thirds.

Tried and kept, on the way from 76 times to these figures (the first
complete pilot cost 162,000 instructions per attack value for LDAP and
XPath together): rules split by where they start, first-step dispatch by
token kind and set word, the `@ ...` rewrite, set membership looked up
once per token, DFA run acceleration, the literal prefilter (with finite
token patterns, case folding and a first-byte skip), bytes every token of
a kind contains, per-rule checks folded into one mask, and a 64-class
presence (it costs less than the `ByteProfile`). The spec's 256 KiB
window against the analysers' 16 KiB makes no difference on these sets
(their values are shorter); it only removes incomplete notices.

### 7.4.1 After the CPU work (2026-12-30, same harness)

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
per string found); one literal scan for both languages on a
branch-light automaton; `whole` rules anchored at the first token; the
per-rule token gate; lexing that stops a few tokens after the escape when
only escape-anchored bounded rules can match (XPath's `' or ...`); lexer
runs found eight bytes at a time.

Verdicts: every finding (tier, construct, context, span) is the same as
the pilot's on all six value sets, per spec and together, and
`semantic_spec_parity` on the four Dev slices (now through
`inspect_all`) gives the §7.2 table exactly, request for request; the
only change is two fewer incomplete notices without a finding on
`benign_full` XPath (169 to 167): values whose only possible rules were
read to their end a few tokens after the escape, so the token budget is
no longer reached.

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
which is cheaper than any lexing. What is left of the plan: lexing in
windows around literal hits at spec-declared sync points (step 2; the
XPath contexts need it most, and XPath's quote parity makes a sync point
hard to declare), a cheaper literal scan (fewer, rarer strings: most of
XPath's are common words such as `name`, `count`, `true`), a lexer table
layout with premultiplied states and accept/acceleration by state range,
and the presence from the IR (step 5).

### 7.5 Fuzzing

`fuzz/run.sh` on the build VM, 600 s per target with 4 processes each,
on the final code: `grammar_spec` (the spec compiler on any text, then
the compiled spec on a value) 392,358 runs, `grammar_match` (the shipped
specs on any bytes) 1,403,729 runs, no failure. Both compare every
verdict with and without the derived prefilters, check spans, and
`grammar_match` checks the #158 padding invariant. An earlier build ran
452,000 and 1,650,000 runs clean. The one failure found was in the
target: it applied the padding invariant to the PayloadsAllTheThings
probe `*()|&'`, a rule anchored at the value's start that no padded value
can be (fixed as in `tests/p0_invariants.rs`: a sample counts only if it
is still found behind a short padding).

After the CPU work (§7.4.1), locally (8 cores shared with other jobs,
3 processes a target, 600 s each): on the code before the per-rule gate,
`grammar_match` 594,000 and `grammar_spec` 530,000 runs; on the final
code 128,000 and 110,000 runs; no failure. `grammar_match` now also
checks that both languages together find what each finds alone with the
VM only (no prefilter, no token DFA). Its first run stopped on two
values that only differed in an incomplete notice (a depth-budget value
no rule can match, reported by the VM-alone run and not by the gated
one): a false alarm of the new check, which now compares findings.

The linear-time check rejected one of the pilot's own token patterns
while it was written: an extensible-match operator
`(:dn)?(:[0-9A-Za-z.-]+)?:=` reads `:aaaa...` to the end without a
match; split into a `:` token and the `:=` operator it loads.

## 8. Conclusion and recommendation

| Question | Answer |
| --- | --- |
| Recall | Matches or beats: no attack request lost on any Dev slice, LDAP +7 and XPath +23 requests on `attacks_out_of_scope`, 26 of 27 labelled XPath values alone. |
| False positives | Better: `benign_hard` LDAP 4 to 3 and XPath 1 to 0 requests, `benign_full` LDAP 4 to 3 and XPath 2 to 1; no benign request is flagged by the pilot alone. |
| CPU | Not yet: the pilot was 1.4 to 10 times the hand-written analysers' instructions per value; after the CPU work (§7.4.1) both languages together cost less on realistic `benign_full` values (532 against 681, 1,464 against 1,875 a request) but still 1.9 to 3 times as much on the other sets. AGENTS.md §2 asks a replacement to be no slower anywhere. |
| Cost of a language | About 60 lines of grammar and rules and 25 corpus lines per language, against 470-570 lines of Rust; every rule change was a spec edit, and the linear-time check, the derived prefilters, the incomplete reporting and the evidence spans came with the engine. |

**Recommendation: go for the engine, no-go yet for migrating the next
languages.** The model holds: the Su-Wassermann contexts found real
attacks the hand-written code missed, every false positive was removed
by a rule about the language, and a new language costs a spec instead of
a parser. But AGENTS.md §2 requires a replacement to be no slower in
every measured case, and the pilot is 1.4 to 10 times slower. Before the
next language, in this order:

1. One literal scan for all spec languages together (one automaton, a
   bit per language), and the per-rule byte-class checks of all
   languages flattened into a few mask tests, so a value no rule of any
   language can match costs a few instructions, as with the
   `ByteProfile`. **Done** (`SpecSet`, `gate.rs`; §7.4.1).
2. Lex only where a match can be: spec-declared synchronisation points
   (tokens after which the lexer state is known, such as LDAP's `)(` in
   filter mode), so a context is lexed in windows around literal hits
   rather than whole. On the syntax-heavy set, the 890 of 20,000 values
   with an LDAP literal hold 5.97 MB; windows of 64 bytes before and 256
   after each hit hold 0.45 MB, 13 times less to lex.
3. A lazy token-level DFA for the unanchored rules instead of the Pike
   VM (one table lookup per token). **Done** as a filter in front of the
   VM (`dfa.rs`; §7.4.1); the VM still decides values the DFA lets
   through.
4. The `Presence` in the `wafi-inspect` IR next to the `ByteProfile` (or
   replacing it), computed once per value.

Gate for each step: instructions per value on the `req_*` sets at most
the hand-written analysers'. Then template engines (13 dialects in
1,959 lines of Rust: the most code per detected construct) as the first
migration, with the parity gates of §5.
