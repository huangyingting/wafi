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
   unterminated alternative such as `/\*.*(\*\/)?/`). K is 1-3 in the
   pilot's specs.
3. **Patterns.** Every rule (and every `{kind P}` interior) becomes a
   Thompson NFA over token predicates, all rules of a language in one
   automaton with one accepting state per rule.
4. **Prefilters, derived.** Two, both computed from the rules, never
   written by hand, so neither can drop a value a rule would match (the
   fuzz targets compare every verdict with and without them):
   - *Byte classes.* For each rule, the token kinds every match must
     contain, mapped to the bytes that can start them; a rule needs one
     byte of each set. Checked against a 64-bit presence of byte classes
     (NUL, controls, `\t`, `\n`, `\r`, space, each ASCII punctuation
     byte, digits, non-ASCII, letters in case pairs), one table lookup a
     byte, shared by every spec. A rule in a context that opens groups
     also needs a byte that can start the escape.
   - *Literals.* For each rule, the strings every match must contain: a
     kind whose tokens are all literals or a finite regular expression
     (`(`, `//`, the axis names), a set's words, a pattern text, and, in
     a spec with no skipped tokens (consecutive tokens are consecutive
     bytes), the concatenation of consecutive such elements (`)(&`,
     `))`). At most 64 strings a spec; one Aho-Corasick pass
     (case-insensitive, which only finds more) tells which occur.
5. **Search plan.** Rules are split by where a match can start: anywhere,
   at the escape (`@ x`), at the first token (`^ x`), or at any token from
   the escape on (`@ ... x`, rewritten so no thread carries the `...`).
   For the unanchored ones the compiler lists, per token kind, the first
   automaton states that can take a token of that kind and the set words
   such a token needs (dispatch); a token no rule can start at is skipped
   with one table lookup.
6. **Lexer acceleration.** A DFA state that loops on itself for 16 or more
   byte values (identifier bodies, string bodies, value words) scans its
   run in a tight loop.
7. **Checks.** Unknown kinds, sets, defs, modes or groups, recursive defs,
   rules that can match without a token (`...` alone, `a?`), DFA state caps
   and pattern size caps are load errors. Every `expect` line is run by the
   generic test.

### 1.5 Matching, per value

1. Prefilters: the byte-class presence (shared by all specs), then the
   literal scan when some rule's byte classes are present.
2. Per context whose rules can still match: lex from the context's mode and
   group stack. Tokens carry kind, byte span, the bits of the sets and
   texts their text is in (looked up once a token), and, for open tokens,
   where their group ends. The first token that pops a group the context
   opened is the escape. Contexts with a prefix and no escape stop here.
3. A Pike VM runs all rules of the context in one pass over the tokens:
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
with the input and the previous token kind, and the function returns the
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
   input. `tests/` include the 2x-growth test on the pathological units of
   `tests/linearity.rs` and the spec compiler is fuzzed.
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

## 7. Pilot results

(Filled in below as each step is verified.)
