# A semantic detection engine for the WAF (design)

How WaFi can detect attacks by understanding the payload's language instead
of matching patterns, built on the libinjection port it already has
(`crates/wafi-modsec/src/libinjection`, 4.0.3). Motivation and the
comparison with SafeLine and open-appsec: [waf-competitors.md](waf-competitors.md);
issues #112 (headers), #113 (grammar confirmation), #114 (risk tiers), #115
(decoder chain), #116 (frozen scorer), #118 (shadow mode).

**Goal.** Block a value when it is a working attack in some language the
application might hand it to, and only then: fewer false positives than CRS
regexes (BlazeHTTP PL1 15%), and obfuscated payloads that regexes miss
caught. Deterministic, in-process, linear time, no online learning.

## Pipeline, per inspected value

```
value ─▶ 1 decode ─▶ 2 guess ─▶ 3 analyse (per language) ─▶ 4 judge ─▶ finding
          (bounded)   (cheap)    lexer + grammar + context     risk tier, evidence
```

1. **Decode (issue #115).** The value and its decoded variants: URL (and
   double), HTML entities, `\uXXXX`/`\xXX`, base64 and hex runs that decode
   to text, JSON or XML inside a parameter, PHP-serialized, UTF-7, gzip/zip.
   Depth, total size and time are bounded; each variant keeps its
   provenance (which decodings produced it) for the evidence.
2. **Guess.** Cheap checks decide which languages are plausible, so most
   benign values leave here in nanoseconds. They reuse the engine's byte
   profiles and literal prefilter (`ValueCache`). SQL needs quotes,
   operators or keywords; HTML/JS needs `<`, `on…=` or `javascript:`;
   shell needs `;`, `|`, `` ` ``, `$(` or a newline; lookups and templates
   need `${`, `#{` or `{{`; paths need `..` or `%2e`.
3. **Analyse.** One analyser per language. Each has a lexer, a bounded
   parser, and a model of the injection contexts a value can land in:

   | Language | Contexts tried | An attack is |
   | --- | --- | --- |
   | SQL (MySQL incl. `/*! */`, MSSQL, PostgreSQL, Oracle, SQLite) | inside `'…'`, `"…"`, numeric, identifier, after `)` | the value breaks out of its context and forms valid SQL that changes the query: a new clause (`UNION SELECT`), a stacked statement, a tautology, a time or side-effect function (`SLEEP`, `pg_sleep`, `xp_cmdshell`), a comment that cuts the rest. Starts from libinjection's tokenizer and folding, which becomes a real lexer. |
   | HTML / JavaScript | HTML text, quoted or unquoted attribute, URL attribute, script body | an executable construct: an element or attribute that runs script (from libinjection's HTML5 tokenizer), then a JS parse of the script part, which must contain a call, an assignment to a sink, or `eval`/`import`. A tag alone is not enough. |
   | Shell (POSIX sh, cmd.exe, PowerShell) | after `;`, `\|`, `&`, `` ` ``, `$(`, a newline, or as an argument | a command word from a dangerous-command dictionary (fetchers, interpreters, shells, network tools), a redirection to a sensitive path, or a subshell. |
   | Lookups and templates (Log4j `${…}`, EL, OGNL, SpEL, Jinja2/Twig/Freemarker) | anywhere | evaluated *statically*: nested lookups such as `${${lower:j}ndi:…}` are resolved by an evaluator of the lookup grammar (no I/O), then judged (`jndi:` to a remote, `T(java.lang.Runtime)`, `__class__.__mro__`). This closes SafeLine's Log4Shell gap. |
   | Paths | file parameters, URL paths | the normalised path (every encoding, both separators) escapes its root or names a sensitive file (CRS's lists). |
   | URLs (SSRF) | URL-shaped values | the WHATWG parse (`wafi_http::url`), with every IP spelling resolved (decimal, octal, IPv6-mapped), points at internal ranges or cloud metadata. |
   | NoSQL, XML | JSON keys, XML bodies | operator keys (`$where`, `$ne`, `$regex`) where data is expected; DOCTYPE with external entities. |

4. **Judge.** A finding has the language, the construct, a risk tier
   (high: a complete, dangerous statement; medium: a valid fragment; low:
   suspicious tokens), the evidence span and the decoding path. Findings
   reach the rule engine as new operators and variables (e.g.
   `@detectSQLi2`, `@detectRCE`, `@detectLookup`). So CRS-style rules can
   score them, and per-site actions can block by tier (#114). A
   **confirmation mode** makes the noisy CRS classes (942 SQL, 941 XSS, 932
   RCE) add score only when the analyser confirms; it is per site and off
   by default until measured. An offline-trained, frozen scorer over the
   analysers' features may rank medium findings (#116), never online.

## Engineering rules

- **Where.** A new crate `wafi-semantic`: pure, no I/O, used by
  `wafi-modsec`'s operators. Its inputs are byte slices, so it works on
  any value the engine extracts.
- **Bounded.** Lexers are linear. Parsers are iterative or depth-limited
  (tested on a 2 MiB stack), with a per-value budget of tokens and time;
  over budget is a finding of its own (fail-closed, configurable). Each
  analyser has a fuzz target and a "grows linearly" test.
- **Cheap when benign.** The guess stage and the engine's per-value cache
  keep the cost of benign traffic within a few percent of a WAF request.
  Measure instructions per request on the build VM before and after
  (docs/performance-practices.md).
- **General.** Grammars come from the languages' specifications and
  documented dialect quirks, never from one test set's payloads (AGENTS.md
  §2). The test sets measure; they do not define the rules.

## How it is measured

| Set | Shows |
| --- | --- |
| BlazeHTTP (E7), GoTestWAF false-positive texts, CSIC normal | false positives, the main gain expected |
| PayloadsAllTheThings/SecLists (E9), nemesida (E13), HttpParams (E16), CVE PoCs (E10) | detection, per language and per position |
| AutoSpear and WAF-A-MoLE (E15) | adversarial robustness: bypasses found per query budget |
| CRS regression corpus | confirmation mode's cost in CRS detections, counted and listed |
| shadow mode (#118) | disagreements on live traffic before switching on |

## Phases

1. **SQL, lookups (Log4j/EL), paths.** These grammars are contained and the
   value is highest: SQL is the most common class, and lookups are where
   CRS and SafeLine fail.
2. **HTML/JS and shell.**
3. **Templates, NoSQL, SSRF, XML.**

Each phase ships with its fuzz targets, the evaluation rows above, and
instructions per request, then runs in shadow mode before confirmation
mode is offered.
