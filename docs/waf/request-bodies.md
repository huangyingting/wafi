# WAF request bodies: the body processors and the rules that enforce them

A WAF can only inspect what it can read. This document explains how WaFi's
WAF engine reads multipart, XML and JSON request bodies, what it does with
bodies it cannot read cleanly, which strictness rules the gateway loads
(`crates/wafi-core/waf/engine.conf`), and why. It is for anyone tuning the
body rules or changing the body processors.

**Terms.**

- A **body processor** parses a request body into the WAF's variables:
  `ARGS_POST` and `ARGS` (form fields and JSON or XML values), `FILES`
  (uploaded file names), `XML:/*` (XML text). The parsers live in
  `crates/wafi-inspect/src/model/` (`multipart.rs`, `json.rs`,
  `request.rs`) and `crates/wafi-inspect/src/xml.rs`.
- **`REQBODY_ERROR`** is set when a processor could not parse the body;
  rule 200002 refuses such a body with 400. Multipart has finer **strict
  flags** (`MULTIPART_*`) for constructs backends read differently;
  rule 200003 refuses those.
- **Salvage** is what the processors still extract from a body they
  flagged, so that the CRS rules inspect its content even where an
  operator has turned rule 200002 off.

The target is libmodsecurity v3.0.19 (its `src/request_body_processor/`,
its `CHANGES` and its security advisories); deviations are recorded in
[waf/feature-parity.md](feature-parity.md#different-on-purpose). The
port is the work of 2026-12-25/26 (`5fbb631` and the commits after it).

## Why malformed bodies matter

Real backends parse inputs that strict RFC parsers reject: PHP, Go's
`mime/multipart`, Python's `email` and Werkzeug, Tomcat, libxml2 and
tolerant JSON decoders each recover from malformed bodies in their own
way. The WAFFLED study (arXiv 2503.10846; the evaluation's scenario E14,
[evaluation.md](../benchmarks/evaluation.md)) built requests that a framework reads with
an attack in a field while a WAF sees nothing. WaFi answers in two layers:

1. **Refuse what cannot be read the same way everywhere.** Rules 200002
   to 200016 (below) refuse malformed and ambiguous bodies with 400.
   Browsers, curl and the common HTTP libraries send none of them.
2. **Judge what an operator lets through anyway.** A body with
   `REQBODY_ERROR` keeps its salvaged fields in `ARGS_POST`, `FILES` and
   `XML:/*` (issue #126), and rule 210011 runs the semantic engine over the
   raw body (`REQUEST_BODY`, or `WAFI_PARSED_BODY` for JSON and XML, whose
   `REQUEST_BODY` is hidden) in every language
   ([security/model.md](../security/model.md) §5).

A body no processor takes (no `Content-Type`, or a type none reads) is
read as JSON when it is one document, and judged as a JSON body is; otherwise it is split into form
arguments and also judged whole (rule 210019), as an application may read
it raw.

The salvage is a frozen baseline: new malformed-body gaps are closed by
the policy (the two rules above), not by more recovery code
([security/practices.md](../security/practices.md) §3).

## Multipart

`crates/wafi-inspect/src/model/multipart.rs` follows v3.0.19's
`multipart.cc` throughout. Its parts are in `multipart/`: the boundary
and its salvage (`boundary.rs`), the line-by-line parser (`parser.rs`),
Content-Disposition (`disposition.rs`), transfer encodings
(`transfer.rs`) and the salvage of parts after a header error
(`salvage.rs`).

The rules it follows:

- **`filename` and `filename*`** (GHSA-2c7f-4p3h-5444, GHSA-qgrh-jpmm-4gjv,
  GHSA-6vc5-6jv2-23c5). A part is a file only with a non-empty `filename`;
  `filename*` alone leaves it a form field in ARGS, as PHP and RFC 7578
  backends read it, and sets `MULTIPART_INVALID_PART`. `FILES` holds the
  decoded `filename*` and then `filename` when they differ. Before this,
  `filename*` hid `filename`: `filename="shell.php"` with
  `filename*=utf-8''safe.jpg` escaped the upload rules (security finding
  T3, high).
- **Part header errors set `REQBODY_ERROR`, and the remaining parts are
  still read**: a missing or invalid Content-Disposition, a missing name,
  a duplicate part header, a missing colon, a folding error, a header line
  over 4 KiB, a NUL in headers, white space around `=` (GHSA-mm72).
  `REQBODY_ERROR` and the `MULTIPART_*` strict flags stay set, so rules
  200002 and 200003 refuse the body; the current part's readable fields
  and file names and every later part are still extracted into
  `ARGS_POST` and `FILES` (and tracked for `sanitiseArg` redaction in the
  audit log). An invalid `Content-Type` header (such as RFC 2231
  `boundary*0` and `boundary*1`) likewise sets `REQBODY_ERROR`, and
  candidate boundaries are tried so the parts are inspected when 200002 is
  off.
- **Repeated Content-Disposition headers or parameters**: a strict error,
  `REQBODY_ERROR`, and every file name exposed (a repeat after an empty
  first value is a duplicate too: GHSA-5xf6-vj93-f8mr).
- **Nested multipart** (GHSA-f2wv): flagged as v3 flags it.
- **A part cut short by a missing final boundary** is kept and inspected,
  with `REQBODY_ERROR` still set (backends such as PHP and Go read it;
  finding E2).
- **Denial of service.** A part's header names are indexed once it has 16
  of them, so a part with 20,000 headers parses within 2 s in a debug
  build. A folded header's line is built once. Lines are found with memchr
  and the boundary with a prebuilt memmem finder (the first port searched
  each line with `windows().any()`): a 1 MiB upload went from 30.0 M to
  1.98 M instructions (−93%), at a cost of +3.7% for three small fields
  (the finder's setup) (measured during the port, 2026-12-25/26).

## XML

These bodies are refused with `REQBODY_ERROR` (so rule 200002 denies
them), as v3.0.19 refuses them, and their text is still read into `XML:/*`
and `ARGS` (issue #126), so the CRS rules catch an embedded attack when
200002 is disabled:

- a DOCTYPE with an internal subset, empty or not ("XML: DTD internal
  subset is not allowed."): the backend's parser would apply its entity and
  attribute declarations and this one does not. An external identifier
  alone is accepted and never loaded;
- an XML declaration with a version other than 1.0;
- an ASCII-incompatible encoding, detected from the first bytes (EBCDIC,
  UTF-16, UCS-4) or from the declared name (KOI-7, ISO646-*, Shift_JIS,
  Big5, UTF-7 and EBCDIC refused; windows-125x, ISO-8859-*, EUC-JP,
  TIS-620, KOI8-R/U accepted). Deviation: v3 decodes UTF-16 and UCS-4
  bodies and accepts them; this engine refuses them (fail closed) but still
  decodes their text for the rules.
- An attribute value with an undeclared entity used to be emptied, so it
  reached no rule; it is now kept as written and the body reported.

## JSON and URLENCODED parse errors

Every request body processor follows the same rule: a parse error sets
`REQBODY_ERROR` (or `URLENCODED_ERROR`, for malformed percent escapes or
NUL bytes in forms) without emptying `ARGS_POST`. On malformed JSON (NUL
bytes in or around keys, truncated strings, leading or trailing garbage),
a linear-time salvage scan extracts key and value strings within the
argument budget (below), so the CRS rules still inspect the payload if
rule 200002 is removed (issue #126).

## The argument budget (JSON and XML)

Every member of a nested JSON object becomes an argument named after its
full path (`json.<parent>.<child>`). A count cap (4,096) bounded the number
of arguments but not their bytes: a 30,000-byte parent key with 4,096
children made 4,096 names of 30 KB, and every CRS rule over `ARGS_NAMES`
scanned them all. A 54 KB body cost 9.0 s of CPU under the CRS at
paranoia level 1 (a 1,000-byte key 0.2 s, 10,000 bytes 1.5 s; security
finding T4).

`crates/wafi-inspect/src/model/budget.rs` ports v3.0.19's
`ArgumentBudget`: names plus values may take max(8 × body length, 64 KiB)
bytes; past it the parse stops with `REQBODY_ERROR` and v3's message. The
count caps are gone (the depth limit stays). The reproducer is refused by
rule 200002 in 17 M instructions.

The lesson: **cap the bytes, not just the count**. Urlencoded and
multipart bodies need no budget: their names and values are substrings of
the body.

What remains bounded only by the body limit (cachegrind, release build,
CRS paranoia level 1, measured during the port, 2026-12-25/26):

| Body | Arguments | Instructions |
| --- | ---: | ---: |
| one embedding input of 8,191 token ids, 48 KB, `/v1/embeddings` | 8,191 | 745M |
| the same on `/v1/chat/completions` (where the LLM API's settings exclude its arguments) | 8,191 | 302M |
| 200k × `0`, 400 KB | 200,000 | 2.7G |
| urlencoded 250k × `a=0`, 1 MB | 250,000 | 3.1G |

The engine spends 15–80 k instructions per argument, so a 1 MiB JSON body
of short distinct values costs seconds of one core. Two things keep that
from hurting other requests: large bodies are inspected on the compute
pool, not on the connection's event loop (`edge.waf_offload_bytes`,
[gateway.md](../gateway.md)), and on sites that authenticate, the body
phase runs only after authentication has passed
([security/model.md](../security/model.md) §2).

## The strictness rules the gateway loads

`crates/wafi-core/waf/engine.conf`, loaded before the CRS, in phase 2, each
denying with 400. They keep the ids of ModSecurity's
`modsecurity.conf-recommended`, so `disable_rules` and logs match what
operators know; the security policy's `[floor]` keeps 200002–200016 from
being disabled or excluded by default
([security/model.md](../security/model.md), **Scopes**).

| Id | Rule | Note |
| --- | --- | --- |
| 200002 | `REQBODY_ERROR !@eq 0` | no exception: the JSON count cap it once had to skip is gone |
| 200003 | the multipart strict flags, listed: boundary whitespace, data before the first or after the last boundary, duplicate part header, header folding, LF line endings, missing semicolon, invalid quoting, invalid part, invalid header folding | not `MULTIPART_BOUNDARY_QUOTED`: .NET's HttpClient quotes every boundary, so v3's rule refuses every .NET upload, and a quoted boundary hides nothing here |
| 200004 | `MULTIPART_UNMATCHED_BOUNDARY @eq 1` | v3's permissive mode: a boundary-like line inside a part followed by a delimiter (a PEM file, a `-- ` signature) passes |
| 200016 | `filename=` inside a quoted part name | v3.0.19's new rule: `name="a; filename=shell.php; "` is a form field to the rules and a file to backends that search the header for `filename=` |

`crates/wafi-core/waf/limits.conf`, loaded after every other rule, adds
200005 (phase 2) and 200015 (phase 1): `TX:MSC_PCRE_ERROR`, a regex search
that ended without an answer (past `SecPcreMatchLimit` on the backtracking
matcher, or a pattern from a macro that does not compile). The CRS never
reaches that matcher. The rest of v3's 200005 (`TX:/^MSC_/`) is not loaded:
it would refuse .NET's non-ASCII uploads (an RFC 2047 `filename` next to
`filename*`; both names are inspected anyway). Not loaded either: 200007
(`&ARGS @ge 1000`), which LLM request bodies exceed. The gateway counts 200002–200016 as detections in verdicts,
metrics and audit events.

Legitimate bodies that pass (`crates/wafi-modsec/tests/it/crs_request_bodies.rs`,
the gateway's configuration with CRS 4.32 at paranoia level 1): uploads
from Chrome, Firefox, Safari, curl, .NET HttpClient (quoted boundary,
unquoted `name=`, `filename*`), Python requests and Go, with binary files
and `-- ` signature lines; LLM chat completions with tools; embeddings
with strings and with 8,191-id arrays; an empty JSON body; XML with an
external DTD identifier.

Also accepted, because no reader of the request can take them another way
(`crates/wafi-gateway/tests/it/waf_reencode.rs` holds each of them, and an
attack inside it, to the same verdict as the plain spelling):
- a `charset` before `boundary` in the multipart `Content-Type` (Apache
  HttpClient writes it so), its value a token;
- one UTF-8 byte-order mark before a JSON document: a reader skips it or
  refuses the body;
- a quoted boundary starting with dashes, which the semantic rules once read
  as SQL in the header (rule 210013, [semantic-engine.md](semantic-engine.md)).

Refused on purpose, because readers disagree:
- white space after a boundary line (the "transport padding" of RFC 2046):
  some parsers take such a line for a delimiter, PHP's compares the line
  exactly and reads on into the same part;
- `FORM-DATA`, `NAME=` or `FILENAME=` in another case than lower (the header
  name `Content-Disposition` may be in any case): a case-sensitive reader
  would take a part the rules call a file for a form field, or see no name.
  No common client writes them so.

Azure Application Gateway's Default Rule Set carries the same checks as
200002–200004 (under its own ids); see
[waf/azure-coverage.md](azure-coverage.md).

## Bodies that are files

An operator can declare a scope's body a file's bytes (`waf.raw_body`): a
body with no structured `Content-Type` is then not read at all, while the
request line, headers and limits are checked, and `waf.uploads` limits the
file types a scope accepts ([gateway.md](../gateway.md#uploads-and-raw-bodies)).
