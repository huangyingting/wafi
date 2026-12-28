# WAF request bodies: the v3.0.19 processors and the rules that enforce them

How the engine reads multipart, XML and JSON bodies, which strictness rules
the gateway loads (`deploy/gateway/waf/wafi-engine.conf`), and why. The
target is libmodsecurity v3.0.19 (`src/request_body_processor/`,
its `CHANGES` and advisories); deviations are recorded in
[waf-feature-parity.md](waf-feature-parity.md#different-on-purpose).
Work of 2026-12-25/26 (`5fbb631` and the commits after it).

## Multipart

`crates/wafi-modsec/src/variables/multipart.rs` follows v3.0.19's
`multipart.cc` throughout:
- **`filename` and `filename*`** (GHSA-2c7f-4p3h-5444, GHSA-qgrh-jpmm-4gjv,
  GHSA-6vc5-6jv2-23c5). A part is a file only with a non-empty `filename`;
  `filename*` alone leaves it a form field in ARGS, as PHP and RFC 7578
  backends read it, and sets `MULTIPART_INVALID_PART`. `FILES` holds the
  decoded `filename*` and then `filename` when they differ. Before,
  `filename*` hid `filename` (high).
- **Part header errors set `REQBODY_ERROR` and salvage remaining parts (#126)**
  (missing or invalid Content-Disposition, missing name, duplicate part
  header, missing colon, folding error, a header line over 4 KiB, NUL in
  headers, white space around `=`: GHSA-mm72). `REQBODY_ERROR` and the
  `MULTIPART_*` strict flags remain set so `200002`/`200003` refuse the body,
  while the current part's readable fields/filenames and every subsequent
  boundary-delimited part are still extracted into `ARGS_POST`/`FILES` (and
  tracked for `sanitiseArg` audit redaction). Invalid `Content-Type` headers
  (such as RFC 2231 `boundary*0`+`boundary*1`) likewise set `REQBODY_ERROR`
  and salvage candidate boundaries for inspection when `200002` is off.
- **Repeated Content-Disposition headers or parameters**: a strict error,
  REQBODY_ERROR, every file name exposed (a repeat after an empty first
  value is a duplicate too: GHSA-5xf6-vj93-f8mr).
- **Nested multipart** (GHSA-f2wv): flagged as v3 does.
- **A part a missing final boundary cuts short** is kept and inspected,
  with REQBODY_ERROR still set (backends such as PHP and Go read it).
- **DoS checks**: part header names are indexed once a part has 16; a part
  with 20,000 headers parses within 2 s in a debug build. A folded header's
  line is built once. Lines are found with memchr and the boundary with a
  prebuilt memmem finder (the old port searched each line with
  `windows().any()`): a 1 MiB upload 30.0M → 1.98M instructions (−93%),
  three small fields +3.7% (the finder's setup).

## XML

Refused with `REQBODY_ERROR` (so `200002` denies the body), as v3.0.19, and
additionally salvaged into `XML:/*` / `ARGS` (#126) so CRS rules still catch
embedded attacks when `200002` is disabled:
- a DOCTYPE with an internal subset, empty or not ("XML: DTD internal
  subset is not allowed."); an external id alone is accepted and never
  loaded;
- an XML declaration with a version other than 1.0;
- an ASCII-incompatible encoding, detected from the first bytes (EBCDIC,
  UTF-16, UCS-4) or the declared name (KOI-7, ISO646-*, Shift_JIS, Big5,
  UTF-7 and EBCDIC refused; windows-125x, ISO-8859-*, EUC-JP, TIS-620,
  KOI8-R/U accepted). Deviation: UTF-16 and UCS-4 bodies are refused too
  (v3 decodes them; this parser reads UTF-8 only): fail closed.
- An attribute value with an undeclared entity used to be emptied, so it
  reached no rule; it is now kept as written and the body reported.

## JSON and URLENCODED parse-error salvage (#126)

Every request body processor follows the same defense-in-depth rule: a parse
error sets `REQBODY_ERROR` (or `URLENCODED_ERROR` for malformed percent
escapes / NUL bytes in forms) without emptying `ARGS_POST`. On malformed JSON
(e.g. NUL bytes inside/around keys, truncated strings, trailing or leading
garbage), a linear-time iterative salvage scan extracts key/value strings
within `ArgumentBudget` so CRS rules still inspect the payload if `200002` is
removed.

## The argument budget (JSON and XML)

Every member of a nested JSON object becomes an argument named after its
full path (`json.<parent>.<child>`). A count cap (4,096) bounded the
arguments but not their bytes: a 30,000-byte parent key with 4,096
children made 4,096 names of 30 KB, and every CRS rule over `ARGS_NAMES`
scanned them all. A 54 KB body cost 9.0 s of CPU at CRS PL1 (1,000-byte key
0.2 s, 10,000 1.5 s).

`variables/budget.rs` ports v3.0.19's `ArgumentBudget`: names plus values
may take max(8 × body length, 64 KiB) bytes; over it the parse stops with
REQBODY_ERROR and v3's message. The count caps are gone (the depth limit
stays). The reproducer is refused by 200002 in 17M instructions.

The lesson: **cap the bytes, not just the count**. Urlencoded and multipart
need no budget: their names and values are substrings of the body.

What remains bounded only by the body limit (cachegrind, release, CRS PL1):

| Body | Arguments | Instructions |
| --- | ---: | ---: |
| one embedding input of 8,191 ids, 48 KB, `/v1/embeddings` | 8,191 | 745M |
| the same on `/v1/chat/completions` (its ARGS exclusions) | 8,191 | 302M |
| 200k × `0`, 400 KB | 200,000 | 2.7G |
| urlencoded 250k × `a=0`, 1 MB | 250,000 | 3.1G |

The engine spends 15–80k instructions an argument, so a 1 MiB JSON body of
short distinct values costs seconds of one core. Large bodies are
inspected on the WAF's own threads (`edge.waf_offload_bytes`), and on LLM
sites the body phase runs after authentication.

## The strictness rules the gateway loads

`deploy/gateway/waf/wafi-engine.conf`, before the CRS, phase 2, deny 400,
with modsecurity.conf-recommended's ids so `disable_rules` and logs match
what operators know:

| Id | Rule | Note |
| --- | --- | --- |
| 200002 | `REQBODY_ERROR !@eq 0` | no exception: the JSON count cap it once had to skip is gone |
| 200003 | the multipart strict flags, listed (BW, DB, DA, DH, HF, LF, SM, IQ, IP, IH) | not `MULTIPART_BOUNDARY_QUOTED`: .NET's HttpClient quotes every boundary, so v3's rule refuses every .NET upload; a quoted boundary hides nothing here |
| 200004 | `MULTIPART_UNMATCHED_BOUNDARY @eq 1` | v3's permissive mode |
| 200016 | `filename=` inside a quoted part name | v3.0.19's new rule |

Not loaded: 200005 (`TX:/^MSC_/`), which would refuse .NET's non-ASCII
uploads (RFC 2047 `filename` next to `filename*`; both names are inspected
anyway), and 200007 (`&ARGS @ge 1000`), which LLM bodies exceed. The
gateway counts 200002–200016 as detections in verdicts, metrics and audit
events.

Legitimate bodies that pass (`crs_request_bodies.rs`, gateway config + CRS
4.32 PL1): uploads from Chrome, Firefox, Safari, curl, .NET HttpClient
(quoted boundary, unquoted `name=`, `filename*`), Python requests and Go,
with binary files and `-- ` signature lines; LLM chat completions with
tools; embeddings with strings and with 8,191-id arrays; an empty JSON
body; XML with an external DTD id.

Azure Application Gateway's DRS carries the same 200002–200004 (its own
ids); see [azure-waf-coverage.md](azure-waf-coverage.md).
