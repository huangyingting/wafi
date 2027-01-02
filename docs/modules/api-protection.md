# API protection

## 1. What it does and for whom

API protection is for operators who put an HTTP, GraphQL or gRPC API behind the
gateway. A web application firewall looks for hostile *text* (SQL injection,
scripts). Most attacks on APIs contain no hostile text: they are well-formed
requests that ask for something the caller may not have. API protection checks
requests and responses against what the API is *supposed* to do.

It is switched on per site, in the security policy, with `[sites.<name>.api]`.
Each part takes `mode = "off" | "detect" | "block"`: `detect` records, `block`
also refuses.

Terms used below:

| Term | Meaning |
| --- | --- |
| Contract | A description of the API: an OpenAPI 3.x document, endpoints declared in the policy, or both |
| Operation | One method and path template of the contract, such as `GET /orders/{id}` |
| Deviation | One way a request or response differs from the contract or from a rule |
| BOLA (also IDOR) | Broken object-level authorization: changing an ID in a request to reach someone else's object |
| BOPLA | Broken object-property authorization: setting a property the client may not set (mass assignment), or getting back a property it may not see |
| BFLA | Broken function-level authorization: calling an operation without the needed scope or role |
| Shadow, zombie, drifted | An endpoint in use that the contract lacks, one that should be retired, one used differently from its description |
| Actor | Whom a behaviour is attributed to: a verified user, a session, or a client address |

What it covers:

- contract enforcement: paths, methods, authentication and scopes, typed
  parameters, JSON bodies, response status, content type and `writeOnly`
  properties;
- three checks that need no contract;
- per-consumer quotas, page-size and array limits, CORS and required-header
  checks on responses;
- BOLA detection, call-order (sequence) checks and object provenance;
- sensitive data in JSON responses: detection, redaction or blocking;
- GraphQL and gRPC structural limits;
- discovery: an inventory of the endpoints clients really call.

Out of scope:

- Finding injection attacks. That is the WAF (the OWASP Core Rule Set and the
  semantic engine). API protection hands GraphQL and gRPC values to it.
- Verifying credentials. That is [authentication](authentication.md). API
  protection uses the verified identity it produces.
- What the application itself calls (OWASP API10): a reverse proxy does not
  see those calls.

## 2. Where the code is

| Path | Content |
| --- | --- |
| `crates/wafi-core/src/api/mod.rs` | `SiteApi`: one site's runtime state, live contract edits |
| `crates/wafi-core/src/api/config.rs` | Configuration keys, per-deviation modes, persistence paths |
| `crates/wafi-core/src/api/openapi.rs` | Compiles an OpenAPI document into `Spec` |
| `crates/wafi-core/src/api/contract.rs` | Compiled types, deviation kinds, the path trie |
| `crates/wafi-core/src/api/check.rs` | Request, body and response checks |
| `crates/wafi-core/src/api/selector.rs` | One path serving many actions (`x-wafi-selector`) |
| `crates/wafi-core/src/api/generic.rs` | Checks that need no contract |
| `crates/wafi-core/src/api/resources.rs` | Quotas, size limits, response header checks, quota suggestions |
| `crates/wafi-core/src/api/bola.rs`, `api/bola/` | BOLA tracker, actor identity, object IDs, sketches |
| `crates/wafi-core/src/api/sensitive.rs` | Sensitive-data scanning and excessive-data baseline |
| `crates/wafi-core/src/security/detectors.rs` | The personal-data and credential detectors |
| `crates/wafi-core/src/api/protocols.rs` | GraphQL and gRPC guards |
| `crates/wafi-inspect/src/graphql.rs`, `protobuf.rs` | The GraphQL and protobuf parsers |
| `crates/wafi-core/src/api/inventory.rs`, `shapes.rs`, `kinds.rs` | Discovery, field-kind suggestions, field kinds for the WAF |
| `crates/wafi-core/src/edge_guard.rs`, `edge_guard/api_record.rs` | Request-head checks, recording after the response |
| `crates/wafi-core/src/site_proxy/body_checks.rs`, `response.rs`, `grpc.rs` | Body, response and gRPC stream checks |
| `crates/wafi-core/src/security/observation.rs`, `shared.rs` | BOLA alerts and audit, Redis |
| `crates/wafi-core/src/admin.rs` | The admin API under `/admin/v1/api/` |

## 3. Architecture

```mermaid
flowchart TB
    P["security.toml: api table of a site"] --> SA["SiteApi, one per site"]
    DOC["OpenAPI file, inline endpoints, admin edits"] --> SPEC["Spec: compiled contract and path trie"]
    SPEC --> SA
    SA --> BOLA["BOLA tracker"]
    SA --> INV["Inventory"]
    SA --> SENS["Sensitive-data scanner"]
    SA --> PROTO["GraphQL and gRPC guards"]

    subgraph REQ["Request path"]
        HEAD["Edge guard: head checks"] --> BODY["Proxy: body checks"]
        BODY --> UP["Upstream"]
        UP --> RESP["Response checks"]
    end

    SA -.-> HEAD
    SA -.-> BODY
    SA -.-> RESP
    RESP --> AFTER["After the response: inventory, BOLA counters"]
    AFTER --> INV
    AFTER --> BOLA
    BOLA --> AUDIT["Audit log and reputation"]
    HEAD --> AUDIT
    BODY --> AUDIT
    RESP --> AUDIT
```

The compiled contract (`Spec`) is immutable. A change builds a new one and
swaps it in without a lock on the request path.

A site's whole runtime state (`SiteApi`) is kept across a policy reload when
its `api` settings and the files they name are unchanged
(`SiteApi::reuse_or_build`). Otherwise it is rebuilt, and the inventory, BOLA
counters and baselines start empty.

## 4. Key flows

### A request to a site with a contract

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Edge guard
    participant P as Proxy handler
    participant U as Upstream
    C->>G: request
    G->>G: authenticate (if the site requires it)
    G->>G: contract-free head checks
    G->>G: match operation, security and scopes, parameters
    G->>G: quota and page size, sequence, active BOLA block
    alt a deviation in block mode
        G-->>C: refusal (401, 403, 404, 405, 400, 410 or 429)
    else passes
        G->>P: request with the matched operation attached
        P->>P: GraphQL guard, WAF body phase, body against the schema
        P->>U: forward
        U-->>P: response
        P->>P: CORS and headers, writeOnly and sensitive data
        P-->>G: response, possibly redacted or replaced by 502
        G-->>C: response
        G->>G: record inventory and BOLA counters
    end
```

For a gRPC call, the guard also reads the first message before the upstream is
contacted, and each later message as it streams past. Where the WAF is on,
its rules judge the text fields of every message (a JSON-codec message whole,
as a JSON body).

### BOLA: observe first, block later

The tracker learns from *answers* (which status did the object get), so it acts
on the following requests, not on the one that crossed the threshold.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant T as BOLA tracker
    participant U as Upstream
    C->>G: GET /orders/1041
    G->>T: is this actor blocked for this resource
    T-->>G: no
    G->>U: forward
    U-->>G: 200
    G-->>C: 200
    G-)T: observe object ID and status (spawned task)
    T->>T: threshold crossed, mark blocked, raise alert
    C->>G: GET /orders/1042
    G->>T: is this actor blocked for this resource
    T-->>G: yes
    G-->>C: 403 until the window ends
```

### Changing the contract at run time

```mermaid
sequenceDiagram
    participant A as Operator
    participant G as Gateway
    participant D as State directory
    participant R as Redis
    participant O as Other gateways
    A->>G: PUT /admin/v1/api/contract
    G->>G: parse and compile (refuse on error)
    G->>D: write the document atomically
    G->>G: swap in the new Spec, refresh BOLA overrides
    G->>R: publish the contract (when Redis is set)
    R-->>O: announcement, plus a periodic resync
    O->>O: compile and swap
```

## 5. Important algorithms and data structures

### Compiling and routing

`Spec::compile` reads an OpenAPI 3.x document (JSON or YAML, local `$ref`
only, followed at most 8 deep). The path of `servers[0].url` is prefixed to
every template. Operations go into a **path trie**: one node per path segment,
literal children and at most one parameter child.

```mermaid
flowchart TD
    A["Request path, normalized"] --> B{"More than 64 segments?"}
    B -- yes --> N["No match"]
    B -- no --> C["Walk the trie, literal children first, then the parameter child"]
    C --> D{"Found a node with operations?"}
    D -- yes --> M["Pick the method. HEAD falls back to GET"]
    D -- no --> E["Walk again, comparing literals without ASCII case"]
    E --> F{"Found?"}
    F -- yes --> M
    F -- no --> N
```

The walk uses an explicit stack and no regular expressions. The second,
case-blind walk exists because many applications route `/API/Orders` to the
handler of `/api/orders`, and the contract must not be skipped that way. An
unknown path is answered 404 and a known path with an unknown method 405, both
as `unknown_endpoint`.

### Evaluating deviations

Every applicable check runs and adds to a list (`Spec::evaluate_request`).
Only then are modes looked up (`ApiConfig::action_for`). This matters: a check
in `detect` mode must never stop a later check that is in `block` mode.

```mermaid
flowchart TD
    A["All checks run"] --> B["List of deviations"]
    B --> C["Look up the mode of each kind"]
    C --> D{"Any in block mode?"}
    D -- yes --> E["Audit, refuse with the status of that deviation"]
    D -- no --> G["Audit what is in detect mode, forward with the matched operation attached"]
```

| Kind | Status | Default mode |
| --- | --- | --- |
| `unknown_endpoint` | 404 or 405 | site mode |
| `auth_violation`, `bfla_scope_violation` | 401, 403 | site mode |
| `claim_binding_mismatch` | 403 | site mode |
| `param_location_conflict`, `param_validation` | 400 | site mode |
| `schema_drift` | 400 or 415 | site mode |
| `read_only_mass_assignment` | 400 | site mode |
| `rate_limit_exceeded`, `resource_limit` | 429, 400 | site mode |
| `unsigned_token`, `trusted_header_spoofing`, `anonymous_privilege_write` | 401, 403, 403 | site mode |
| `deprecated_or_zombie` | 410 | detect |
| `write_only_data_exposure` | 502 | detect |
| `response_schema_violation` | 502 | detect (only with `response_schemas`) |
| `sequence_violation` | 403 | detect |
| `auth_posture_regression` | none (after the response) | detect |
| `cors_misconfiguration`, `security_headers` | none (headers fixed) | detect |
| `bola_anomaly` | 403 | the `bola.mode` |

The site `mode` defaults to `detect`. `[sites.<name>.api.policy]` overrides any
kind.

### Authentication and scopes

OpenAPI `security` is a list of alternatives (OR). Each alternative names
schemes that must all hold (AND), with scopes. The gateway accepts an
alternative only when the *verified* authentication method fits every scheme in
it and the caller holds every scope (`*` holds all).

| Verified method | Satisfies a scheme of type |
| --- | --- |
| API key in `api-key` | `apiKey` in header |
| API key as bearer token | `http` bearer |
| OAuth or OpenID Connect token | `oauth2`, `openIdConnect`; also `http` bearer when the contract declares no OAuth scheme and does not mix several scoped alternatives |
| Browser sign-in session | `apiKey` in cookie, `oauth2`, `openIdConnect` |
| `forward_auth` answer (`principal_header`) | any but `mutualTLS` and unknown types |
| Client certificate (`client_cert_principal`) | `mutualTLS` only; `mutualTLS` is also met by a verified certificate beside another method |

With `require_verified_principal = true` (default), a request without a
principal fails every secured operation, whatever headers it carries.
Unknown scheme types are never satisfied.

`x-wafi-bind` on a parameter ties it to the caller: `principal.id`,
`principal.sub` or `claim:<name>`. A different or missing value is a
`claim_binding_mismatch`. `x-wafi-bind-bypass-scopes` lists scopes that may
access other users' objects. This stops one-request BOLA with no state at all.

### Parameters

- **Location conflict.** The same name with different values in path, query,
  headers or cookies (compared without case), or two query spellings such as
  `id` and `ID`, is refused. The application might read a different value from
  the one the gateway checked.
- **Types.** Path, query, header and cookie values are converted to the
  declared type (`integer`, `number`, `boolean`, string) and validated against
  the schema, including `format: uuid`, `enum`, ranges and patterns. Arrays
  follow `form`, `spaceDelimited`, `pipeDelimited` and `simple` with
  `explode`.
- **Not validated.** Parameters of `type: object` and `content:`-encoded
  parameters. Loading the contract logs a warning for each.
- Query parameters the operation does not declare are `schema_drift`. Keys of
  `apiKey` schemes in the query count as declared.

Refusal messages quote the bad value to its sender. The audit log replaces it
when the name looks secret, or is listed in `[security.redact]`.

### Bodies

`Operation::evaluate_body_contract` checks a request body against what its
operation declares, on the compute pool when the body is long:

1. a required body must be present, and a body sent to an operation that
   declares none (no `requestBody`, and no selector that reads the body) is
   `schema_drift`, gRPC calls excepted;
2. the content type must be declared (`application/*+json` counts as JSON);
3. JSON must parse, with no duplicate object keys;
4. a second, token-level pass sees every key, including duplicates and keys
   differing only in case. It finds body values that contradict a path or query
   parameter, and `readOnly: true` properties sent by the client;
5. the JSON schema is validated (the first 5 errors are reported). As OpenAPI
   means it, a `readOnly` property is not `required` of a request, and 3.0's
   `nullable: true` admits `null`.

A body that merely *looks* like JSON is checked the same way even under another
content type, so relabelling it does not skip the property checks. The limits:
64 levels for the raw pass, 12 levels and 64 properties for collecting
`readOnly`/`writeOnly`. XML bodies are not validated against schemas.

### Form and multipart bodies

A body declared as `application/x-www-form-urlencoded` or
`multipart/form-data` with a schema is read into an object and validated
against that schema (`api/form.rs`):

- each field is converted to its property's type, as query parameters are;
  an `object` property is read as a JSON document; arrays are repeated fields
  (`tags` or `tags[]`), split further when `encoding` sets `explode: false`,
  `spaceDelimited` or `pipeDelimited`;
- a file part is accepted only where the property is `format: binary` (or has
  a `contentMediaType`, or no `type`); `maxLength` then bounds its bytes;
- a declared property that is not an array and comes twice is refused
  (`param_location_conflict`), as is a field contradicting a path or query
  parameter;
- `readOnly` properties are refused in every form body, whatever the operation
  declares, including as `user[role]`, `user.role` and after a `;`. On an
  operation that declares a form, a body of an undeclared type is searched
  the same way;
- a charset other than UTF-8, a multipart body applications may read
  differently, and more than 10,000 fields are `param_validation`.

The type of a field that the schema gives only through `oneOf` or `anyOf`
branches that disagree is checked as text, and booleans are `true` or `false`
(an HTML checkbox's `on` is not).

### Field kinds

The WAF's semantic rules judge a value differently if the field is meant to hold
code, rich text, a URL or a query language. A contract can say so per query
parameter or JSON body field (`x-wafi-kind`, a text media type, or
`format: uri`). Only the contract decides, never the client. A kind that lowers
findings applies only if the policy's floor allows it.

### One path, many actions

`x-wafi-selector` on an operation turns each value of a parameter, header, JSON
pointer, XML-RPC method name or SOAP element into its own operation, with its
own security and body schema. If the gateway cannot tell which single action the
application will run (the value appears twice, is spelled differently, or the
body cannot be read), the request must satisfy the authentication of *every*
action it might name. At most 1,024 actions per selector and 100 calls per
JSON-RPC batch.

### Checks without a contract

Three rules that no legitimate client breaks (`generic.rs`):

- a JSON Web Token with `alg: none` or an empty signature, in any header,
  cookie or query parameter;
- a header that only an authenticating proxy sets, such as `X-Forwarded-User`
  (the list in `identity_headers.rs`, minus the site's
  `trusted_identity_headers`);
- a `POST`, `PUT` or `PATCH` with no credential at all that sets a role to an
  administrator role, or `is_admin` and similar to true, in a JSON or form body.

### Quotas and size limits

From `x-wafi-rate-limit`, `x-wafi-max-page-size`, `x-wafi-max-array-items`, or
the site defaults in `[sites.<name>.api.resources]`. They apply only to requests
that match a contract operation.

- The quota is a token bucket per operation and consumer: the verified
  principal, else the client address (IPv6 by /64). It is shared through Redis
  when set.
- A page parameter (`limit`, `page_size`, `per_page` and similar, or one marked
  `x-wafi-pagination`) above the limit, or negative, is refused.
- No JSON array may be longer than the limit, and JSON may not nest deeper than
  128.

With discovery on, the inventory suggests a quota after 100 client-minutes:
twice the 99th percentile, sampling 64 clients per minute.

### Responses

Status and content type are compared with the contract after the response, with
no buffering. The body is buffered only when the operation has `writeOnly`
properties or a response schema that is checked, sensitive-data scanning is
on, or provenance is on, and only for JSON and NDJSON.

- The cap is `sensitive_data.max_bytes` (default 256 KiB, at most 4 MiB),
  charged against the gateway's body memory budget. `gzip`, `deflate`, `br` and
  `zstd` are decoded within the same cap. The upstream is asked for
  `Accept-Encoding: identity`.
- **Fail closed when enforcing.** If the check is set to `block` or `redact`
  and the response is too large, undecodable, malformed, too deep or the
  compute pool is full, the client gets 502 or 503 instead of the response.
- In `detect` mode the response passes unchanged.

With `response_schemas = true` (off by default) a JSON response is held to the
schema its operation declares for its status (the exact code, then `2XX`,
then `default`). NDJSON that the operation declares is not checked (the
schema describes one document, not lines), nor is a status without a schema:

- the schema is validated as a request's is, so a mistyped or missing field is
  reported. A `writeOnly` property is not required in a response, and OpenAPI
  3.0's `nullable` admits `null`;
- a property that no schema declares is reported (excessive data exposure),
  although JSON Schema itself allows it. `additionalProperties` (`true` or a
  schema), `patternProperties`, an object schema with no `properties` and a
  free-form `oneOf`/`anyOf` branch allow any name;
- a finding names paths and types, never a value. It is a
  `response_schema_violation`: `detect` records one an hour per endpoint and
  status (the client is not scored for it); `policy.response_schema_violation
  = "block"` answers 502 instead.

A response schema that does not compile then fails the load.

CORS: a response granting credentials to `*`, `null`, or an origin outside
`allowed_origins` is reported, and in `block` mode the two CORS headers are
removed. Headers listed in `require` are added in `block` mode.

### BOLA tracking

**Who.** The actor is the first of: the verified principal, a configured session
cookie, the client address with its TLS fingerprint (JA4), the address alone.
IPv6 addresses count by /64. Conflicting duplicate session cookies are a
deviation, and the actor falls back to the address.

**Which object.** With a contract, the ID parameters of the operation: path
parameters, query `uuid`s, bound parameters, or those marked
`x-wafi-object-id`. Without one, path segments that look like IDs (numbers,
UUIDs, long hex, tokens, `prefix_123`) and `id_query_params`. Only hashes of IDs
are kept.

**Signals**, checked per actor and resource in a fixed window (default 300 s):

| Reason | Fires when |
| --- | --- |
| `unissued_object_access` | provenance on, a 2xx for an ID never sent to this session |
| `sequential_traversal` | `sequential_hits` steps of 1 or 2 between numeric IDs |
| `authz_probing` | at least `probe_min_distinct` IDs and the share of 401, 403, 404 reaches `denied_ratio` |
| `baseline_outlier` | distinct IDs above what is normal for this endpoint |
| `high_cardinality_harvest` or `enumeration` | distinct IDs reach `distinct_ids` (harvest when at least 70% succeed) |

```mermaid
stateDiagram-v2
    [*] --> Tracking: first object access
    Tracking --> Alerted: a signal fires (detect mode)
    Tracking --> Blocked: a signal fires (block mode)
    Alerted --> Alerted: alert again when distinct IDs double
    Blocked --> Blocked: further requests get 403
    Tracking --> [*]: window ends, count feeds the baseline
    Alerted --> [*]: window ends
    Blocked --> [*]: window ends
```

**Counting distinct IDs.** Up to 32 IDs are counted exactly. Beyond that a
64-byte HyperLogLog (a fixed-size estimator of how many different items it has
seen, about 10 to 13% error) takes over. Memory per entry stays constant.

**Baseline.** Per endpoint, the mean and variance of distinct IDs per actor and
window (Welford's online method), from windows that raised no alert, after 20
samples. The outlier limit is `max(mean + 4 * stddev, 3 * mean, 4)`. It can
only *lower* the configured `distinct_ids`, so slow poisoning cannot disable the
detector. A catalogue that is meant to be browsed needs a higher `distinct_ids`
in `endpoints` or `x-wafi-bola`.

**Provenance.** Each session has a 1,024-bit Bloom filter (a compact set that
may wrongly say "present", never wrongly "absent") of the IDs that successful
JSON responses gave it, at most 256 per response. A request for an ID not in it
is suspicious. It is most accurate for sessions that receive around a hundred
IDs (about 1.5% of unknown IDs look known). The accuracy drops as the filter
fills.

**Sequence.** `x-wafi-requires: ["POST /v1/cart"]` requires that the session
has had a successful answer from those operations: a 64-bit mask plus an
8-slot ring for higher operation IDs.

**Bounds.** 50,000 entries and 50,000 sessions by default, 4,096 baselines.
The tables do not grow past these bounds: older and quieter entries make way,
and `evictions_total` in the BOLA summary shows the pressure.

**Across gateways.** With Redis, distinct-ID counts are merged (`PFADD`,
`PFCOUNT`), and sequences and provenance are shared: a visit to an operation
some `x-wafi-requires` names is added to a per-client set, asked only when the
local session lacks it; the issued object IDs go into a per-client bit string
(the local Bloom filter's bits), read before a request is forwarded only when
this instance would call an ID unissued or gave the client none. Both expire
with the session (`4 * window_secs`), and instances must run the same
contract. Without Redis answering, each instance decides alone. Sequential
steps, denied ratios, baselines and blocks are per instance.

### Sensitive data in responses

Regex detectors confirmed by checksums (Luhn, IBAN mod 97, several national ID
schemes) and date rules. Groups: `default` (personal data and secrets, without
IP addresses and JWTs), `pii`, `secrets`, `all`.

```mermaid
flowchart TD
    A["JSON or NDJSON response, sampled"] --> B{"Fits max_bytes?"}
    B -- no --> F["Fail closed if enforcing, else skip"]
    B -- yes --> C["Decode BOM and UTF-16, parse"]
    C --> D{"Parsed?"}
    D -- no --> F
    D -- yes --> E["Walk every value, and shadowed duplicate keys"]
    E --> G{"Findings"}
    G -- none --> H["Pass"]
    G -- detect --> I["Record field paths, pass"]
    G -- redact --> J["Rewrite values as REDACTED markers, send valid JSON"]
    G -- block --> K["502"]
```

Findings are recorded by field path (`$.data[*].id_card`), never by value.
**Excessive data exposure**: the largest array in each successful response
feeds a moving average per operation. After 15 samples, a response above
`max(mean + 4 * stddev, 5 * mean, 50)` records is reported as
`api:excessive_data`.

### GraphQL

On the configured paths (default `/graphql`), a dependency-free lexer and parser
with an explicit stack (no recursion) bounds the request before it reaches the
upstream. It accepts `GET`, JSON (single or batch), `application/graphql` and
form bodies; giving parameters in two places is refused.

| Limit | Default |
| --- | --- |
| `max_bytes`, `max_tokens` | 256 KiB, 8,192 |
| `max_depth`, `max_complexity` | 10, 500 (list arguments multiply) |
| `max_aliases`, `max_fields`, `max_directives` | 32, 256, 32 |
| `max_batch_size`, `max_fragment_expansions` | 10, 1,024 |
| `block_introspection`, `allow_typename` | true, true |
| `allow_mutations`, `allow_subscriptions` | true, true |
| `allow_persisted_only` | false |

Fragment cycles are refused. Refusals use the GraphQL error format. Argument and
variable strings are passed to the WAF's body phase (`GQL_ARGS`, `GQL_VARS`),
in every mode.

### gRPC

Needs `grpc = true` on the site. The guard checks the method path
(`allow_methods`, `deny_methods`), message framing, and the protobuf bytes:
size, depth, field count, string and repeated lengths. With a `descriptor_set`
(a compiled `.pb` file) it also refuses unknown methods and fields and wrong
wire types. Without one it finds text fields by their UTF-8. Extracted text is
given to the WAF (`GRPC_FIELDS`) and to the guard's own semantic check, which
judges every message in `block` mode and where the WAF's semantic rules do not
run.

Defaults: 256 KiB per message, 16 levels, 512 fields, 64 KiB per string,
`reject_unknown_fields` and `allow_compressed` on (gzip only, with a size
bound), and `max_frames = 8`. A call of the JSON codec
(`application/grpc+json`) is read as JSON instead, within the same limits,
and the WAF judges each of its messages as a JSON request body. **In `block` mode a call that sends more than
`max_frames` messages is ended**, so raise it for client-streaming methods. In
`detect` mode the guard only reports. Where the WAF is on it judges every
message all the same, past `max_frames` and `max_string_bytes`, and where it
blocks, a message it cannot read ends the call: longer than
`max_message_bytes`, deeper than `max_depth`, more than `max_fields` fields
(1,000 where that is lower), not in the call's codec, compressed other than
with gzip, or malformed. Reading a text field a second time as a nested
message never makes a message unreadable. [gateway.md](../gateway.md) lists the remedy for each.

### Discovery

With `discover = true`, answered requests (except 404, 405, 501) are grouped by
method and path template (`{id}`, `{uuid}`, `{hex}`, `{token}`). Per endpoint,
bounded to: 1,000 endpoints (`max_endpoints`), 32 query parameters, 16 headers,
8 content types, 16 status codes, 64 sensitive-data paths, and 5 top sources
plus a HyperLogLog of distinct sources.

Each endpoint is classed against the contract:

```mermaid
flowchart TD
    A["Observed endpoint"] --> B{"In the contract?"}
    B -- no --> S["shadow, with a risk score (zombie if a newer version is active)"]
    B -- yes --> C{"Deprecated, idle too long, or an older version?"}
    C -- yes --> Z["zombie"]
    C -- no --> D{"Undeclared parameter, header, body, content type or status?"}
    D -- yes --> R["drifted"]
    D -- no --> OK["documented_active"]
```

Described but never called operations are `documented_idle`, then `zombie`
after `zombie_after_secs`. Without a contract, every endpoint is
`documented_active` unless it is idle or an older version. The inventory also notices an endpoint that was
authenticated in at least 95% of 20 or more calls and now answers 2xx without
authentication (`auth_posture_regression`). It exports an OpenAPI draft or a
patch, and can block a shadow or zombie endpoint with a virtual patch.

It can suggest that a field holds documentation or editor HTML, and that an
endpoint is a login. Suggestions are never applied.

## 6. Configuration

All keys live under `[sites.<name>.api]` in `security.toml`.
[gateway.md](../gateway.md) under **APIs** is the user manual.

| Key | Default | Meaning |
| --- | --- | --- |
| `mode` | `detect` | Site switch; `off` disables every part |
| `discover` | false | Record endpoints |
| `openapi`, `endpoints` | none | The contract |
| `response_schemas` | false | Hold JSON responses to their schema |
| `require_verified_principal` | true | Never trust unverified credential headers |
| `policy.<kind>` | see table above | Per-deviation mode |
| `max_endpoints`, `zombie_after_secs` | 1000, 30 days | Inventory bounds |
| `shadow_min_calls`, `shadow_min_sources` | 1, 1 | Noise gate for shadow endpoints |
| `bola.mode` | `detect` (off without the table) | BOLA switch |
| `bola.window_secs`, `distinct_ids` | 300, 25 | Window and fallback limit |
| `bola.sequential_hits`, `probe_min_distinct`, `denied_ratio` | 8, 10, 0.5 | Signals |
| `bola.adaptive_baseline`, `provenance` | true, false | Baseline and provenance |
| `bola.session_cookies`, `allow_actors`, `endpoints` | empty | Identity, exemptions, per-endpoint limits |
| `sensitive_data.mode`, `sample`, `max_bytes` | `detect`, 1.0, 256 KiB | Response scanning (off without the table) |
| `graphql`, `grpc` | absent | Protocol guards |
| `resources`, `responses` | none | Limits, CORS and required headers |

## 7. Observability

- **Audit log**, sources `api`, `api_bola`, `api_graphql`, `api_grpc`, with
  `rule` naming the deviation or detector. Values of secrets are redacted.
- **Reputation signals** `api_violation`, `auth_failure`, `bola_suspect` and
  `api:excessive_data` (when `[reputation]` is set).
- **Metrics**: `wafi_gateway_rejected_total{reason}` for edge refusals,
  `wafi_gateway_enforcement_total{action,source}` for BOLA and post-response
  findings, `wafi_gateway_bulkhead_rejected_total` for shed checks. There is no
  metric per deviation kind.
- **Admin API**:

| Endpoint | Purpose |
| --- | --- |
| `GET /admin/v1/api/inventory?site=` | Inventory, states, BOLA and scanner summaries, declared kinds |
| `GET /admin/v1/api/openapi?site=` and `/openapi/patch` | Draft contract, or only the additions |
| `GET` and `PUT /admin/v1/api/contract?site=` | Read or replace the contract (at most 4 MiB) |
| `POST` and `DELETE /admin/v1/api/endpoints?site=` | Add or remove one endpoint |
| `POST /admin/v1/api/inventory/block?site=` | Block an endpoint |

## 8. Testing

- Unit tests beside the code, and `crates/wafi-core/tests/it/`:
  `api_security.rs`, `api_auth_schemes.rs`, `api_contract_responses.rs`,
  `shared_bola.rs`, `schema_recursion.rs` (2 MiB stack).
- Gateway tests in `crates/wafi-gateway/tests/it/`: `api_response_inspection.rs`,
  `edge_security.rs`, `grpc.rs`, `grpc_framing.rs`, `identity_headers.rs`.
- Fuzz targets: `api_contract`, `selector`, `graphql_parse`,
  `protobuf_inspect`.
- `cargo run --release -p wafi-core --example api_cve_eval` measures the
  engine against published API vulnerabilities
  ([results](../security/api-contract.md#7-what-the-api-protection-catches-of-the-api-security-cves)).
- There are no dedicated benchmarks of the API checks.

## 9. Industry comparison

Leading implementations: Cloudflare API Shield; Salt Security, Akamai API
Security and Traceable (traffic analysis); 42Crunch, Azure API Management,
AWS API Gateway and F5 NGINX App Protect (schema enforcement); Kong.
"Varies" means it depends on product or tier, or we are not certain.

| Capability | Industry | WaFi |
| --- | --- | --- |
| Request validation against OpenAPI | Common | Yes, JSON and form bodies and typed parameters |
| Form and multipart schema validation | Varies | Yes |
| Response schema validation | Azure API Management and 42Crunch offer it | Yes, opt-in (`response_schemas`) |
| Schema learning from traffic | Cloudflare and traffic-analysis products | Paths, parameter types; no body schemas |
| Endpoint discovery and shadow APIs | Common in API security products, usually central and persistent | Yes, per instance, saved under `state_dir` |
| BOLA detection | Machine-learned behaviour models over long history | Fixed signals plus a per-endpoint baseline, 5-minute windows |
| BOLA by identity binding | Usually done with a policy engine (OPA, Envoy ext_authz) or in the application | `x-wafi-bind` on the contract |
| Call-order enforcement | Cloudflare sequence mitigation | `x-wafi-requires`, declared by hand |
| Per-endpoint rate limits | Common; Cloudflare recommends values | Yes, with suggestions |
| Sensitive data in responses | Cloudflare and others detect; some mask | Detect, redact or block |
| GraphQL depth and cost limits | Cloudflare, Kong, Apollo Router; some use the schema for cost | Structural limits without a schema |
| gRPC inspection | Varies | Framing, method lists, optional descriptor checks |
| Identity from client certificates | Common (Cloudflare mTLS, Envoy) | Yes, per site (`client_cert_principal`) |

## 10. Not done yet and known limitations

- **Short-lived state is not persistent.** BOLA counters, provenance and
  sequences live in memory and empty on a restart or a change to the site's
  `api`. The inventory and baselines are kept over both, over a restart only
  with `state_dir`, and not merged across instances.
- **Per-instance state.** Behind several gateways without a shared Redis,
  provenance and sequence checks see only their own instance's answers: use
  session affinity, or keep them in `detect`.
- **BOLA acts after the fact** and is a heuristic. It cannot decide ownership;
  `x-wafi-bind` can, when the object ID equals an identity claim.
- **Bodies.** XML bodies are not validated against schemas. Learning from form,
  XML and gRPC traffic is not built.
- **Identity.** The gateway's API keys, tokens and browser sessions give a
  principal, as do `forward_auth` with `principal_header` and certificates with
  `client_cert_principal`. Without those settings, operations that require
  `security` refuse such requests in `block` mode.
- **Flaws inside public operations** (a reset token not checked, say) are the
  application's; no gateway can know.
- **GraphQL** has no schema, so no field-level authorization and no per-field
  cost.
- **API10** is out of scope. Learned field kinds and quota suggestions are never
  applied automatically, by design.

See [security/api-contract.md](../security/api-contract.md) for the design
rationale, OpenAPI extensions and review history.
