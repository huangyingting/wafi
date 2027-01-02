# Authentication and account protection

## 1. What it does and for whom

This document covers two different jobs that are easy to confuse.

1. **Authenticating callers to the gateway.** Before a request reaches a site,
   the gateway checks who is calling: an API key, an access token from an
   identity provider, a browser sign-in. Used by operators who put web
   applications, APIs or LLM backends behind the gateway.
2. **Protecting the application's own login.** Your application has its own
   login form. The gateway watches it: which requests are logins, whether the
   password has appeared in a data breach, and whether someone is guessing
   passwords. The application still checks the password.

Terms:

| Term | Meaning |
| --- | --- |
| Principal | The verified identity of a caller, such as `okta:00u1abc` |
| Bearer token | A credential that works for whoever holds it |
| JWT | A signed JSON token that can be checked without calling the issuer |
| Opaque token | A random string only the issuer can interpret |
| Introspection | Asking the issuer whether a token is valid (RFC 7662) |
| JWKS | The issuer's published signing keys |
| PKCE | A proof that the party finishing a sign-in is the one that started it |
| Sender-constrained token | A token usable only by the holder of a certificate (RFC 8705) or key (DPoP, RFC 9449) |
| Credential stuffing | Trying passwords leaked from other sites |

Authentication is always on for LLM sites and opt-in for `proxy` and `static`
sites (`[sites.auth]`). Authentication is a module (`wafi-auth`); the login
protection and `forward_auth` are part of the core gateway.

Out of scope: the gateway is not a user directory or an authorization server
(it issues no tokens), has no MFA, and does not speak SAML. Fine-grained
authorization belongs to the application or to the API contract's scopes (see
[API protection](api-protection.md)).

## 2. Where the code is

| Path | Content |
| --- | --- |
| `crates/wafi-auth/src/lib.rs` | The module: site wiring, identity headers, the `keys` command |
| `crates/wafi-auth/src/authenticate.rs` | Which credential is checked, token binding, credential stripping |
| `crates/wafi-auth/src/config.rs` | Configuration and checks of provider URLs |
| `crates/wafi-auth/src/keys.rs` | API keys file |
| `crates/wafi-auth/src/oauth.rs` | Providers, JWT checks, key refresh, introspection |
| `crates/wafi-auth/src/dpop.rs` | DPoP proofs and replay protection |
| `crates/wafi-auth/src/oidc.rs`, `sso.rs`, `admin.rs` | Sign-in with PKCE; site sessions; operators |
| `crates/wafi-auth/src/lockout.rs` | Blocking addresses that keep failing |
| `crates/wafi-core/src/ext.rs` | The `Authenticator` trait and `Principal` |
| `crates/wafi-core/src/edge_guard.rs` | Where authentication runs in the request pipeline |
| `crates/wafi-core/src/identity_headers.rs` | Headers only an authenticating proxy may set |
| `crates/wafi-core/src/forward_auth.rs` | Delegating the decision to an external service |
| `crates/wafi-core/src/edge/client_certs.rs` | Client certificates (mutual TLS) |
| `crates/wafi-core/src/security/logins.rs` | Login endpoints, credentials, outcomes |
| `crates/wafi-core/src/security/leaked.rs` | Leaked password lookup |
| `crates/wafi-core/src/security/stuffing.rs` | Credential stuffing and brute force |

## 3. Architecture

```mermaid
flowchart TB
    R["Request"] --> EG["Edge guard: bans, rules, budgets, client certificate"]
    EG --> AU{"Site needs authentication?"}
    AU -- no --> NEXT
    AU -- yes --> AUTH["wafi-auth"]
    AUTH --> KEYS["API keys file"]
    AUTH --> JWT["JWT checks and JWKS cache"]
    AUTH --> INTRO["Introspection cache"]
    AUTH --> SSO["Browser session"]
    AUTH -- principal --> NEXT["API protection, then WAF"]
    AUTH -- refusal --> DENY["401, 403, 429 or 503"]
    NEXT --> PROXY["Proxy handler"]
    PROXY --> FA["forward_auth, if configured"]
    FA --> LOGIN["Login checks on declared endpoints"]
    LOGIN --> UP["Upstream: identity headers, credentials removed"]
    UP -- answer --> LOGIN
```

Authentication runs before the WAF and before the body is read: an
unauthenticated probe costs a key lookup or a signature check.

## 4. Key flows

### An access token (JWT)

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant I as Identity provider
    C->>G: Authorization Bearer JWT
    G->>G: algorithm allowed, issuer picks the provider
    G->>G: find the signing key by key ID
    alt key unknown and last refresh over a minute ago
        G->>I: discovery document, then JWKS
        I-->>G: signing keys
    end
    G->>G: verify signature, then claims
    alt accepted
        G->>G: principal, quotas
    else refused
        G-->>C: 401 invalid_token, failure counted
    end
```

Keys are also fetched at start and every hour.

### A DPoP request

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant R as Redis
    C->>G: Authorization DPoP token and DPoP proof header
    G->>G: verify the token, read cnf.jkt
    G->>G: check the proof (signature, method, URL, token hash, age)
    G->>G: the proof key matches cnf.jkt
    G->>G: remember the proof ID locally
    opt Redis configured
        G->>R: SET NX with a short lifetime
        R-->>G: already present means replay
    end
    G-->>C: forwarded, or 401
```

### Browser sign-in

```mermaid
sequenceDiagram
    participant B as Browser
    participant G as Gateway
    participant I as Identity provider
    participant U as Upstream
    B->>G: GET /reports without a session
    G-->>B: 302 to the provider, signed cookie with state, nonce, verifier
    B->>I: sign in
    I-->>B: 302 to the callback with code and state
    B->>G: GET callback
    G->>G: state matches the cookie, issuer parameter matches
    G->>I: code and PKCE verifier
    I-->>G: ID token
    G->>G: signature, issuer, audience, expiry, nonce, azp, roles
    G-->>B: 302 back to /reports, session cookie
    B->>G: GET /reports with the session
    G->>U: identity headers, sign-in cookies removed
    U-->>B: response
```

### A login to the application

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant H as Breach list
    participant U as Application
    C->>G: POST /api/login
    G->>G: read username and password, hash the username
    G->>G: detection verdict (pass, challenge, delay, refuse)
    G->>H: SHA-1 prefix only, or a local index
    H-->>G: matching suffixes
    alt leaked password and action is block
        G-->>C: 403
    else
        G->>U: forward, with a header if leaked
        U-->>G: response
        G->>G: success, failure or unknown by the declared rules
        G->>G: count, audit, signal
        G-->>C: response
    end
```

## 5. Important algorithms and data structures

### Which credential is checked

```mermaid
flowchart TD
    A["Request on a protected site"] --> L{"Address locked out?"}
    L -- yes --> T["429"]
    L -- no --> S{"Site has browser sign-in and no credential header?"}
    S -- yes --> SE["Use the session, else redirect a page load to sign-in"]
    S -- no --> K{"api-key header?"}
    K -- yes --> KEY["Only that header is checked"]
    K -- no --> H{"One Authorization header"}
    H -- none or two --> X["401"]
    H -- one --> P{"Starts with sk-wafi-?"}
    P -- yes --> KEY
    P -- no --> O["OAuth providers the site accepts"]
```

Duplicate credential headers are refused, and an `api-key` header is never
ignored in favour of `Authorization`, so the gateway and the step that removes
credentials agree on which one was checked. `exclude_paths` (compared after
path normalization) skip authentication. LLM routes accept every method,
whatever the site settings say for its other requests.

`[sites.auth.routes."<path>"]` (`RouteAuth`) narrows the methods and providers
of one route and requires scopes or roles there, checked after authentication
against the token's scopes and roles claim (a session's roles). The rule is
picked by the route the edge guard resolved (`ScopeKey`), the same one the
handler and the protections use, and applies on LLM routes too. Validation
refuses anything that would widen the site, an unknown route path, a route
below a ruled one without its own entry, and a rule under `exclude_paths`.

**Failure handling.**

| Situation | Answer | Counts toward lockout and ban |
| --- | --- | --- |
| Missing or wrong credential | 401 | yes |
| Identity provider unreachable | 503 `auth_unavailable` | no |
| Address locked out | 429 with `Retry-After` | already blocked |
| Sign-in callback fails | 403 | lockout only |
| No sign-in session on a non-page request | 401 | no |

Authentication fails closed: a token that cannot be checked is not accepted.

**Lockout.** Per client address (IPv6 per /64): 20 failures within 60 s block
for 600 s. The table is in memory on each instance, swept every 30 s. The
policy's automatic ban counts the same failures and is shared through Redis.

### API keys

`sk-wafi-` plus 48 hex characters (192 random bits). Only the SHA-256 hash is
stored, in a JSON file written atomically with mode 0640. A random 192-bit key
needs no slow password hash. The gateway checks the file's modification time
every half second, so creating and revoking apply at once; a malformed file
keeps the previous keys. Each key carries `rpm`, `tpm`, `max_concurrency` and
optionally a model allow-list.

### JWT checks

- Accepted signatures: RS256/384/512, PS256/384/512, ES256/384, EdDSA. `none`
  and HMAC are never accepted. A key is used only with an algorithm its type
  (and its declared `alg`) allows. `algorithms` narrows a provider further.
- A header with `crit` is refused: no critical extension is implemented.
- Keys come from `jwks_url`, or OpenID Connect discovery, whose document must
  name the configured issuer. A refresh caused by an unknown key ID happens at
  most once a minute, and concurrent requests share one fetch.
- Claims: `exp` required, `nbf`, both with 300 s clock skew, `iss`, `aud`,
  all `required_scopes`, any of `required_roles`, `required_claims`, and
  `allowed_subjects`. Every provider must configure `audiences` or
  `required_scopes`, so a token meant for another application is not accepted.
- The principal is `<provider>:<subject>`. Up to 32 short scalar claims are kept
  for API claim binding; roles count as scopes.

The Entra preset is the same validator with the tenant's two issuer forms, its
keys, a required `tid` claim and the object ID as subject.

### Introspection

For opaque tokens: a `POST` to the provider with `client_secret_basic`. The same
claim checks apply to the answer. Results are cached by SHA-256 of the token:
active tokens for `cache_secs` (never past expiry), refused ones for 10 s, at
most 10,000 entries per provider. Failures to reach the endpoint are not cached.
A token shaped like a JWT is always checked locally and never introspected.
With `introspection.token_prefix`, a provider is sent only the tokens that
start with it, and those go to no other provider.

### Sender-constrained tokens

A `cnf` claim says the token is bound. `sender_constraint` per provider decides
how strict to be. In `verify` and `required`, the `DPoP` scheme with an unbound
token is also refused.

```mermaid
stateDiagram-v2
    [*] --> Token
    Token --> Unbound: no cnf claim
    Token --> Bound: cnf claim
    Unbound --> Accepted: verify or off
    Unbound --> Refused: required
    Bound --> Accepted: proof matches
    Bound --> Accepted: off ignores cnf
    Bound --> Refused: proof missing, wrong or unknown cnf
```

- **Certificate-bound** (`x5t#S256`): the SHA-256 thumbprint of the client
  certificate on the connection must match. The site needs `client_certs`.
- **DPoP** (`jkt`): exactly one `DPoP` header, type `dpop+jwt`, a public key
  only, a valid signature, `htm` equal to the method, `htu` equal to the URL
  without query, `ath` equal to the hash of the token, `iat` within
  `max_age_secs` (default 60), an unused `jti`. The key's RFC 7638 thumbprint
  must equal `jkt`. The URL is `public_origin` plus the path, else built from
  `Host` and the edge's scheme.
- **Replay cache.** At most `replay_entries` (100,000) per instance, a quarter
  per key; when full, the request gets 503 rather than being accepted
  unremembered.

### What goes to the upstream

- Identity headers `X-WaFi-Principal` and `X-WaFi-Principal-Name` (unless
  `identity_headers = false`). A client's own copies are removed from every
  request.
- WaFi keys are never forwarded. A verified OAuth token and its DPoP proof are
  forwarded only with `forward_token = true`. When the caller authenticated with
  `api-key`, an `Authorization` header that is not a WaFi key was not checked
  and is left for the upstream.
- Headers by which other proxies name the user (`X-Forwarded-User`,
  `Remote-User`, `X-MS-Client-Principal` and others) are removed from client
  requests on every proxy site, unless
  `trusted_identity_headers` lists them. This stops a client from claiming to be
  someone else to an application that trusts such a header.

### Browser sign-in and sessions

State, nonce, PKCE verifier (S256) and the return path live for 10 minutes in a
signed cookie. The return path must be on the same site. The session is a signed
cookie (`__Host-wafi_sso_<site tag>`, `Secure`, `HttpOnly`, `SameSite=Lax`) holding
issuer, subject, name, roles (at most 2,048 bytes) and expiry (1 to 168 hours,
default 8). The principal is `sso:<issuer>#<subject>` (`entra:<object ID>` with
`entra_tenant`), and a session of another issuer than the configured one is not
accepted. It is signed with the instance key, or `session_key_file` shared by several
instances. Requests that change something, or open a WebSocket, are refused when
`Origin` is not `public_origin` or `Sec-Fetch-Site` says another site. Sign-out
(`POST`) revokes the session in memory on that instance.

### Operator sign-in

`[admin_auth]` signs operators in to the admin API and console with the same
sign-in code. A claim gives the role: `WaFi.Reader`, `WaFi.Operator`,
`WaFi.SecurityAdmin` by default. The API takes bearer tokens; bound tokens are
refused there. Console sign-out revokes the session.

### forward_auth

The gateway sends the request's method, path and headers (not the body) to an
external service. A 2xx lets it through and `copy_headers` are added to the
upstream request; any other answer goes to the client (at most 64 KiB). An
unreachable service refuses with 503. Timeout 5 s by default. Client copies of
`copy_headers` are removed first. With `principal_header` (and optionally
`scopes_header`) the answer also makes the principal `fwd:<value>`, and the
service is asked in the edge guard, so the API checks see it; dispatch then
applies the stored answer (`forward_auth::Answered`) without asking again.

The service is sent the query string (`X-Forwarded-Uri`) before the WAF's body
phase, where CRS checks it, on any request with a body, and before both WAF
phases with `principal_header`: to it the query is unfiltered input.

### Client certificates

Certificates must chain to `[client_certs] ca_file` and pass revocation lists,
which are re-read every 30 s; a failed or unknown status refuses the handshake.
A site sets `required` or `optional`. On a connection where none was requested
(HTTP/2 reuse for another name, HTTP/3) the gateway answers 421 so the client
reconnects. `forward_client_cert` passes it to the upstream in the
`Client-Cert` headers of RFC 9440.

### Login endpoints and credentials

A site declares which requests are logins, signups or password changes, and
how success and failure look in the answer (status, `Location`, `Set-Cookie`,
response headers). The gateway reads username and password from URL-encoded,
multipart or JSON bodies up to 256 KiB, after decompression. The gateway does
not guess at a body that could be read in more than one way. The username
leaves this code only as an HMAC-SHA256 (keyed per deployment) of its trimmed,
NFKC, lower-case form. The password stays in memory for the request.

What cannot be read is forwarded and only its outcome counted, unless the
endpoint sets `unreadable`: `detect` records it (`login.unreadable`), `block`
refuses it with 400 before anything reaches the application.

API discovery can suggest an undeclared login (it saw a password field); nothing
is applied.

### Leaked passwords

A declared endpoint's password is checked whether or not a user name could be
read with it.

Two sources:

- **Have I Been Pwned**: only the first five hex digits of the SHA-1 are sent
  (k-anonymity, with response padding). Suffixes are compared locally and cached
  by prefix for a day; 300 ms timeout.
- **A local file**: a sorted table of 20-byte digests made by
  `wafi-gateway account pwned-index`, searched with binary search on disk.

A banned-password list is checked alongside. A lookup that fails lets the login
through, unmarked, and is counted (fail open: breach checking must not take
logins down). Logins: add a header (default), challenge, block or only log. New
passwords: add a header, refuse with 422, or log.

### Credential stuffing and brute force

Failures are counted per account, per address and per site in a window (default
600 s). No account is ever locked, so an attacker cannot lock out the owner.
A failure answer to a request whose credentials cannot be read counts for the
address and the site only.

```mermaid
flowchart TD
    A["Login request"] --> B{"Address has itself failed too often at this account?"}
    B -- yes --> R["Refuse with 429"]
    B -- no --> C{"Address signed in to this account before?"}
    C -- yes --> P["Pass"]
    C -- no --> D{"Address is stuffing and has failed very often?"}
    D -- yes --> R
    D -- no --> E{"Account, address or site under attack, and no clearance?"}
    E -- no --> P
    E -- yes --> F{"Browser?"}
    F -- yes --> G["Proof-of-work challenge"]
    F -- no --> H["Delay, doubling per failure (or refuse with api block)"]
```

- Detections: `username_targeted`, `distributed_bruteforce`, `stuffing`,
  `address_bruteforce`, `login_mode` (site-wide failure spike against a moving
  average), `suspicious_success` (recorded only).
- Guesses sent at once are held too: at most twice `address_failures` unresolved
  attempts per address and account reach the application.
- State is in Redis when set, otherwise in bounded local maps. At most 4,096 requests wait in a delay; beyond that the delay is
  skipped, never turned into a refusal.
- In `detect` mode, verdicts are counted in metrics and nothing is enforced.

## 6. Configuration

Authentication is set in `gateway.toml`, account protection in `security.toml`.
See [gateway.md](../gateway.md) under **Authentication** and **Login
endpoints**.

| Key | Default | Meaning |
| --- | --- | --- |
| `keys_file` | none | API keys |
| `[auth_lockout]` | 20, 60 s, 600 s | `max_failures`, `window_secs`, `block_secs` |
| `[[oauth]]`, `[entra]` | none | Providers: issuer or introspection, audiences, claims, algorithms, limits |
| `sender_constraint` | `verify` | `verify`, `required`, `off` |
| `[dpop]` | 60 s, 100,000 | `max_age_secs`, `replay_entries` |
| `[sites.auth]` | off | `api_keys` (true), `oauth`, `exclude_paths`, `identity_headers` (true), `forward_token` (false), `public_origin` |
| `[sites.auth.routes."<path>"]` | none | `api_keys`, `oauth`, `sso` (narrow only), `require_scopes` (all), `require_roles` (any) |
| `[sites.auth.sso]` | off | `issuer` or `entra_tenant`, `client_id`, `session_hours` (8), roles, subjects |
| `[sites.forward_auth]` | off | `url`, `copy_headers`, `exclude_paths`, `timeout_ms`, `principal_header`, `scopes_header` |
| `client_cert_principal` (per site) | none | `san-uri`, `san-dns`, `san-email` or `subject` as the principal |
| `[client_certs]` | off | `ca_file`, `crl_files`; per site `required` or `optional` |
| `[admin_auth]` | off | Operator sign-in and role names |
| `[[sites.<name>.logins]]` | none | Login endpoints, outcome rules and `unreadable` (`off`) |
| `[account]` | | `key_file`, `log_usernames` (false) |
| `[account.leaked_passwords]` | off | `source`, `action`, `new_password` |
| `[account.detection]` | off | `mode` (detect), thresholds, `api`, `login_mode` |

Provider URLs must be `https` (plain `http` only on loopback), without user
info, and may not point at cloud metadata or other forbidden addresses. Discovered
URLs are checked the same way.

The `keys` command creates, lists, revokes and enables keys.

## 7. Observability

- **Audit log** sources: `auth` (refused requests), `sso` and `admin` (sign-in,
  sign-out), `login`, `leaked_password`, `login_detection`. Login entries name
  users by HMAC unless `log_usernames` is on.
- **Metrics**: `wafi_gateway_rejected_total{reason}` (`invalid_api_key`,
  `invalid_token`, `auth_lockout`, `auth_unavailable`, and `sign_in` for sign-in
  redirects), `wafi_gateway_logins_total`, `wafi_gateway_leaked_passwords_total`,
  `wafi_gateway_leaked_check_errors_total`,
  `wafi_gateway_login_detections_total`, `wafi_gateway_login_actions_total`.
- **Reputation signals** `auth_failure`, `account:leaked_attempt`, and in
  `block` mode `account:username_targeted`, `account:distributed_bruteforce`,
  `account:stuffing`.
- **Request log**: the principal is recorded as `key_id`.
- **Admin API**: `POST /admin/v1/keys/reload`;
  `GET /admin/v1/security/login_protection` and `PUT`/`DELETE` on
  `/admin/v1/security/login_protection/{site}`.

## 8. Testing

- `crates/wafi-auth/tests/it/`: `oauth_tokens.rs`, `bound_tokens.rs`,
  `credentials.rs`, `admin_signin.rs`, `security_invariants.rs`, plus unit tests
  beside the code and `tests/module.rs`.
- `crates/wafi-core/tests/it/`: `logins.rs`, `leaked.rs`, `stuffing.rs`.
- `crates/wafi-gateway/tests/it/`: `site_sso.rs`, `admin_auth.rs`,
  `identity_headers.rs`.
- Fuzz targets: `jwt`, `login_fields`.
- There are no dedicated authentication benchmarks. JWT signatures are verified
  on every request; verified tokens are not cached.

## 9. Industry comparison

Leading implementations: Envoy and Istio (`jwt_authn`, `ext_authz`, OAuth2
filter), Kong and Apache APISIX plugins, NGINX Plus, oauth2-proxy, Pomerium,
Cloudflare Access, and for login protection AWS WAF Account Takeover Prevention,
Cloudflare leaked-credential detection, Akamai Account Protector. "Varies" means
it depends on product or tier, or we are not certain.

| Capability | Industry | WaFi |
| --- | --- | --- |
| API keys with per-key quotas | Common (Kong, APISIX, cloud API gateways) | Yes, hashed, hot reload |
| JWT verification with JWKS refresh | Common | Yes |
| Introspection of opaque tokens | Kong, APISIX; Envoy through `ext_authz` | Yes, built in, with caching |
| Caching of verified JWTs | Envoy offers it | No |
| Certificate-bound and DPoP tokens | Varies | Both, DPoP replay cache shared by Redis |
| Browser sign-in at the proxy | oauth2-proxy, Pomerium, Cloudflare Access, Envoy OAuth2 | Yes, signed cookie sessions |
| Refresh, provider logout, central revocation | oauth2-proxy refreshes and can keep sessions in Redis; Cloudflare Access revokes centrally | No refresh, no provider logout, per-instance revocation |
| SAML | Cloudflare Access, Kong Enterprise | No |
| Per-route authentication rules | Envoy, Istio, Kong | Per route: narrower methods, required scopes and roles |
| Client certificate as identity | Envoy, Cloudflare | Per site, opt-in (`client_cert_principal`) |
| External authorization | Envoy `ext_authz`, NGINX `auth_request`, Traefik ForwardAuth | `forward_auth` |
| Leaked password check at the edge | Cloudflare, AWS (stolen credential database), Akamai | k-anonymity lookup or offline index |
| Account takeover detection with login response inspection | AWS ATP (response inspection on CloudFront), Akamai | Declared outcome rules and failure counters |
| Risk scoring and session hijack detection | Akamai, commercial bot products | Not built |

## 10. Not done yet and known limitations

- **Sessions.** No refresh tokens, no logout at the identity provider, no DPoP
  server nonces, and no SAML. These are left until someone needs them. Sign-out
  revokes a session only on the instance that handled it; a copy is valid on
  other instances until it expires.
- **Token revocation.** A JWT stays valid until it expires. Keep lifetimes short.
- **Per-route rules** are by configured route: requirements per method, or on
  a path that is no route, need the API contract's scopes or the application.
- **Identity sources.** `forward_auth` (`principal_header`) and client
  certificates (`client_cert_principal`) create principals only when set, with
  no per-principal quota settings of their own beyond the API's.
- **Lockout** is per instance.
- **Login protection** covers only declared endpoints, not HTTP Basic or GET
  logins. Distributed guessing by non-browser clients
  is only slowed (unless `api = "block"`), and an account owner behind the same
  address as an attacker can be refused. Login risk scoring and session
  hijack detection are deferred until there is real data to tune them.
- **Breach lookups** that are not cached wait up to the timeout while the breach
  service is down; there is no circuit breaker.
