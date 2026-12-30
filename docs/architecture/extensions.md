# Gateway extensions

This document is for developers who add a feature to the gateway as a
**module**: a Rust crate compiled into a gateway binary that adds its own
configuration, site kinds, authentication, filters or commands. It
describes the extension API as `crates/wafi-core/src/ext.rs` defines it.
For configuring the modules that exist, see [gateway.md](../gateway.md).

The gateway is a core (`crates/wafi-core`) with modules compiled in. The
core serves `proxy` (reverse proxy) and `static` (files) sites behind the
**edge guard**, the checks every public request passes before its site sees
it (bans, policy rules, rate limits, the WAF). Three modules exist:

| Module | Crate | Adds |
| --- | --- | --- |
| auth | `wafi-auth` | authentication (API keys, OAuth / OpenID Connect, Entra ID) and admin sign-in; the `keys` command |
| llm | `wafi-llm` | the `llm` site kind (the OpenAI-compatible API), its policy capability `llm`; the `guard` command |
| wasm | `wafi-wasm` | request, response and TCP filters that run proxy-wasm plugins |

Modules are compiled in: no plugin loading at run time, no ABI to keep
stable, the same performance and type checking as the core. To change
behaviour without building the gateway, use a WebAssembly plugin (below)
or an external service (`forward_auth`, DNS `exec` hooks).

## The request path

The core fixes the order, so a module cannot skip a security stage:

```mermaid
flowchart TD
    s1["1 connection limits, bans in XDP and before TLS, TLS"] --> s2
    s2["2 host checks, site and route resolved, browser challenge, bans and policy rules, per-address budget"] --> s3
    s3["3 authentication: the module's Authenticator"] --> s4
    s4["4 WAF on the request line and headers"] --> s5
    s5["5 forward_auth, an external service"] --> s6
    s6["6 request filters, in order"] --> s7
    s7["7 the route: proxy or files with the body checks, or a module's SiteHandler"] --> s8
    s8["8 response filters, in reverse order"]
```

| # | Stage | Who |
| --- | --- | --- |
| 1 | Connection limits, bans in the kernel (XDP) and before TLS, TLS | core |
| 2 | Host checks; the request's site and route, resolved once; the browser challenge; policy rules and bans; the per-address request budget | core (`crates/wafi-core/src/edge_guard.rs`) |
| 3 | Authentication | an [`Authenticator`](../../crates/wafi-core/src/ext.rs) (wafi-auth) |
| 4 | WAF on the request line and headers | core |
| 5 | `forward_auth` (an external service, so after the WAF) | core |
| 6 | Request filters, in order | [`Filter`](../../crates/wafi-core/src/ext.rs)s (plugins) |
| 7 | The route: proxy or files (with the body checks: WAF, JSON Schema, antivirus, API description), or a module's [`SiteHandler`](../../crates/wafi-core/src/ext.rs) | core or module |
| 8 | Response filters, in reverse order | `Filter`s |

From stage 2 on, the request carries where it landed as request
extensions: its **scope**, the site and route the router resolved
(`ScopeKey` in `crates/wafi-core/src/scope.rs`: the site's name and the
matched route's path), and the route's index (`RouteMatch` in
`crates/wafi-core/src/sites.rs`). Every per-site and per-route protection,
and the handler, is chosen by these, never by matching the host or path
again, so the protections and the handler always agree on the route.

Refusals at stages 2–3 are audited, counted toward automatic bans when they
are the client's fault, logged, and rendered by the handler of the
request's route (JSON for the LLM API, text for web sites).

## A module

A module has two parts:

* a static [`Module`](../../crates/wafi-core/src/ext.rs), which describes it
  before anything runs;
* the [`Extension`](../../crates/wafi-core/src/ext.rs) that `Module::start`
  returns for a running gateway.

```rust
pub static MODULE: MyModule = MyModule;

impl Module for MyModule {
    fn name(&self) -> &'static str { "mine" }
    fn config_keys(&self) -> &'static [&'static str] { &["mine"] }     // top-level keys it owns
    fn site_keys(&self) -> &'static [&'static str] { &["mine"] }       // keys in [[sites]]
    fn site_kinds(&self) -> &'static [&'static str] { &["grpc"] }      // kind = "grpc" (sites or routes)
    fn policy_sections(&self) -> &'static [&'static str] { &["mine"] } // [mine] in the policy file
    fn compile_policy(&self, section: &str, value: toml::Value) -> anyhow::Result<PolicyPart> { ... }
    fn validate(&self, config: &Config) -> anyhow::Result<()> { ... }  // when loading, and for `check`
    fn check(&self, config: &Config, policy: &Policy) -> anyhow::Result<Vec<String>> { ... }
    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>> { ... }
    fn command(&self) -> Option<wafi_common::cli::Command> { ... }     // `wafi-gateway mine ...`
    fn run_command<'a>(&'a self, matches: &'a wafi_common::cli::Matches)
        -> BoxFuture<'a, anyhow::Result<()>> { ... }                  // runs it
}
```

Every method but `name` and `start` has a default that contributes nothing.

**Configuration.** Each key a module claims is set aside for it. The module
reads its own settings, and any key nobody claims is an error:

* `config.section::<T>(&["mine"])` reads its top-level keys as one struct;
* `config.site_section::<T>(site, "mine")` reads its key in a site
  (`Ok(None)` when the site does not set it).

Errors keep the line and column of the file. A configuration therefore loads
only in a product that includes every module it uses.

**Policy sections.** The security policy file (`security.toml`) is
compiled on every policy (re)load, together with the module's sections: a
broken section keeps the previous policy in force. A plain section
(`[mine]`) is compiled once with `compile_policy`; the site handler finds it
with `policy.part::<T>("mine")`.

A section named after a **capability** (`llm`; the core's own are `waf`
and `api`) is not a section of its own. It is a key of the policy's
profiles (named sets of protections) and attachments (`[defaults.llm]`,
`[sites.<name>.llm]`, a route's), merged per site and route (issue #175).
The module compiles it once per distinct setting, for the scopes of its
site kinds (at most `[limits] llm_guards` distinct settings), and the
handler finds the one for its request's scope:

```rust
let guard = policy.part_for::<Guard>("llm", req.extensions().get::<ScopeKey>());
```

**The running extension** may provide:

* `site_handler(kind)`: serves requests to sites and routes of its kinds
  (a site with `kind = "<its kind>"`, or a route of another site with that
  kind). On a route with `strip_prefix` it gets the path without the
  route's prefix; the URI the edge guard saw is the request's `RoutedUri`
  extension, and its scope the request's `ScopeKey`. `requires_auth` makes
  the core authenticate every request except `public_paths` (compared
  without the prefix), whatever the site's own `auth`; the gateway refuses
  to start when no module authenticates. `error_response` renders
  refusals. `refused` sees the requests refused before they reached it,
  for metrics.
* `authenticator()`: at most one per product. It answers `Skip`,
  `Allow(Principal)` or `Deny(AuthDenial)`. The `Principal` (who made the
  request: an id, a name, verified scopes and claims, the credential scheme
  verified) reaches the site as a request extension. Only the gateway may
  set the `X-WaFi-Principal` and `X-WaFi-Principal-Name` headers to
  upstreams; the core removes clients' copies first. A denial with
  `strike` set (bad credentials, not an identity provider that is down)
  counts toward an automatic ban.
* `filters(site)`: request and response filters for a site, run in order.
  Each request gets its own `FilterStream` from `Filter::begin`.
  * A filter can change the request, answer it, or change the response.
  * Request bodies are buffered for filters that ask for them
    (`wants_request_body`); response bodies stream through
    `response_body`, chunk by chunk (`wants_response_body`).
  * A failing filter stops the request: filters may be security controls.
* `stream_filters(tcp)`: filters for a `[[tcp]]` listener. Each
  connection gets a `StreamSession`:
  * `connect` may refuse the connection;
  * `downstream` and `upstream` get the data each way and return what goes
    on: nothing while the filter holds data back, or a request to close.
* `admin_routes()`: routes on the admin listener, behind its token.
* `admin_authenticator()`: signs operators in to the admin API
  (`[admin_auth]`).
* `spawn_tasks()` and `before_metrics()`: background work, and refreshing
  gauges before `/metrics` is rendered.

**Metrics** are registered in the core's registry (`app.metrics.registry`),
so they keep the `wafi_gateway_` prefix.

**The request log** is the core's `RequestRecord`
(`crates/wafi-core/src/reqlog.rs`). Module fields go in `record.ext`, and
`reqlog.set_defaults` gives every record the same keys.

## WebAssembly plugins (wafi-wasm)

`wafi-wasm` is itself a module: it implements the `Filter` and
`StreamFilter` APIs by running proxy-wasm plugins (ABI 0.2.1) in Wasmtime.
Operators configure them as described in [gateway.md](../gateway.md#sites)
(`[[plugins]]`); no Rust is needed to write one.

What the host provides:

| Area | Supported |
| --- | --- |
| Lifecycle | `_initialize`/`_start`, then `main` (as Envoy); `proxy_on_vm_start`, `proxy_on_configure`, `proxy_on_context_create`, `proxy_on_log`, `proxy_on_done`, `proxy_on_delete`, `proxy_on_tick` |
| HTTP | request and response headers (pseudo-headers `:method`, `:path`, `:authority`, `:scheme`, `:status`), bodies (buffered when the plugin asks), `send_local_response`, `continue_stream`, `close_stream` |
| Calls | `proxy_http_call`, `proxy_grpc_call`, `proxy_grpc_stream` (send, close, cancel) to configured upstreams, from request and root contexts; a paused request waits for the answers (60 s at most) until the plugin resumes or answers |
| State | properties (request, source, response, plugin, `wafi.*`), shared data with CAS, shared queues, metrics (counter, gauge, histogram) |
| Logging | `proxy_log` and WASI stdout/stderr go to the gateway's log |
| TCP | `proxy_on_new_connection`, `proxy_on_downstream_data`, `proxy_on_upstream_data` (data buffers, pausing to hold data, `close_stream`), the connection-close callbacks; properties `source.address`, `destination.address`, `connection.requested_server_name` |
| Not supported | Foreign functions: they trap when called |

Each plugin runs several instances (Envoy runs one per worker). A request
stays on one instance, and its contexts share that instance's memory. An
instance that traps is replaced, with a new generation, so requests it was
serving cannot touch its successor. `crates/wafi-wasm/tests` runs a plugin
built with the official Rust SDK (`tests/plugin`) and hand-written ones
that loop, exhaust memory or refuse their configuration. Coraza's
proxy-wasm build (TinyGo, OWASP CRS) was also run in the gateway: it blocks
SQL injection, XSS and scanners, and lets normal traffic through.

## A product

A product is a binary whose `main` lists its modules:

```rust
fn main() -> anyhow::Result<()> {
    wafi_core::cli::main(wafi_core::ext::Product {
        name: "wafi-edge",
        about: "WaFi Edge: reverse proxy and WAF",
        modules: vec![&wafi_auth::MODULE, &wafi_wasm::MODULE],
        default_kind: wafi_core::config::SiteKind::PROXY,
        implicit_site: false,
    })
}
```

`default_kind` is the kind of a site that names none; `implicit_site`
serves one catch-all site of that kind when the configuration has no
`[[sites]]`. The two products:

| Product | Modules | `default_kind` | `implicit_site` |
| --- | --- | --- | --- |
| `wafi-gateway` (`crates/wafi-gateway`, `wafi_gateway::product()`) | auth, llm, wasm | `llm` | yes |
| `wafi-edge` (`crates/wafi-edge`) | auth, wasm | `proxy` | no |

The command line (`serve`, `check`, `reload`, `version`, `waf`, `xdp`,
`origin`, and the modules' commands) is the core's (`crates/wafi-core/src/cli.rs`).

## Testing

* The core's unit tests run without modules.
* A module tests its configuration and logic on its own.
* The products' integration tests (`crates/wafi-gateway/tests`,
  `crates/wafi-edge/tests`) run whole gateways on loopback sockets. A test
  that builds a gateway in code uses `wafi_gateway::build` with typed
  `Settings`; a test that starts from configuration text calls
  `wafi_gateway::install()` and then `Config::parse`.
