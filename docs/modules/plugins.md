# Plugins (Proxy-Wasm)

## What it does and for whom

A plugin is a program compiled to WebAssembly (Wasm) that the gateway runs on
every request of the sites that list it, without rebuilding the gateway. WaFi
speaks **Proxy-Wasm**, the plugin interface of Envoy and Istio (ABI version
0.2.1), so plugins written with the Proxy-Wasm Rust, Go or C++ SDKs, including
existing third-party ones, can be loaded as they are.

Operators use plugins for logic the gateway does not have built in: a custom
authorization check against an internal service, header rewriting, extra
request validation, response redaction.

Plugins are supported on:

- HTTP sites and routes, of every handler kind (reverse proxy, static files and
  the LLM API), in both the `wafi-gateway` and `wafi-edge` binaries;
- TCP (layer 4) proxies, as stream filters.

Out of scope: UDP proxies (Proxy-Wasm has no datagram callbacks), Envoy's
"foreign functions", downloading modules from an OCI registry, and running
languages other than through Wasm. A plugin is code the operator chose and
trusts to change traffic; the sandbox limits the damage a faulty plugin can do,
it does not make an untrusted author safe to deploy.

## Where the code is

| Path | Content |
| --- | --- |
| `crates/wafi-wasm/src/lib.rs` | configuration, loading, instance pool, HTTP and TCP filter drivers, outbound HTTP calls |
| `crates/wafi-wasm/src/vm.rs` | one Wasm instance: sandbox limits, every host function, the WASI subset |
| `crates/wafi-wasm/src/grpc.rs` | the gRPC client behind `proxy_grpc_call` and `proxy_grpc_stream` |
| `crates/wafi-wasm/src/abi.rs` | Proxy-Wasm constants and the header-map encoding |
| `crates/wafi-core/src/filters.rs` | runs a filter chain around a request and re-checks changes with the WAF |
| `crates/wafi-core/src/ext.rs` | the `Filter`, `FilterStream`, `StreamFilter` and `StreamSession` traits |
| `crates/wafi-core/src/tcp.rs` | runs stream filters on TCP connections |

## Architecture

```mermaid
flowchart TB
    subgraph load["At start and reload"]
        F["plugin .wasm file"] --> H{"SHA-256 matches?"}
        H -- no --> X["refuse to start"]
        H -- yes --> C["Wasmtime compiles to native code"]
        C --> P["pool of instances: load, vm_start, configure"]
    end
    subgraph http["HTTP request"]
        EG["edge guard, authentication, WAF on the head"] --> CH["filter chain"]
        CH --> WR["WAF re-check of what plugins changed"]
        WR --> HD["site handler: proxy, static or LLM"]
        HD --> RF["response phases, in reverse order"]
    end
    subgraph tcp["TCP connection"]
        L["[[tcp]] listener"] --> SF["stream filters"] --> UP["upstream"]
    end
    P --> CH
    P --> RF
    P --> SF
    CH -- "proxy_http_call, gRPC" --> EXT["declared upstreams only"]
```

The parts:

- **Module** (`WasmModule`): validates `[[plugins]]` and the `plugins` lists of
  sites, routes and TCP proxies; `check` compiles and configures every plugin
  exactly as serving would.
- **Plugin**: the compiled module plus a fixed pool of instances. Each instance
  is a separate Wasm memory with its own "root context" (the plugin-wide state
  Proxy-Wasm defines) and one "stream context" per request or connection it is
  serving.
- **Driver**: binds one request or connection to one instance, calls the
  plugin's callbacks, and carries answers of outbound calls back to it.

The chain of a site is built once at start. A route with its own `plugins` list
**replaces** the site's list (an empty list runs none). The route is the one
the edge guard resolved.

## Key flows

### An HTTP request through a plugin that calls an authorization service

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant P as Plugin instance
    participant A as Authorization upstream
    participant S as Site handler
    C->>G: request
    Note over G: edge guard, authentication, WAF on the head
    G->>P: proxy_on_context_create
    G->>P: proxy_on_request_headers
    P->>G: proxy_http_call("auth", ...)
    P-->>G: Pause
    G->>A: HTTP request (declared upstream)
    A-->>G: response
    G->>P: proxy_on_http_call_response
    alt plugin allows
        P->>G: continue
        G->>P: proxy_on_request_body (if request_body is set)
        Note over G: WAF judges changed method, path, headers or body
        G->>S: request
        S-->>G: response
        G->>P: proxy_on_response_headers, then proxy_on_response_body per chunk
        G-->>C: response
    else plugin refuses
        P->>G: proxy_send_local_response(403)
        G-->>C: 403
    end
    G->>P: proxy_on_log, proxy_on_done, proxy_on_delete
```

### A TCP connection through a stream filter

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway
    participant P as Plugin instance
    participant U as Upstream
    C->>G: connect
    G->>P: proxy_on_new_connection
    alt plugin closes the stream
        G--xC: connection closed, upstream never contacted
    else accepted
        G->>U: connect
        C->>G: bytes
        G->>P: proxy_on_downstream_data
        P-->>G: Continue (forward, maybe changed) or Pause (hold)
        G->>U: bytes
        U->>G: bytes
        G->>P: proxy_on_upstream_data
        G->>C: bytes
        G->>P: proxy_on_downstream_connection_close and upstream_connection_close
    end
```

## Important algorithms and data structures

### Instances, scheduling and recovery

Each plugin has `instances` instances (default: the number of CPUs, at most 8),
each behind its own lock. A new request takes the next instance in round-robin
order, and stays with it for its whole life. Callbacks run synchronously on the
async runtime thread that serves the request, one at a time per instance.
Envoy instead gives every worker thread its own Wasm VM, so there is no lock.

A callback that traps (time limit, memory limit, a panic in the plugin) marks
the instance **poisoned**. The next user of that slot builds a fresh instance
and increases the slot's generation number. Requests that started on the old
generation fail, so no request continues against state that no longer exists.

```mermaid
stateDiagram-v2
    [*] --> Healthy : load, vm_start, configure
    Healthy --> Healthy : callback returns
    Healthy --> Poisoned : trap (time, memory, panic)
    Poisoned --> Healthy : replaced on next use, generation + 1
```

Root contexts can ask for a periodic tick (`proxy_set_tick_period_milliseconds`).
One task checks every 50 ms which ticks are due, so shorter periods are
rounded up to about 50 ms.

### Pausing and resuming

A callback returns *Continue* or *Pause*.

- Paused **with outbound calls open**: the host waits for the answers (at most
  60 seconds for each), delivers each to the plugin, and goes on when
  the plugin resumes the stream, sends its own response, or closes the stream.
  A plugin whose calls are all answered but that never resumes fails the
  request instead of hanging it.
- Paused **without calls**: the plugin is waiting for more data. The host holds
  the body or TCP data back, up to 16 MiB, until the plugin lets it go.

Request bodies are read whole (up to `max_body_bytes`) before the
body callback, for plugins with `request_body = true`, and count against
`[edge] max_buffered_body_bytes` until the request is served (503 when that is
full). Response bodies are
handed over chunk by chunk as they stream, so event streams keep streaming
unless the plugin pauses. The response's trailers follow the body, through
`proxy_on_response_trailers` for plugins with `response_body = true`.

Request trailers are not supported: on a site with plugins the gateway passes
none on (no plugin could judge them), `proxy_on_request_trailers` is not
called, and writing to the request trailer map fails the plugin.

### Order, and the WAF re-check

Request callbacks run in list order; response callbacks in reverse order. When
a plugin answers a request itself, that answer goes through the response
callbacks of that plugin and those before it (the ones that saw the request),
as Envoy runs encoder filters on local replies.

Plugins run after the WAF has judged the request head, so the gateway compares
the head before and after the chain (`filters.rs`, `Watched`):

```mermaid
flowchart TD
    A["filters finished"] --> B{"WAF body phase still to come?"}
    B -- yes --> C["copy changed headers to where the WAF reads them, and let the body phase judge the head as it is now"]
    B -- no --> D{"method, URI, headers or body changed?"}
    D -- no --> F["forward"]
    D -- yes --> E["judge the request again"]
    E -- blocked --> G["refuse, counted against the client"]
    E -- allowed --> F
```

A changed path goes to the upstreams of the route already resolved; routes are
not resolved a second time.

### The sandbox and its limits

The instance gets a small part of WASI (the Wasm system interface): writing to
the log, random bytes and clocks. There are no files, environment variables,
arguments or sockets. The only way out is a call to an upstream named in the
plugin's `upstreams`: the plugin chooses the path and headers, never the host.

| Limit | Value |
| --- | --- |
| Memory per instance | `max_memory_mb` (default 64) |
| Time per callback | `timeout_ms` (default 100), 20 times that at start-up |
| Wasm table elements | 16,384 |
| Request, response and data buffers | 16 MiB |
| Held (paused) data | 16 MiB |
| Header map | 512 entries, 256 KiB |
| Custom properties per request | 256 entries, 256 KiB |
| Shared data (per plugin) | 4,096 keys, 8 MiB |
| Shared queues (per plugin) | 256 queues, 10,000 items each, 8 MiB |
| Metric definitions (per plugin) | 1,000 |
| Outbound calls | 32 open per request, 256 in flight per plugin |
| HTTP call timeout | at most 60 s |
| HTTP call response body handed to the plugin | 1 MiB (a longer answer fails the call) |
| gRPC message | 4 MiB |
| gRPC stream lifetime | 300 s |
| Log line from `proxy_log` | 16 KiB |

Time limits use Wasmtime's *epoch interruption*: one thread advances a counter
about every millisecond, and generated code traps when its deadline has passed.

Outbound calls are guarded against reaching the wrong target: upstream URLs may
not carry credentials, a query or a fragment, may not point at cloud metadata
or forbidden address ranges (also after DNS resolution), redirects are not
followed, paths with `..`, encoded slashes, backslashes or control bytes are
refused, and hop-by-hop headers (`Host`, `Content-Length`,
`Transfer-Encoding` and the like) set by the plugin are dropped.

### Failure behaviour

The default is **fail closed**. A plugin that fails during the request or the
response headers produces a 500. A failure while a response body is streaming
aborts the response. On TCP the connection is closed. With `fail_open = true`
the plugin instead steps aside for the rest of that request or connection, and
data it was holding goes on unchanged.

### What a plugin can read

The usual Proxy-Wasm header maps, buffers and properties (`request.path`,
`request.method`, `source.address`, `response.code`, TCP `destination.address`
and `connection.requested_server_name`), plus two WaFi properties:
`wafi.site` and `wafi.principal` (the authenticated caller). Shared data
(with compare-and-swap) and shared queues are per gateway process.
`proxy_on_queue_ready` is called once for each item enqueued, in the root
context of the instance that registered the queue last.

## Configuration

```toml
[[plugins]]
name = "authz"                      # letters, digits, - and _
file = "/etc/wafi/plugins/authz.wasm"
sha256 = "…"                        # optional; any other file is refused
configuration = { mode = "strict" } # a string as is, anything else as JSON
upstreams = { auth = "http://127.0.0.1:9000" }

[[sites]]
name = "app"
plugins = ["authz"]

[[sites.routes]]
path = "/public"
plugins = []                        # replaces the site's list
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `sha256` | none | pin the module's content |
| `configuration`, `vm_configuration` | empty | passed to `proxy_on_configure` and `proxy_on_vm_start` |
| `request_body` | `false` | buffer request bodies and show them to the plugin |
| `response_body` | `false` | show response bodies chunk by chunk |
| `upstreams` | none | named URLs the plugin may call |
| `instances` | CPUs, at most 8 (1 to 256) | parallel instances |
| `max_memory_mb` | 64 (1 to 4096) | memory per instance |
| `timeout_ms` | 100 (1 to 10,000) | per callback |
| `fail_open` | `false` | let traffic through when the plugin fails |

TCP proxies take `plugins = [...]` in `[[tcp]]`. Plugins are reloaded by
`systemctl reload`, which starts a new process; a module that does not compile
or refuses its configuration leaves the old process serving. Compiling to
native code needs writable-then-executable memory, which the systemd unit
forbids by default; `install.sh` adds a drop-in when plugins are configured
(see the install section of [the manual](../gateway.md#install)).

## Observability

- **Metrics of the host**, by `plugin`:
  `wafi_gateway_plugin_traps_total` (callbacks that trapped: time limit,
  memory, panic), `wafi_gateway_plugin_replacements_total` (instances
  replaced after one), `wafi_gateway_plugin_failed_open_total` (requests and
  connections let through past a failure) and the histogram
  `wafi_gateway_plugin_callback_seconds` (10 µs to 1 s).
- **Metrics the plugins define**, as
  `wafi_gateway_plugin_counter_total{plugin,name}`,
  `wafi_gateway_plugin_gauge{plugin,name}` and
  `wafi_gateway_plugin_histogram{plugin,name}`. Histograms have Envoy's
  default buckets (0.5 to 3,600,000, in the unit the plugin records).
- **Logs**: plugin log lines carry the plugin name; the gateway warns when an
  instance is replaced or a failure is let through, logs an error with the
  request id when a failure stops a request, and warns when it refuses an
  outbound call.
- **Admin endpoints**: none. `check` lists each plugin, its size, whether it is
  pinned and fails open, and the routes with their own list.

## Testing

| Where | What |
| --- | --- |
| `crates/wafi-wasm/tests/plugins.rs` | running gateway with a plugin built with the official Rust SDK (`tests/plugin`) and hand-written misbehaving ones: request and response filtering, streamed bodies, upstream restrictions, runaway plugins, route lists, WAF re-check, gRPC calls and streams, root-context calls, TCP filters |
| `crates/wafi-gateway/tests/it/plugins.rs` | LLM completions streaming through plugins |
| unit tests in `lib.rs` and `vm.rs` | upstream URL and path guards, host quotas |
| `fuzz/fuzz_targets/plugin_abi.rs` | fuzzing of the header-map decoder |

There is no fuzz target for the host functions as a whole, and no benchmark of
the per-request cost of a plugin.

## Industry comparison

| Capability | Envoy and Istio | Other gateways | WaFi |
| --- | --- | --- | --- |
| Plugin interface | Proxy-Wasm, HTTP and network filters | Apache APISIX and (in some releases) Kong also run Proxy-Wasm filters | Proxy-Wasm 0.2.1, HTTP and TCP |
| Runtime | V8 by default, also others | varies | Wasmtime |
| Threading | one VM per worker thread | varies | shared pool of instances with locks |
| Per-route attachment | route-level configuration; Istio `WasmPlugin` selects by workload, port and mode | per route and per consumer in APISIX and Kong | per site, replaceable per route |
| Order relative to built-in filters | Istio `phase` and `priority` | plugin priorities | list order, always after authentication and the WAF head check |
| Distribution | Istio pulls OCI images or HTTP URLs with a checksum | registry or hub | local file with optional SHA-256 |
| Failure policy | configurable fail-open or fail-closed, reload on failure | varies | fail closed unless `fail_open`; failed instance replaced |
| Host statistics | VM and runtime statistics | per-plugin latency metrics common | plugin-defined metrics only |
| Native alternatives | Lua, external processing (`ext_proc`) | Lua, Go, Python plugin runners | Wasm and `forward_auth` only |

## Not done yet and known limitations

Decided against for now:

- **No phase setting.** Plugins run in listed order after the WAF head check,
  and everything they change is judged again. A phase before the WAF would put
  plugins inside the edge guard.
- **No OCI registry distribution** until someone needs it; it requires registry
  credentials and a signature design.
- **No foreign functions.** A plugin that calls one is told it does not exist
  rather than given a made-up answer.

Limitations:

- Request bodies are buffered whole before a plugin sees them; there is no
  streaming request body.
- The shared pool can make a request wait for an instance that another request
  is using, and a slow callback occupies a runtime thread for up to
  `timeout_ms`.
- No request trailer callbacks (request trailers are not passed on).
- Shared data and queues are not shared between gateway processes and are lost
  on reload.
- Modules are compiled again at every start and reload.
