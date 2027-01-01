# Changelog

What changed in each release of WaFi, newest first. Versions follow
[Semantic Versioning](https://semver.org/); before 1.0.0 a minor version
(0.x.0) may change configuration or behaviour without keeping the old
form. How a release is made, and how the section of a new version is
drafted from the commits and edited, is in
[docs/development/releases.md](docs/development/releases.md).

## [0.1.1] - 2027-01-01

Security fixes. Everyone running 0.1.0 should upgrade; no configuration
changes.

### Security

- HTTP/2: a remote client could hold a connection, and the responses
  buffered for it, open indefinitely.
- Reverse proxy and gRPC: a request body that a client aborted, stalled or
  sent over the limit was counted as the upstream's failure and could open
  its circuit for everyone. The client is now answered (400, 408 or 413) and
  the upstream's health is untouched.

### Changed behaviour

- While a request body streams to an upstream, time spent waiting for the
  client is not part of `first_byte_ms`; the client has
  `edge.body_read_timeout_ms` to send each next piece.

## [0.1.0] - 2026-12-31

The first release. WaFi is a self-hosted gateway written in Rust: a reverse
proxy with a built-in web application firewall (WAF), meant to be the only
public entry point of web sites, APIs and LLM services.

### Serving

- Reverse proxy and static files over HTTP/1.1, HTTP/2 and HTTP/3, on
  WaFi's own HTTP stack; load balancing, WebSocket and server-sent events.
- TLS with certificates from files or from an ACME authority (such as
  Let's Encrypt), renewed automatically.
- Two configuration files: `gateway.toml` says what serves a request
  (sites by name, routes, a handler kind per route), `security.toml` how it
  is protected, per site and route over a floor no setting may go below.

### Protection

- A ModSecurity-compatible WAF engine running the OWASP Core Rule Set
  v4.32.0, with WaFi's semantic detectors for 13 attack languages (SQL,
  shell, XSS, path traversal, SSRF, templates, NoSQL, XML, LDAP, XPath and
  others) beside it.
- One switch for every protection: `mode = "off" | "detect" | "block"`.
- API protection from an OpenAPI contract: schema checks, BOLA and
  mass-assignment checks, sensitive data in responses (detected or
  redacted), GraphQL and gRPC.
- Edge protection: rate limits, automatic bans, bot checks, and an XDP
  packet filter that drops banned sources in the network driver.
- Authentication: API keys, OAuth and OpenID Connect, Microsoft Entra ID.

### LLM API (`wafi-gateway` only)

- An OpenAI-compatible API in front of model servers, with per-key quotas,
  model routing, a dynamic backend pool and a prompt-injection classifier
  (a DeBERTa model run in pure Rust on the gateway's CPU).

### Extensions and operations

- Proxy-Wasm plugins in a WebAssembly sandbox.
- An admin API and a web console; Prometheus metrics; request and security
  audit logs; shared state between gateways through Redis.

### Release package

- `wafi-gateway` (with the LLM API) and `wafi-edge` (without it) as fully
  static Linux x86-64 binaries, built with profile-guided optimisation, with
  the CRS, systemd units, an installer and example configuration.
