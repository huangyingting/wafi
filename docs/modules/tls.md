# TLS termination and certificates

## 1. What it does

The gateway ends TLS itself for its public listeners. It gets and renews
certificates automatically, or serves a certificate you provide, can ask
clients for their own certificate (**mutual TLS**), and can hand encryption to
the Linux kernel. It is for operators who want HTTPS without a separate TLS
proxy.

Words used below:

- **ACME**: the protocol certificate authorities (CAs) such as Let's Encrypt
  use to issue certificates automatically. A **challenge** proves you control
  the name.
- **SNI** / **ALPN**: fields in the client's first TLS message (the
  ClientHello) naming the host it wants and the protocols it speaks.
- **CRL**: a CA's list of revoked certificates.
- **kTLS**: TLS records encrypted by the kernel.

The TLS protocol and all cryptography are rustls with the aws-lc library; WaFi
does not implement them. Out of scope here: TLS to upstreams
(`upstream_tls.rs`), TLS pass-through and inspection on TCP proxy listeners,
and HTTP itself ([http.md](http.md)).

## 2. Where the code is

| Path | Holds |
| --- | --- |
| `crates/wafi-core/src/edge/tls.rs` | rustls configuration, handshake, session resumption, hand-over to kTLS |
| `crates/wafi-core/src/edge/certificates.rs` | certificates from files: choice by name, reload |
| `crates/wafi-core/src/edge/observe.rs` | handshake and issuance counters, certificate expiry gauge and events |
| `crates/wafi-core/src/tls_stream.rs` | TLS stream whose buffers an idle connection gives back |
| `crates/wafi-core/src/edge/client_certs.rs` | client certificate verification and revocation lists |
| `crates/wafi-core/src/ktls.rs` | kernel TLS |
| `crates/wafi-core/src/acme.rs` | certificate manager, on-demand issuance, DNS providers |
| `crates/wafi-core/src/acme_client.rs` | ACME protocol client |
| `crates/wafi-core/src/acme_ari.rs` | renewal timing |
| `crates/wafi-core/src/x509.rs` | reading certificates |
| `crates/wafi-core/src/config/edge.rs` | `[tls]` and `[edge]` settings |
| `crates/wafi-core/src/edge/limits.rs` | handshake deadline, JA4 check before the handshake |
| `crates/wafi-core/src/handoff.rs` | reload by passing sockets to a new process |

## 3. Architecture

```mermaid
flowchart TD
    hello(["ClientHello"]) --> acc["TlsAcceptor"]
    acc --> pick{"Which configuration?"}
    pick -->|"host asks for client certificates"| mtls["Config with ClientVerifier, no resumption"]
    pick -->|otherwise| plain["Default config, with resumption"]
    mtls & plain --> res["Certificate resolver"]
    res --> files["PEM certificates from files, by name"]
    res --> store["ACME store: exact name, then wildcard"]
    store --- mgr["ACME manager: issue, renew, cache"]
    mgr --> ca(["CA, then fallback CA"])
    mgr --> dns(["Azure DNS, Cloudflare or a hook command"])
    mtls --- crl["CRL files, re-read every 30 s and on SIGHUP"]
    acc --> data{"edge.ktls and supported?"}
    data -->|yes| kern["Kernel encrypts the records"]
    data -->|no| user["rustls in user space"]
```

The same configuration serves HTTP/1.1, HTTP/2, HTTP/3 (QUIC) and TCP proxy
listeners that terminate TLS.

## 4. Key flows

### A handshake

```mermaid
sequenceDiagram
    participant C as Client
    participant E as EdgeAcceptor
    participant T as TlsAcceptor
    participant M as ACME manager
    C->>E: TCP, ClientHello
    E->>E: banned address? JA4 fingerprint refused?
    E->>T: accept (under the handshake timeout)
    T->>T: read SNI, ALPN, first cipher suite
    opt on-demand and no certificate for this name
        T->>M: ensure(name)
        M-->>T: done, or still working when the wait ends
    end
    T->>T: choose configuration
    T->>C: rustls handshake
    C-->>T: finished, client certificate if asked
    T-->>E: connection with its TLS details
```

### Issuing a certificate

```mermaid
sequenceDiagram
    participant M as ACME manager
    participant A as CA
    participant V as Validation
    M->>A: new order for the names (naming the certificate it replaces)
    A-->>M: authorizations
    loop each name
        M->>V: publish the challenge answer
        M->>A: ready
        A->>V: check over TLS-ALPN-01, HTTP-01 or DNS-01
    end
    M->>A: poll until the order is ready
    M->>M: remove challenge answers
    M->>A: finalize with a CSR for a new key
    A-->>M: certificate chain
    M->>M: install in memory, write to cache_dir (mode 0600)
```

If the first CA fails and `[tls.fallback]` is set, the same order is tried at
the second.

### Reload without dropping connections

A change of `gateway.toml` is applied by a new process (changed certificate
files are also read in place, [Which certificate](#which-certificate)):

```mermaid
sequenceDiagram
    participant O as Old process
    participant N as New process
    O->>N: SIGUSR2 received, start binary with the listening sockets
    N->>N: load configuration, certificates, rules
    alt it starts
        N-->>O: ready, through a pipe
        O->>O: stop accepting, finish requests in flight, exit
    else it fails or takes over 120 s
        O->>O: keep serving, record the reason
    end
```

The kernel queues new connections meanwhile, so none is refused.

## 5. Algorithms and data structures

### Protocol versions, keys and suites

- TLS 1.2 and 1.3 (`edge.tls_min_version = "1.3"` refuses 1.2), modern
  authenticated-encryption suites only (rustls defaults). 0-RTT is off,
  because early data can be replayed.
- Key exchange: X25519MLKEM768 (post-quantum hybrid), X25519 and P-256. Larger
  curves are left out on purpose: rustls would otherwise ask many clients for
  a second round trip.
- The server prefers AES-128-GCM, except for a client that lists ChaCha20
  first (usually a device without AES hardware), whose order is kept.
- ALPN offers `h2`, `http/1.1` and `acme-tls/1` (only a CA's validator asks
  for the last).

### Which certificate

```mermaid
flowchart TD
    v{"ALPN is acme-tls/1?"} -->|yes| chal["Only the challenge certificate for that name"]
    v -->|no| exact{"Certificate for the exact name?"}
    exact -->|yes| use["Use it"]
    exact -->|no| wild{"Wildcard for the parent domain?"}
    wild -->|yes| use
    wild -->|no| def["The first configured name's certificate, if any"]
```

ACME certificates live in a sharded map keyed by name, so a renewal replaces
an entry without a restart. Certificates from files (`[tls] cert_file` and
`[[tls.certificates]]`, `src/edge/certificates.rs`) come first, chosen by the
DNS names in them in the same order (exact, then wildcard; the earlier entry
wins); in `files` mode `cert_file` is the default. The files are read again
every 30 s and on SIGHUP; a pair that cannot be used keeps the one in force.
In `acme` mode no certificate is ordered, configured or on demand, for a name
a file certificate has.

### Renewal

A background loop runs at least hourly. At start it loads the cache and issues
what is missing.

```mermaid
flowchart TD
    i{"CA gives renewal information (RFC 9773)?"}
    i -->|yes| w["Pick a random time in the suggested window"]
    i -->|no| t["Renew with a third of the lifetime left"]
    w --> clamp["Keep it after issue plus up to 1 h, and before expiry minus a sixth of the lifetime"]
    clamp --> due{"Due?"}
    t --> due
    due -->|yes| iss["Issue"]
    iss -->|fails| back["Retry after 1, 2, 4 minutes and so on, up to about an hour"]
```

The CA is asked again after its `Retry-After`, held between 10 minutes and a
day (6 hours if it says nothing). The clamp means a wrong window can neither
let a certificate expire nor make it renew over and over. A failure leaves the
old certificate in service.

### On-demand certificates

For names not known in advance. Because any client can send any SNI, issuance
is tightly bounded (`Acme::ensure`):

- the name must be a valid host name and match `allow`, or the `ask` service
  must answer 2xx (the configuration is refused without one of them);
- one issuance per name at a time, at most `per_minute` overall;
- a refused or failed name is not retried for 10 minutes, and at most 100,000
  refusals are remembered;
- renewal asks again, and an unapproved name is dropped when it expires.

### Client certificates and revocation

A site sets `client_certs` to `required` or `optional`. Only handshakes for
those names ask for a certificate. The handshake accepts a client with none;
the site decides per request (`edge_guard.rs`):

```mermaid
flowchart TD
    r["Request for a site with client_certs"] --> a{"Did this connection's handshake ask for a certificate?"}
    a -->|no| m["421 Misdirected Request"]
    a -->|yes| c{"required and none presented?"}
    c -->|yes| f["403"]
    c -->|no| ok["Continue"]
```

The 421 stops a connection opened for another host (HTTP/2 connection reuse,
or HTTP/3) from reaching a protected site, and makes a browser open a new one.
The certificate can be passed upstream in `Client-Cert` headers (RFC 9440);
client-sent copies of identity headers are removed by the proxy.

Revocation fails closed: an unknown status is refused, as are certificates
covered by a list past its next update, and a list file with no list is an
error.

```mermaid
stateDiagram-v2
    [*] --> InForce: lists read at start
    InForce --> InForce: file unreadable or broken, keep the old lists
    InForce --> Changed: new lists differ
    Changed --> InForce: generation number raised
```

Each open HTTPS connection with a client certificate remembers the generation
it was checked at. At its next read or write with a newer one, the chain is
verified again and the connection fails if it is no longer accepted.

### Session resumption

A returning client can skip the certificate signature. TLS 1.3 uses stateless
tickets whose keys stay in memory and rotate; TLS 1.2 uses a server-side
cache whose entries expire after 12 hours. Both are off for the client
certificate configuration: a resumed session would not check the certificate's
expiry or revocation again. Ticket keys are not shared between processes or
gateways, so a reload or a second instance means a full handshake.

### Memory

rustls normally keeps a receive buffer for the life of a connection.
`tls_stream.rs` drives rustls through its unbuffered interface with pooled
buffers, so an idle connection holds no buffer. What may be buffered is
bounded: 64 KiB during the handshake, one record afterwards.

### Kernel TLS

With `edge.ktls`, after a TLS 1.3 handshake the traffic keys go to the kernel.
The socket is read one record at a time during the handshake so nothing of the
first request is lost.

```mermaid
flowchart TD
    h["Handshake done"] --> q{"TLS 1.3, AES-GCM or ChaCha20, at a record boundary, tls module loaded?"}
    q -->|no| u["Stay with rustls"]
    q -->|yes| s["Flush tickets, move keys and sequence numbers to the kernel"]
    s --> k["Socket carries plaintext"]
```

A client's KeyUpdate cannot be followed by the kernel, so it ends the
connection. A missing module is logged once.

## 6. Configuration

```toml
[tls]
mode = "acme"            # or "files" with cert_file and key_file
cache_dir = "/var/lib/wafi/gateway/acme"

# [[tls.certificates]]   # own certificates, chosen by their names
# cert_file = "..."
# key_file = "..."
```

Without `[tls]` the gateway serves plain HTTP and logs a warning. Each site's
`hosts` get one certificate; `domains` adds another. The full ACME settings
(challenges, DNS providers, on-demand, external account binding, profiles,
fallback CA) are in [gateway.md](../gateway.md), section TLS.

| Setting | Default | Meaning |
| --- | --- | --- |
| `[tls] challenge` | `tls-alpn-01` | also `http-01`, `dns-01` (required for wildcards) |
| `[tls] production` | true | false uses Let's Encrypt staging |
| `on_demand.per_minute` | 10 | new certificates per minute |
| `edge.tls_handshake_timeout_ms` | 10000 | whole handshake, on-demand wait included (that wait ends 2 s earlier) |
| `edge.tls_min_version` | `"1.2"` | oldest version accepted (HTTPS and TLS TCP listeners) |
| `edge.tls_session_tickets` | true | TLS 1.3 tickets |
| `edge.tls_tickets_per_connection` | 2 | tickets per handshake |
| `edge.tls_session_cache` | 10000 | cached sessions, 0 for none |
| `edge.tls_prefer_aes128` | true | server suite preference |
| `edge.ktls` | false | kernel TLS |
| `[client_certs] ca_file`, `crl_files` | none | CAs and revocation lists |
| site `client_certs`, `forward_client_cert` | off | per site |

There is no setting for the suite list.

## 7. Observability

- Logs: certificate loaded, issued, renewal not allowed, issuance failed
  (error level), near expiry, revocation lists reloaded, not reloaded, or
  near or past their next update.
- `wafi-gateway check` validates certificate files and client certificate
  settings, and warns about outdated lists and certificates near expiry.
- `wafi_gateway_tls_handshakes_total{listener,result,version,resumed}` for
  HTTPS, HTTP/3 and TLS-terminating TCP listeners;
  `wafi_gateway_connections_closed_total{reason="banned"}` counts sources
  refused before TLS.
- `wafi_gateway_tls_certificate_expiry_seconds{name,source}` and
  `wafi_gateway_acme_issuance_total{result}` (`src/edge/observe.rs`). A
  certificate near expiry (14 days, or a sixth of a short lifetime), or
  issuance failing 3 times in a row, makes a `certificate` security event,
  which an `alert_webhook` sends at once.
- Failed handshakes are logged at debug level only. There is no admin
  endpoint that lists certificates.

## 8. Testing

- Unit tests in `edge/tls.rs`: suite choice and tickets, resumption, none with
  client certificates, revocation of open connections, kTLS data and closing,
  KeyUpdate refusal.
- `edge/client_certs.rs`: revoked, unknown and outdated lists, reload.
- `tls_stream.rs`: all sizes both ways, idle connections hold no buffer.
- `acme.rs`: a fake CA for issuance, renewal window, fallback and external
  account binding; fake Azure DNS and Cloudflare APIs.
- `scripts/test/acme-pebble-check.sh`: every challenge against Pebble (Let's
  Encrypt's test CA), run by the gate.
- Fuzzing: the certificate reader (`fuzz/fuzz_targets/x509.rs`).
- `scripts/eval/conformance/tls.sh`: testssl.sh against each proxy on a rig.

## 9. Industry comparison

| Capability | Industry | WaFi |
| --- | --- | --- |
| Automatic certificates | Caddy and Traefik built in; nginx and HAProxy have newer ACME support or use certbot | built in, own client, renewal information, fallback CA |
| On-demand issuance | Caddy | yes, with the same `ask` idea |
| Own certificates per host name | nginx `ssl_certificate` per server, HAProxy `crt-list`, Envoy SDS | list of pairs chosen by their names |
| Certificate hot reload | Envoy SDS and Traefik reload files; nginx needs a reload | files re-read every 30 s and on SIGHUP |
| Protocol and suite settings | nginx `ssl_protocols`, Envoy TLS parameters | minimum version; fixed safe suites |
| OCSP stapling | nginx, HAProxy, Caddy | not built |
| Encrypted Client Hello | Caddy, Cloudflare | not offered |
| Client certificate revocation | nginx `ssl_crl`, Envoy `crl` | CRL files, reloaded, open connections re-checked |
| Kernel TLS | nginx, HAProxy | optional, TLS 1.3 |
| Post-quantum key exchange | available in recent OpenSSL-based and Go-based servers and CDNs | on by default |
| Ticket keys shared across instances | nginx `ssl_session_ticket_key` | per process |
| Certificate expiry metrics | Envoy and Traefik publish them | gauge, counters and alerts |

## 10. Not done yet and known limitations

- **Which names ACME orders** is decided at start: a file certificate that
  drops a name on reload leaves it without one until a restart.
- **OCSP stapling** is not built: Let's Encrypt has ended OCSP. **ECH** is not
  offered: rustls has no server side for it. Both can be reconsidered if a
  CA or client needs them.
- **A revoked client certificate does not close open TCP proxy connections**,
  only HTTPS ones.
- **HTTP/3 never asks for a client certificate**; sites that need one answer
  421 over HTTP/3 and are not advertised there.
- **Resumption does not survive a reload** and is not shared between gateways.
- **Certificates are not shared between gateways** unless they share
  `cache_dir`, and a running process does not re-read it.
