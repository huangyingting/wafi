//! The command line every product shares: `serve`, `check`, `reload`,
//! `waf`, `xdp`, `version`, plus the commands of its modules (`keys`,
//! `guard`, ...).

use std::path::{Path, PathBuf};

use wafi_common::cli::{Arg, Command, Matches};

use crate::config::{Config, Tls};
use crate::ext::{self, Gateway, Product};
use crate::{App, admin_router, public_router};

const CONFIG: &str = "/etc/wafi/gateway.toml";
const CRS_DIR: &str = "/usr/share/wafi/coreruleset";

fn config_arg() -> Arg {
    Arg::option("config").default(CONFIG)
}

fn crs_dir_arg() -> Arg {
    Arg::option("dir").help(
        "The CRS directory (default: the configuration's [waf] crs, else \
         /usr/share/wafi/coreruleset)",
    )
}

/// The core's commands and the modules'.
fn command(product: &Product) -> Command {
    let mut command = Command::new(product.name)
        .about(product.about)
        .subcommand(
            Command::new("serve")
                .about("Run the gateway")
                .arg(config_arg()),
        )
        .subcommand(
            Command::new("check")
                .about("Validate a configuration (files, secrets, WAF rules) without serving")
                .arg(config_arg())
                .arg(Arg::option("explain").help(
                    "With a path after it (`--explain <host> <path>`): print the protection \
                     of a request for that host and path, each setting with where it comes from",
                ))
                .arg(Arg::positional("path").help("The request path `--explain` explains"))
                .arg(Arg::flag("strict").help("Fail if a WAF rule can never match"))
                .arg(Arg::option("against").help(
                    "With the gateway.toml now serving: also print every setting that \
                     differs from it (secrets not shown)",
                )),
        )
        .subcommand(
            Command::new("reload")
                .about(
                    "Have the running gateway (`--pid`) hand over to a new process \
                     with the configuration, without dropping connections; if the \
                     new process fails, the old one keeps serving and the \
                     configuration's errors are printed",
                )
                .arg(config_arg())
                .arg(Arg::option("pid").required()),
        )
        .subcommand(Command::new("version").about("Print the version and the modules included"))
        .subcommand(
            Command::new("account")
                .about("Account protection data")
                .subcommand(
                    Command::new("pwned-index")
                        .about(
                            "Make the index of `[account.leaked_passwords] file` from a \
                             Pwned Passwords text download (`<SHA-1>:<count>` lines, sorted \
                             by hash)",
                        )
                        .arg(Arg::positional("input").required())
                        .arg(Arg::positional("output").required()),
                ),
        )
        .subcommand(
            Command::new("waf")
                .about("Manage the OWASP Core Rule Set, and test requests against the rules")
                .subcommand(
                    Command::new("test")
                        .about(
                            "Print every rule a request matches on its site and route, and \
                             the verdict (request phases; nothing is sent or logged)",
                        )
                        .arg(config_arg())
                        .arg(Arg::option("host").required().help("The request's Host"))
                        .arg(Arg::option("path").default("/").help("Path and query"))
                        .arg(Arg::option("method").help("Default GET, or POST with --body"))
                        .arg(
                            Arg::option("header")
                                .multiple()
                                .help("'Name: value'; repeatable"),
                        )
                        .arg(Arg::option("body").help("The body as decoded, or @file"))
                        .arg(Arg::option("client").help("The client's address"))
                        .arg(Arg::flag("all").help("List rules that only set up others too")),
                )
                .subcommand(
                    Command::new("update-crs")
                        .about(
                            "Download a CRS release, verify and test it, switch to it and \
                             reload the running gateway (rolled back if the reload fails)",
                        )
                        .arg(
                            Arg::option("version")
                                .default("latest")
                                .help("\"latest\" or a version such as 4.32.0"),
                        )
                        .arg(crs_dir_arg())
                        .arg(config_arg())
                        .arg(Arg::option("sha256").help(
                            "Expected SHA-256 of the release tarball (default: GitHub's digest)",
                        ))
                        .arg(
                            Arg::option("file")
                                .help("Install from a downloaded coreruleset-<v>-minimal.tar.gz"),
                        )
                        .arg(
                            Arg::flag("no-reload")
                                .help("Install without reloading the running gateway"),
                        ),
                )
                .subcommand(
                    Command::new("rollback")
                        .about("Switch back to the CRS version used before the last update")
                        .arg(crs_dir_arg())
                        .arg(config_arg())
                        .arg(Arg::flag("no-reload")),
                )
                .subcommand(
                    Command::new("version")
                        .about("Print the installed CRS version")
                        .arg(crs_dir_arg())
                        .arg(config_arg()),
                ),
        )
        .subcommand(
            Command::new("xdp")
                .about("The XDP packet filter (a separate, privileged process)")
                .subcommand(
                    Command::new("run")
                        .about(
                            "Attach the filter to `[xdp] interface` and keep it in step with \
                             the gateway's bans until stopped (needs CAP_BPF and CAP_NET_ADMIN)",
                        )
                        .arg(config_arg()),
                )
                .subcommand(Command::new("status").about("Counters of the running filter")),
        )
        .subcommand(
            Command::new("origin")
                .about(
                    "Proof of origin (`origin_auth`): check a header value as an origin \
                     would, or make one",
                )
                .subcommand(
                    Command::new("verify")
                        .about(
                            "Check an `X-WaFi-Origin` value; exit status 1 when it does not \
                             prove the request came through WaFi",
                        )
                        .arg(Arg::option("secret-file").required())
                        .arg(
                            Arg::option("previous-secret-file")
                                .help("The secret before a rotation (accepted too)"),
                        )
                        .arg(
                            Arg::option("value")
                                .required()
                                .help("The header's value (`t=...,sig=...`)"),
                        )
                        .arg(Arg::option("method").default("GET"))
                        .arg(
                            Arg::option("host")
                                .required()
                                .help("The Host the origin received"),
                        )
                        .arg(
                            Arg::option("path")
                                .required()
                                .help("The path and query the origin received"),
                        )
                        .arg(Arg::option("max-age").default("300")),
                )
                .subcommand(
                    Command::new("sign")
                        .about("Make a value (to test an origin's check)")
                        .arg(Arg::option("secret-file").required())
                        .arg(Arg::option("method").default("GET"))
                        .arg(Arg::option("host").required())
                        .arg(Arg::option("path").required())
                        .arg(Arg::option("time").help("Unix seconds (default: now)")),
                ),
        );
    for module in &product.modules {
        if let Some(sub) = module.command() {
            command = command.subcommand(sub);
        }
    }
    command
}

/// The subcommand a command requires.
fn action(matches: &Matches) -> (&str, &Matches) {
    matches.subcommand().expect("a subcommand is required")
}

fn origin(matches: &Matches) -> anyhow::Result<()> {
    let now = wafi_common::util::unix_now() as u64;
    let (action, m) = action(matches);
    let secret_file: PathBuf = m.required("secret-file");
    let (method, host, path): (String, String, String) =
        (m.required("method"), m.required("host"), m.required("path"));
    match action {
        "verify" => {
            let (previous, value, max_age): (Option<PathBuf>, String, u64) = (
                m.get("previous-secret-file"),
                m.required("value"),
                m.required("max-age"),
            );
            let mut secrets = vec![wafi_common::util::read_secret(&secret_file)?];
            if let Some(file) = previous {
                secrets.push(wafi_common::util::read_secret(&file)?);
            }
            let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
            if crate::origin::verify(&secrets, &value, &method, &host, &path, now, max_age) {
                println!("ok: the request came through WaFi");
                Ok(())
            } else {
                eprintln!("refused: not signed by WaFi, or too old");
                std::process::exit(1);
            }
        }
        _ => {
            let time: Option<u64> = m.get("time");
            let secret = wafi_common::util::read_secret(&secret_file)?;
            let t = time.unwrap_or(now);
            println!(
                "t={t},sig={}",
                crate::origin::signature(&secret, t, &method, &host, &path)
            );
            Ok(())
        }
    }
}

/// Run a product's command line.
pub fn main(product: Product) -> anyhow::Result<()> {
    ext::install(product);
    let product = ext::product();
    let matches = command(product).parse();
    let (name, m) = action(&matches);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if let Some(module) = ext::modules()
        .iter()
        .find(|module| module.command().is_some_and(|c| c.name() == name))
    {
        return runtime.block_on(module.run_command(m));
    }
    runtime.block_on(async move {
        match name {
            "serve" => serve(m.required("config")).await,
            "check" => match m.get::<String>("explain") {
                Some(host) => explain(
                    m.required("config"),
                    &host,
                    &m.get::<String>("path").unwrap_or_else(|| "/".into()),
                ),
                None => check(m.required("config"), m.flag("strict")).and_then(|()| {
                    match m.get::<String>("against") {
                        Some(old) => against(&old, m.required("config")),
                        None => Ok(()),
                    }
                }),
            },
            "reload" => {
                let pid: i32 = m.required("pid");
                // The new process loads and checks the configuration itself,
                // and a failure leaves the running one serving. So the
                // check runs only to explain a failed reload: before the
                // signal it added a second load of the configuration (the
                // WAF rules included) to every reload.
                match crate::handoff::request_reload(pid) {
                    Ok(outcome) => {
                        println!("{outcome}");
                        Ok(())
                    }
                    Err(e) => {
                        match check(m.required("config"), false) {
                            Err(reason) => Err(reason
                                .context("reload failed, the gateway keeps running as before")),
                            Ok(()) => Err(e),
                        }
                    }
                }
            }
            "version" => {
                let modules: Vec<&str> = ext::modules().iter().map(|m| m.name()).collect();
                println!(
                    "{} {} (core{})",
                    product.name,
                    env!("CARGO_PKG_VERSION"),
                    modules.iter().map(|m| format!(", {m}")).collect::<String>()
                );
                Ok(())
            }
            "account" => account(m),
            "waf" => waf(m).await,
            "xdp" => xdp(m).await,
            _ => origin(m),
        }
    })
}

#[cfg(target_os = "linux")]
async fn xdp(matches: &Matches) -> anyhow::Result<()> {
    match action(matches) {
        ("run", m) => {
            let config: PathBuf = m.required("config");
            wafi_common::util::init_logging();
            crate::xdp::run(&config).await
        }
        _ => {
            for (name, value) in crate::xdp::status()? {
                println!("{name:12} {value}");
            }
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn xdp(_matches: &Matches) -> anyhow::Result<()> {
    anyhow::bail!("XDP needs Linux")
}

fn account(matches: &Matches) -> anyhow::Result<()> {
    let (_, m) = action(matches);
    let (input, output): (PathBuf, PathBuf) = (m.required("input"), m.required("output"));
    let count = crate::security::leaked::build_index(&input, &output)?;
    println!("{count} passwords indexed in {}", output.display());
    Ok(())
}

async fn waf(matches: &Matches) -> anyhow::Result<()> {
    use crate::crs;
    let (action, m) = action(matches);
    let config: PathBuf = m.required("config");
    if action == "test" {
        print!("{}", test_request(config, &TestRequest::of(m)?)?);
        return Ok(());
    }
    let dir = crs_dir(m.get("dir"), &config)?;
    let message = match action {
        "update-crs" => {
            crs::update(&crs::UpdateOptions {
                version: m.required("version"),
                dir,
                config,
                sha256: m.get("sha256"),
                file: m.get("file"),
                api: std::env::var("WAFI_CRS_RELEASES_API").ok(),
                reload: !m.flag("no-reload"),
            })
            .await?
        }
        "rollback" => crs::rollback(&dir, &config, !m.flag("no-reload")).await?,
        _ => crs::installed_version(&dir)
            .ok_or_else(|| anyhow::anyhow!("no CRS in {}", dir.display()))?,
    };
    println!("{message}");
    Ok(())
}

/// `waf test`'s request.
struct TestRequest {
    host: String,
    path: String,
    method: String,
    headers: Vec<String>,
    body: Vec<u8>,
    client: std::net::IpAddr,
    all: bool,
}

impl TestRequest {
    fn of(m: &Matches) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let body = match m.get::<String>("body") {
            Some(body) => match body.strip_prefix('@') {
                Some(file) => std::fs::read(file).with_context(|| format!("reading {file}"))?,
                None => body.into_bytes(),
            },
            None => Vec::new(),
        };
        let default_method = if body.is_empty() { "GET" } else { "POST" };
        Ok(Self {
            host: m.required("host"),
            path: m.required("path"),
            method: m.get("method").unwrap_or_else(|| default_method.into()),
            headers: m.values("header").unwrap_or_default(),
            body,
            client: m
                .get("client")
                .unwrap_or_else(|| std::net::Ipv4Addr::new(203, 0, 113, 1).into()),
            all: m.flag("all"),
        })
    }
}

/// `waf test`: load what the gateway loads, and say what its rules make of
/// the request on the site and route it lands on.
fn test_request(path: PathBuf, request: &TestRequest) -> anyhow::Result<String> {
    use crate::waf::Mode;
    use anyhow::Context as _;
    use std::fmt::Write as _;
    use wafi_http_types::{HeaderMap, HeaderName, HeaderValue};

    let config = Config::load(&path)?;
    let (policy, waf) = crate::security::Security::check(&config)?;
    let waf = waf
        .context("the configuration has no [waf]: no rule is run")?
        .quiet();
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_str(&request.host)?);
    for header in &request.headers {
        let (name, value) = header
            .split_once(':')
            .with_context(|| format!("--header {header:?} is not 'Name: value'"))?;
        let name = HeaderName::from_bytes(name.trim().as_bytes())?;
        let value = HeaderValue::from_str(value.trim())?;
        if name == "host" {
            headers.insert(name, value);
        } else {
            headers.append(name, value);
        }
    }
    // What a client sends with a body.
    if !request.body.is_empty() {
        if !headers.contains_key("content-type") {
            headers.insert(
                "content-type",
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        }
        headers.insert("content-length", request.body.len().into());
    }
    let sites = crate::sites::Sites::from_config(&config)?;
    let scope = request_scope(&sites, &request.host, &request.path);
    let mode = policy.waf_mode(scope.as_ref());

    let mut out = String::new();
    match &scope {
        Some(scope) => write!(out, "site {}", scope.site)?,
        None => write!(
            out,
            "no site takes {} (the gateway refuses it before the WAF)",
            request.host
        )?,
    }
    if let Some(route) = scope.as_ref().and_then(|s| s.route.as_deref()) {
        write!(out, ", route {route}")?;
    }
    writeln!(
        out,
        ", profile {}, waf.mode = {}",
        policy.profile_of(scope.as_ref()),
        mode.as_str()
    )?;
    writeln!(out, "{} {}", request.method, request.path)?;
    for (name, value) in &headers {
        writeln!(
            out,
            "  {name}: {}",
            String::from_utf8_lossy(value.as_bytes())
        )?;
    }
    if mode == Mode::Off {
        writeln!(out, "verdict: passes, as the WAF is off here")?;
        return Ok(out);
    }
    let head = crate::waf::RequestHead {
        method: &request.method,
        uri: &request.path,
        version: "HTTP/1.1",
        headers: &headers,
        authority: None,
        peer: std::net::SocketAddr::new(request.client, 40_000),
        scope: scope.as_ref(),
    };
    let trace = waf
        .trace(&head, &request.body)
        .map_err(|e| anyhow::anyhow!("the rules could not evaluate the request: {e}"))?;
    out.push_str(&trace.render(request.all));
    match &trace.verdict {
        None => writeln!(out, "verdict: passes")?,
        Some(v) => {
            let rules = v.rules.join(", ");
            if v.detect_only || mode != Mode::Block {
                writeln!(out, "verdict: recorded, not refused (rules {rules})")?;
            } else if v.challenge {
                writeln!(
                    out,
                    "verdict: challenged, unless the client holds a clearance (rules {rules})"
                )?;
            } else {
                writeln!(out, "verdict: refused with {} (rules {rules})", v.status)?;
            }
        }
    }
    Ok(out)
}

/// `--dir`, else the `[waf] crs` of the configuration at `config`, else the
/// packaged directory (a configuration with none, or no default file).
fn crs_dir(given: Option<PathBuf>, config: &Path) -> anyhow::Result<PathBuf> {
    use anyhow::Context as _;
    let dir = match given {
        Some(dir) => dir,
        None => match std::fs::read_to_string(config) {
            // Parsed, not validated: `waf version` need not read secrets.
            Ok(text) => Config::parse(&text)
                .with_context(|| format!("parsing {}", config.display()))?
                .waf
                .and_then(|waf| waf.crs)
                .unwrap_or_else(|| CRS_DIR.into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && config == Path::new(CONFIG) => {
                CRS_DIR.into()
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", config.display())),
        },
    };
    // A trailing slash would follow the link that is switched.
    Ok(dir.components().collect())
}

/// `check --against <old>`: what the configuration at `new` changes.
fn against(old: &str, new: PathBuf) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let read = |path: &Path| {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
    };
    let changes = crate::config_diff::diff(&read(Path::new(old))?, &read(&new)?)?;
    match changes.as_slice() {
        [] => println!("no setting differs from {old}"),
        _ => println!("changes from {old}:\n{}", changes.join("\n")),
    }
    Ok(())
}

/// `check`: load everything a gateway would and describe it; `strict` fails
/// it when a WAF rule can never match.
pub fn check(path: PathBuf, strict: bool) -> anyhow::Result<()> {
    let config = Config::load(&path)?;
    wafi_common::util::read_secret(&config.admin_token_file)?;
    let (policy, waf) = crate::security::Security::check(&config)?;
    // Upstream credentials and TLS files.
    crate::sites::Sites::from_config(&config)?;
    for tcp in &config.tcp {
        if let Some(tls) = tcp.upstream_tls.settings() {
            crate::upstream_tls::TlsClients::new(tls, std::time::Duration::from_secs(1))
                .map_err(|e| e.context(format!("tcp {}", tcp.name)))?;
        }
    }
    if let Some(xdp) = &config.xdp {
        for name in &xdp.deny_ip_sets {
            anyhow::ensure!(
                policy.ip_sets.contains_key(name),
                "xdp.deny_ip_sets: the security policy has no ip_set {name}"
            );
        }
        println!(
            "xdp: {} ({:?}; {} SYN/s per source, burst {}; drops bans{})",
            xdp.interface,
            xdp.mode,
            xdp.syn_per_second,
            xdp.syn_burst,
            xdp.deny_ip_sets
                .iter()
                .map(|n| format!(", {n}"))
                .collect::<String>()
        );
    }
    for warning in crate::admin_tls::check(&config)? {
        println!("warning: {warning}");
    }
    if let Some(certs) = &config.client_certs {
        println!("{}", crate::edge::check_client_certs(certs)?);
    }
    let files = config
        .tls
        .as_ref()
        .map(crate::edge::certificate_files)
        .unwrap_or_default();
    for pair in &files {
        println!("tls: certificate files {}", pair.cert_file.display());
    }
    let files = crate::edge::Certificates::load(files)?;
    for warning in files.warnings() {
        println!("warning: {warning}");
    }
    match &config.tls {
        None => println!("tls: off (plain HTTP on {})", config.listen),
        Some(Tls::Files { .. }) => {}
        Some(Tls::Acme {
            domains,
            directory_url,
            challenge,
            dns,
            on_demand,
            ..
        }) => {
            let groups = crate::acme::domain_groups(&config, domains);
            anyhow::ensure!(
                !groups.is_empty() || on_demand.is_some(),
                "ACME needs [tls] domains, sites with hosts, or on_demand"
            );
            let groups = files.not_covered(groups);
            let ca = directory_url.as_deref().unwrap_or("Let's Encrypt");
            let via = match challenge {
                crate::config::AcmeChallenge::TlsAlpn01 => "tls-alpn-01".to_string(),
                crate::config::AcmeChallenge::Http01 => "http-01".to_string(),
                crate::config::AcmeChallenge::Dns01 => format!(
                    "dns-01 via {}",
                    match dns.as_deref() {
                        Some(crate::config::DnsProvider::Azure { zone, .. }) =>
                            format!("Azure DNS zone {zone}"),
                        Some(crate::config::DnsProvider::Cloudflare { .. }) => "Cloudflare".into(),
                        Some(crate::config::DnsProvider::Exec { command }) => command.join(" "),
                        None => "?".into(),
                    }
                ),
            };
            for group in groups {
                println!(
                    "tls: automatic certificate ({ca}, {via}) for {}",
                    group.join(", ")
                );
            }
            if let Some(od) = on_demand {
                println!(
                    "tls: on-demand certificates for {}{} (at most {}/min)",
                    if od.allow.is_empty() {
                        "-".into()
                    } else {
                        od.allow.join(", ")
                    },
                    od.ask
                        .as_deref()
                        .map(|a| format!(", or as {a} approves"))
                        .unwrap_or_default(),
                    od.per_minute
                );
            }
        }
    }
    let product = ext::product();
    if config.sites.is_empty() {
        if product.implicit_site {
            println!("site default: * -> {}", product.default_kind);
        } else {
            println!("sites: none (every request gets 421)");
        }
    }
    for site in &config.sites {
        let hosts = if site.hosts.is_empty() {
            "*".to_string()
        } else {
            site.hosts.join(", ")
        };
        let extras: String = [
            (
                site.health_check.is_some() || site.routes.iter().any(|r| r.health_check.is_some()),
                ", health checks",
            ),
            (site.compress, ", compressed"),
            (site.forward_auth.is_some(), ", forward auth"),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, text)| *text)
        .chain(site.ext.keys().map(|k| match k.as_str() {
            "auth" => ", authentication",
            "plugins" => ", plugins",
            _ => "",
        }))
        .collect();
        // Routes a module serves (`/ai/ -> llm`).
        let kind = site.kind.resolved();
        let modules: String = site
            .routes
            .iter()
            .map(|r| (r, r.kind_in(kind)))
            .filter(|(_, k)| {
                *k != crate::config::SiteKind::PROXY
                    && *k != crate::config::SiteKind::STATIC
                    && *k != kind
            })
            .map(|(r, k)| format!(", {} -> {k}", r.path))
            .collect();
        let name = &site.name;
        match kind {
            crate::config::SiteKind::PROXY => {
                let routes = site.routes.len() + usize::from(!site.upstreams.is_empty());
                println!(
                    "site {name}: {hosts} -> reverse proxy ({routes} route(s){modules}{extras})"
                );
            }
            crate::config::SiteKind::STATIC => println!(
                "site {name}: {hosts} -> files in {}{}{modules}{extras}",
                site.root
                    .as_ref()
                    .map_or("?".into(), |r| r.display().to_string()),
                if site.spa { " (single-page app)" } else { "" },
            ),
            crate::config::SiteKind::TAP => {
                println!(
                    "site {name}: {hosts} -> tap (mirrored requests judged, answered 204){extras}"
                )
            }
            kind => println!("site {name}: {hosts} -> {kind}{extras}"),
        }
    }
    let budget = config.edge.max_buffered_body_bytes;
    for site in &config.sites {
        let name = &site.name;
        let own = site
            .max_body_bytes
            .map(|limit| (String::new(), limit))
            .into_iter();
        let routes = site.routes.iter().filter_map(|r| {
            let limit = r.max_body_bytes?;
            Some((format!(" route {}", r.path), limit))
        });
        for (at, limit) in own.chain(routes) {
            println!("site {name}{at}: request bodies up to {limit} bytes");
            if budget != 0 && limit > budget {
                println!(
                    "warning: site {name}{at}: max_body_bytes is above \
                     edge.max_buffered_body_bytes ({budget}); a body the gateway \
                     buffers to inspect it is refused (503) above that"
                );
            }
        }
    }
    for tcp in &config.tcp {
        let tls = match tcp.tls {
            crate::config::TcpTls::None => String::new(),
            crate::config::TcpTls::Terminate => ", TLS terminated".into(),
            crate::config::TcpTls::Passthrough => {
                format!(
                    ", TLS passed through ({} route(s) by name)",
                    tcp.routes.len()
                )
            }
        };
        println!(
            "tcp {}: {} -> {}{tls}{}{}",
            tcp.name,
            tcp.listen,
            tcp.upstreams.join(", "),
            if tcp.proxy_protocol {
                ", PROXY protocol"
            } else {
                ""
            },
            if tcp.plugins.is_empty() {
                String::new()
            } else {
                format!(", plugins {}", tcp.plugins.join(", "))
            }
        );
    }
    match &waf {
        Some(w) => {
            let crs = match config.waf.as_ref().and_then(|c| c.crs.as_deref()) {
                Some(dir) => format!(
                    "OWASP CRS {}",
                    crate::crs::installed_version(dir).unwrap_or_else(|| "unknown version".into())
                ),
                None => "no CRS".into(),
            };
            let presets = w.presets();
            println!(
                "waf: {crs}{}; {} preset(s) for the policy's distinct WAF profiles{}",
                if w.semantic { ", semantic rules" } else { "" },
                presets.len(),
                presets
                    .iter()
                    .map(|(name, rules)| format!(", {name}: {rules} prepared rules"))
                    .collect::<String>()
            );
        }
        None => println!("waf: off (no [waf])"),
    }
    let dead = waf
        .as_ref()
        .map(crate::waf::Waf::dead_rules)
        .unwrap_or_default();
    for rule in &dead {
        println!("waf: {rule}");
    }
    if let Some(path) = &config.security.policy_file {
        println!(
            "security policy: {} ({} rule(s){}{})",
            path.display(),
            policy.rules.len(),
            if policy.uses_geo() { ", geo" } else { "" },
            if policy.auto_ban.is_some() {
                ", auto-ban"
            } else {
                ""
            }
        );
    }
    if let Some(redis) = &config.security.redis {
        if let Some(file) = &redis.password_file {
            wafi_common::util::read_secret(file)?;
        }
        println!(
            "shared state: {} (rate limits and bans shared between instances)",
            redis.url.split('@').next_back().unwrap_or(&redis.url)
        );
    }
    if !config.edge.trusted_proxies.is_empty() {
        println!(
            "trusted proxies: {} (client address from {})",
            config.edge.trusted_proxies.join(", "),
            config.edge.client_ip_header
        );
    }
    for module in ext::modules() {
        for line in module
            .check(&config, &policy)
            .map_err(|e| e.context(module.name()))?
        {
            println!("{line}");
        }
    }
    anyhow::ensure!(
        !strict || dead.is_empty(),
        "{} WAF rule(s) can never match",
        dead.len()
    );
    println!("configuration OK");
    Ok(())
}

/// `check --explain <host> <path>`: the scope a request for `host` and
/// `path` lands on, as the router resolves it, and its effective
/// protection with where each setting comes from.
pub fn explain(path: PathBuf, host: &str, request_path: &str) -> anyhow::Result<()> {
    let config = Config::load(&path)?;
    let file = match &config.security.policy_file {
        Some(file) => {
            let text = std::fs::read_to_string(file)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
            crate::security::policy::Policy::parse(&text)?
        }
        None => Default::default(),
    };
    let resolved = crate::security::profiles::resolve(
        &crate::security::profiles::Attachments {
            profiles: &file.profiles,
            defaults: &file.defaults,
            sites: &file.sites,
            floor: &file.floor,
            limits: &file.limits,
        },
        &config,
    )?;
    let sites = crate::sites::Sites::from_config(&config)?;
    let scope = request_scope(&sites, host, request_path);
    let found = resolved
        .iter()
        .find(|r| r.scope == scope)
        .ok_or_else(|| anyhow::anyhow!("no scope for {host} {request_path}"))?;
    print!(
        "{}",
        crate::security::profiles::explain(found, &config, &file.floor)
    );
    if scope.is_none() {
        println!("(no site takes {host}: the gateway refuses the request before the WAF)");
    }
    Ok(())
}

/// The scope of a request, as the router resolves it: the site of its
/// host, and the route of its path (`path` may carry a query).
fn request_scope(
    sites: &crate::sites::Sites,
    host: &str,
    path: &str,
) -> Option<crate::scope::ScopeKey> {
    let host = String::from_utf8_lossy(crate::sites::strip_host_port_bytes(host.as_bytes()))
        .to_ascii_lowercase();
    let site = sites.find_ref(Some(&host))?;
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    Some(site.scope_of(site.resolve(path)).clone())
}

async fn serve(path: PathBuf) -> anyhow::Result<()> {
    use crate::handoff;
    // aws-lc seeds its random number generator on first use. Built as this
    // workspace builds it (.cargo/config.toml) that takes microseconds, from
    // the kernel; a build that keeps aws-lc's CPU jitter entropy spends
    // about 40 ms hashing, which the TLS set-up (session ticket keys) and
    // the first handshake wait for. Seed it now, on a thread of its own,
    // while the configuration and the rules load.
    std::thread::spawn(|| {
        let mut seed = [0u8; 32];
        let _ = aws_lc_rs::rand::fill(&mut seed);
    });
    wafi_common::util::init_logging();
    let config = Config::load(&path)?;
    let admin_token = wafi_common::util::read_secret(&config.admin_token_file)?;
    let app = App::new(config.clone(), admin_token)?;
    let gw = Gateway::start(app.clone())?;
    gw.spawn_tasks();

    // Listening sockets: taken over from a predecessor when there is one.
    // Copies of their descriptors stay here for a successor.
    // The public listener: one socket a core with per-core runtimes
    // (SO_REUSEPORT; edge::accept_loops).
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let loops = if config.edge.per_core_runtime {
        cores
    } else {
        1
    };
    let public = handoff::listener_group("public", config.listen, loops)?;
    let admin = handoff::listener("admin", config.admin_listen)?;
    let health = config
        .health_listen
        .map(|addr| handoff::listener("health", addr))
        .transpose()?;
    let redirect = config
        .http_redirect_listen
        .map(|addr| handoff::listener("redirect", addr))
        .transpose()?;
    let http3 = config
        .http3
        .then(|| handoff::udp_socket("http3", config.listen))
        .transpose()?;
    // Socket names for a successor (once per process).
    let tcp_names: Vec<&'static str> = config
        .tcp
        .iter()
        .map(|t| &*Box::leak(format!("tcp:{}", t.name).into_boxed_str()))
        .collect();
    let mut tcp_listeners = Vec::new();
    for (tcp, name) in config.tcp.iter().zip(&tcp_names) {
        tcp_listeners.push((tcp.clone(), handoff::listener(name, tcp.listen)?));
    }
    let mut udp_sockets = Vec::new();
    for udp in &config.udp {
        let name = format!("udp:{}", udp.name);
        let socket = handoff::udp_socket(&name, udp.listen)
            .map_err(|e| anyhow::anyhow!("udp {}: binding {}: {e}", udp.name, udp.listen))?;
        udp_sockets.push((udp.clone(), name, socket));
    }
    let mut sockets: Vec<(String, std::os::fd::OwnedFd)> = Vec::new();
    for (i, member) in public.iter().enumerate() {
        sockets.push((
            handoff::group_member("public", i),
            member.try_clone()?.into(),
        ));
    }
    sockets.push(("admin".into(), admin.try_clone()?.into()));
    if let Some(h) = &health {
        sockets.push(("health".into(), h.try_clone()?.into()));
    }
    if let Some(r) = &redirect {
        sockets.push(("redirect".into(), r.try_clone()?.into()));
    }
    if let Some(u) = &http3 {
        sockets.push(("http3".into(), u.try_clone()?.into()));
    }
    for ((_, listener), name) in tcp_listeners.iter().zip(&tcp_names) {
        sockets.push((name.to_string(), listener.try_clone()?.into()));
    }
    for (_, name, socket) in &udp_sockets {
        sockets.push((name.clone(), socket.try_clone()?.into()));
    }

    // Stopping: SIGTERM, or a successor having taken over.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let public_stop = stop_rx.clone();
    let stopped = move || {
        let mut rx = stop_rx.clone();
        async move {
            let _ = rx.wait_for(|stop| *stop).await;
        }
    };

    // Start-up is done: what it freed goes back to the system now, before
    // the listeners take traffic (crate::ext::release_memory).
    crate::ext::release_memory();
    tracing::info!(listen = %config.listen, admin = %config.admin_listen, "gateway started");
    let admin_listener = tokio::net::TcpListener::from_std(admin)?;
    let admin_app = admin_router(gw.clone());
    let admin_stop = stopped();
    let admin_tls = crate::admin_tls::acceptor(&app)?;
    let admin_task = tokio::spawn(async move {
        match admin_tls {
            None => {
                wafi_http::router::serve_with_graceful_shutdown(
                    admin_listener,
                    admin_app,
                    admin_stop,
                )
                .await
            }
            Some(tls) => {
                let accept = move |tcp| tls.accept(tcp);
                wafi_http::router::serve_accepted(admin_listener, admin_app, accept, admin_stop)
                    .await
            }
        }
    });
    // The health endpoint answers through a drain (unhealthy), but stops
    // once a successor serves it.
    let (retired_tx, mut retired_rx) = tokio::sync::watch::channel(false);
    if let Some(health) = health {
        let listener = tokio::net::TcpListener::from_std(health)?;
        let router = crate::health::router(app.clone());
        let retired = async move {
            if retired_rx.wait_for(|retired| *retired).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::spawn(async move {
            if let Err(e) =
                wafi_http::router::serve_with_graceful_shutdown(listener, router, retired).await
            {
                tracing::error!(error = %e, "health listener failed");
            }
        });
    }
    let tls = crate::edge::tls_config(&app)?;
    if let Some(redirect) = redirect {
        let https_port = config.listen.port();
        let stop = stopped();
        let acme = tls.as_ref().and_then(|t| t.acme.clone());
        let redirect_app = app.clone();
        tokio::spawn(async move {
            if let Err(e) =
                crate::edge::serve_redirect_with_app(redirect_app, redirect, https_port, acme, stop)
                    .await
            {
                tracing::error!(error = %format!("{e:#}"), "HTTP redirect listener failed");
            }
        });
    }

    // SIGHUP: reload the security policy and WAF rules.
    let reload_app = app.clone();
    tokio::spawn(async move {
        let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while hup.recv().await.is_some() {
            tracing::info!("SIGHUP: reloading the security policy and WAF rules");
            let _ = reload_app.security.reload(true).await;
        }
    });

    // SIGUSR2: hand over to a successor (new configuration or binary).
    {
        let (app, stop_tx) = (app.clone(), stop_tx.clone());
        tokio::spawn(async move {
            let Ok(mut usr2) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2())
            else {
                return;
            };
            while usr2.recv().await.is_some() {
                tracing::info!("SIGUSR2: starting a successor process");
                handoff::notify("RELOADING=1");
                // The successor starts from the latest bans and API state.
                app.security.state.persist().await;
                app.security.persist_api_state().await;
                let fds: Vec<(String, std::os::fd::RawFd)> = sockets
                    .iter()
                    .map(|(name, l)| (name.to_string(), std::os::fd::AsRawFd::as_raw_fd(l)))
                    .collect();
                let started = tokio::task::spawn_blocking(move || {
                    let fds: Vec<(&str, std::os::fd::RawFd)> =
                        fds.iter().map(|(n, f)| (n.as_str(), *f)).collect();
                    handoff::start_successor(&fds)
                })
                .await;
                match started {
                    Ok(Ok(pid)) => {
                        tracing::info!(
                            successor = pid,
                            "successor serving; draining and handing over"
                        );
                        handoff::notify(&format!("MAINPID={pid}"));
                        handoff::record(&format!("ok: process {pid} took over"));
                        app.security.state.retire();
                        let _ = retired_tx.send(true);
                        // Stop accepting and drain (serve_public).
                        let _ = stop_tx.send(true);
                        break;
                    }
                    outcome => {
                        let reason = match outcome {
                            Ok(Err(e)) => format!("{e:#}"),
                            Err(e) => e.to_string(),
                            Ok(Ok(_)) => unreachable!(),
                        };
                        tracing::error!(%reason, "reload failed; this process keeps serving");
                        handoff::record(&format!("failed: {reason}"));
                        handoff::notify("READY=1");
                    }
                }
            }
        });
    }

    {
        let (app, stop_tx) = (app.clone(), stop_tx.clone());
        tokio::spawn(async move {
            shutdown().await;
            app.security.persist_api_state().await;
            // Requests in flight get `[timeouts] shutdown_drain_ms` to
            // finish (serve_public).
            let _ = stop_tx.send(true);
        });
    }
    // However it stops (SIGTERM, or a successor taking over), the process
    // ends within the drain bound (HAProxy's `hard-stop-after`).
    {
        let mut stopping = public_stop.clone();
        let bound = hard_stop_after(&config);
        let app = app.clone();
        tokio::spawn(async move {
            if stopping.wait_for(|stop| *stop).await.is_ok() {
                app.stopping.send_replace(true);
                hard_stop(bound);
            }
        });
    }
    if let (Some(socket), Some(tls)) = (http3, tls.clone()) {
        let (app, gw, stop) = (app.clone(), gw.clone(), public_stop.clone());
        tokio::spawn(async move {
            if let Err(e) =
                crate::http3::serve(app, public_router(gw), socket, tls.config, stop).await
            {
                tracing::error!(error = %format!("{e:#}"), "HTTP/3 listener failed");
            }
        });
    }
    // The process lives until these have drained too.
    let mut tcp_tasks = Vec::new();
    for (tcp, listener) in tcp_listeners {
        let (gw, stop) = (gw.clone(), public_stop.clone());
        // Client certificates: the configuration that asks for them.
        let tls = tls
            .as_ref()
            .map(|t| match (&t.client_auth, tcp.require_client_cert) {
                (Some(auth), true) => auth.config.clone(),
                _ => t.config.clone(),
            });
        tcp_tasks.push(tokio::spawn(async move {
            let name = tcp.name.clone();
            if let Err(e) = crate::tcp::serve(gw, tcp, listener, tls, stop).await {
                tracing::error!(tcp = %name, error = %format!("{e:#}"), "TCP listener failed");
            }
        }));
    }
    for (udp, _, socket) in udp_sockets {
        let (gw, stop) = (gw.clone(), public_stop.clone());
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        tcp_tasks.push(tokio::spawn(async move {
            let name = udp.name.clone();
            if let Err(e) = crate::udp::serve(gw, udp, socket, stop).await {
                tracing::error!(udp = %name, error = %format!("{e:#}"), "UDP listener failed");
            }
        }));
    }
    handoff::announce_ready();
    let stopped = app.clone();
    crate::edge::serve_public_group(app, crate::public_service(gw), public, tls, public_stop)
        .await?;
    admin_task.await??;
    for task in tcp_tasks {
        let _ = task.await;
    }
    // What the drained requests added.
    stopped.security.persist_api_state().await;
    Ok(())
}

/// How long the process may live once it stops serving: the longest drain
/// (`[timeouts] shutdown_drain_ms`, or a TCP listener's `drain_secs`), and
/// a few seconds for the connections to close.
fn hard_stop_after(config: &Config) -> std::time::Duration {
    let http = config.timeouts.shutdown_drain();
    let tcp = config
        .tcp
        .iter()
        .filter_map(|t| t.drain_secs.map(std::time::Duration::from_secs));
    tcp.fold(http, std::cmp::max) + std::time::Duration::from_secs(5)
}

/// End the process `after` from now unless it ended by itself: on a thread
/// of its own, so neither a busy runtime nor a blocking task at its
/// shutdown holds it up.
fn hard_stop(after: std::time::Duration) {
    let _ = std::thread::Builder::new()
        .name("wafi-hard-stop".into())
        .spawn(move || {
            std::thread::sleep(after);
            tracing::warn!(
                secs = after.as_secs(),
                "drain time over; ending the process with connections still open"
            );
            std::process::exit(0);
        });
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("signal handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tracing::info!("shutting down; draining in-flight requests");
}
