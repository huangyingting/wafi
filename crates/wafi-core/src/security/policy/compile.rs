//! Reading a policy file and compiling it into the matchers in force.

use super::*;

fn regex(field: &str, rule: &str, pattern: &str) -> anyhow::Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .with_context(|| format!("rule {rule}: invalid {field} regex"))
}

impl Policy {
    /// Parse a policy file. Sections of installed modules are set aside
    /// for them; any other unknown section is an error.
    pub fn parse(text: &str) -> anyhow::Result<PolicyFile> {
        use serde::Deserialize;
        let with_input = |mut e: toml::de::Error| {
            e.set_input(Some(text));
            anyhow::anyhow!("{e}")
        };
        let mut root = toml::de::DeTable::parse(text).map_err(with_input)?;
        let mut ext = BTreeMap::new();
        for module in crate::ext::modules() {
            for name in module.policy_sections() {
                if CAPABILITIES.contains(name) {
                    continue;
                }
                if let Some(value) = root.get_mut().remove(*name) {
                    let value = toml::Value::deserialize(toml::de::ValueDeserializer::from(value))
                        .map_err(with_input)?;
                    ext.insert(name.to_string(), value);
                }
            }
        }
        let mut file =
            PolicyFile::deserialize(toml::de::Deserializer::from(root)).map_err(with_input)?;
        file.ext = ext;
        Ok(file)
    }

    /// Compile a policy. Reads IP list files and geo databases; feeds are
    /// registered with `feeds` (their content arrives asynchronously).
    pub fn compile(
        file: PolicyFile,
        feeds: &Feeds,
        config: &crate::config::Config,
    ) -> anyhow::Result<Self> {
        Self::compile_with_trusted_feeds(file, feeds, config, None, None)
    }

    /// Compile a policy while enforcing SSRF-hardened `public_only` fetching on
    /// any feed URL not listed in `trusted_feed_urls`. A site's API protection
    /// is taken over from `previous` (the policy in force) when its `api` and
    /// the files it names are unchanged, so its runtime state survives.
    pub fn compile_with_trusted_feeds(
        file: PolicyFile,
        feeds: &Feeds,
        config: &crate::config::Config,
        trusted_feed_urls: Option<&HashSet<String>>,
        previous: Option<&Policy>,
    ) -> anyhow::Result<Self> {
        // Each table is split into shards (eight a core): with only a few
        // keys in each, a busy key goes when a new one lands beside it.
        ensure!(
            file.limits.counter_keys >= 65_536,
            "limits.counter_keys must be at least 65536"
        );
        let mut watched = Vec::new();
        // The export token file is watched: a rotated token reloads.
        let file_intel_path = file.intel.as_ref().map(|i| i.export_token_file.clone());
        let mut feed_urls = HashSet::new();
        let mut sets: BTreeMap<String, IpMatcher> = BTreeMap::new();
        for (name, source) in &file.ip_sets {
            let addresses = IpSet::parse(source.addresses.iter().map(String::as_str))
                .with_context(|| format!("ip_sets.{name}"))?;
            let mut fixed = Entries::default();
            if let Some(category) = &source.category {
                crate::security::feeds::check_category(category)
                    .with_context(|| format!("ip_sets.{name}: category"))?;
            }
            if let Some(ttl) = source.ttl_secs {
                ensure!(
                    source.url.is_some() && ttl >= source.refresh_secs,
                    "ip_sets.{name}: ttl_secs needs a url and at least refresh_secs"
                );
            }
            if let Some(path) = &source.file {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("ip_sets.{name}: reading {}", path.display()))?;
                fixed = Entries::parse_text(&text)
                    .with_context(|| format!("ip_sets.{name}: {}", path.display()))?;
                watched.push(path.clone());
            }
            let fixed = fixed.with(&addresses);
            let mut set_feeds = Vec::new();
            if let Some(url) = &source.url {
                ensure!(
                    url.starts_with("https://") || url.starts_with("http://"),
                    "ip_sets.{name}: url must be http(s)"
                );
                ensure!(
                    source.refresh_secs >= 60,
                    "ip_sets.{name}: refresh_secs must be at least 60"
                );
                let mut headers: Vec<(String, String)> = source
                    .headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if let Some(file) = &source.bearer_token_file {
                    let token = wafi_common::util::read_secret(file)
                        .with_context(|| format!("ip_sets.{name}: bearer_token_file"))?;
                    headers.push(("authorization".into(), format!("Bearer {token}")));
                }
                let public_only = trusted_feed_urls.is_some_and(|trusted| !trusted.contains(url));
                set_feeds.push(feeds.register_with_policy(
                    url,
                    source.refresh_secs,
                    headers,
                    public_only,
                ));
                feed_urls.insert(url.clone());
            }
            ensure!(
                !fixed.is_empty() || !set_feeds.is_empty() || source.file.is_some(),
                "ip_sets.{name} has no addresses, file or url"
            );
            sets.insert(
                name.clone(),
                IpMatcher {
                    name: name.as_str().into(),
                    category: source.category.as_deref().map(Into::into),
                    ttl_secs: source.ttl_secs,
                    fixed: Arc::new(fixed),
                    feeds: set_feeds,
                },
            );
        }

        let geo = Geo::open(
            file.geo.country_database.as_deref(),
            file.geo.asn_database.as_deref(),
        )?;
        watched.extend(file.geo.country_database.iter().cloned());
        watched.extend(file.geo.asn_database.iter().cloned());

        let bots = compile_bots(&file.bots, &sets)?;
        let compile_matcher = |rule: &str, c: &Conditions| -> anyhow::Result<Matcher> {
            let mut m = Matcher::default();
            if !c.ip.is_empty() {
                let set = IpSet::parse(c.ip.iter().map(String::as_str))
                    .with_context(|| format!("rule {rule}: ip"))?;
                m.ip.push(IpMatcher::fixed(set));
            }
            for name in &c.ip_set {
                match sets.get(name) {
                    Some(set) => m.ip.push(set.clone()),
                    None => bail!("rule {rule}: unknown ip_set {name}"),
                }
            }
            if !c.country.is_empty() {
                ensure!(
                    file.geo.country_database.is_some(),
                    "rule {rule} uses country but [geo] country_database is not set"
                );
                m.country = c.country.iter().map(|s| s.to_ascii_uppercase()).collect();
            }
            if !c.asn.is_empty() {
                ensure!(
                    file.geo.asn_database.is_some() || file.geo.country_database.is_some(),
                    "rule {rule} uses asn but no geo database is set"
                );
                m.asn = c.asn.iter().copied().collect();
            }
            for host in &c.host {
                let host = host.to_ascii_lowercase();
                m.host.push(match host.strip_prefix('*') {
                    Some(suffix) => {
                        ensure!(
                            suffix.starts_with('.'),
                            "rule {rule}: host wildcards look like *.example.com"
                        );
                        HostPattern::Suffix(suffix.to_string())
                    }
                    None => HostPattern::Exact(host),
                });
            }
            for path in &c.path {
                ensure!(
                    path.starts_with('/'),
                    "rule {rule}: path {path} must start with /"
                );
                m.path.push(path.clone());
            }
            m.path_regex = c
                .path_regex
                .as_deref()
                .map(|p| regex("path_regex", rule, p))
                .transpose()?;
            m.method = c.method.clone();
            m.user_agent = c
                .user_agent
                .as_deref()
                .map(|p| regex("user_agent", rule, p))
                .transpose()?;
            for (name, pattern) in &c.headers {
                let header = HeaderName::try_from(name.to_ascii_lowercase())
                    .with_context(|| format!("rule {rule}: invalid header name {name}"))?;
                m.headers.push((header, regex("header", rule, pattern)?));
            }
            m.query = c
                .query
                .as_deref()
                .map(|p| regex("query", rule, p))
                .transpose()?;
            for fp in &c.ja4 {
                ensure!(
                    fp.len() == 36 && fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                    "rule {rule}: {fp:?} is not a JA4 fingerprint"
                );
                m.ja4.insert(fp.to_ascii_lowercase());
            }
            m.verified_bot = c.verified_bot;
            m.claimed_bot = c.claimed_bot;
            m.client_mismatch = c.client_mismatch;
            m.h2 = c.h2_fingerprint.iter().cloned().collect();
            for name in &c.bot {
                ensure!(
                    bots.iter().any(|b| &b.name == name),
                    "rule {rule}: unknown bot {name}"
                );
                ensure!(
                    bots.iter().any(|b| &b.name == name && b.verifiable()),
                    "rule {rule}: bot {name} cannot be verified: give it an ip_set, or match it by bot_category"
                );
            }
            m.bot = c.bot.clone();
            ensure!(
                c.bot_category.is_empty() || c.claimed_bot != Some(false),
                "rule {rule}: bot_category needs a claim; claimed_bot = false never matches with it"
            );
            m.bot_category = c.bot_category.clone();
            for zone in &c.dnsbl {
                ensure!(
                    zone.contains('.')
                        && zone
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-'),
                    "rule {rule}: {zone:?} is not a DNS zone"
                );
            }
            m.dnsbl = c.dnsbl.iter().map(|z| z.to_ascii_lowercase()).collect();
            Ok(m)
        };

        let mut names = HashSet::new();
        let mut rules = Vec::new();
        for rule in &file.rules {
            let name = rule.name.as_str();
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
                "rule names use letters, digits, - _ . ({name:?})"
            );
            ensure!(names.insert(name), "duplicate rule name {name}");
            if let Some(status) = rule.status {
                ensure!(
                    (400..=599).contains(&status),
                    "rule {name}: status must be 4xx or 5xx"
                );
            }
            let action = match rule.action {
                ActionKind::Allow => Action::Allow,
                ActionKind::Log => Action::Log,
                ActionKind::Challenge => Action::Challenge,
                ActionKind::Block => Action::Block {
                    status: rule.status.unwrap_or(403),
                },
                ActionKind::Ban => Action::Ban {
                    secs: rule.ban_secs.unwrap_or(default_ban_secs()),
                    status: rule.status.unwrap_or(403),
                },
                ActionKind::RateLimit => {
                    let Some(limit) = &rule.limit else {
                        bail!("rule {name}: rate_limit needs limit = {{ requests, window_secs }}");
                    };
                    ensure!(
                        limit.requests >= 1 && limit.window_secs >= 1 && limit.burst != Some(0),
                        "rule {name}: limit must be positive"
                    );
                    let by = limit
                        .by
                        .iter()
                        .map(|part| {
                            Ok(match part.as_str() {
                                "ip" => LimitPart::Ip,
                                "host" => LimitPart::Host,
                                "path" => LimitPart::Path,
                                "method" => LimitPart::Method,
                                "country" => LimitPart::Country,
                                "asn" => LimitPart::Asn,
                                "ja4" => LimitPart::Ja4,
                                other => match other.strip_prefix("header:") {
                                    Some(h) => LimitPart::Header(
                                        HeaderName::try_from(h.to_ascii_lowercase()).with_context(
                                            || format!("rule {name}: bad header in by"),
                                        )?,
                                    ),
                                    None => bail!("rule {name}: unknown limit key {other}"),
                                },
                            })
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    Action::RateLimit {
                        rate: crate::ratelimit::Rate {
                            requests: limit.requests,
                            window_secs: limit.window_secs,
                            burst: limit.burst.unwrap_or(limit.requests),
                        },
                        by,
                        status: rule.status.unwrap_or(429),
                    }
                }
            };
            ensure!(
                rule.limit.is_none() || matches!(action, Action::RateLimit { .. }),
                "rule {name}: limit only applies to rate_limit"
            );
            rules.push(Rule {
                name: name.to_string(),
                action,
                dry_run: rule.dry_run,
                when: compile_matcher(name, &rule.when)?,
                unless: rule
                    .unless
                    .as_ref()
                    .map(|u| compile_matcher(name, u))
                    .transpose()?,
            });
        }

        if let Some(ban) = &file.auto_ban {
            ensure!(
                ban.threshold >= 1 && ban.window_secs >= 1 && ban.ban_secs >= 1,
                "auto_ban values must be positive"
            );
        }

        // Profiles and attachments: every scope of the configuration
        // resolved, the floor checked (refused otherwise, the policy in
        // force staying).
        let resolved = crate::security::profiles::resolve(
            &crate::security::profiles::Attachments {
                profiles: &file.profiles,
                defaults: &file.defaults,
                sites: &file.sites,
                floor: &file.floor,
                limits: &file.limits,
            },
            config,
        )?;
        let mut sites = HashMap::new();
        let mut routes = HashMap::new();
        let mut modes = HashMap::new();
        let mut profile_names = HashMap::new();
        let mut default_mode = Mode::Detect;
        let mut semantic_off = HashMap::new();
        let mut default_semantic_off = false;
        let mut default_profile: Arc<str> = Arc::from("web");
        let mut waf = Vec::with_capacity(resolved.len());
        let mut client_scripts = HashMap::new();
        // Scopes with the same inspection share one.
        let mut site_apis: HashMap<String, Option<Arc<crate::api::SiteApi>>> = HashMap::new();
        for r in &resolved {
            waf.push((r.scope.clone(), r.waf.clone()));
            let Some(scope) = &r.scope else {
                default_mode = r.waf.profile.mode;
                default_semantic_off = !r.waf.profile.semantic.is_on();
                default_profile = Arc::from(r.profile.as_str());
                continue;
            };
            modes.insert(scope.clone(), r.waf.profile.mode);
            semantic_off.insert(scope.clone(), !r.waf.profile.semantic.is_on());
            profile_names.insert(scope.clone(), Arc::from(r.profile.as_str()));
            let at = r.describe();
            if let Some(settings) = &r.client_scripts
                && let Some(compiled) = settings.compile().with_context(|| at.clone())?
            {
                if let Some(name) = compiled
                    .threat_lists
                    .iter()
                    .find(|n| !sets.contains_key(*n))
                {
                    bail!("{at}: client_scripts.threat_lists: unknown ip_set {name}");
                }
                client_scripts.insert(scope.clone(), Arc::new(compiled));
            }
            let site = config.sites.iter().find(|s| s.name == *scope.site);
            if scope.route.is_none() {
                let api = match &r.api {
                    Some(api) => {
                        ensure!(
                            site.is_some_and(|s| s.grpc) || api.grpc.is_none(),
                            "{at}: api.grpc needs the site's grpc = true (it forwards no gRPC calls)"
                        );
                        watched.extend(api.files().map(Path::to_path_buf));
                        api.mode
                            .is_on()
                            .then(|| {
                                crate::api::SiteApi::reuse_or_build(
                                    api,
                                    crate::api::persist_path(
                                        config.security.state_dir.as_deref(),
                                        &scope.site,
                                    ),
                                    crate::api::state_path(
                                        config.security.state_dir.as_deref(),
                                        &scope.site,
                                    ),
                                    previous.and_then(|p| p.api(&scope.site)),
                                )
                            })
                            .transpose()
                            .with_context(|| format!("{at}: api"))?
                    }
                    None => None,
                };
                site_apis.insert(scope.site.to_string(), api);
            }
            let Some(inspection) = &r.inspection else {
                continue;
            };
            ensure!(
                !inspection.scan_uploads || file.antivirus.is_some(),
                "{at}: scan_uploads needs [antivirus]"
            );
            ensure!(
                inspection.response_limit_bytes >= 1024,
                "{at}: response_limit_bytes is too small"
            );
            ensure!(
                LEAK_WINDOWS.contains(&inspection.response_leak_bytes),
                "{at}: response_leak_bytes must be from {} to {}",
                LEAK_WINDOWS.start(),
                LEAK_WINDOWS.end()
            );
            if let Some(ws) = &inspection.websocket {
                ensure!(
                    ws.binary == BinaryMessages::Waf || (ws.waf && ws.allow_binary),
                    "{at}: websocket.binary = \"limits\" needs waf = true and allow_binary = true"
                );
            }
        }
        // The field kinds the contracts declare (#196), which the built-in
        // rules then judge those fields by. A contract edited without a
        // reload keeps the rules of the fields it declared before.
        let api_kind_rules = if config.waf.as_ref().is_some_and(|w| w.semantic) {
            let specs: Vec<_> = site_apis
                .values()
                .flatten()
                .filter_map(|api| api.current_spec())
                .collect();
            crate::api::kinds::seclang(
                specs
                    .iter()
                    .flat_map(|spec| spec.every_operation())
                    .map(|op| (op.kinds_key.as_str(), &op.kinds[..])),
                file.floor.relaxes_api_kinds(),
            )?
        } else {
            String::new()
        };
        // A site's entry: its inspection and API protection, where either
        // is on; a route's, where it is inspected otherwise than its site.
        let entry = |r: &crate::security::profiles::Resolved,
                     api: Option<Arc<crate::api::SiteApi>>| {
            let i = r.inspection.clone().unwrap_or_default();
            SitePolicy {
                inspect_responses: i.inspect_responses,
                response_leaks: i.response_leaks.unwrap_or(Mode::Off),
                response_leak_bytes: i.response_leak_bytes,
                response_limit_bytes: i.response_limit_bytes,
                response_types: i.response_types,
                scan_uploads: i.scan_uploads,
                websocket: i.websocket,
                api,
            }
        };
        for r in &resolved {
            let Some(scope) = &r.scope else { continue };
            let api = site_apis.get(&*scope.site).cloned().flatten();
            let on = r.inspection.as_ref().is_some_and(SiteInspection::is_on);
            if scope.route.is_none() {
                if on || api.is_some() {
                    sites.insert(scope.site.to_string(), Arc::new(entry(r, api)));
                }
                continue;
            }
            let site = resolved.iter().find(|s| {
                s.scope
                    .as_ref()
                    .is_some_and(|s| s.site == scope.site && s.route.is_none())
            });
            let site_on = site
                .and_then(|s| s.inspection.as_ref())
                .is_some_and(SiteInspection::is_on);
            if site.is_none_or(|s| s.inspection != r.inspection) && (on || site_on) {
                routes.insert(scope.clone(), Arc::new(entry(r, api)));
            }
        }

        // A module's capability (`llm`), compiled once per distinct
        // setting, for the scopes the module serves.
        let mut scoped_parts: HashMap<String, ScopedParts> = HashMap::new();
        for module in crate::ext::modules() {
            for name in module
                .policy_sections()
                .iter()
                .filter(|n| CAPABILITIES.contains(n))
            {
                let mut compiled: Vec<(toml::Value, crate::ext::PolicyPart)> = Vec::new();
                let mut parts = ScopedParts::default();
                for r in &resolved {
                    let served = match &r.scope {
                        Some(_) => module.site_kinds().contains(&r.kind.as_str()),
                        None => false,
                    };
                    if !served {
                        continue;
                    }
                    let value = r
                        .table
                        .get(*name)
                        .cloned()
                        .unwrap_or_else(|| toml::Value::Table(toml::Table::new()));
                    let part = match compiled.iter().find(|(v, _)| *v == value) {
                        Some((_, part)) => part.clone(),
                        None => {
                            ensure!(
                                compiled.len() < file.limits.llm_guards.max(1),
                                "the policy makes more than [limits] llm_guards = {} distinct {name} settings",
                                file.limits.llm_guards
                            );
                            let part = module
                                .compile_policy(name, value.clone())
                                .with_context(|| format!("{}: {name}", r.describe()))?;
                            compiled.push((value, part.clone()));
                            part
                        }
                    };
                    if let Some(scope) = &r.scope {
                        parts.by_scope.insert(scope.clone(), part);
                    }
                }
                // Requests no site takes, where the product serves the
                // module's kind alone (no sites).
                if config.sites.is_empty()
                    && let Some(part) = parts.by_scope.values().next()
                {
                    parts.default = Some(part.clone());
                }
                if !parts.by_scope.is_empty() {
                    scoped_parts.insert(name.to_string(), parts);
                }
            }
        }
        let owned = |name: &str| {
            crate::ext::modules()
                .iter()
                .any(|m| m.policy_sections().contains(&name))
        };
        for (at, layer) in file.layers() {
            ensure!(
                layer.llm.is_none() || owned("llm"),
                "{at}.llm: this gateway has no LLM API"
            );
        }
        if let Some(av) = &file.antivirus {
            av.validate()?;
        }

        let challenge = file.challenge;
        if let Some(c) = &challenge {
            c.validate(file.reputation.is_some())?;
        }
        let reputation = file
            .reputation
            .map(|r| {
                crate::security::reputation::ReputationPolicy::compile(r, &|name| {
                    sets.contains_key(name)
                })
            })
            .transpose()
            .context("[reputation]")?;
        let under_attack = file.under_attack.unwrap_or_default();
        under_attack.validate()?;
        let mut behavior = Vec::new();
        for detector in file.behavior {
            let detector = crate::security::behavior::Detector::compile(detector)?;
            ensure!(
                !behavior
                    .iter()
                    .any(|d: &crate::security::behavior::Detector| d.name == detector.name),
                "behavior: two detectors named {}",
                detector.name
            );
            behavior.push(detector);
        }
        for ja4 in &file.ja4_deny {
            ensure!(
                ja4.len() == 36 && ja4.as_bytes()[10] == b'_' && ja4.as_bytes()[23] == b'_',
                "ja4_deny: {ja4:?} is not a JA4 fingerprint (a_b_c, 36 characters)"
            );
        }
        let rule_conditions = || {
            file.rules
                .iter()
                .flat_map(|r| std::iter::once(&r.when).chain(r.unless.as_ref()))
        };
        let checks_clients =
            file.client_checks.is_some() || rule_conditions().any(|c| c.client_mismatch.is_some());
        let uses_h2 = rule_conditions().any(|c| !c.h2_fingerprint.is_empty());
        let intel = file
            .intel
            .map(|i| {
                let token = wafi_common::util::read_secret(&i.export_token_file)
                    .context("intel.export_token_file")?;
                ensure!(
                    token.len() >= 16,
                    "intel: the export token needs 16 characters or more"
                );
                Ok::<_, anyhow::Error>(IntelExport {
                    token,
                    min_score: i.min_score,
                    include_bans: i.include_bans,
                })
            })
            .transpose()?;
        if let Some(file) = &file_intel_path {
            watched.push(file.clone());
        }
        // Every scope with the default's mode: no lookup per request.
        if modes.values().all(|m| *m == default_mode) {
            modes.clear();
        }
        if semantic_off
            .values()
            .all(|off| *off == default_semantic_off)
        {
            semantic_off.clear();
        }
        watched.extend(file.account.files().cloned());
        let logins = crate::security::logins::Logins::compile(
            file.sites
                .iter()
                .map(|(name, a)| (name.as_str(), a.logins.as_slice())),
            &file.account,
            config,
            previous.map(|p| &p.logins),
        )?;
        Ok(Self {
            intel,
            logins,
            client_checks: file.client_checks,
            checks_clients,
            uses_h2,
            behavior,
            reputation,
            ja4_deny: file.ja4_deny.into_iter().collect(),
            under_attack,
            rules,
            auto_ban: file.auto_ban,
            geo,
            waf,
            modes,
            default_mode,
            semantic_off,
            default_semantic_off,
            profile_names,
            default_profile,
            api_kind_rules,
            floor: file.floor,
            limits: file.limits,
            watched,
            feed_urls,
            ip_sets: sets,
            bots,
            challenge: challenge.unwrap_or_default(),
            sites,
            routes,
            client_scripts,
            scoped_parts,
            antivirus: file.antivirus,
            parts: file
                .ext
                .into_iter()
                .map(|(name, value)| {
                    let module = crate::ext::modules()
                        .iter()
                        .find(|m| m.policy_sections().contains(&name.as_str()))
                        .ok_or_else(|| anyhow::anyhow!("no module owns policy section [{name}]"))?;
                    let part = module
                        .compile_policy(&name, value)
                        .with_context(|| format!("[{name}]"))?;
                    Ok((name, part))
                })
                .collect::<anyhow::Result<_>>()?,
        })
    }
}
