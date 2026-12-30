//! Zero-rule-fitting evaluation of WaFi's Contract-Driven API Security engine
//! (`wafi_core::api`, Issues #149, #169) over wafi-datasets' API Security CVE
//! split (`$WAFI_DATASETS_DIR/02_splits/api_security/*.jsonl.zst`, Canonical
//! HTTP v3; the category is the record's `attack_class`).
//!
//! Declares a clean generic baseline OpenAPI 3.0.3 contract (zero CVE patterns),
//! replays:
//!   1. All exported 2020–2026 API Security CVE requests (Shadow/Exposure,
//!      Auth-Bypass/BAC, IDOR/BOLA) against positive Contract enforcement &
//!      Shadow Inventory reconciliation;
//!   2. Synthesized benign normal-traffic requests (matching the contract) to
//!      confirm 0.00% FPR;
//!   3. Real IDOR/BOLA CVE endpoints replayed as multi-ID traversals through
//!      `BolaTracker` (both path-ID and query-ID slots);
//!   4. with `--benign`, real benign traffic: per site (Host), a contract is
//!      learned from every other request (`Inventory::openapi`) and enforced
//!      on the rest; the share refused is the positive model's FPR.
//!
//! Usage:
//!   cargo run --release -p wafi-core --example api_cve_eval -- \
//!     --cves $WAFI_DATASETS_DIR/02_splits/api_security/cves_api_security.jsonl.zst \
//!     [--benign $WAFI_DATASETS_DIR/02_splits/val/benign_full.jsonl.zst] \
//!     [--benign-limit 5000]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::process::{Child, ChildStdout, Command, Stdio};

use serde::Deserialize;
use wafi_core::api::{
    ActorIdentity, ApiConfig, BolaConfig, ContractRequest, CustomEndpointSpec, CustomParamSpec,
    Inventory, Mode, SiteApi, Spec, extract_object_access,
};
use wafi_core::ext::VerifiedAuthMethod;

#[derive(Debug, Deserialize)]
struct ApiCveRecord {
    group_id: String,
    attack_class: String,
    #[serde(default)]
    is_kev: bool,
    method: String,
    uri: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
struct BenignRecord {
    method: String,
    uri: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
}

const BASELINE_CONTRACT: &str = r##"
openapi: 3.0.3
info: {title: baseline-enterprise-api, version: "2.0"}
security:
  - bearerAuth: []
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
paths:
  /health:
    get:
      security: []
      responses: {"200": {description: ok}}
  /api/v2/orders:
    get:
      parameters:
        - {name: page, in: query, schema: {type: integer, minimum: 1, x-wafi-pagination: true}}
        - {name: status, in: query, schema: {type: string, enum: [open, closed]}}
      responses: {"200": {description: ok}}
  /api/v2/orders/{order_id}:
    get:
      parameters:
        - {name: order_id, in: path, required: true, schema: {type: integer, minimum: 1}}
      responses: {"200": {description: ok}}
  /api/v2/users/{user_id}/profile:
    get:
      parameters:
        - name: user_id
          in: path
          required: true
          x-wafi-bind: "principal.sub"
          schema: {type: string}
      responses: {"200": {description: ok}}
"##;

fn split_uri(uri: &str) -> (&str, &str) {
    match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    }
}

fn zstd_lines(path: &str) -> anyhow::Result<(Child, std::io::Lines<BufReader<ChildStdout>>)> {
    let mut child = Command::new("zstdcat")
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()?;
    let reader = BufReader::new(child.stdout.take().unwrap());
    Ok((child, reader.lines()))
}

/// The share of real benign requests a contract learned from the same
/// site's other requests refuses: per Host, even requests teach the
/// inventory, odd ones are checked against `Spec::compile(inventory.openapi())`.
fn benign_learned_contract(path: &str, limit: usize) -> anyhow::Result<()> {
    let (mut child, lines) = zstd_lines(path)?;
    let mut by_host: BTreeMap<String, Vec<BenignRecord>> = BTreeMap::new();
    let mut n = 0usize;
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: BenignRecord = wafi_common::json::from_str(&line)?;
        let host = rec
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map_or_else(String::new, |(_, v)| v.to_ascii_lowercase());
        by_host.entry(host).or_default().push(rec);
        n += 1;
        if limit != 0 && n >= limit {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();

    let claims = BTreeMap::new();
    let ip: IpAddr = "198.51.100.7".parse()?;
    let now = 1_700_000_000u64;
    let (mut checked, mut refused) = (0usize, 0usize);
    let mut by_dev: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (host, recs) in &by_host {
        let inv = Inventory::default();
        for rec in recs.iter().step_by(2) {
            let (p, q) = split_uri(&rec.uri);
            inv.record_detailed(
                5000,
                &rec.method,
                p,
                q,
                None,
                &[],
                Some(ip),
                false,
                200,
                now,
            );
        }
        let spec = Spec::compile(&inv.openapi(host))?;
        for rec in recs.iter().skip(1).step_by(2) {
            let (p, q) = split_uri(&rec.uri);
            let req = ContractRequest {
                method: &rec.method,
                path: p,
                query: q,
                headers: &rec.headers,
                principal_id: None,
                principal_scopes: &[],
                principal_auth: None,
                claims: &claims,
                require_verified_principal: false,
            };
            checked += 1;
            if let Err(dev) = spec.check_request(&req) {
                refused += 1;
                *by_dev.entry(dev.kind.as_str()).or_insert(0) += 1;
            }
        }
    }
    println!(
        "Learned contract FPR : {refused}/{checked} ({:.2}%) over {} sites, {n} benign requests",
        100.0 * refused as f64 / checked.max(1) as f64,
        by_host.len()
    );
    println!("  By DeviationKind    : {by_dev:?}");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut cves: Option<String> = None;
    let mut benign: Option<String> = None;
    let mut benign_limit = 0usize;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--cves" => cves = args.next(),
            "--benign" => benign = args.next(),
            "--benign-limit" => {
                benign_limit = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| anyhow::anyhow!("--benign-limit needs a number"))?;
            }
            _ => anyhow::bail!(
                "usage: api_cve_eval --cves <cves.jsonl.zst> [--benign <benign.jsonl.zst>] [--benign-limit N]"
            ),
        }
    }
    let path = cves.ok_or_else(|| anyhow::anyhow!("--cves <cves.jsonl.zst> is required"))?;
    let doc = wafi_common::yaml::to_json(BASELINE_CONTRACT)?;
    let spec = Spec::compile(&doc)?;
    let inv = Inventory::default();
    let claims = BTreeMap::new();
    let ip: IpAddr = "203.0.113.10".parse()?;
    let now = 1_700_000_000u64;

    // 1. Verify benign baseline traffic -> 0% FPR. A caller with a principal
    //    was authenticated by the gateway (a verified bearer API key).
    let benign_cases = [
        ("GET", "/health", "", None),
        ("GET", "/api/v2/orders", "page=1&status=open", Some("u-1")),
        ("GET", "/api/v2/orders/42", "", Some("u-1")),
        ("GET", "/api/v2/users/u-1/profile", "", Some("u-1")),
    ];
    let mut benign_fp = 0usize;
    for (m, p, q, pid) in benign_cases {
        let req = ContractRequest {
            method: m,
            path: p,
            query: q,
            headers: &[],
            principal_id: pid,
            principal_scopes: &[],
            principal_auth: pid.map(|_| VerifiedAuthMethod::ApiKeyBearer),
            claims: &claims,
            require_verified_principal: true,
        };
        if spec.check_request(&req).is_err() {
            benign_fp += 1;
        }
    }

    // 2. Stream all API Security CVEs through positive contract + Shadow Inventory.
    let (mut child, lines) = zstd_lines(&path)?;

    let mut total_reqs = 0usize;
    let mut blocked_reqs = 0usize;
    let mut by_cat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut by_dev: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut kev_tot = 0usize;
    let mut kev_blk = 0usize;
    let mut idor_records: Vec<ApiCveRecord> = Vec::new();
    let mut seen_idor_cves: BTreeSet<String> = BTreeSet::new();

    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: ApiCveRecord = wafi_common::json::from_str(&line)?;
        let (req_path, req_query) = split_uri(&rec.uri);
        total_reqs += 1;
        if rec.is_kev {
            kev_tot += 1;
        }
        let creq = ContractRequest {
            method: &rec.method,
            path: req_path,
            query: req_query,
            headers: &rec.headers,
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: true,
        };
        let entry = by_cat.entry(rec.attack_class.clone()).or_insert((0, 0));
        entry.0 += 1;
        if let Err(dev) = spec.check_request(&creq) {
            blocked_reqs += 1;
            entry.1 += 1;
            if rec.is_kev {
                kev_blk += 1;
            }
            *by_dev.entry(dev.kind.as_str()).or_insert(0) += 1;
        }
        // Also simulate Shadow API discovery if backend returned 200.
        inv.record_detailed(
            5000,
            &rec.method,
            req_path,
            req_query,
            None,
            &[],
            Some(ip),
            false,
            200,
            now,
        );
        if rec.attack_class == "idor_bola" && seen_idor_cves.insert(rec.group_id.clone()) {
            idor_records.push(rec);
        }
    }
    let _ = child.wait();

    let recon = inv.reconcile_at(Some(&spec), &ApiConfig::default(), now + 10);

    // 3. Test real IDOR/BOLA CVE endpoints as documented endpoints under BolaTracker:
    //    register each IDOR CVE's endpoint cleanly via CustomEndpointSpec and verify
    //    that sequential traversal across 12 object IDs is caught while a single
    //    benign access produces 0 FP!
    let mut idor_tested = 0usize;
    let mut idor_detected = 0usize;
    let mut idor_benign_fp = 0usize;
    for rec in &idor_records {
        let (req_path, req_query) = split_uri(&rec.uri);
        // Find if the CVE has a numeric path segment or a query parameter.
        let mut path_tpl_segs: Vec<String> = Vec::new();
        let mut has_path_id = false;
        let mut custom_params = Vec::new();
        for seg in req_path.trim_end_matches('/').split('/').skip(1) {
            if !has_path_id && !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                path_tpl_segs.push("{id}".to_string());
                has_path_id = true;
                custom_params.push(CustomParamSpec {
                    name: "id".to_string(),
                    r#in: "path".to_string(),
                    required: true,
                    r#type: Some("integer".to_string()),
                    ..Default::default()
                });
            } else {
                path_tpl_segs.push(seg.to_string());
            }
        }
        let mut query_id_param: Option<String> = None;
        if !has_path_id && !req_query.is_empty() {
            for pair in req_query.split('&').filter(|p| !p.is_empty()) {
                if let Some((k, v)) = pair.split_once('=')
                    && !k.is_empty()
                    && !v.is_empty()
                {
                    query_id_param = Some(k.to_string());
                    custom_params.push(CustomParamSpec {
                        name: k.to_string(),
                        r#in: "query".to_string(),
                        required: false,
                        object_id: Some(true),
                        ..Default::default()
                    });
                    break;
                }
            }
        }
        if !has_path_id && query_id_param.is_none() {
            continue;
        }
        idor_tested += 1;
        let path_tpl = format!("/{}", path_tpl_segs.join("/"));
        let mut cfg = ApiConfig {
            mode: Mode::Block,
            bola: Some(BolaConfig {
                mode: Mode::Block,
                sequential_hits: 6,
                distinct_ids: 15,
                adaptive_baseline: false,
                ..Default::default()
            }),
            ..Default::default()
        };
        cfg.endpoints.push(CustomEndpointSpec {
            method: rec.method.clone(),
            path: path_tpl.clone(),
            parameters: custom_params,
            ..Default::default()
        });
        let sa = SiteApi::new(cfg)?;
        let sp = sa.current_spec().unwrap();
        let bola = sa.bola.as_ref().unwrap();

        // Single benign user accessing 1 object -> 0 FP.
        let benign_actor = ActorIdentity::resolve(Some("legit-user"), None, &[], ip, None);
        let b_path = if has_path_id {
            path_tpl.replace("{id}", "1")
        } else {
            req_path.to_string()
        };
        let b_query = match &query_id_param {
            Some(qp) => format!("{qp}=1"),
            None => String::new(),
        };
        if let Some(op) = sp.find_operation(&rec.method, &b_path)
            && let Some(acc) =
                extract_object_access(&rec.method, &b_path, &b_query, &[], Some(&op), None, &[])
            && bola.observe(&benign_actor, &acc, 200, None, now).is_some()
        {
            idor_benign_fp += 1;
        }

        // Attacker enumerating IDs 1..=12 on the real CVE endpoint -> caught!
        let evil_actor = ActorIdentity::resolve(Some("attacker"), None, &[], ip, None);
        let mut caught = false;
        for id in 1u64..=12 {
            let p = if has_path_id {
                path_tpl.replace("{id}", &id.to_string())
            } else {
                req_path.to_string()
            };
            let q = match &query_id_param {
                Some(qp) => format!("{qp}={id}"),
                None => String::new(),
            };
            if let Some(op) = sp.find_operation(&rec.method, &p)
                && let Some(acc) =
                    extract_object_access(&rec.method, &p, &q, &[], Some(&op), None, &[])
                && bola.observe(&evil_actor, &acc, 200, None, now).is_some()
            {
                caught = true;
                break;
            }
        }
        if caught {
            idor_detected += 1;
        }
    }

    println!("=== WaFi Contract-Driven API Security Eval ({path}, Zero CVE Rules) ===");
    println!(
        "Benign baseline FPR : {benign_fp}/{} ({:.2}%)",
        benign_cases.len(),
        100.0 * benign_fp as f64 / benign_cases.len() as f64
    );
    println!(
        "Positive Contract   : {blocked_reqs}/{total_reqs} ({:.2}%) | KEV: {kev_blk}/{kev_tot} ({:.2}%)",
        100.0 * blocked_reqs as f64 / total_reqs.max(1) as f64,
        100.0 * kev_blk as f64 / kev_tot.max(1) as f64,
    );
    for (cat, (tot, blk)) in &by_cat {
        println!(
            "  {cat:22}: {blk:4}/{tot:4} ({:5.2}%)",
            100.0 * *blk as f64 / (*tot).max(1) as f64
        );
    }
    println!("  By DeviationKind    : {by_dev:?}");
    println!("Shadow Reconciliation : {}", recon["summary"]);
    println!(
        "IDOR/BOLA Traversal   : {idor_detected}/{idor_tested} ({:.2}%) detected on documented CVE endpoints | benign 1-ID FPR: {idor_benign_fp}/{idor_tested}",
        100.0 * idor_detected as f64 / idor_tested.max(1) as f64
    );
    if let Some(b) = &benign {
        benign_learned_contract(b, benign_limit)?;
    }

    assert_eq!(benign_fp, 0);
    assert_eq!(idor_benign_fp, 0);
    assert_eq!(idor_detected, idor_tested);
    assert!(
        recon["summary"]["shadow_high_risk"].as_u64().unwrap()
            <= recon["summary"]["shadow"].as_u64().unwrap()
    );
    Ok(())
}
