//! Checking a request, its body and its response against the [`Spec`].

use std::collections::BTreeMap;
use std::sync::Arc;

use super::contract::{
    AuthContract, CheckOutcome, ClaimBinding, ContractDeviation, ContractRequest, DeviationKind,
    MatchedOperation, Operation, ParamSpec, SecurityRequirement, SecuritySchemeKind, Spec,
    Violation,
};
use super::{BolaEndpointRule, Reading, Selector, bola, sensitive};
use wafi_common::json::Value;

#[derive(Default)]
struct RawBodyContractFindings {
    conflict_detail: Option<String>,
    flagged_field: Option<String>,
    parse_error: bool,
    truncated: bool,
}

/// Stream-scan raw JSON tokens without collapsing duplicate object keys
/// so neither case-variant keys (`{"ID":"alice","id":"victim"}`), shadowed
/// duplicates (`{"id":"victim","id":"alice"}`, `{"user":{"role":"admin"},"user":{}}`),
/// nor lone UTF-16 surrogates can bypass `ParamLocationConflict`, `readOnly`
/// mass-assignment, or `writeOnly` BOPLA checks.
fn scan_raw_json_body_contract(
    body: &[u8],
    url_params: &[(&str, &str)],
    flagged_paths: &[Vec<String>],
) -> RawBodyContractFindings {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    const MAX_DEPTH: usize = 64;
    let mut out = RawBodyContractFindings::default();
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() || (url_params.is_empty() && flagged_paths.is_empty()) {
        return out;
    }

    // By name, case folded, so that a field is found without reading every
    // parameter (stable: one name's parameters stay in URL order).
    let mut by_name = url_params.to_vec();
    by_name.sort_by(|a, b| cmp_folded(a.0, b.0));

    struct Ctx<'a> {
        url_params: &'a [(&'a str, &'a str)],
        /// Whether the name starting at this parameter was a body field.
        seen: Vec<bool>,
        flagged_paths: &'a [Vec<String>],
        path: Vec<String>,
        out: &'a mut RawBodyContractFindings,
    }

    impl Ctx<'_> {
        fn check_top_level_scalar(&mut self, key: &str, scalar: Option<&str>) {
            if self.out.conflict_detail.is_some() {
                return;
            }
            let start = self
                .url_params
                .partition_point(|(p, _)| cmp_folded(p, key).is_lt());
            let mut same = self.url_params[start..]
                .iter()
                .take_while(|(p, _)| p.eq_ignore_ascii_case(key))
                .peekable();
            let Some(&&(first, _)) = same.peek() else {
                return;
            };
            // A name's parameters are compared with its first field only.
            if std::mem::replace(&mut self.seen[start], true) {
                self.out.conflict_detail = Some(format!(
                    "BOLA parameter pollution: duplicate/case-variant body field {first:?} conflicts with URL parameter"
                ));
            } else if let Some(bs) = scalar
                && let Some(&(pname, _)) = same.find(|&&(_, pval)| {
                    count_work();
                    pval != bs
                })
            {
                self.out.conflict_detail = Some(format!(
                    "BOLA parameter pollution: body field {pname:?} conflicts with URL parameter"
                ));
            }
        }

        fn check_flagged_path(&mut self) {
            if self.out.flagged_field.is_some() || self.flagged_paths.is_empty() {
                return;
            }
            for ro in self.flagged_paths {
                if ro.len() == self.path.len()
                    && ro.iter().zip(self.path.iter()).all(|(a, b)| a == b)
                {
                    self.out.flagged_field = Some(ro.join("."));
                    return;
                }
            }
        }
    }

    struct Seed<'a, 'b> {
        ctx: &'a mut Ctx<'b>,
        depth: usize,
        top_key: Option<&'a str>,
    }

    impl<'de> DeserializeSeed<'de> for Seed<'_, '_> {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Seed<'_, '_> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }

        fn visit_bool<E>(self, _v: bool) -> Result<(), E> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            Ok(())
        }

        fn visit_i64<E>(self, v: i64) -> Result<(), E> {
            if let Some(k) = self.top_key {
                let s = v.to_string();
                self.ctx.check_top_level_scalar(k, Some(&s));
            }
            Ok(())
        }

        fn visit_u64<E>(self, v: u64) -> Result<(), E> {
            if let Some(k) = self.top_key {
                let s = v.to_string();
                self.ctx.check_top_level_scalar(k, Some(&s));
            }
            Ok(())
        }

        fn visit_f64<E>(self, v: f64) -> Result<(), E> {
            if let Some(k) = self.top_key {
                let s = v.to_string();
                self.ctx.check_top_level_scalar(k, Some(&s));
            }
            Ok(())
        }

        fn visit_str<E>(self, v: &str) -> Result<(), E> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, Some(v));
            }
            Ok(())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            if self.depth >= MAX_DEPTH {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    self.ctx.out.truncated = true;
                }
                return Ok(());
            }
            self.ctx.path.push("*".to_string());
            while seq
                .next_element_seed(Seed {
                    ctx: self.ctx,
                    depth: self.depth + 1,
                    top_key: None,
                })?
                .is_some()
            {}
            self.ctx.path.pop();
            Ok(())
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            if let Some(k) = self.top_key {
                self.ctx.check_top_level_scalar(k, None);
            }
            if self.depth >= MAX_DEPTH {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {
                    self.ctx.out.truncated = true;
                }
                return Ok(());
            }
            let is_root = self.depth == 0;
            while let Some(k) = map.next_key::<String>()? {
                self.ctx.path.push(k.clone());
                self.ctx.check_flagged_path();
                map.next_value_seed(Seed {
                    ctx: self.ctx,
                    depth: self.depth + 1,
                    top_key: if is_root { Some(k.as_str()) } else { None },
                })?;
                self.ctx.path.pop();
            }
            Ok(())
        }
    }

    let run_once = |slice: &[u8], out: &mut RawBodyContractFindings| -> bool {
        *out = RawBodyContractFindings::default();
        let mut ctx = Ctx {
            url_params: &by_name,
            seen: vec![false; by_name.len()],
            flagged_paths,
            path: Vec::new(),
            out,
        };
        wafi_common::json::from_slice_seed(
            slice,
            Seed {
                ctx: &mut ctx,
                depth: 0,
                top_key: None,
            },
        )
        .is_ok()
    };

    if !run_once(trimmed, &mut out) {
        if let Some(sanitized) = crate::api::sensitive::replace_lone_surrogate_escapes(trimmed) {
            if !run_once(&sanitized, &mut out) {
                out.parse_error = true;
            }
        } else {
            out.parse_error = true;
        }
    }
    out
}

#[cfg(test)]
thread_local!(static WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

/// One comparison of the parameter checks, which their tests count.
fn count_work() {
    #[cfg(test)]
    WORK.with(|work| work.set(work.get() + 1));
}

/// Names in order, ASCII case folded.
fn cmp_folded(a: &str, b: &str) -> std::cmp::Ordering {
    count_work();
    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

/// Undeclared query parameters named in their one deviation.
const NAMED_PARAMETERS: usize = 3;

/// A query parameter given with conflicting values under one name,
/// case-insensitively (the first such, in query order); a declared exploded
/// array may repeat its exact name.
fn conflicting_duplicate<'a>(op: &Operation, values: &'a [(String, String)]) -> Option<&'a str> {
    if values.len() < 2 {
        return None;
    }
    let mut order: Vec<usize> = (0..values.len()).collect();
    // Stable: a group stays in query order.
    order.sort_by(|&a, &b| cmp_folded(&values[a].0, &values[b].0));
    order
        .chunk_by(|&a, &b| values[a].0.eq_ignore_ascii_case(&values[b].0))
        .filter(|group| {
            let (name, value) = &values[group[0]];
            group.iter().any(|&i| values[i].1 != *value)
                && (group.iter().any(|&i| values[i].0 != *name)
                    || !op
                        .query_params
                        .iter()
                        .any(|qp| qp.name == *name && qp.allows_repeated_query()))
        })
        .map(|group| group[0])
        .min()
        .map(|i| values[i].0.as_str())
}

impl Spec {
    /// All compiled operations in this contract.
    pub fn operations(&self) -> &[Arc<Operation>] {
        &self.operations
    }

    /// Whether some operation requires `id` to have been called first
    /// (`x-wafi-requires`).
    pub(crate) fn is_prerequisite(&self, id: u16) -> bool {
        self.prerequisites.contains(&id)
    }

    /// Collect all OpenAPI `x-wafi-bola` overrides declared across operations.
    pub fn bola_overrides(&self) -> Vec<BolaEndpointRule> {
        self.operations
            .iter()
            .filter_map(|o| o.bola_override.clone())
            .collect()
    }

    /// Find the operation matching `(method, path)` without running validation.
    pub fn find_operation(&self, method: &str, path: &str) -> Option<Arc<Operation>> {
        let (ops, _) = self.trie.lookup(path)?;
        let method_up = method.to_ascii_uppercase();
        let eff = if method_up == "HEAD" && !ops.iter().any(|o| o.method == "HEAD") {
            "GET"
        } else {
            method_up.as_str()
        };
        ops.iter().find(|o| o.method == eff).cloned()
    }

    /// Match a discovered template (`/v1/orders/{id}`) against a contract
    /// operation (`/v1/orders/{orderId}`).
    pub fn match_discovered_template(
        &self,
        method: &str,
        discovered_template: &str,
    ) -> Option<&Arc<Operation>> {
        let method_up = method.to_ascii_uppercase();
        let d_segs: Vec<&str> = discovered_template
            .trim_end_matches('/')
            .split('/')
            .skip(1)
            .collect();
        self.operations.iter().find(|op| {
            if op.method != method_up {
                return false;
            }
            let o_segs: Vec<&str> = op
                .template
                .trim_end_matches('/')
                .split('/')
                .skip(1)
                .collect();
            if d_segs.len() != o_segs.len() {
                return false;
            }
            d_segs.iter().zip(o_segs.iter()).all(|(d, o)| {
                let o_param = o.starts_with('{') && o.ends_with('}');
                let d_param = d.starts_with('{') && d.ends_with('}');
                if o_param {
                    true
                } else if d_param {
                    false
                } else {
                    d == o
                }
            })
        })
    }

    /// Legacy simple request check (delegates to [`Self::check_request`]).
    pub fn check(
        &self,
        method: &str,
        path: &str,
        query: &str,
    ) -> Result<Arc<Operation>, Violation> {
        let empty_claims = BTreeMap::new();
        let req = ContractRequest {
            method,
            path,
            query,
            headers: &[],
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &empty_claims,
            require_verified_principal: true,
            verified_client_cert: false,
        };
        self.check_request(&req)
            .map(|m| m.operation)
            .map_err(ContractDeviation::into_violation)
    }

    /// Full inline Contract-Driven request evaluation returning the first
    /// non-advisory deviation as `Err` (backward-compatible convenience wrapper
    /// over [`Self::evaluate_request`]).
    pub fn check_request(
        &self,
        req: &ContractRequest<'_>,
    ) -> Result<MatchedOperation, ContractDeviation> {
        let outcome = self.evaluate_request(req);
        if let Some(first) = outcome
            .deviations
            .into_iter()
            .find(|d| d.kind != DeviationKind::DeprecatedOrZombie)
        {
            return Err(first);
        }
        Ok(outcome
            .matched
            .expect("no non-advisory deviations implies a matched operation"))
    }

    /// The selector of the endpoint `(method, path)` reaches, when it is a
    /// dispatcher: read it and use [`Self::evaluate_request_read`].
    pub fn selector(&self, method: &str, path: &str) -> Option<Arc<Selector>> {
        self.find_operation(method, path)?.selector.clone()
    }

    /// Complete non-short-circuiting Contract-Driven request evaluation:
    /// 1. `PathTrie` routing (`UnknownEndpoint` 404/405)
    /// 2. `AuthContract` & BFLA scopes (`AuthViolation` 401 / `BflaScopeViolation` 403)
    /// 3. **Parameter Location Conflict** across path/query/header/cookie & case-insensitive HPP
    /// 4. Typed `path`, `query`, `header`, `cookie` validation (#141) + `ClaimBinding` (`x-wafi-bind`)
    /// 5. `DeprecatedOrZombie` advisory when `op.deprecated == true`
    ///
    /// Always populates `outcome.matched` once routing succeeds so `detect`-mode
    /// deviations cannot skip downstream body, sequence, or BOLA enforcement.
    pub fn evaluate_request(&self, req: &ContractRequest<'_>) -> CheckOutcome {
        self.evaluate_request_read(req, None)
    }

    /// [`Self::evaluate_request`] with what the endpoint's [`Selector`] read.
    /// A dispatcher without a reading is held to all its operations.
    pub fn evaluate_request_read(
        &self,
        req: &ContractRequest<'_>,
        reading: Option<&Reading>,
    ) -> CheckOutcome {
        let Some((matching, raw_path_captures)) = self.trie.lookup(req.path) else {
            return CheckOutcome {
                matched: None,
                deviations: vec![ContractDeviation::new(
                    DeviationKind::UnknownEndpoint,
                    404,
                    format!("{}: not in the API description", req.path),
                )],
            };
        };
        let method_up = req.method.to_ascii_uppercase();
        let eff_method = if method_up == "HEAD" && !matching.iter().any(|o| o.method == "HEAD") {
            "GET"
        } else {
            method_up.as_str()
        };
        let Some(op) = matching.iter().find(|o| o.method == eff_method).cloned() else {
            return CheckOutcome {
                matched: None,
                deviations: vec![ContractDeviation::new(
                    DeviationKind::UnknownEndpoint,
                    405,
                    format!(
                        "{} {}: method not in the API description",
                        req.method, req.path
                    ),
                )],
            };
        };

        match op.selector.clone() {
            Some(selector) => {
                self.evaluate_selected(&selector, &op, req, &raw_path_captures, reading)
            }
            None => self.evaluate_operation(op, req, raw_path_captures),
        }
    }

    /// A dispatcher's request: held to every operation its reading could
    /// reach.
    fn evaluate_selected(
        &self,
        selector: &Selector,
        base: &Operation,
        req: &ContractRequest<'_>,
        captures: &[&str],
        reading: Option<&Reading>,
    ) -> CheckOutcome {
        let unread;
        let reading = match reading {
            Some(r) => r,
            None => {
                unread = Reading::unreadable("the request was not read");
                &unread
            }
        };
        let judged = selector.judge(base, reading);
        let mut deviations = judged.deviations;
        let add = |deviations: &mut Vec<ContractDeviation>, d: ContractDeviation| {
            if !deviations.iter().any(|x| x.kind == d.kind) {
                deviations.push(d);
            }
        };
        for op in &judged.auth_only {
            if let Some(d) = self.auth_deviation(op, req) {
                add(&mut deviations, d);
            }
        }
        let single = judged.candidates.len() == 1;
        let mut matched = None;
        for op in judged.candidates {
            let outcome = self.evaluate_operation(op, req, captures.to_vec());
            for d in outcome.deviations {
                if single {
                    deviations.push(d);
                } else {
                    add(&mut deviations, d);
                }
            }
            matched = matched.or(outcome.matched);
        }
        CheckOutcome {
            matched,
            deviations,
        }
    }

    /// AuthContract and BFLA scope enforcement (API2 and API5). Each OpenAPI
    /// `SecurityRequirement` OR-branch is evaluated atomically, so a single
    /// branch satisfies both its schemes (AND) and its scopes.
    fn auth_deviation(
        &self,
        op: &Operation,
        req: &ContractRequest<'_>,
    ) -> Option<ContractDeviation> {
        let AuthContract::Required(ref requirements) = op.auth else {
            return None;
        };
        let allow_oauth_on_http_bearer = !self
            .security_schemes
            .values()
            .any(|k| matches!(k, SecuritySchemeKind::OAuth2OrOidc))
            && !(requirements.len() > 1
                && requirements
                    .iter()
                    .any(|b| b.schemes.iter().any(|(_, s)| !s.is_empty())));
        let mut matched_any_scheme_branch = false;
        for branch in requirements {
            if self.branch_schemes_satisfied(branch, req, allow_oauth_on_http_bearer) {
                matched_any_scheme_branch = true;
                let scopes_ok = branch.schemes.iter().all(|(_, needed_scopes)| {
                    needed_scopes.iter().all(|s| {
                        req.principal_scopes
                            .iter()
                            .any(|held| held == s || held == "*")
                    })
                });
                if scopes_ok {
                    return None;
                }
            }
        }
        Some(if matched_any_scheme_branch {
            ContractDeviation::new(
                DeviationKind::BflaScopeViolation,
                403,
                format!("{}: caller lacks required scope for operation", op.label()),
            )
        } else {
            ContractDeviation::new(
                DeviationKind::AuthViolation,
                401,
                format!("{} requires authentication", op.label()),
            )
        })
    }

    /// The checks of a routed request against its operation.
    fn evaluate_operation(
        &self,
        op: Arc<Operation>,
        req: &ContractRequest<'_>,
        raw_path_captures: Vec<&str>,
    ) -> CheckOutcome {
        let mut deviations: Vec<ContractDeviation> = Vec::new();
        deviations.extend(self.auth_deviation(&op, req));

        // Pair captured path values with `{param}` names from `op.template`.
        // `req.path` is already percent-decoded once by `normalize_path`; do NOT
        // run form decoding (which would truncate at `&`, convert `+` to space,
        // and double-decode `%XX`).
        let mut path_values: Vec<(String, String)> = Vec::new();
        let mut cap_iter = raw_path_captures.into_iter();
        for seg in op.template.trim_end_matches('/').split('/').skip(1) {
            if let Some(pname) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                && let Some(raw_val) = cap_iter.next()
            {
                path_values.push((pname.to_string(), raw_val.to_string()));
            }
        }

        // Parse query parameters preserving duplicates so HPP conflicts are caught.
        let mut query_values: Vec<(String, String)> = Vec::new();
        for pair in req.query.split('&').filter(|p| !p.is_empty()) {
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = bola::decode_query_component(raw_k);
            let v = bola::decode_query_component(raw_v);
            query_values.push((k, v));
        }

        // Parse all Cookie headers once for cross-location conflict + cookie validation.
        let mut cookie_pairs: Vec<(&str, &str)> = Vec::new();
        for (hk, hv) in req.headers {
            if hk.eq_ignore_ascii_case("cookie") {
                for part in hv.split(';') {
                    if let Some((ck, cv)) = part.trim().split_once('=') {
                        let ck = ck.trim();
                        if !ck.is_empty() {
                            cookie_pairs.push((ck, cv.trim()));
                        }
                    }
                }
            }
        }

        // 3. Parameter Location Conflict / BOLA Pollution (Cloudflare BOLA #2):
        //    (a) Declared `path` parameter conflicting with query, header, or cookie.
        let mut recorded_conflict = false;
        for (pname, pval) in &path_values {
            for (qk, qv) in &query_values {
                if qk.eq_ignore_ascii_case(pname) && qv != pval {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "BOLA parameter pollution: path parameter {pname:?} conflicts with query value"
                        ),
                    ));
                    recorded_conflict = true;
                    break;
                }
            }
            for (hk, hv) in req.headers {
                if hk.eq_ignore_ascii_case(pname) && hv.trim() != pval {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "BOLA parameter pollution: path parameter {pname:?} conflicts with header value"
                        ),
                    ));
                    recorded_conflict = true;
                    break;
                }
            }
            for &(ck, cv) in &cookie_pairs {
                if ck.eq_ignore_ascii_case(pname) && cv != pval {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "BOLA parameter pollution: path parameter {pname:?} conflicts with cookie value"
                        ),
                    ));
                    recorded_conflict = true;
                    break;
                }
            }
        }
        //    (b) Case-insensitive duplicate query parameter conflict (`?id=1&ID=2`),
        //        skipping declared exploded array parameters (`?tag=a&tag=b`, #141).
        if let Some(name) = conflicting_duplicate(&op, &query_values) {
            deviations.push(ContractDeviation::new(
                DeviationKind::ParamLocationConflict,
                400,
                format!(
                    "parameter pollution: duplicate query parameter {name:?} with conflicting values"
                ),
            ));
            recorded_conflict = true;
        }
        //    (c) Declared `query` object-slot parameter conflicting with ANY header or cookie.
        if !recorded_conflict {
            for qp in &op.query_params {
                let mut given = query_values
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(&qp.name))
                    .map(|(_, v)| v.as_str());
                let Some(first) = given.next() else {
                    continue;
                };
                // A header or cookie differs from some query value when it
                // differs from the first, or the query's own values differ
                // (each side is read once, however many there are).
                let mixed = given.any(|v| v != first);
                let declared = |params: &[ParamSpec]| {
                    params.iter().any(|p| p.name.eq_ignore_ascii_case(&qp.name))
                };
                let differs = |name: &str, v: &str| {
                    count_work();
                    name.eq_ignore_ascii_case(&qp.name) && (mixed || v != first)
                };
                let place = if !declared(&op.header_params)
                    && req.headers.iter().any(|(k, v)| differs(k, v.trim()))
                {
                    "header"
                } else if !declared(&op.cookie_params)
                    && cookie_pairs.iter().any(|&(k, v)| differs(k, v))
                {
                    "cookie"
                } else {
                    continue;
                };
                deviations.push(ContractDeviation::new(
                    DeviationKind::ParamLocationConflict,
                    400,
                    format!(
                        "BOLA parameter pollution: query parameter {:?} conflicts with {place} value",
                        qp.name
                    ),
                ));
                break;
            }
        }

        // 4. Typed Path parameter validation + ClaimBinding (`x-wafi-bind`).
        for ps in &op.path_params {
            if let Some((_, val)) = path_values.iter().find(|(n, _)| n == &ps.name) {
                if let Err(msg) = ps.validate_values(&[val.as_str()]) {
                    deviations.push(ps.invalid(msg));
                }
                if let Some(bind) = &ps.claim_bind
                    && let Err(d) = check_claim_binding(bind, &ps.name, val, req)
                {
                    deviations.push(d);
                }
            }
        }

        // 5. Query parameter presence, schema drift, typed scalar/array validation, and ClaimBinding.
        // One deviation however many are undeclared, naming a few: each one
        // is audited and counted against the client.
        let mut undeclared: Vec<&str> = Vec::new();
        for (qk, _) in &query_values {
            if !op.query_params.iter().any(|qp| qp.name == *qk)
                && !self.is_security_query_param(qk)
                && op.selector_param.as_deref() != Some(qk.as_str())
                && !undeclared.contains(&qk.as_str())
            {
                undeclared.push(qk);
                if undeclared.len() > NAMED_PARAMETERS {
                    break;
                }
            }
        }
        if !undeclared.is_empty() {
            let named: Vec<String> = undeclared
                .iter()
                .take(NAMED_PARAMETERS)
                .map(|name| format!("{:?}", name.chars().take(64).collect::<String>()))
                .collect();
            let what = match undeclared.len() {
                1 => "query parameter",
                _ => "query parameters",
            };
            let more = if undeclared.len() > NAMED_PARAMETERS {
                " and others"
            } else {
                ""
            };
            deviations.push(ContractDeviation::new(
                DeviationKind::SchemaDrift,
                400,
                format!(
                    "{what} {}{more} not in the API description",
                    named.join(", ")
                ),
            ));
        }
        for qp in &op.query_params {
            let vals: Vec<&str> = query_values
                .iter()
                .filter(|(k, _)| k == &qp.name)
                .map(|(_, v)| v.as_str())
                .collect();
            if vals.is_empty() {
                if qp.required {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        format!("query parameter {:?} is required", qp.name),
                    ));
                }
            } else {
                if let Err(msg) = qp.validate_values(&vals) {
                    deviations.push(qp.invalid(msg));
                }
                if let Some(bind) = &qp.claim_bind {
                    for &val in &vals {
                        if let Err(d) = check_claim_binding(bind, &qp.name, val, req) {
                            deviations.push(d);
                            break;
                        }
                    }
                }
            }
        }

        // 6. Declared Header & Cookie parameter validation + ClaimBinding across
        //    ALL occurrences (rejecting duplicate scalar headers/cookies).
        for hp in &op.header_params {
            let vals: Vec<&str> = req
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(&hp.name))
                .map(|(_, v)| v.trim())
                .collect();
            if vals.is_empty() {
                if hp.required {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        format!("header parameter {:?} is required", hp.name),
                    ));
                }
            } else {
                if vals.len() > 1 && hp.array.is_none() {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "parameter pollution: duplicate header parameter {:?}",
                            hp.name
                        ),
                    ));
                }
                if let Err(msg) = hp.validate_values(&vals) {
                    deviations.push(hp.invalid(msg));
                }
                if let Some(bind) = &hp.claim_bind {
                    for &val in &vals {
                        if let Err(d) = check_claim_binding(bind, &hp.name, val, req) {
                            deviations.push(d);
                            break;
                        }
                    }
                }
            }
        }
        for cp in &op.cookie_params {
            let vals: Vec<&str> = cookie_pairs
                .iter()
                .filter(|(ck, _)| *ck == cp.name)
                .map(|(_, cv)| *cv)
                .collect();
            if vals.is_empty() {
                if cp.required {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamValidation,
                        400,
                        format!("cookie parameter {:?} is required", cp.name),
                    ));
                }
            } else {
                if vals.len() > 1 && cp.array.is_none() {
                    deviations.push(ContractDeviation::new(
                        DeviationKind::ParamLocationConflict,
                        400,
                        format!(
                            "parameter pollution: duplicate cookie parameter {:?}",
                            cp.name
                        ),
                    ));
                }
                if let Err(msg) = cp.validate_values(&vals) {
                    deviations.push(cp.invalid(msg));
                }
                if let Some(bind) = &cp.claim_bind {
                    for &val in &vals {
                        if let Err(d) = check_claim_binding(bind, &cp.name, val, req) {
                            deviations.push(d);
                            break;
                        }
                    }
                }
            }
        }

        let mut advisories = Vec::new();
        if op.deprecated {
            let dep = ContractDeviation::new(
                DeviationKind::DeprecatedOrZombie,
                410,
                format!("{} is marked deprecated in the API contract", op.label()),
            );
            advisories.push(dep.clone());
            deviations.push(dep);
        }

        CheckOutcome {
            matched: Some(MatchedOperation {
                operation: op,
                path_values,
                query_values,
                advisories,
            }),
            deviations,
        }
    }

    fn branch_schemes_satisfied(
        &self,
        branch: &SecurityRequirement,
        req: &ContractRequest<'_>,
        allow_oauth_on_http_bearer: bool,
    ) -> bool {
        if req.principal_id.is_none() {
            return !req.require_verified_principal
                && branch.schemes.iter().all(|(name, _)| {
                    let kind = self.security_schemes.get(name);
                    matches!(kind, Some(SecuritySchemeKind::MutualTls)) && req.verified_client_cert
                        || single_scheme_present(kind, req.headers, req.query)
                });
        }
        if branch.schemes.is_empty() {
            return true;
        }
        if let Some(method) = req.principal_auth {
            if req.require_verified_principal {
                // Every scheme in an AND-branch must be backed by a verified
                // authentication method; never allow unverified header presence
                // to satisfy a secondary factor in strict mode.
                return branch.schemes.iter().all(|(name, _)| {
                    let kind = self.security_schemes.get(name);
                    // A certificate is verified beside whatever else the
                    // caller presented.
                    matches!(kind, Some(SecuritySchemeKind::MutualTls)) && req.verified_client_cert
                        || scheme_matches_verified_method(kind, method, allow_oauth_on_http_bearer)
                });
            }
            let mut matched_verified = false;
            for (name, _) in &branch.schemes {
                let kind = self.security_schemes.get(name);
                if matches!(kind, Some(SecuritySchemeKind::MutualTls)) && req.verified_client_cert
                    || scheme_matches_verified_method(kind, method, allow_oauth_on_http_bearer)
                {
                    matched_verified = true;
                } else if branch.schemes.len() == 1
                    || !single_scheme_present(kind, req.headers, req.query)
                {
                    return false;
                }
            }
            return matched_verified;
        }
        // Fail closed on MutualTls / Unknown / undefined schemes whenever
        // components.securitySchemes is populated.
        if !self.security_schemes.is_empty()
            && !branch.schemes.iter().all(|(n, _)| {
                self.security_schemes.get(n).is_some_and(|k| {
                    !matches!(
                        k,
                        SecuritySchemeKind::MutualTls | SecuritySchemeKind::Unknown
                    )
                })
            })
        {
            return false;
        }
        // Fallback when `principal_auth` is not populated (external
        // authenticators, direct unit tests): when the request carries the
        // credentials of any declared scheme, only branches whose schemes are
        // all present match; without any, the authenticator's principal
        // stands. The test was any header or query string, so a query
        // (`?page=1`) or an `Accept` header alone changed the verdict: the
        // same caller passed on `/orders/42` and got 401 on `/orders?page=1`.
        let credentials_present = self
            .security_schemes
            .values()
            .any(|kind| single_scheme_present(Some(kind), req.headers, req.query));
        if credentials_present
            && branch
                .schemes
                .iter()
                .all(|(n, _)| self.security_schemes.contains_key(n))
        {
            return self.headers_satisfy_scheme_presence(branch, req.headers, req.query);
        }
        true
    }

    /// A query parameter that carries an `apiKey` credential (`in: query`):
    /// part of the security requirements, which OpenAPI does not list
    /// among the parameters.
    fn is_security_query_param(&self, name: &str) -> bool {
        self.security_schemes
            .values()
            .any(|k| matches!(k, SecuritySchemeKind::ApiKeyQuery(n) if n == name))
    }

    fn headers_satisfy_scheme_presence(
        &self,
        req: &SecurityRequirement,
        headers: &[(String, String)],
        query: &str,
    ) -> bool {
        req.schemes
            .iter()
            .all(|(name, _)| single_scheme_present(self.security_schemes.get(name), headers, query))
    }
}

fn scheme_matches_verified_method(
    kind: Option<&SecuritySchemeKind>,
    method: crate::ext::VerifiedAuthMethod,
    allow_oauth_on_http_bearer: bool,
) -> bool {
    use crate::ext::VerifiedAuthMethod;
    // `mutualTLS` is matched by the connection's certificate, not here.
    match (method, kind) {
        (_, None) | (_, Some(SecuritySchemeKind::MutualTls | SecuritySchemeKind::Unknown)) => false,
        (VerifiedAuthMethod::Other, Some(_)) => true,
        (
            VerifiedAuthMethod::Session,
            Some(SecuritySchemeKind::ApiKeyCookie(_) | SecuritySchemeKind::OAuth2OrOidc),
        ) => true,
        (VerifiedAuthMethod::ApiKeyHeader, Some(SecuritySchemeKind::ApiKeyHeader(_))) => true,
        (VerifiedAuthMethod::ApiKeyBearer, Some(SecuritySchemeKind::HttpBearer)) => true,
        (VerifiedAuthMethod::OAuth2Bearer, Some(SecuritySchemeKind::OAuth2OrOidc)) => true,
        (VerifiedAuthMethod::OAuth2Bearer, Some(SecuritySchemeKind::HttpBearer)) => {
            allow_oauth_on_http_bearer
        }
        _ => false,
    }
}

fn single_scheme_present(
    kind: Option<&SecuritySchemeKind>,
    headers: &[(String, String)],
    query: &str,
) -> bool {
    match kind {
        Some(SecuritySchemeKind::HttpBearer) => headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                && v.trim()
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                && v.trim().len() > 7
        }),
        Some(SecuritySchemeKind::HttpBasic) => headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization")
                && v.trim()
                    .get(..6)
                    .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
                && v.trim().len() > 6
        }),
        Some(SecuritySchemeKind::ApiKeyHeader(hdr)) => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(hdr) && !v.trim().is_empty()),
        Some(SecuritySchemeKind::ApiKeyQuery(qp)) => query.split('&').any(|p| {
            p.split_once('=').is_some_and(|(raw_k, raw_v)| {
                let k = bola::decode_query_component(raw_k);
                let v = bola::decode_query_component(raw_v);
                k == *qp && !v.is_empty()
            })
        }),
        Some(SecuritySchemeKind::ApiKeyCookie(ck)) => headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("cookie")
                && v.split(';').any(|p| {
                    p.trim()
                        .split_once('=')
                        .is_some_and(|(cn, cv)| cn.trim() == ck && !cv.trim().is_empty())
                })
        }),
        Some(SecuritySchemeKind::OAuth2OrOidc) => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && !v.trim().is_empty()),
        Some(SecuritySchemeKind::MutualTls | SecuritySchemeKind::Unknown) | None => false,
    }
}

fn check_claim_binding(
    bind: &ClaimBinding,
    param_name: &str,
    param_val: &str,
    req: &ContractRequest<'_>,
) -> Result<(), ContractDeviation> {
    if bind.bypass_scopes.iter().any(|s| {
        req.principal_scopes
            .iter()
            .any(|held| held == s || held == "*")
    }) {
        return Ok(());
    }
    let expected = match bind.source.as_str() {
        "principal.id" | "principal.sub" => req.principal_id,
        other => other
            .strip_prefix("claim:")
            .and_then(|k| req.claims.get(k).map(String::as_str)),
    };
    match expected {
        Some(exp) if exp == param_val => Ok(()),
        Some(_) => Err(ContractDeviation::new(
            DeviationKind::ClaimBindingMismatch,
            403,
            format!(
                "1-shot BOLA denied: parameter {param_name:?} does not match bound identity claim {:?}",
                bind.source
            ),
        )),
        None => Err(ContractDeviation::new(
            DeviationKind::ClaimBindingMismatch,
            403,
            format!(
                "1-shot BOLA denied: bound identity claim {:?} missing for parameter {param_name:?}",
                bind.source
            ),
        )),
    }
}

impl Operation {
    /// Whether `status` is permitted by this operation's declared OpenAPI
    /// `responses` (exact code, `2XX` class, or `DEFAULT`).
    pub fn allows_status(&self, status: u16) -> bool {
        if self.response_statuses.is_empty() {
            return true;
        }
        let exact = status.to_string();
        let class = format!("{}XX", status / 100);
        self.response_statuses.contains(&exact)
            || self.response_statuses.contains(&class)
            || self.response_statuses.contains("DEFAULT")
    }

    /// Legacy request body check (delegates to [`Self::check_body_contract`]).
    pub fn check_body(&self, content_type: Option<&str>, body: &[u8]) -> Result<(), Violation> {
        self.check_body_contract(content_type, body, &[], &[])
            .map_err(ContractDeviation::into_violation)
    }

    /// Full Contract-Driven request body check returning the first deviation
    /// (convenience wrapper over [`Self::evaluate_body_contract`]).
    pub fn check_body_contract(
        &self,
        content_type: Option<&str>,
        body: &[u8],
        path_values: &[(String, String)],
        query_values: &[(String, String)],
    ) -> Result<(), ContractDeviation> {
        match self
            .evaluate_body_contract(content_type, body, path_values, query_values)
            .into_iter()
            .next()
        {
            Some(first) => Err(first),
            None => Ok(()),
        }
    }

    /// Non-short-circuiting Contract-Driven request body evaluation:
    /// - Required body & declared Content-Type (`SchemaDrift` 415)
    /// - Strict unique-key JSON parsing (`ParamValidation` 400)
    /// - **Body-vs-Path/Query Parameter Location Conflict** (`ParamLocationConflict` 400)
    /// - **BOPLA `readOnly: true` Mass Assignment** (`ReadOnlyMassAssignment` 400)
    /// - Full JSON Schema validation (`ParamValidation` 400)
    ///
    /// Evaluates ALL applicable checks so a `detect`/`ignore`-mode `SchemaDrift`
    /// (e.g. `Content-Type: text/plain` carrying a JSON payload) or missing body
    /// schema can never mask a `block`-mode `ReadOnlyMassAssignment`,
    /// `ParamLocationConflict`, or `ParamValidation` deviation.
    pub fn evaluate_body_contract(
        &self,
        content_type: Option<&str>,
        body: &[u8],
        path_values: &[(String, String)],
        query_values: &[(String, String)],
    ) -> Vec<ContractDeviation> {
        // A JSON-RPC batch: the description is of one call, so each is held
        // to it.
        let trimmed = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        if self.batch
            && trimmed.trim_ascii_start().first() == Some(&b'[')
            && let Ok(Value::Array(calls)) = wafi_common::json::from_slice_unique(trimmed)
        {
            let mut out: Vec<ContractDeviation> = Vec::new();
            for call in &calls {
                let call = wafi_common::json::to_vec(call).unwrap_or_default();
                for d in self.evaluate_one(content_type, &call, path_values, query_values) {
                    if !out.iter().any(|x| x.kind == d.kind) {
                        out.push(d);
                    }
                }
            }
            return out;
        }
        self.evaluate_one(content_type, body, path_values, query_values)
    }

    fn evaluate_one(
        &self,
        content_type: Option<&str>,
        body: &[u8],
        path_values: &[(String, String)],
        query_values: &[(String, String)],
    ) -> Vec<ContractDeviation> {
        let mut deviations: Vec<ContractDeviation> = Vec::new();
        if body.is_empty() {
            if self.body_required {
                deviations.push(ContractDeviation::new(
                    DeviationKind::ParamValidation,
                    400,
                    "a request body is required",
                ));
            }
            return deviations;
        }
        let ct_essence = content_type.map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase()
        });
        if !self.takes_body()
            && !ct_essence
                .as_deref()
                .is_some_and(|ct| ct.starts_with("application/grpc"))
        {
            deviations.push(ContractDeviation::new(
                DeviationKind::SchemaDrift,
                400,
                format!("{} takes no request body", self.label()),
            ));
        }
        let mut ct_drift_recorded = false;
        if !self.body_content_types.is_empty() {
            let allowed = ct_essence.as_deref().is_some_and(|ct| {
                self.body_content_types.contains(ct)
                    || (ct.ends_with("+json")
                        && self.body_content_types.contains("application/json"))
            });
            if !allowed {
                ct_drift_recorded = true;
                deviations.push(ContractDeviation::new(
                    DeviationKind::SchemaDrift,
                    415,
                    if self.body_content_types.contains("application/json")
                        && self.body_content_types.len() == 1
                    {
                        "the API takes application/json".to_string()
                    } else {
                        format!(
                            "undeclared Content-Type {:?} (allowed: {:?})",
                            ct_essence.as_deref().unwrap_or(""),
                            self.body_content_types
                        )
                    },
                ));
            }
        }
        let is_json_ct = ct_essence
            .as_deref()
            .is_some_and(sensitive::is_json_content_type);
        let declared_form = ct_essence.as_deref().is_some_and(|ct| {
            super::form::form_media(ct).is_some() && self.body_content_types.contains(ct)
        });
        if self.body.is_some() && !is_json_ct && !declared_form && !ct_drift_recorded {
            deviations.push(ContractDeviation::new(
                DeviationKind::SchemaDrift,
                415,
                "the API takes application/json",
            ));
        }

        let url_params: Vec<(&str, &str)> = path_values
            .iter()
            .chain(query_values.iter())
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        deviations.extend(super::form::check(self, content_type, body, &url_params));

        // Attempt JSON parsing whenever the Content-Type is JSON, a body schema
        // is declared, or the payload looks like a JSON object/array (so sending
        // `Content-Type: text/plain` with `{"role":"admin"}` cannot bypass
        // `ReadOnlyMassAssignment` or `ParamLocationConflict` when `SchemaDrift`
        // is `detect`/`ignore`).
        let trimmed_body = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);
        let first_non_ws = trimmed_body.iter().find(|b| !b.is_ascii_whitespace());
        let looks_like_json = matches!(first_non_ws, Some(b'{' | b'['));
        if !is_json_ct && self.body.is_none() && !looks_like_json {
            return deviations;
        }

        let mut schema_errors_out = None;
        if let Some(validator) = &self.body {
            if is_json_ct || looks_like_json {
                match validator.errors_json(trimmed_body, 5) {
                    Ok(errs) => {
                        if !errs.is_empty() {
                            schema_errors_out = Some(errs);
                        }
                    }
                    Err(e) => {
                        deviations.push(ContractDeviation::new(
                            DeviationKind::ParamValidation,
                            400,
                            format!("invalid JSON: {e}"),
                        ));
                    }
                }
            }
        } else if is_json_ct && let Err(e) = wafi_common::json::from_slice_unique(trimmed_body) {
            deviations.push(ContractDeviation::new(
                DeviationKind::ParamValidation,
                400,
                format!("invalid JSON: {e}"),
            ));
        }

        let raw_scan =
            scan_raw_json_body_contract(trimmed_body, &url_params, &self.read_only_paths);
        if let Some(conflict_msg) = raw_scan.conflict_detail {
            deviations.push(ContractDeviation::new(
                DeviationKind::ParamLocationConflict,
                400,
                conflict_msg,
            ));
        }
        if let Some(field) = raw_scan.flagged_field
            && !deviations
                .iter()
                .any(|d| d.kind == DeviationKind::ReadOnlyMassAssignment)
        {
            deviations.push(ContractDeviation::new(
                DeviationKind::ReadOnlyMassAssignment,
                400,
                format!("mass assignment denied: field {field:?} is readOnly in the API contract"),
            ));
        }

        if let Some(errors) = schema_errors_out {
            deviations.push(ContractDeviation::invalid_body(&errors));
        }
        deviations
    }

    /// Check response status, Content-Type, and `writeOnly: true` BOPLA data
    /// exposure against the compiled ResponseContract.
    pub fn check_response_contract(
        &self,
        status: u16,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Vec<ContractDeviation> {
        let mut out = Vec::new();
        if !self.allows_status(status) {
            out.push(ContractDeviation::new(
                DeviationKind::SchemaDrift,
                status,
                format!(
                    "undeclared response status {status} on {} {}",
                    self.method, self.template
                ),
            ));
        }
        if !self.response_content_types.is_empty()
            && let Some(ct) = content_type
        {
            let essence = ct
                .split(';')
                .next()
                .unwrap_or(ct)
                .trim()
                .to_ascii_lowercase();
            if !essence.is_empty()
                && !self.response_content_types.contains(&essence)
                && !(essence.ends_with("+json")
                    && self.response_content_types.contains("application/json"))
            {
                out.push(ContractDeviation::new(
                    DeviationKind::SchemaDrift,
                    status,
                    format!(
                        "undeclared response Content-Type {essence:?} on {} {}",
                        self.method, self.template
                    ),
                ));
            }
        }
        if !self.write_only_paths.is_empty()
            && let Some(bytes) = body
            && !bytes.is_empty()
        {
            let trimmed = bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(bytes)
                .trim_ascii();
            let is_ndjson = content_type.is_some_and(crate::api::sensitive::is_ndjson_content_type);
            let is_json_ct = content_type.is_some_and(crate::api::sensitive::is_json_content_type);
            let mut leaked_field: Option<String> = None;
            let mut malformed_or_truncated = false;
            if is_ndjson {
                for raw_line in trimmed.split(|&b| b == b'\n') {
                    let line = raw_line.trim_ascii();
                    if line.is_empty() {
                        continue;
                    }
                    let scan = scan_raw_json_body_contract(line, &[], &self.write_only_paths);
                    if let Some(field) = scan.flagged_field {
                        leaked_field = Some(field);
                        break;
                    }
                    if scan.parse_error || scan.truncated {
                        malformed_or_truncated = true;
                    }
                }
            } else if !trimmed.is_empty() {
                let scan = scan_raw_json_body_contract(trimmed, &[], &self.write_only_paths);
                leaked_field = scan.flagged_field;
                malformed_or_truncated = scan.parse_error || scan.truncated;
            }
            if let Some(field) = leaked_field {
                out.push(ContractDeviation::new(
                    DeviationKind::WriteOnlyDataExposure,
                    status,
                    format!(
                        "BOPLA excessive data exposure: writeOnly field {field:?} leaked by {} {}",
                        self.method, self.template
                    ),
                ));
            } else if malformed_or_truncated
                && (is_json_ct || matches!(trimmed.first(), Some(b'{' | b'[')))
            {
                out.push(ContractDeviation::new(
                    DeviationKind::WriteOnlyDataExposure,
                    status,
                    format!(
                        "BOPLA fail-closed: malformed or overly nested JSON response on writeOnly-protected endpoint {} {}",
                        self.method, self.template
                    ),
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::{ContractRequest, DeviationKind, Spec};
    use super::*;

    fn spec() -> Spec {
        let doc = wafi_common::yaml::to_json(
            "openapi: 3.0.3\ninfo: {title: q, version: '1'}\npaths:\n  /a:\n    get:\n      \
             parameters:\n        - {name: q, in: query}\n        \
             - {name: tag, in: query, schema: {type: array, items: {type: string}}}\n",
        )
        .unwrap();
        Spec::compile(&doc).unwrap()
    }

    fn check(spec: &Spec, query: &str, cookie: &str) -> Vec<ContractDeviation> {
        let claims = BTreeMap::new();
        let headers = [("cookie".to_string(), cookie.to_string())];
        spec.evaluate_request(&ContractRequest {
            method: "GET",
            path: "/a",
            query,
            headers: &headers,
            principal_id: None,
            principal_scopes: &[],
            principal_auth: None,
            claims: &claims,
            require_verified_principal: false,
            verified_client_cert: false,
        })
        .deviations
    }

    fn kinds(found: &[ContractDeviation]) -> Vec<DeviationKind> {
        found.iter().map(|d| d.kind).collect()
    }

    #[test]
    fn duplicate_parameters_conflict_unless_a_declared_array() {
        let spec = spec();
        let conflict = [DeviationKind::ParamLocationConflict];
        for query in [
            "q=1&q=2",
            "q=1&tag=a&Q=2",
            "tag=a&TAG=b",
            "tag=a&tag=a&Tag=b",
        ] {
            let found = check(&spec, query, "");
            assert!(kinds(&found).contains(&conflict[0]), "{query}: {found:?}");
        }
        for query in ["q=1&q=1", "tag=a&tag=b", "q=1&tag=a&tag=b", "q=1&Q=1"] {
            let found = check(&spec, query, "");
            assert!(!kinds(&found).contains(&conflict[0]), "{query}: {found:?}");
        }
    }

    #[test]
    fn undeclared_parameters_are_one_deviation() {
        let spec = spec();
        let query: String = (0..2000).map(|i| format!("u{i}=1&")).collect();
        let found = check(&spec, &query, "");
        assert_eq!(kinds(&found), [DeviationKind::SchemaDrift]);
        assert!(found[0].reason.len() < 400, "{}", found[0].reason);
    }

    /// The comparisons `run` makes.
    fn work(run: impl FnOnce()) -> usize {
        WORK.with(|work| work.set(0));
        run();
        WORK.with(std::cell::Cell::get)
    }

    #[test]
    fn a_body_where_none_is_declared_is_drift() {
        let doc = wafi_common::yaml::to_json(
            "openapi: 3.0.3
info: {title: b, version: '1'}
paths:
  /none: {post: {}}
  /declared: {post: {requestBody: {content: {}}}}
  /rpc: {post: {x-wafi-selector: {in: json, name: /method, operations: {a: {}}}}}
  /query: {post: {x-wafi-selector: {in: query, name: do, operations: {a: {}}}}}
",
        )
        .unwrap();
        let spec = Spec::compile(&doc).unwrap();
        let found = |operation: &Operation, content_type: &str| {
            kinds(&operation.evaluate_body_contract(Some(content_type), b"{}", &[], &[]))
        };
        let op = |path: &str| spec.find_operation("POST", path).unwrap();
        let drift = [DeviationKind::SchemaDrift];
        assert_eq!(found(&op("/none"), "application/json"), drift);
        assert_eq!(found(&op("/declared"), "application/json"), []);
        assert_eq!(found(&op("/none"), "application/grpc+proto"), []);
        // A selector that reads the body declares that there is one.
        for (path, expected) in [("/rpc", &[][..]), ("/query", &drift[..])] {
            let base = op(path);
            let action = &base.selector.as_ref().unwrap().operations["a"];
            assert_eq!(found(&base, "application/json"), expected, "{path}");
            assert_eq!(found(action, "application/json"), expected, "{path}");
        }
        assert!(
            op("/none")
                .evaluate_body_contract(Some("application/json"), b"", &[], &[])
                .is_empty()
        );
    }

    #[test]
    fn many_parameters_do_not_cost_their_square() {
        const N: usize = 20_000;
        // Sorting costs N log N; a pairwise pass would cost N * N / 2.
        let bound = 40 * N;
        let spec = spec();
        let same = "a=1&".repeat(N);
        let steps = work(|| {
            assert_eq!(
                kinds(&check(&spec, &same, "")),
                [DeviationKind::SchemaDrift]
            );
        });
        assert!(steps > 0 && steps <= bound, "{steps}");
        let query = "q=1&".repeat(N);
        let cookie = "c=1; ".repeat(N);
        let steps = work(|| assert!(check(&spec, &query, &cookie).is_empty()));
        assert!(steps > 0 && steps <= bound, "{steps}");

        let operation = spec.find_operation("GET", "/a").unwrap();
        let url: Vec<(String, String)> =
            (0..N).map(|i| (format!("p{i}"), "1".to_string())).collect();
        let body = format!("{{{}\"z\":1}}", "\"z\":1,".repeat(N));
        let steps = work(|| {
            operation.evaluate_body_contract(Some("application/json"), body.as_bytes(), &[], &url);
        });
        assert!(steps > 0 && steps <= bound * 2, "{steps}");
    }
}
