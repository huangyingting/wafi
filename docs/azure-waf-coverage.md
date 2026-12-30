# Azure Application Gateway WAF rules against WaFi

Which of Azure Application Gateway's managed WAF rules WaFi runs, measured
2026-12-27 from Azure's own rule list (no paid service involved: the list
comes from the management API).

## How to repeat it

```bash
az network application-gateway waf-config list-rule-sets --group '*' -o json > rulesets.json
# the CRS releases Azure's rule sets are built on, one directory each, named by tag
# (git archive <tag> of github.com/coreruleset/coreruleset): v2.2.9 v3.0.2 v3.1.1 v3.2.0 v3.3.2
python3 -I scripts/waf-azure-coverage.py rulesets.json <crs dir> <wafi-modsec binary> <out dir>
```

For each rule set the script loads its CRS release with this engine
(`wafi-modsec check`), looks every Azure rule id up in it and in the CRS
this repository ships (`third_party/coreruleset`, 4.32), and writes
`azure-rules.tsv` (every rule) and a summary.

## Result

| Azure rule set | rules | in its CRS release | in the CRS we ship | Azure only | its CRS loads in WaFi |
| --- | ---: | ---: | ---: | ---: | --- |
| Microsoft_DefaultRuleSet 2.1 (CRS 3.3.2) | 190 | 159 | 151 | 31 | yes, 788 rules |
| OWASP 3.2 | 187 | 177 | 164 | 10 | yes, 780 rules |
| OWASP 3.1 | 183 | 175 | 160 | 8 | yes, 712 rules |
| OWASP 3.0 | 160 | 154 | 140 | 6 | no: a line continuation in `REQUEST-903.9001-DRUPAL-EXCLUSION-RULES.conf:265` the parser refused |
| OWASP 2.2.9 | 245 | 244 | 3 | 1 | no: CRS 2's quoted action list on its own line (`modsecurity_crs_10_setup.conf.example:153`) |
| Microsoft_BotManagerRuleSet 0.1 / 1.0 | 1 / 11 | – | – | all | – |

- **Every CRS-derived rule of DRS 2.1 and OWASP 3.1/3.2 runs**: load the
  CRS release Azure builds on, and WaFi has it. Rules in that release but
  not in CRS 4.32 (DRS 2.1: 932100, 932105, 932110, 932115, 932150, 942110,
  920220, 920341; OWASP 3.2 also 913101–913120) were merged or renumbered
  in CRS 4; loading CRS 3.3.2 runs them as Azure does. WaFi and
  nginx + ModSecurity let through the same 2 of 2,139 CRS 3.3.2 attack
  tests at the strictest setting (docs/proxy-benchmark-results.md).
- **Azure-only, with WaFi equivalents**: 200002 (failed to parse the body),
  200003 (multipart strict validation), 200004 (unmatched boundary): the
  same ids in `crates/wafi-core/waf/engine.conf`
  ([waf-request-bodies.md](waf-request-bodies.md)).
- **Azure-only, Microsoft's own** (logic not published): DRS 2.1's
  MS-ThreatIntel groups: 5 web-shell rules (99005002–99005006: China
  Chopper PHP/ASPX, Spring4Shell), 2 path-traversal evasions (99030001–2,
  `/.././../` in headers and body), 18 CVE rules (99001001–99001018: F5
  tmui, Citrix, Confluence, Pulse Secure, SharePoint, Junos, Fortinet,
  Struts OGNL, WebLogic, Telerik, Spring Cloud/Framework/Gateway, Struts
  upload, React2Shell), 4 SQL injection rules (99031001–99031004); the
  OWASP 3.x sets' Known-CVEs group (800100 Log4j, 800110–800115 Spring4Shell,
  Spring Cloud, Struts, React2Shell); the bot manager sets (threat
  intelligence on IP reputation and verified crawlers).
- **What this means for WaFi**: the CVE rules are the gap the E10
  evaluation saw from the other side (CRS PL1 misses Drupalgeddon2,
  ProxyShell and F5 iControl; docs/evaluation.md), and the reason for a
  product/CVE detector pack among the ideas in
  [waf-beyond-crs.md](waf-beyond-crs.md). The bot manager's role is
  covered by WaFi's own bot and reputation features (docs/security-model.md).
- CRS 3.0.2 and 2.2.9 do not load: two syntax forms the parser refused at
  the time. Both rule sets are old (Azure keeps them for existing
  gateways).
