"""Which of Azure Application Gateway's managed WAF rules this engine runs.

  az network application-gateway waf-config list-rule-sets --group '*' -o json > rulesets.json
  python3 -I scripts/waf-azure-coverage.py rulesets.json <crs dir> <wafi-modsec binary> <out dir>

<crs dir> holds the OWASP CRS releases Azure's rule sets come from, one
directory each, named by tag (v2.2.9 v3.0.2 v3.1.1 v3.2.0 v3.3.2;
`git archive <tag>` of github.com/coreruleset/coreruleset). For each rule set
it:
- loads that CRS release with this engine (`wafi-modsec check`);
- looks up every Azure rule ID in it, and in the CRS this repository ships
  (third_party/coreruleset).
Rules found in neither are Azure's own (Microsoft threat intelligence, bot
manager), whose logic Microsoft does not publish.

Writes <out dir>/azure-rules.tsv (every rule) and prints a summary.
"""

import collections
import json
import pathlib
import re
import subprocess
import sys

# Azure's rule sets and the CRS releases they are built on (Microsoft's
# documentation: OWASP 3.x is CRS 3.x; DRS 2.1 is CRS 3.3.2 plus Microsoft's
# rules; 2.2.9 is CRS 2.2.9).
BASE = {
    ("OWASP", "2.2.9"): "v2.2.9",
    ("OWASP", "3.0"): "v3.0.2",
    ("OWASP", "3.1"): "v3.1.1",
    ("OWASP", "3.2"): "v3.2.0",
    ("Microsoft_DefaultRuleSet", "2.1"): "v3.3.2",
}

ID = re.compile(r"""\bid\s*:\s*'?"?(\d+)""")


def rule_ids(files):
    ids = set()
    for f in files:
        ids.update(int(m) for m in ID.findall(f.read_text(errors="replace")))
    return ids


def crs_files(release):
    if (release / "rules").is_dir():
        return sorted((release / "rules").glob("*.conf"))
    # CRS 2: base, optional, experimental and SpiderLabs rules.
    return sorted(release.glob("*_rules/*.conf"))


def load(release, cli, out):
    if (release / "rules").is_dir():
        includes = [release / "crs-setup.conf.example", release / "rules" / "*.conf"]
    else:
        includes = [release / "modsecurity_crs_10_setup.conf.example"] + [
            d / "*.conf" for d in sorted(release.glob("*_rules")) if any(d.glob("*.conf"))]
    conf = out / f"load-{release.name}.conf"
    conf.write_text("SecRuleEngine On\nSecRequestBodyAccess On\n"
                    + "".join(f"Include {p}\n" for p in includes))
    r = subprocess.run([cli, "check", "--rules", str(conf)], capture_output=True, text=True)
    text = (r.stdout + r.stderr).strip().splitlines()
    return r.returncode, text


def main():
    rulesets, crs_dir, cli, out = sys.argv[1:5]
    crs_dir, out = pathlib.Path(crs_dir), pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ours = pathlib.Path(__file__).resolve().parent.parent / "third_party" / "coreruleset"
    shipped = rule_ids(sorted((ours / "rules").glob("*.conf")))

    rows = []
    print(f"{'rule set':32} {'rules':>5} {'in its CRS':>10} {'in CRS we ship':>14} {'Azure only':>10}  load of its CRS")
    for rs in json.loads(pathlib.Path(rulesets).read_text()):
        kind, version = rs["ruleSetType"], rs["ruleSetVersion"]
        base = BASE.get((kind, version))
        base_ids, load_note = set(), "-"
        if base:
            release = crs_dir / base
            base_ids = rule_ids(crs_files(release))
            code, text = load(release, cli, out)
            warnings = [l for l in text if "WARN" in l or "rror" in l]
            load_note = (f"{base}: " + (text[-1] if text else "?")
                         + (f", {len(warnings)} warnings" if warnings else "")
                         + ("" if code == 0 else f" (exit {code})"))
        counts = collections.Counter()
        for group in rs["ruleGroups"]:
            for rule in group["rules"]:
                rid = rule["ruleId"]
                in_base, in_ours = rid in base_ids, rid in shipped
                where = "crs" if in_base else ("crs-shipped" if in_ours else "azure-only")
                counts[where] += 1
                rows.append([kind, version, group["ruleGroupName"], str(rid), rule.get("state", ""),
                             rule.get("action", ""), "yes" if in_base else "no",
                             "yes" if in_ours else "no", rule.get("description", "")])
        total = sum(counts.values())
        print(f"{kind + ' ' + version:32} {total:5} {counts['crs']:10} "
              f"{sum(1 for r in rows if r[0] == kind and r[1] == version and r[7] == 'yes'):14} "
              f"{counts['azure-only']:10}  {load_note}")

    with open(out / "azure-rules.tsv", "w") as f:
        f.write("rule_set\tversion\tgroup\tid\tdefault_state\taction\tin_its_crs\tin_shipped_crs\tdescription\n")
        for r in rows:
            f.write("\t".join(r) + "\n")

    print("\nAzure-only rules (not in the CRS release, nor in the CRS we ship):")
    for r in rows:
        if r[6] == "no" and r[7] == "no":
            print(f"  {r[0]} {r[1]:5} {r[2]:28} {r[3]:>9} {r[4]:8} {r[8]}")


main()
