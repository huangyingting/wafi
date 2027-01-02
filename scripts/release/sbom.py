#!/usr/bin/env python3
"""The software bill of materials (CycloneDX 1.5 JSON) of a release
(docs/development/releases.md, "The software bill of materials").

  sbom.py package --target TRIPLE --version V --toolchain FILE --out FILE
      of one release package: every crate compiled into wafi-gateway and
      wafi-edge for the target (cargo tree; version, checksum and licence),
      the OWASP CRS the package ships, and the Rust standard library and
      musl linked into the binaries (FILE: `rustc -V` and the musl package
      of the build container, one a line)
  sbom.py image --package SBOM --rootfs DIR --name IMAGE --out FILE
      of the container image for one platform: the package's SBOM and the
      base image's Debian packages (DIR holds the image's
      /var/lib/dpkg/status.d and /usr/lib/os-release)
  sbom.py merge --out FILE SBOM...
      of the multi-arch image: the platforms' SBOMs as one
  sbom.py check SBOM --target TRIPLE
      the package SBOM lists exactly the locked dependencies of the two
      binaries, with Cargo.lock's versions and checksums, and what else the
      package ships

scripts/release/package-gateway.sh, image.sh and release.yml call it.
Stdlib and cargo only.
"""

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib
import urllib.parse
import uuid

REPO = pathlib.Path(__file__).resolve().parents[2]
BINARIES = ("wafi-gateway", "wafi-edge")
CRS_VERSION = REPO / "third_party/coreruleset/VERSION"


def cargo(*args):
    return subprocess.run(["cargo", *args, "--locked", "--manifest-path", str(REPO / "Cargo.toml")],
                          check=True, capture_output=True, text=True).stdout


def linked_crates(target):
    """(name, version) of every crate compiled into the binaries for the target."""
    args = ["tree", "-e", "normal", "--target", target, "--prefix", "none", "--format", "{p}"]
    for binary in BINARIES:
        args += ["-p", binary]
    found = set()
    for line in cargo(*args).splitlines():
        if line.strip():
            name, version = line.split()[:2]
            found.add((name, version.removeprefix("v")))
    return found


def locked():
    """(name, version) -> checksum (None for WaFi's own crates) from Cargo.lock."""
    lock = tomllib.loads((REPO / "Cargo.lock").read_text())
    return {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}


def quote(text):
    return urllib.parse.quote(text, safe=".-_~:")


def crate_component(package, checksum):
    name, version = package["name"], package["version"]
    own = package["source"] is None
    component = {"type": "library", "bom-ref": f"crate:{name}@{version}", "name": name, "version": version}
    if not own:
        component["purl"] = f"pkg:cargo/{name}@{quote(version)}"
    if checksum:
        component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
    if package.get("license"):
        # Old manifests write "MIT/Apache-2.0" for a choice.
        component["licenses"] = [{"expression": package["license"].replace("/", " OR ")}]
    else:
        component["licenses"] = [{"license": {"name": "see the crate's licence file"}}]
    return component


def shipped_components(toolchain):
    """What the package ships that is not a crate."""
    crs = CRS_VERSION.read_text().strip().removeprefix("v")
    found = [{"type": "data", "bom-ref": "coreruleset", "name": "coreruleset", "version": crs,
              "purl": f"pkg:github/coreruleset/coreruleset@v{crs}",
              "licenses": [{"expression": "Apache-2.0"}]}]
    text = pathlib.Path(toolchain).read_text()
    rust = re.search(r"^rustc (\S+)", text, re.M)
    musl = re.search(r"^musl-(\d\S*)", text, re.M)
    if not rust or not musl:
        sys.exit(f"sbom: {toolchain} does not name the rustc and musl versions: {text!r}")
    found.append({"type": "library", "bom-ref": "rust-std", "name": "rust-std", "version": rust[1],
                  "purl": f"pkg:github/rust-lang/rust@{quote(rust[1])}",
                  "licenses": [{"expression": "MIT OR Apache-2.0"}]})
    found.append({"type": "library", "bom-ref": "musl", "name": "musl", "version": musl[1],
                  "purl": f"pkg:apk/alpine/musl@{quote(musl[1])}", "licenses": [{"expression": "MIT"}]})
    return found


def git(*args):
    result = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else ""


def document(root, components, dependencies, properties):
    """The BOM around its parts; the same parts give the same file."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH") or git("log", "-1", "--format=%ct") or "0"
    stamp = datetime.datetime.fromtimestamp(int(epoch), datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "metadata": {"timestamp": stamp,
                     "tools": {"components": [{"type": "application", "name": "scripts/release/sbom.py"}]},
                     "component": root, "properties": properties},
        "components": sorted(components, key=lambda c: c["bom-ref"]),
        "dependencies": [{"ref": ref, "dependsOn": sorted(on)} for ref, on in sorted(dependencies.items())],
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    return {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, digest)}", "version": 1, **body}


def package_sbom(target, version, toolchain):
    meta = json.loads(cargo("metadata", "--format-version", "1", "--filter-platform", target))
    checksums = locked()
    wanted = linked_crates(target)
    ids = {p["id"]: p for p in meta["packages"] if (p["name"], p["version"]) in wanted}
    missing = wanted - {(p["name"], p["version"]) for p in ids.values()}
    if missing:
        sys.exit(f"sbom: cargo metadata does not know {sorted(missing)}")
    components = [crate_component(p, checksums.get((p["name"], p["version"]))) for p in ids.values()]
    refs = {i: f"crate:{p['name']}@{p['version']}" for i, p in ids.items()}
    dependencies = {}
    for node in meta["resolve"]["nodes"]:
        if node["id"] in refs:
            dependencies[refs[node["id"]]] = {
                refs[d["pkg"]] for d in node["deps"]
                if d["pkg"] in refs and any(k["kind"] is None for k in d["dep_kinds"])}
    extra = shipped_components(toolchain)
    root = {"type": "application", "bom-ref": f"wafi-gateway-linux-{target.split('-')[0]}",
            "name": "wafi-gateway", "version": version,
            "licenses": [{"expression": "LicenseRef-Proprietary"}]}
    dependencies[root["bom-ref"]] = ({r for i, r in refs.items() if ids[i]["name"] in BINARIES}
                                     | {c["bom-ref"] for c in extra})
    properties = [{"name": "wafi:target", "value": target}]
    if commit := git("rev-parse", "HEAD"):
        properties.append({"name": "wafi:commit", "value": commit})
    return document(root, components + extra, dependencies, properties)


def debian_packages(rootfs):
    """The base image's packages, from its dpkg status files."""
    rootfs = pathlib.Path(rootfs)
    release = dict(line.split("=", 1) for line in (rootfs / "usr/lib/os-release").read_text().splitlines()
                   if "=" in line)
    distro = f"{release['ID']}-{release['VERSION_ID']}".replace('"', "")
    found = []
    for path in sorted((rootfs / "var/lib/dpkg/status.d").iterdir()):
        if path.suffix == ".md5sums":
            continue
        fields = dict(re.findall(r"^(Package|Version|Architecture): (.+)$", path.read_text(), re.M))
        if len(fields) != 3:
            sys.exit(f"sbom: {path} is not a dpkg status file")
        name, version, arch = fields["Package"], fields["Version"], fields["Architecture"]
        purl = f"pkg:deb/debian/{name}@{quote(version)}?arch={arch}&distro={distro}"
        found.append({"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl})
    if not found:
        sys.exit(f"sbom: no Debian packages under {rootfs}")
    return found


def image_sbom(package, rootfs, name):
    base = debian_packages(rootfs)
    inner = package["metadata"]["component"]
    root = {"type": "container", "bom-ref": name, "name": name, "version": inner["version"]}
    dependencies = {d["ref"]: set(d["dependsOn"]) for d in package["dependencies"]}
    dependencies[root["bom-ref"]] = {inner["bom-ref"]} | {c["bom-ref"] for c in base}
    return document(root, package["components"] + [inner] + base, dependencies,
                    package["metadata"]["properties"])


def merge(boms):
    root = boms[0]["metadata"]["component"]
    components, dependencies, properties = {}, {}, []
    for bom in boms:
        if bom["metadata"]["component"] != root:
            sys.exit("sbom: the platforms' SBOMs describe different images")
        for component in bom["components"]:
            if components.setdefault(component["bom-ref"], component) != component:
                sys.exit(f"sbom: {component['bom-ref']} differs between the platforms")
        for d in bom["dependencies"]:
            dependencies.setdefault(d["ref"], set()).update(d["dependsOn"])
        properties += [p for p in bom["metadata"]["properties"] if p not in properties]
    return document(root, list(components.values()), dependencies, properties)


def check(bom, target):
    """What is wrong with a package SBOM, one line each."""
    problems = []
    checksums = locked()
    listed = {}
    for component in bom.get("components", []):
        if component["bom-ref"].startswith("crate:"):
            listed[(component["name"], component["version"])] = component
    linked = linked_crates(target)
    for name, version in sorted(linked - set(listed)):
        problems.append(f"{name} {version} is linked but not listed")
    for name, version in sorted(set(listed) - linked):
        problems.append(f"{name} {version} is listed but not linked")
    for key, component in sorted(listed.items()):
        name, version = key
        if key not in checksums:
            problems.append(f"{name} {version} is not in Cargo.lock")
            continue
        hashes = [h["content"] for h in component.get("hashes", [])]
        if hashes != ([checksums[key]] if checksums[key] else []):
            problems.append(f"{name} {version}: the checksum is not Cargo.lock's")
        if checksums[key] and component.get("purl") != f"pkg:cargo/{name}@{quote(version)}":
            problems.append(f"{name} {version}: no package URL")
    others = {c["name"]: c["version"] for c in bom.get("components", [])}
    crs = CRS_VERSION.read_text().strip().removeprefix("v")
    if others.get("coreruleset") != crs:
        problems.append(f"the CRS {crs} is not listed")
    for name in ("rust-std", "musl"):
        if name not in others:
            problems.append(f"{name} is not listed")
    return problems


def write(bom, out):
    pathlib.Path(out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(out).write_text(json.dumps(bom, indent=1) + "\n")
    print(f"sbom: {out}: {len(bom['components'])} components", file=sys.stderr)


def load(path):
    return json.loads(pathlib.Path(path).read_text())


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("package")
    for name in ("--target", "--version", "--toolchain", "--out"):
        p.add_argument(name, required=True)
    p = sub.add_parser("image")
    for name in ("--package", "--rootfs", "--name", "--out"):
        p.add_argument(name, required=True)
    p = sub.add_parser("merge")
    p.add_argument("--out", required=True)
    p.add_argument("boms", nargs="+")
    p = sub.add_parser("check")
    p.add_argument("bom")
    p.add_argument("--target", required=True)
    args = ap.parse_args()
    if args.cmd == "package":
        write(package_sbom(args.target, args.version, args.toolchain), args.out)
    elif args.cmd == "image":
        write(image_sbom(load(args.package), args.rootfs, args.name), args.out)
    elif args.cmd == "merge":
        write(merge([load(b) for b in args.boms]), args.out)
    else:
        problems = check(load(args.bom), args.target)
        for problem in problems:
            print(f"sbom check: {problem}", file=sys.stderr)
        if problems:
            return 1
        print(f"sbom check: {args.bom} lists the locked dependencies", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
