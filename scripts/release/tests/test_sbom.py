"""scripts/release/sbom.py against this repository's Cargo.lock."""

import copy
import json
import pathlib
import shutil
import tempfile
import unittest

import sbom

TARGETS = ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
STATUS = "Package: {name}\nVersion: {version}\nArchitecture: {arch}\nDescription: x\n"


class SbomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = pathlib.Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.dir)
        toolchain = cls.dir / "toolchain.txt"
        toolchain.write_text("rustc 1.99.0 (abc 2027-01-01)\nmusl-1.2.5-r10\n")
        cls.boms = {t: sbom.package_sbom(t, "9.9.9", toolchain) for t in TARGETS}

    def test_each_target_lists_the_locked_dependencies(self):
        for target, bom in self.boms.items():
            with self.subTest(target):
                self.assertEqual(sbom.check(bom, target), [])
                names = {c["name"] for c in bom["components"]}
                for name in ("wafi-gateway", "wafi-edge", "wafi-core", "tokio", "rustls",
                             "coreruleset", "rust-std", "musl"):
                    self.assertIn(name, names)
                # Only what is compiled in: no dev-dependency's crate.
                self.assertNotIn("wafi-mock-llm", names)

    def test_check_finds_a_dropped_an_added_and_an_altered_crate(self):
        target = TARGETS[0]

        def tokio(bom):
            return next(c for c in bom["components"] if c["name"] == "tokio")

        bom = copy.deepcopy(self.boms[target])
        bom["components"].remove(tokio(bom))
        self.assertIn("linked but not listed", sbom.check(bom, target)[0])

        bom = copy.deepcopy(self.boms[target])
        tokio(bom)["version"] = "0.0.1"
        self.assertTrue(any("is not in Cargo.lock" in p for p in sbom.check(bom, target)))

        bom = copy.deepcopy(self.boms[target])
        tokio(bom)["hashes"][0]["content"] = "0" * 64
        self.assertIn("checksum", sbom.check(bom, target)[0])

    def test_dependencies_refer_to_listed_components(self):
        bom = self.boms[TARGETS[0]]
        refs = {c["bom-ref"] for c in bom["components"]} | {bom["metadata"]["component"]["bom-ref"]}
        for d in bom["dependencies"]:
            self.assertIn(d["ref"], refs)
            self.assertLessEqual(set(d["dependsOn"]), refs)

    def test_the_same_input_gives_the_same_file(self):
        target = TARGETS[0]
        again = sbom.package_sbom(target, "9.9.9", self.dir / "toolchain.txt")
        self.assertEqual(json.dumps(again), json.dumps(self.boms[target]))

    def rootfs(self, arch):
        root = self.dir / f"rootfs-{arch}"
        status = root / "var/lib/dpkg/status.d"
        status.mkdir(parents=True, exist_ok=True)
        (root / "usr/lib").mkdir(parents=True, exist_ok=True)
        (root / "usr/lib/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
        (status / "tzdata").write_text(STATUS.format(name="tzdata", version="2026b-0+deb12u1", arch="all"))
        (status / "tzdata.md5sums").write_text("x\n")
        (status / "netbase").write_text(STATUS.format(name="netbase", version="6.4", arch=arch))
        return root

    def test_the_image_lists_the_base_packages_and_both_platforms(self):
        images = [sbom.image_sbom(self.boms[t], self.rootfs(a), "ghcr.io/x/wafi")
                  for t, a in zip(TARGETS, ("amd64", "arm64"))]
        merged = sbom.merge(images)
        purls = {c.get("purl") for c in merged["components"]}
        self.assertIn("pkg:deb/debian/tzdata@2026b-0%2Bdeb12u1?arch=all&distro=debian-12", purls)
        self.assertIn("pkg:deb/debian/netbase@6.4?arch=amd64&distro=debian-12", purls)
        self.assertIn("pkg:deb/debian/netbase@6.4?arch=arm64&distro=debian-12", purls)
        self.assertEqual(merged["metadata"]["component"]["type"], "container")
        targets = [p["value"] for p in merged["metadata"]["properties"] if p["name"] == "wafi:target"]
        self.assertEqual(targets, list(TARGETS))
        refs = [c["bom-ref"] for c in merged["components"]]
        self.assertEqual(len(refs), len(set(refs)))


if __name__ == "__main__":
    unittest.main()
