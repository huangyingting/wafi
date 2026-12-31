"""Unit tests of the supervisor's pure parts: python3 -m unittest discover
-s scripts/dev/machine-supervisor (no Azure needed)."""

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import supervisor as s  # noqa: E402


class FakeMachine:
    cls = "build"
    max_hours = 24


class Tests(unittest.TestCase):
    def test_crate_of(self):
        self.assertEqual(s.crate_of("libwafi_core-1a2b3c.rlib"), "wafi_core")
        self.assertEqual(s.crate_of("libwafi_core-1a2b3c.rmeta"), "wafi_core")
        self.assertEqual(s.crate_of("liblibc-99.rlib"), "libc")
        self.assertEqual(s.crate_of("libc-99.d"), "libc")
        self.assertEqual(s.crate_of("wafi-core-1a2b3c"), "wafi_core")
        self.assertEqual(s.crate_of("ring-0f0f"), "ring")
        self.assertEqual(s.crate_of("wafi_gateway-77"), "wafi_gateway")

    def test_slot_resources(self):
        r = s.slot_resources(2, cpus=48, mem_kib=192 * 1024 * 1024)
        self.assertEqual([x[0] for x in r], ["0-23", "24-47"])
        self.assertEqual(r[0][1], 24)
        self.assertTrue(80_000 < r[0][2] < 96 * 1024)
        self.assertEqual(s.slot_resources(1, cpus=8, mem_kib=32 << 20)[0][:2], ("0-7", 8))

    def spec(self, **kw):
        base = {"id": "j1", "class": "build", "label": "wt-a", "command": ["cargo", "test"]}
        base.update(kw)
        return base

    def test_validate(self):
        v = s.validate(self.spec(results=["report.txt", "logs/"], cache=["release"]), "j1", FakeMachine)
        self.assertEqual(v["workdir"], ".")
        self.assertEqual(v["results"], ["report.txt", "logs"])
        self.assertEqual(v["timeout"], 24 * 3600)
        self.assertEqual(s.validate(self.spec(timeout_seconds=10**9), "j1", FakeMachine)["timeout"], 24 * 3600)
        bad = [self.spec(id="j2"), self.spec(label="../x"), self.spec(label=".."), self.spec(command="ls"),
               self.spec(command=[]), self.spec(workdir="/etc"), self.spec(workdir="a/../../b"),
               self.spec(results=["../../etc/shadow"]), self.spec(env={"A B": "x"}), self.spec(cache=["../x"]),
               self.spec(**{"class": "rig"}), self.spec(timeout_seconds=-1)]
        for b in bad:
            with self.assertRaises(s.Refused, msg=b):
                s.validate(b, "j1", FakeMachine)

    def test_bundle_round_trip(self):
        if subprocess.run(["which", "zstd"], capture_output=True).returncode:
            self.skipTest("no zstd")
        with tempfile.TemporaryDirectory() as d:
            home, target = os.path.join(d, "cargo"), os.path.join(d, "target")
            for p in ("registry/cache/x/serde-1.0.crate", "git/db/a"):
                os.makedirs(os.path.dirname(os.path.join(home, p)), exist_ok=True)
                pathlib.Path(home, p).write_text(p)
            for p in ("release/deps/libserde-1.rlib", "release/deps/libwafi_core-2.rlib",
                      "release/.fingerprint/serde-1/lib", "release/.fingerprint/wafi-core-2/lib",
                      "release/build/ring-3/out/x.a", "release/wafi-gateway",
                      # Cargo 1.101's layout: build/<package>/<hash>/
                      "release/build/regex-syntax/ab/out/libregex_syntax-ab.rlib",
                      "release/build/wafi-common/cd/out/libwafi_common-cd.rlib"):
                os.makedirs(os.path.dirname(os.path.join(target, p)), exist_ok=True)
                pathlib.Path(target, p).write_text(p)
            bundle = os.path.join(d, "b.tar.zst")
            n = s.make_bundle(bundle, home, target, "release", {"wafi_core", "wafi_gateway", "wafi_common"})
            self.assertEqual(n, 6)
            home2, target2 = os.path.join(d, "cargo2"), os.path.join(d, "target2")
            s.extract_bundle(bundle, {"cargo-home/": home2, "target/": target2})
            got = sorted(os.path.relpath(os.path.join(r, f), d) for r, _, fs in os.walk(d) for f in fs
                         if r.startswith((home2, target2)))
            self.assertEqual(got, ["cargo2/git/db/a", "cargo2/registry/cache/x/serde-1.0.crate",
                                   "target2/release/.fingerprint/serde-1/lib",
                                   "target2/release/build/regex-syntax/ab/out/libregex_syntax-ab.rlib",
                                   "target2/release/build/ring-3/out/x.a",
                                   "target2/release/deps/libserde-1.rlib"])


if __name__ == "__main__":
    unittest.main()
