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
    slots = 2


IMAGE = "ghcr.io/huangyingting/wafi-build@sha256:" + "d" * 64
LEASE = "11111111-2222-3333-4444-555555555555"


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
        self.assertEqual(s.cpu_list(["0-23", "24-47"]), "0-47")
        self.assertEqual(s.cpu_list(["24-47"]), "24-47")

    def test_poll_interval(self):
        # Every slot busy: nothing can be assigned, no list call.
        self.assertIsNone(s.poll_interval(0, 0))
        self.assertIsNone(s.poll_interval(0, 3600))
        # A free slot: every 5 s while jobs come and go, 15 s after 2
        # minutes without one.
        self.assertEqual(s.poll_interval(1, 0), 5)
        self.assertEqual(s.poll_interval(2, 119), 5)
        self.assertEqual(s.poll_interval(2, 120), 15)
        self.assertEqual(s.poll_interval(1, 3600), 15)

    def test_persist_saved_when_the_command_ran_to_its_end(self):
        self.assertTrue(s.saves_persist("succeeded", 0, None))
        self.assertTrue(s.saves_persist("failed", 1, None))  # a fuzz run that found a crash
        self.assertTrue(s.saves_persist("failed", 77, None))
        self.assertFalse(s.saves_persist("cancelled", 143, "cancelled (jobs/ID/cancel)"))
        self.assertFalse(s.saves_persist("cancelled", 143, "timeout"))
        self.assertFalse(s.saves_persist("evicted", None, "evicted"))
        self.assertFalse(s.saves_persist("failed", 137, "out of memory"))
        self.assertFalse(s.saves_persist("failed", None, "start failed: no source"))
        self.assertFalse(s.saves_persist("failed", None, "the job's container disappeared"))

    def spec(self, **kw):
        base = {"id": "j1", "class": "build", "label": "wt-a", "command": ["cargo", "test"], "image": IMAGE,
                "lease_id": LEASE, "slot": 1, "source": {"base": "a" * 40, "archive": "jobs/j1/source.tar.gz",
                                                          "sha256": "f" * 64}}
        base.update(kw)
        return base

    def test_validate(self):
        v = s.validate(self.spec(results=["report.txt", "logs/"], cache=["release"], testdata=["json", "crs"]),
                       "j1", FakeMachine)
        self.assertEqual(v["workdir"], ".")
        self.assertEqual(v["results"], ["report.txt", "logs"])
        self.assertEqual(v["timeout"], 24 * 3600)
        self.assertEqual((v["slots"], v["privileged"], v["testdata"], v["down"]), ([1], False, ["json", "crs"], False))
        self.assertTrue(s.validate(self.spec(down=True), "j1", FakeMachine)["down"])
        v = s.validate(self.spec(persist=[{"name": "fuzz-corpus", "path": "fuzz/corpus/"}]), "j1", FakeMachine)
        self.assertEqual(v["persist"], [{"name": "fuzz-corpus", "path": "fuzz/corpus"}])
        for bad in ([{"name": "x/y", "path": "a"}], [{"name": "x", "path": "../a"}], ["x"]):
            with self.assertRaises(s.Refused):
                s.validate(self.spec(persist=bad), "j1", FakeMachine)
        self.assertEqual(s.validate(self.spec(slots=[1, 0], privileged=True), "j1", FakeMachine)["slots"], [0, 1])
        self.assertEqual(s.validate(self.spec(timeout_seconds=10**9), "j1", FakeMachine)["timeout"], 24 * 3600)
        # A resubmission runs the first job's archive.
        s.validate(self.spec(source={"base": "a" * 40, "archive": "jobs/j0/source.tar.gz"}), "j1", FakeMachine)
        bad = [self.spec(id="j2"), self.spec(label="../x"), self.spec(label=".."), self.spec(command="ls"),
               self.spec(command=[]), self.spec(workdir="/etc"), self.spec(workdir="a/../../b"),
               self.spec(results=["../../etc/shadow"]), self.spec(env={"A B": "x"}), self.spec(cache=["../x"]),
               self.spec(**{"class": "rig"}), self.spec(timeout_seconds=-1), self.spec(lease_id="x"),
               self.spec(slot=2), self.spec(slots=[0, 0]), self.spec(testdata=["../x"]),
               self.spec(source={"base": "main", "archive": "jobs/j1/source.tar.gz"}),
               self.spec(source={"base": "a" * 40, "archive": "cache/x.tar.gz"}),
               self.spec(source={"base": "a" * 40, "archive": "jobs/../x/source.tar.gz"})]
        for b in bad:
            with self.assertRaises(s.Refused, msg=b):
                s.validate(b, "j1", FakeMachine)

    def test_image_allow_list(self):
        for ok in (IMAGE, "ghcr.io/huangyingting/wafi-build:20270101", "ghcr.io/huangyingting/x/y:sha-abc"):
            s.validate(self.spec(image=ok), "j1", FakeMachine)
        for bad in ("docker.io/library/ubuntu:24.04", "ghcr.io/evil/wafi-build:1",
                    "ghcr.io/huangyingting.evil.example/x:1", "ghcr.io/huangyingting/x", None,
                    "ghcr.io/huangyingting/x:1 --privileged"):
            with self.assertRaises(s.Refused, msg=bad):
                s.validate(self.spec(image=bad), "j1", FakeMachine)

    def test_the_same_allow_list_as_the_cli(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        from machinelib import config
        self.assertEqual(s.IMAGE_RE.pattern, config._TRIAL_IMAGE.pattern)

    def test_unchanged_files_keep_their_mtime(self):
        """The next job's source rewrites the files the previous one
        changed; those whose content is the same keep their old mtime (Cargo
        must not rebuild for them), the others get a new one."""
        with tempfile.TemporaryDirectory() as d:
            def g(*a):
                subprocess.run(["git", "-c", "user.email=t@e", "-c", "user.name=t", *a], cwd=d, check=True,
                               capture_output=True)
            g("init", "-q")
            for name in ("same.rs", "changed.rs", "base.rs"):
                pathlib.Path(d, name).write_text("base\n")
            g("add", "-A")
            g("commit", "-q", "-m", "base")
            pathlib.Path(d, "same.rs").write_text("job\n")
            pathlib.Path(d, "changed.rs").write_text("job 1\n")
            pathlib.Path(d, "new.rs").write_text("untracked\n")
            old = 1_700_000_000_000_000_000
            for name in ("same.rs", "changed.rs", "new.rs"):
                os.utime(os.path.join(d, name), ns=(old, old))
            git = ["git", "-c", "safe.directory=*", "-C", d]
            before = s.dirty_files(git, d)
            self.assertEqual(sorted(before), ["changed.rs", "new.rs", "same.rs"])
            g("checkout", "-q", "--force", "HEAD")
            g("clean", "-q", "-fd")
            pathlib.Path(d, "same.rs").write_text("job\n")
            pathlib.Path(d, "changed.rs").write_text("job 2\n")
            pathlib.Path(d, "new.rs").write_text("untracked\n")
            self.assertEqual(s.keep_mtimes(d, before), 2)
            self.assertEqual(os.stat(os.path.join(d, "same.rs")).st_mtime_ns, old)
            self.assertEqual(os.stat(os.path.join(d, "new.rs")).st_mtime_ns, old)
            self.assertNotEqual(os.stat(os.path.join(d, "changed.rs")).st_mtime_ns, old)

    def test_apply_source_matches_the_cli(self):
        """An archive made by scripts/dev/machinelib/source.py, applied by the
        supervisor on a checkout of its base, gives the worktree back."""
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
        from machinelib import source

        def git(cwd, *a):
            subprocess.run(["git", "-c", "user.email=t@e", "-c", "user.name=t", *a], cwd=cwd, check=True,
                           capture_output=True)
        with tempfile.TemporaryDirectory() as d:
            origin, tree, out = (os.path.join(d, x) for x in ("o.git", "tree", "out"))
            git(d, "init", "-q", "--bare", "-b", "dev", origin)
            git(d, "clone", "-q", origin, tree)
            pathlib.Path(tree, "a.txt").write_text("one\n")
            git(tree, "add", "-A")
            git(tree, "commit", "-q", "-m", "base")
            git(tree, "push", "-q", "origin", "HEAD:dev")
            pathlib.Path(tree, "a.txt").write_text("two\n")
            pathlib.Path(tree, "new.txt").write_text("untracked\n")
            src = source.pack(tree)
            git(d, "clone", "-q", origin, out)
            s.apply_source(src.archive, out)
            self.assertEqual(pathlib.Path(out, "a.txt").read_text(), "two\n")
            self.assertEqual(pathlib.Path(out, "new.txt").read_text(), "untracked\n")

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
