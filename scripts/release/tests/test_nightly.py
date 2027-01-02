"""scripts/release/nightly.py on throwaway repositories."""

import pathlib
import shutil
import subprocess
import tempfile
import unittest

import nightly

MANIFEST = '[workspace.package]\nversion = "{v}"\n[workspace.dependencies]\nbytes = "{bytes}"\n'
LOCK = '''version = 4

[[package]]
name = "bytes"
version = "{bytes}"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "wafi-core"
version = "{v}"
dependencies = ["bytes"]
'''
CHANGELOG = "# Changelog\n\n## [0.3.1] - 2027-01-01\n\n{line}- a fix\n\n## [0.3.0] - 2026-12-01\n"


class NightlyTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.git("init", "-q", "-b", "dev")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        self.said = []
        self.tested = self.commit({
            "Cargo.toml": MANIFEST.format(v="0.3.0", bytes="1"),
            "Cargo.lock": LOCK.format(v="0.3.0", bytes="1.0.0"),
            "crates/wafi-core/src/lib.rs": "pub fn f() {}\n",
            "CHANGELOG.md": CHANGELOG.format(line=""),
        })

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def run_of(self, sha, title="nightly"):
        return {"head_sha": sha, "html_url": f"https://run/{sha[:8]}", "display_title": title}

    def check(self, runs, version="0.3.1", head="dev"):
        self.said = []
        return nightly.check(self.root, version, head, runs, self.said.append)

    def test_the_tested_commit_passes(self):
        self.assertEqual(self.check([self.run_of(self.tested)]), 0)

    def test_no_run_fails(self):
        self.assertEqual(self.check([]), 1)
        self.assertIn("no green nightly run", self.said[0])

    def test_a_release_commit_and_documentation_need_no_new_run(self):
        self.commit({
            "Cargo.toml": MANIFEST.format(v="0.3.1", bytes="1"),
            "Cargo.lock": LOCK.format(v="0.3.1", bytes="1.0.0"),
            "fuzz/Cargo.lock": "anything\n",
            "CHANGELOG.md": CHANGELOG.format(line=""),
            "docs/gateway.md": "text\n",
            "README.md": "text\n",
        })
        self.assertEqual(self.check([self.run_of(self.tested)]), 0, self.said)

    def test_changed_code_needs_a_new_run(self):
        head = self.commit({"crates/wafi-core/src/lib.rs": "pub fn g() {}\n"})
        self.assertEqual(self.check([self.run_of(self.tested)]), 1)
        self.assertIn("crates/wafi-core/src/lib.rs", self.said[0])
        self.assertEqual(self.check([self.run_of(head), self.run_of(self.tested)]), 0)

    def test_a_dependency_change_is_not_a_version_change(self):
        self.commit({"Cargo.lock": LOCK.format(v="0.3.0", bytes="1.0.1")})
        self.assertEqual(self.check([self.run_of(self.tested)]), 1)
        self.commit({"Cargo.lock": LOCK.format(v="0.3.0", bytes="1.0.0"),
                     "Cargo.toml": MANIFEST.format(v="0.3.0", bytes="1.0.1")})
        self.assertEqual(self.check([self.run_of(self.tested)]), 1)
        self.assertIn("Cargo.toml", self.said[0])

    def test_workflows_are_not_documentation(self):
        self.commit({".github/workflows/nightly.yml": "jobs: {}\n"})
        self.assertEqual(self.check([self.run_of(self.tested)]), 1)

    def test_a_deleted_file_is_a_change(self):
        (self.root / "crates/wafi-core/src/lib.rs").unlink()
        self.commit({})
        self.assertEqual(self.check([self.run_of(self.tested)]), 1)

    def test_a_short_run_does_not_count(self):
        short = self.run_of(self.tested, "nightly, 30 s a target")
        self.assertEqual(self.check([short]), 1)
        full = self.run_of(self.tested, "nightly, 600 s a target")
        self.assertEqual(self.check([short, full]), 0)

    def test_an_unknown_commit_is_skipped(self):
        self.assertEqual(self.check([self.run_of("0" * 40), self.run_of(self.tested)]), 0)

    def override(self, line, **kw):
        self.commit({"crates/wafi-core/src/lib.rs": "pub fn fixed() {}\n",
                     "CHANGELOG.md": CHANGELOG.format(line=line)})
        return self.check([self.run_of(self.tested)], **kw)

    def test_override_for_a_hotfix(self):
        line = "Nightly override: security fix from v0.3.0\n\n"
        self.assertEqual(self.override(line, head="hotfix/x"), 0, self.said)
        self.assertIn("overridden: security fix from v0.3.0", self.said[0])
        # release.yml on main has no head branch; release-pr checked it.
        self.assertEqual(self.check([], head=None), 0)

    def test_override_refused_from_dev(self):
        self.assertEqual(self.override("Nightly override: in a hurry\n\n", head="dev"), 1)
        self.assertIn("only for a security hotfix", self.said[0])

    def test_override_refused_for_a_minor_release(self):
        self.assertEqual(self.check([], version="0.3.0", head="hotfix/x"), 1)
        self.commit({"CHANGELOG.md": "## [0.4.0]\n\nNightly override: no\n"})
        self.assertEqual(self.check([], version="0.4.0", head="hotfix/x"), 1)

    def test_override_needs_a_reason_and_its_own_line(self):
        for line in ("Nightly override:\n\n", "- Nightly override: a commit subject\n",
                     "<!--\nNightly override: commented out\n-->\n"):
            with self.subTest(line):
                self.assertEqual(self.override(line, head="hotfix/x"), 1)


if __name__ == "__main__":
    unittest.main()
