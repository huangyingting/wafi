"""The source archive: a clone of the base plus the archive gives back
the worktree exactly (tracked changes, unpushed commits, deletions, modes,
binary files and untracked files), and ignored files stay out."""
import filecmp
import os
import subprocess
import tempfile
import unittest

from machinelib import source


def run(cwd, *args):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


class SourceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.origin = os.path.join(t, "origin.git")
        self.tree = os.path.join(t, "tree")
        run(t, "git", "init", "-q", "--bare", "-b", "dev", self.origin)
        run(t, "git", "clone", "-q", self.origin, self.tree)
        for k, v in (("user.email", "t@example.com"), ("user.name", "t")):
            run(self.tree, "git", "config", k, v)
        self.write("a.txt", "one\n")
        self.write("gone.txt", "bye\n")
        self.write("run.sh", "#!/bin/sh\n")
        self.write(".gitignore", "/target/\n*.log\n")
        run(self.tree, "git", "add", "-A")
        run(self.tree, "git", "commit", "-q", "-m", "base")
        run(self.tree, "git", "push", "-q", "origin", "HEAD:dev")
        run(self.tree, "git", "fetch", "-q", "origin")
        self.base = subprocess.run(["git", "-C", self.tree, "rev-parse", "HEAD"], capture_output=True,
                                   text=True).stdout.strip()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, text, mode="w"):
        full = os.path.join(self.tree, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, mode) as f:
            f.write(text)

    def checkout_base(self):
        out = os.path.join(self.tmp.name, "machine")
        run(self.tmp.name, "git", "clone", "-q", self.origin, out)
        run(out, "git", "checkout", "-q", "--detach", self.base)
        return out

    def test_round_trip(self):
        # An unpushed commit, then uncommitted changes of every kind.
        self.write("b.txt", "committed, not pushed\n")
        run(self.tree, "git", "add", "b.txt")
        run(self.tree, "git", "commit", "-q", "-m", "local")
        self.write("a.txt", "two\n")
        os.unlink(os.path.join(self.tree, "gone.txt"))
        os.chmod(os.path.join(self.tree, "run.sh"), 0o755)
        self.write("bin.dat", bytes(range(256)) * 4, mode="wb")
        run(self.tree, "git", "add", "bin.dat")
        self.write("new/untracked.txt", "untracked\n")
        self.write("target/big.o", "ignored\n")
        self.write("x.log", "ignored\n")
        src = source.pack(self.tree)
        self.assertEqual(src.base, self.base)
        self.assertEqual(src.files, 1)
        out = self.checkout_base()
        source.apply(src.archive, out)
        for path in ("a.txt", "b.txt", "bin.dat", "new/untracked.txt", "run.sh", ".gitignore"):
            self.assertTrue(filecmp.cmp(os.path.join(self.tree, path), os.path.join(out, path), shallow=False), path)
        self.assertFalse(os.path.exists(os.path.join(out, "gone.txt")))
        self.assertFalse(os.path.exists(os.path.join(out, "target")))
        self.assertFalse(os.path.exists(os.path.join(out, "x.log")))
        self.assertTrue(os.access(os.path.join(out, "run.sh"), os.X_OK))
        self.assertEqual(src.spec("J")["base"], self.base)
        self.assertEqual(src.spec("J")["archive"], "jobs/J/source.tar.gz")

    def test_clean_tree_is_an_empty_patch(self):
        src = source.pack(self.tree)
        self.assertEqual((src.patch_bytes, src.files), (0, 0))
        out = self.checkout_base()
        source.apply(src.archive, out)

    def test_too_large(self):
        self.write("data.bin", os.urandom(64 << 10).hex(), mode="w")
        with self.assertRaises(source.SourceError) as cm:
            source.pack(self.tree, max_bytes=16 << 10)
        self.assertIn("data.bin", str(cm.exception))

    def test_base_is_the_merge_base_with_origin_dev(self):
        # Another branch's pushed commit is not the base: origin/dev's is.
        run(self.tree, "git", "checkout", "-q", "-b", "topic")
        self.write("t.txt", "topic\n")
        run(self.tree, "git", "add", "t.txt")
        run(self.tree, "git", "commit", "-q", "-m", "topic")
        run(self.tree, "git", "push", "-q", "origin", "topic")
        src = source.pack(self.tree)
        self.assertEqual(src.base, self.base)
        out = self.checkout_base()
        source.apply(src.archive, out)
        self.assertTrue(os.path.exists(os.path.join(out, "t.txt")))

    def test_origin_dev_unreachable(self):
        run(self.tree, "git", "remote", "set-url", "origin", os.path.join(self.tmp.name, "gone.git"))
        with self.assertRaises(source.SourceError) as cm:
            source.pack(self.tree)
        self.assertIn("origin/dev is unreachable", str(cm.exception))

    def test_no_common_history_with_dev(self):
        run(self.tree, "git", "checkout", "-q", "--orphan", "other")
        run(self.tree, "git", "commit", "-q", "-m", "unrelated")
        with self.assertRaises(source.SourceError) as cm:
            source.pack(self.tree)
        self.assertIn("no merge base with origin/dev", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
