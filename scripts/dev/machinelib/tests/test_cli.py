"""The command line without Azure: commands that read only the inventory,
and the usage errors (exit 2) caught before anything is submitted."""
import contextlib
import io
import json
import unittest

from machinelib import cli


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as e:  # argparse
            code = e.code
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_image(self):
        code, out, _ = run("image")
        self.assertEqual(code, 0)
        self.assertIn("build  ghcr.io/huangyingting/", out)
        code, out, _ = run("image", "--json")
        self.assertEqual(code, 0)
        self.assertEqual({r["class"] for r in json.loads(out)["classes"]}, {"build", "quiet", "rig", "fuzz", "soak"})

    def test_usage_errors_exit_2(self):
        cases = [
            (("run", "--", "true"), "--class"),  # argparse: required
            (("run", "--class", "nope", "--", "true"), "--class 'nope'"),
            (("run", "--class", "build"), "no command"),
            (("run", "--class", "build", "--image", "docker.io/library/ubuntu:24.04", "--", "true"),
             "only images from ghcr.io/huangyingting/"),
            (("run", "--class", "build", "--testdata", "nope", "--", "true"), "--testdata 'nope'"),
            (("run", "--class", "build", "--timeout", "soon", "--", "true"), "--timeout"),
            (("run", "--class", "build", "--env", "1X=y", "--", "true"), "--env"),
            (("run", "--class", "build", "--results", "/etc", "--", "true"), "--results"),
            (("run", "--class", "build", "--cpu", "zen4", "--", "true"), "--cpu"),
            (("submit", "--class", "build", "--fallback", "github", "--", "cargo", "test"), "--fallback github"),
            (("cost", "--month", "2027-13"), "--month"),
            (("run", "--class", "build", "--persist", "corpus", "--", "true"), "--persist"),
            (("run", "--class", "build", "--persist", "Corpus=x", "--", "true"), "--persist"),
            (("run", "--class", "build", "--persist", "c=../x", "--", "true"), "--persist"),
        ]
        for argv, text in cases:
            code, out, err = run(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn(text, err, argv)

    def test_json_usage_error(self):
        code, out, _ = run("--json", "run", "--class", "nope", "--", "true")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["kind"], "usage")


if __name__ == "__main__":
    unittest.main()
