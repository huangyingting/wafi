"""The machines' Azure ids: from the environment, else the local file,
never the repository."""
import os
import tempfile
import unittest
from unittest import mock

from machinelib import account

A = "11111111-2222-3333-4444-555555555555"
B = "66666666-7777-8888-9999-000000000000"


class AccountTest(unittest.TestCase):
    def test_file_then_environment(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "machines.toml")
            with mock.patch.dict(os.environ, {"WAFI_MACHINES_LOCAL": p}, clear=False):
                os.environ.pop("WAFI_MACHINES_SUBSCRIPTION", None)
                os.environ.pop("WAFI_MACHINES_TENANT", None)
                self.assertEqual(account.load(), {"subscription": "", "tenant": ""})
                account.write(A, B)
                self.assertEqual(account.load(), {"subscription": A, "tenant": B})
                with mock.patch.dict(os.environ, {"WAFI_MACHINES_SUBSCRIPTION": B}):
                    self.assertEqual(account.load()["subscription"], B)
                with self.assertRaises(ValueError):
                    account.write("not-an-id", B)

    def test_garbage_is_ignored(self):
        with mock.patch.dict(os.environ, {"WAFI_MACHINES_SUBSCRIPTION": "x; rm -rf /",
                                          "WAFI_MACHINES_LOCAL": "/nonexistent"}):
            self.assertEqual(account.load()["subscription"], "")


if __name__ == "__main__":
    unittest.main()
