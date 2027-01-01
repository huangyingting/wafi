"""Every az call names the machines' subscription, whatever the shared
default is (another agent may run `az account set`)."""
import json
import subprocess
import unittest
from unittest import mock

from machinelib import azcli, cloud, config
from machinelib.storage import AzBlobStore

SUB = "11111111-2222-3333-4444-555555555555"


class SubscriptionTest(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.saved = azcli.SUBSCRIPTION
        azcli.SUBSCRIPTION = SUB

        def fake_run(argv, **kw):
            self.calls.append(argv)
            out = "[]" if "list" in argv else "{}"
            return subprocess.CompletedProcess(argv, 0, out, "")
        self.patch = mock.patch.object(subprocess, "run", fake_run)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        azcli.SUBSCRIPTION = self.saved

    def test_every_call_names_the_subscription(self):
        store = AzBlobStore("acct")
        store.list("slots")
        store.show("machines", "m")
        store.put("jobs", "j/spec.json", b"{}", {"a": "b"})
        store.lease_acquire("slots", "m/0", "id", 60)
        store.set_metadata("slots", "m/0", {"job": "j"})
        cloud.AzCloud(config.load()).quota("centralindia")
        azcli.az("group", "show", "-n", "wafi-machines")
        azcli.az("account", "get-access-token", "--resource", "https://storage.azure.com/")
        self.assertTrue(self.calls)
        for argv in self.calls:
            self.assertIn("--subscription", argv, argv)
            self.assertEqual(argv[argv.index("--subscription") + 1], SUB, argv)

    def test_commands_without_a_subscription(self):
        for args in (("rest", "--url", "https://management.azure.com/x"), ("account", "list"),
                     ("extension", "list")):
            self.calls.clear()
            azcli.az(*args)
            self.assertNotIn("--subscription", self.calls[0])

    def test_an_explicit_subscription_is_kept(self):
        azcli.az("group", "show", "--subscription", "other")
        self.assertEqual(self.calls[0].count("--subscription"), 1)


if __name__ == "__main__":
    unittest.main()
