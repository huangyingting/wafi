"""The storage layer against the real account (skipped unless
WAFI_MACHINES_LIVE=1): leases, create-only writes, metadata, ranges and
append blobs behave as the CLI assumes. Writes under jobs/selftest-*."""
import os
import subprocess
import unittest
import uuid

from machinelib import config
from machinelib.storage import AzBlobStore, Conflict, NotFound


@unittest.skipUnless(os.environ.get("WAFI_MACHINES_LIVE") == "1", "set WAFI_MACHINES_LIVE=1 to use the real account")
class LiveStorageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inv = config.load()
        cls.store = AzBlobStore(cls.inv.storage_account)
        cls.prefix = f"selftest-{uuid.uuid4().hex[:8]}"

    @classmethod
    def tearDownClass(cls):
        for b in cls.store.list("jobs", prefix=cls.prefix):
            cls.store.lease_break("jobs", b.name)
            cls.store.delete("jobs", b.name)

    def test_lease_cycle(self):
        name = f"{self.prefix}/slot"
        s = self.store
        s.put("jobs", name, b"", {"job": "a"})
        a, b = str(uuid.uuid4()), str(uuid.uuid4())
        self.assertTrue(s.lease_acquire("jobs", name, a, 15))
        self.assertFalse(s.lease_acquire("jobs", name, b, 15))
        self.assertTrue(s.lease_acquire("jobs", name, a, 15))  # the holder may acquire again
        info = [x for x in s.list("jobs", prefix=name)][0]
        self.assertTrue(info.leased)
        self.assertEqual(info.metadata, {"job": "a"})
        with self.assertRaises(Conflict):
            s.set_metadata("jobs", name, {"job": "b"})  # leased: needs the lease id
        s.set_metadata("jobs", name, {"job": "b", "owner": "o"}, lease_id=a)
        self.assertEqual(s.show("jobs", name).metadata, {"job": "b", "owner": "o"})
        self.assertTrue(s.lease_renew("jobs", name, a))
        self.assertFalse(s.lease_renew("jobs", name, b))
        s.lease_release("jobs", name, a)
        self.assertFalse(s.show("jobs", name).leased)
        self.assertTrue(s.lease_acquire("jobs", name, b, 15))
        s.lease_break("jobs", name)
        self.assertTrue(s.lease_acquire("jobs", name, a, 15))
        s.lease_release("jobs", name, a)

    def test_create_only_and_ranges(self):
        name = f"{self.prefix}/record"
        s = self.store
        s.put("jobs", name, b"0123456789", {"state": "creating"}, create_only=True)
        with self.assertRaises(Conflict):
            s.put("jobs", name, b"", {}, create_only=True)
        self.assertEqual(s.get("jobs", name), b"0123456789")
        self.assertEqual(s.get("jobs", name, start=4), b"456789")
        self.assertEqual(s.get("jobs", name, start=10), b"")
        with self.assertRaises(NotFound):
            s.get("jobs", f"{self.prefix}/missing")
        with self.assertRaises(NotFound):
            s.show("jobs", f"{self.prefix}/missing")

    def test_append_blob(self):
        # What the supervisor does for the log (az storage blob upload --type append).
        name = f"{self.prefix}/log"
        for chunk in (b"line 1\n", b"line 2\n"):
            path = f"/tmp/{self.prefix}.chunk"
            with open(path, "wb") as f:
                f.write(chunk)
            subprocess.run(["az", "storage", "blob", "upload", "--account-name", self.inv.storage_account,
                            "--auth-mode", "login", "-c", "jobs", "-n", name, "-f", path, "--type", "append",
                            "--no-progress", "--only-show-errors", "-o", "none"], check=True)
            os.unlink(path)
        self.assertEqual(self.store.get("jobs", name), b"line 1\nline 2\n")
        self.assertEqual(self.store.get("jobs", name, start=7), b"line 2\n")


if __name__ == "__main__":
    unittest.main()
