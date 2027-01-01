"""Records read from storage: metadata first, the supervisor's JSON when
the metadata lacks the fields."""
import json
import unittest

from machinelib import config, records
from machinelib.tests.fakes import Clock, FakeStore

INV = config.load()


class RecordsTest(unittest.TestCase):
    def test_json_record_without_metadata(self):
        store = FakeStore(Clock())
        rec = {"name": "wafi-quiet-1", "class": "quiet", "size": "Standard_D8ads_v6", "state": "ready",
               "heartbeat": "2027-01-15T08:00:00Z", "slots": 1, "labels": ["wt-a", "wt-b"],
               "created": "2027-01-15T07:00:00Z",
               "vms": [{"role": "main", "vm": "wafi-quiet-1", "id": "/x", "ip": "10.0.0.77"}]}
        store.put("machines", "wafi-quiet-1", json.dumps(rec).encode(), {})
        snap, infos = records.read_snapshot(store, INV)
        m = snap.machines[0]
        self.assertEqual((m.klass, m.state, m.slots, m.cpu, m.labels), ("quiet", "ready", 1, "zen4", ("wt-a", "wt-b")))
        self.assertEqual(infos["wafi-quiet-1"].private_ip, "10.0.0.77")
        self.assertEqual(infos["wafi-quiet-1"].instance, "2027-01-15T07:00:00Z")

    def test_rig_record_uses_the_client(self):
        md = records.record_fields({}, json.dumps({"class": "rig", "state": "ready", "vms": [
            {"role": "proxy", "ip": "10.0.0.1"}, {"role": "client", "ip": "10.0.0.2"}]}).encode())
        self.assertEqual(md["private_ip"], "10.0.0.2")

    def test_metadata_wins(self):
        store = FakeStore(Clock())
        store.put("machines", "wafi-build-1", b"not json", {"class": "build", "state": "creating", "slots": "2"})
        snap, _ = records.read_snapshot(store, INV)
        self.assertEqual((snap.machines[0].state, snap.machines[0].slots), ("creating", 2))

    def test_tickets_and_slots(self):
        store = FakeStore(Clock())
        name = records.ticket_name("build", "gate", 1_800_000_000, "j1")
        self.assertTrue(name.startswith("build/0-"))
        store.put("tickets", name, b"", {"priority": "gate", "owner": "o", "created": records.iso(1_800_000_000)})
        store.put("tickets", "build/garbage", b"", {})
        store.put("slots", "wafi-build-1/1", b"", {"job": "j", "owner": "o", "label": "l"})
        store.put("slots", "wafi-build-1/x", b"", {})
        snap, _ = records.read_snapshot(store, INV)
        self.assertEqual([(t.priority, t.created, t.live) for t in snap.tickets], [("gate", 1_800_000_000, False)])
        self.assertEqual([(s.machine, s.index, s.leased) for s in snap.slots], [("wafi-build-1", 1, False)])

    def test_times(self):
        self.assertEqual(records.parse_time(records.iso(1_800_000_000)), 1_800_000_000)
        self.assertEqual(records.parse_time("2027-01-15T08:00:00.123Z"), records.parse_time("2027-01-15T08:00:00Z"))
        self.assertEqual(records.parse_time("garbage"), 0.0)
        self.assertRegex(records.new_job_id(1_800_000_000), r"^20270115-080000-[0-9a-f]{4}$")


if __name__ == "__main__":
    unittest.main()


class LeaksTest(unittest.TestCase):
    def test_outside_the_resource_group(self):
        from machinelib import leaks
        res = [
            {"name": "build-1a2b3c", "type": "vm", "resourceGroup": "wafi-machines"},
            {"name": "build-1a2b3c-nic", "type": "nic", "resourceGroup": "NetworkWatcherRG"},
            {"name": "rig-0f0f0f-client", "type": "vm", "resourceGroup": "other"},
            {"name": "anything", "type": "disk", "resourceGroup": "other", "tags": {"wafi-machine": "build-1"}},
            {"name": "build-server", "type": "vm", "resourceGroup": "other"},
            {"name": "build-1a2b3c", "type": "vm", "resourceGroup": "WAFI-MACHINES"},
        ]
        got = leaks.outside(res, "wafi-machines", INV.classes)
        self.assertEqual([g.split(" in ")[0] for g in got],
                         ["nic build-1a2b3c-nic", "vm rig-0f0f0f-client", "disk anything"])
