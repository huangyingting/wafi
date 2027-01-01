"""The job flow against fakes of storage, Azure (vms.py) and the machines'
supervisors: assignment through the slot's lease, races, machine creation
across regions, waiting requests with leased tickets, cancel, eviction."""
import contextlib
import dataclasses
import io
import json
import unittest

from machinelib import alloc, cli, config, jobs, records
from machinelib.azcli import Unavailable
from machinelib.tests.fakes import Clock, FakeCloud, FakeStore, FakeSupervisors, add_machine

# The rules are tested with fixed class limits (two build machines), not
# whatever infra/machines.toml sets today.
INV = config.load()
INV = dataclasses.replace(INV, classes={**INV.classes, "build": dataclasses.replace(INV.classes["build"], max=2)})
REGIONS = INV.regions


class World:
    def __init__(self, outcomes=None, quota=240):
        self.clock = Clock()
        self.store = FakeStore(self.clock)
        self.cloud = FakeCloud(self.store, outcomes, quota)
        self.sup = FakeSupervisors(self.store)
        self.messages = []
        self.svc = jobs.Services(INV, self.store, self.cloud, clock=self.clock, sleep=self.clock.sleep,
                                 say=self.messages.append, threads=False)

    def spec(self, owner="a", label="wt-a", priority="interactive", klass="build", cpu=""):
        return jobs.JobSpec(id=records.new_job_id(self.clock()), klass=klass, label=label, owner=owner,
                            priority=priority, command=["cargo", "--version"], cpu=cpu)

    def submit(self, spec, archive=b"source"):
        return jobs.submit(self.svc, spec, archive)

    def status(self, job_id):
        return json.loads(self.store.get("jobs", f"{job_id}/status.json"))

    def lease_of(self, slot):
        b = self.store.blobs[("slots", slot)]
        return b["lease"] if b["expires"] > self.clock.now else None

    def said(self, text):
        return any(text in m for m in self.messages)


class AssignTest(unittest.TestCase):
    def test_machine_takes_the_job_and_holds_the_lease(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        w.submit(spec, b"the archive")
        self.assertEqual((spec.machine, spec.slot), ("build-aaaaaa", 0))
        self.assertEqual(w.sup.started, [spec.id])
        self.assertEqual(w.lease_of("build-aaaaaa/0"), spec.lease_id)
        md = w.store.show("slots", "build-aaaaaa/0").metadata
        self.assertEqual((md["job"], md["owner"], md["label"]), (spec.id, "a", "wt-a"))
        stored = jobs.JobSpec.from_json(w.store.get("jobs", f"{spec.id}/spec.json"))
        self.assertEqual((stored.machine, stored.slot), ("build-aaaaaa", 0))
        self.assertEqual(w.store.get("jobs", f"{spec.id}/source.tar.gz"), b"the archive")
        self.assertEqual(w.status(spec.id)["state"], "running")
        self.assertEqual(w.store.list("tickets"), [])

    def test_two_submits_share_one_machine(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        a, b = w.spec(owner="a", label="la"), w.spec(owner="b", label="lb")
        w.submit(a)
        w.submit(b)
        self.assertEqual({(a.machine, a.slot), (b.machine, b.slot)}, {("build-aaaaaa", 0), ("build-aaaaaa", 1)})
        self.assertEqual(w.cloud.created, [])

    def test_race_the_lease_decides(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        rival = "11111111-2222-3333-4444-555555555555"
        won = []

        def rival_first(container, name):
            # Another allocator saw the same snapshot and leased slot 0 first.
            if container == "slots" and not won:
                won.append(name)
                w.store.blobs[("slots", name)].update(lease=rival, expires=w.clock.now + 60,
                                                      metadata={"job": "j", "owner": "r", "label": "r"})
        w.store.before_acquire = rival_first
        w.submit(spec)
        self.assertEqual(won, ["build-aaaaaa/0"])
        self.assertEqual((spec.machine, spec.slot), ("build-aaaaaa", 1))
        self.assertEqual(w.lease_of("build-aaaaaa/0"), rival)
        self.assertTrue(w.said("taken by another request"))

    def test_machine_gone_between_snapshot_and_lease(self):
        # An idle machine deletes itself (its slot blobs with it) after the
        # allocator chose it: allocate again, never a NotFound traceback.
        w = World()
        add_machine(w.store, "build-aaaaaa")

        def machine_deletes_itself(container, name):
            if container == "slots" and name.startswith("build-aaaaaa/"):
                for key in [k for k in w.store.blobs if k[1].startswith("build-aaaaaa")]:
                    del w.store.blobs[key]
        w.store.before_acquire = machine_deletes_itself
        spec = w.spec()
        w.submit(spec)
        self.assertTrue(w.said("build-aaaaaa is gone; allocating again"))
        self.assertNotEqual(spec.machine, "build-aaaaaa")
        self.assertEqual(w.status(spec.id)["state"], "running")

    def test_supervisor_without_lease_take_over(self):
        # A supervisor that breaks the CLI's lease and takes its own.
        w = World()
        w.sup.handoff = False
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        w.submit(spec)
        self.assertEqual(w.sup.started, [spec.id])
        self.assertEqual(w.lease_of("build-aaaaaa/0"), "supervisor-own-lease")

    def test_machine_that_does_not_take_the_job_is_avoided(self):
        w = World()
        add_machine(w.store, "build-aaaaaa", labels="wt-a")
        add_machine(w.store, "build-bbbbbb")
        w.sup.dead = {"build-aaaaaa"}
        spec = w.spec()
        w.submit(spec)
        self.assertEqual(spec.machine, "build-bbbbbb")
        self.assertIsNone(w.lease_of("build-aaaaaa/0"))  # released
        self.assertTrue(w.said("build-aaaaaa did not take the job in 3 minutes"))

    def test_declined_assignment(self):
        w = World()
        add_machine(w.store, "build-aaaaaa", labels="wt-a")
        add_machine(w.store, "build-bbbbbb")
        w.sup.decline = {"build-aaaaaa"}
        spec = w.spec()
        w.submit(spec)
        self.assertEqual(spec.machine, "build-bbbbbb")
        self.assertTrue(w.said("declined it: build-aaaaaa: deleting itself"))
        self.assertNotIn("declined", w.status(spec.id))

    def test_three_machines_that_do_not_take_jobs(self):
        w = World(outcomes={r: "capacity" for r in REGIONS})
        for n in "abc":
            add_machine(w.store, f"build-{n * 6}", slots=1)
        w.sup.dead = {f"build-{n * 6}" for n in "abc"}
        spec = w.spec()
        with self.assertRaises(Unavailable):
            w.submit(spec)
        self.assertEqual(w.status(spec.id)["state"], "failed")


class WholeMachineTest(unittest.TestCase):
    def test_privileged_job_holds_every_slot(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        spec.privileged = True
        w.submit(spec)
        self.assertEqual((spec.machine, spec.slot, spec.slots), ("build-aaaaaa", 0, [0, 1]))
        for n in (0, 1):
            self.assertEqual(w.lease_of(f"build-aaaaaa/{n}"), spec.lease_id)
            self.assertEqual(w.store.show("slots", f"build-aaaaaa/{n}").metadata["job"], spec.id)
        # A one-slot job now needs another machine.
        other = w.spec(owner="b", label="lb")
        w.submit(other)
        self.assertNotEqual(other.machine, "build-aaaaaa")

    def test_lost_second_slot_releases_the_first(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        spec.privileged = True
        raced = []

        def rival_takes_slot_1(container, name):
            if name == "build-aaaaaa/1" and not raced:
                raced.append(name)
                w.store.blobs[("slots", name)].update(lease="rival", expires=w.clock.now + 30,
                                                      metadata={"job": "r", "owner": "r", "label": "r"})
        w.store.before_acquire = rival_takes_slot_1
        w.submit(spec)
        self.assertEqual(raced, ["build-aaaaaa/1"])
        self.assertTrue(w.said("build-aaaaaa/1 was taken by another request"))
        # Slot 0 was given back at once; with room in the class, the job got
        # a new whole machine.
        self.assertIsNone(w.lease_of("build-aaaaaa/0"))
        self.assertNotEqual(spec.machine, "build-aaaaaa")
        self.assertEqual(spec.slots, [0, 1])


class CreateTest(unittest.TestCase):
    def test_creates_in_the_first_region(self):
        w = World()
        spec = w.spec()
        w.submit(spec)
        self.assertEqual(len(w.cloud.created), 1)
        name, klass, cpu, region = w.cloud.created[0]
        self.assertRegex(name, r"^build-[0-9a-f]{6}$")
        self.assertEqual((klass, cpu, region), ("build", None, REGIONS[0]))
        self.assertEqual(spec.machine, name)
        self.assertEqual(w.store.show("machines", name).metadata["state"], "ready")
        self.assertEqual(w.status(spec.id)["state"], "running")

    def test_region_fallback_records_attempts(self):
        w = World(outcomes={REGIONS[0]: "capacity", REGIONS[1]: "quota"})
        spec = w.spec()
        seen = []
        real_put = w.store.put

        def watch(container, name, data=b"", metadata=None, **kw):
            if name == f"{spec.id}/status.json":
                seen.append(json.loads(data))
            return real_put(container, name, data, metadata, **kw)
        w.store.put = watch
        w.submit(spec)
        self.assertEqual([c[3] for c in w.cloud.created], list(REGIONS[:3]))
        attempts = [s for s in seen if s["state"] == "queued"][-1]["attempts"]
        self.assertEqual([(a["region"], a["outcome"]) for a in attempts],
                         [(REGIONS[0], "capacity"), (REGIONS[1], "quota"), (REGIONS[2], "created")])
        # Kept in the spec, after the status has moved on.
        self.assertEqual(jobs.read_spec(w.svc, spec.id).attempts, attempts)
        self.assertTrue(w.said(f"{REGIONS[0]}: capacity"))

    def test_quota_skips_regions(self):
        w = World(quota={REGIONS[0]: 8, REGIONS[1]: 240})
        spec = w.spec()
        w.submit(spec)
        self.assertEqual([c[3] for c in w.cloud.created], [REGIONS[1]])
        self.assertTrue(w.said(f"skipping {REGIONS[0]}: 8 Spot vCPUs of quota free, 32 needed"))

    def test_no_capacity_anywhere_is_unavailable(self):
        w = World(outcomes={r: "capacity" for r in REGIONS})
        spec = w.spec()
        with self.assertRaises(Unavailable) as cm:
            w.submit(spec)
        self.assertIn("no region can take a build machine", str(cm.exception))
        self.assertEqual([c[3] for c in w.cloud.created], list(REGIONS))
        self.assertEqual(w.status(spec.id)["state"], "failed")
        self.assertEqual(w.store.list("tickets"), [])
        self.assertEqual(w.store.list("machines"), [])  # its record went with it

    def test_quota_exhausted_everywhere(self):
        w = World(quota=8)
        with self.assertRaises(Unavailable) as cm:
            w.submit(w.spec())
        self.assertIn("8 Spot vCPUs of quota free, 32 needed", str(cm.exception))
        self.assertEqual(w.cloud.created, [])

    def test_quiet_is_pinned_to_its_region(self):
        w = World()
        spec = w.spec(klass="quiet", cpu="zen4")
        w.submit(spec)
        self.assertEqual(w.cloud.created[0][1:], ("quiet", "zen4", INV.classes["quiet"].region))
        w2 = World(outcomes={INV.classes["quiet"].region: "capacity"})
        with self.assertRaises(Unavailable):
            w2.submit(w2.spec(klass="quiet"))
        self.assertEqual(len(w2.cloud.created), 1)

    def test_create_error_fails_the_job(self):
        w = World(outcomes={REGIONS[0]: "error"})
        spec = w.spec()
        with self.assertRaises(jobs.JobError):
            w.submit(spec)
        self.assertEqual(w.status(spec.id)["state"], "failed")
        self.assertEqual(w.store.list("machines"), [])

    def test_machine_that_never_registers_is_deleted(self):
        w = World()
        w.cloud.register = False
        with self.assertRaises(Unavailable):
            w.submit(w.spec())
        self.assertEqual(len(w.cloud.deleted), 3)

    def test_two_creators_one_place(self):
        # The class has room for one more machine; another allocator wrote
        # its record first: this one gives the place up and waits for it.
        w = World()
        add_machine(w.store, "build-aaaaaa", slots=2)
        w.clock.now += 60
        w.store.blobs[("slots", "build-aaaaaa/0")].update(lease="x", expires=w.clock.now + 10 ** 6,
                                                          metadata={"owner": "p", "label": "p"})
        w.store.blobs[("slots", "build-aaaaaa/1")].update(lease="y", expires=w.clock.now + 10 ** 6,
                                                          metadata={"owner": "q", "label": "q"})
        real_put = w.store.put

        def rival_first(container, name, *a, **kw):
            if container == "machines" and kw.get("create_only") and not w.messages[-1:] == ["rival"]:
                w.messages.append("rival")
                real_put("machines", "build-000000", b"{}", {
                    "class": "build", "state": "creating", "slots": "2",
                    "created": records.iso(w.clock.now - 1)}, create_only=True)

                def comes_up():
                    md = dict(w.store.show("machines", "build-000000").metadata, state="ready",
                              supervisor=str(alloc.MIN_SUPERVISOR))
                    w.store.set_metadata("machines", "build-000000", md)
                    for n in range(2):
                        real_put("slots", f"build-000000/{n}", b"", {})
                    w.clock.hooks.remove(comes_up)
                w.clock.hooks.append(comes_up)
            return real_put(container, name, *a, **kw)
        w.store.put = rival_first
        spec = w.spec()
        w.submit(spec)
        self.assertEqual(w.cloud.created, [])
        self.assertEqual(spec.machine, "build-000000")
        self.assertTrue(w.said("another request took the last build machine place"))


class QueueTest(unittest.TestCase):
    def test_waits_with_a_leased_ticket_until_a_slot_frees(self):
        w = World()
        add_machine(w.store, "build-aaaaaa", slots=2)
        add_machine(w.store, "build-bbbbbb", slots=2)
        running = []
        for i in range(4):
            s = w.spec(owner=f"o{i}", label=f"l{i}")
            w.submit(s)
            running.append(s)
        seen = []

        def free_one():
            if not seen:
                seen.append([(t.name, t.live) for t in records.read_snapshot(w.store)[0].tickets])
                w.sup.finish(running[0].id)
        w.clock.hooks.append(free_one)
        spec = w.spec(owner="o9", label="l9")
        w.submit(spec)
        self.assertEqual(len(seen[0]), 1)
        self.assertTrue(seen[0][0][1])
        self.assertTrue(seen[0][0][0].startswith("build/1-"))
        self.assertEqual((spec.machine, spec.slot), (running[0].machine, running[0].slot))
        self.assertEqual(w.store.list("tickets"), [])
        self.assertTrue(w.said("all 2 build machines are busy"))

    def test_owner_cap_waits(self):
        w = World()
        add_machine(w.store, "build-aaaaaa", slots=2)
        add_machine(w.store, "build-bbbbbb", slots=2)
        first = [w.spec(owner="a", label=f"l{i}") for i in range(2)]
        for s in first:
            w.submit(s)
        w.clock.hooks.append(lambda: w.sup.finish(first[0].id)
                             if w.lease_of(f"{first[0].machine}/{first[0].slot}") else None)
        w.submit(w.spec(owner="a", label="l3"))
        self.assertTrue(w.said("already runs 2 jobs"))

    def test_cancel_while_waiting(self):
        w = World(quota=0)
        add_machine(w.store, "build-aaaaaa", slots=1)
        add_machine(w.store, "build-bbbbbb", slots=1)
        w.submit(w.spec(owner="x", label="x"))
        w.submit(w.spec(owner="y", label="y"))
        spec = w.spec()
        w.clock.hooks.append(lambda: jobs.cancel(w.svc, spec.id))
        with self.assertRaises(jobs.Cancelled):
            w.submit(spec)
        self.assertEqual(w.status(spec.id)["state"], "cancelled")
        self.assertEqual(w.store.list("tickets"), [])


class SpecTest(unittest.TestCase):
    def test_gate_e2e_runs_privileged(self):
        self.assertTrue(cli.needs_privileges(["scripts/test/gate.sh"]))
        self.assertTrue(cli.needs_privileges(["scripts/test/gate.sh", "test", "e2e"]))
        self.assertFalse(cli.needs_privileges(["scripts/test/gate.sh", "test", "clippy"]))
        self.assertFalse(cli.needs_privileges(["cargo", "test"]))

    def test_testdata_names(self):
        self.assertEqual(cli.parse_testdata("json,yaml,json"), ["json", "yaml"])
        self.assertEqual(cli.parse_testdata(None), [])
        with self.assertRaises(cli.UsageError):
            cli.parse_testdata("json,nope")

    def test_spec_round_trip(self):
        spec = jobs.JobSpec(id="j", klass="build", label="l", owner="o", priority="gate",
                            command=["scripts/test/gate.sh"], privileged=True, testdata=["json"], down=True,
                            image="ghcr.io/huangyingting/wafi-machine-build:try",
                            source={"repo": "r", "base": "b", "archive": "jobs/j/source.tar.gz", "sha256": "s"})
        data = json.loads(spec.to_json())
        self.assertEqual((data["class"], data["privileged"], data["source"]["base"]), ("build", True, "b"))
        self.assertEqual(jobs.JobSpec.from_json(spec.to_json()), spec)


class FollowTest(unittest.TestCase):
    def test_follow_prints_the_log_until_the_end(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        w.submit(spec)
        w.store.append("jobs", f"{spec.id}/log", b"line 1\n")
        w.clock.hooks.append(lambda: w.sup.finish(spec.id, "failed", 101, b"line 2\n"))
        out = io.BytesIO()
        st = jobs.follow(w.svc, spec.id, out=out)
        self.assertEqual(out.getvalue(), b"line 1\nline 2\n")
        self.assertEqual((st["state"], st["exit_code"]), ("failed", 101))

    def test_cancel_running_job(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        w.submit(spec)

        def supervisor_sees_cancel():
            if ("jobs", f"{spec.id}/cancel") in w.store.blobs and w.status(spec.id)["state"] == "running":
                w.sup.finish(spec.id, "cancelled", None, b"")
        w.clock.hooks.append(supervisor_sees_cancel)
        self.assertEqual(jobs.cancel(w.svc, spec.id)["state"], "cancelled")

    def test_evicted_job_is_resubmitted_once_with_the_same_source(self):
        w = World()
        add_machine(w.store, "build-aaaaaa")
        spec = w.spec()
        spec.source = {"archive": f"jobs/{spec.id}/source.tar.gz"}
        w.submit(spec)
        state = {"n": 0}

        def evict_then_succeed():
            ids = w.sup.started
            if state["n"] == 0:
                state["n"] = 1
                w.sup.finish(ids[0], "evicted", None, b"partial\n")
            elif len(ids) == 2 and state["n"] == 1:
                state["n"] = 2
                w.sup.finish(ids[1], "succeeded", 0, b"ok\n")
        w.clock.hooks.append(evict_then_succeed)

        class Args:
            json = False
            cancel_on_exit = False
        out = io.TextIOWrapper(io.BytesIO())
        with contextlib.redirect_stdout(out):
            code = cli.follow_job(Args(), w.svc, spec)
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(len(w.sup.started), 2)
        second = jobs.read_spec(w.svc, w.sup.started[1])
        self.assertEqual(second.source, spec.source)
        self.assertEqual(second.resubmit_of, spec.id)
        self.assertTrue(w.said("evicted (Spot): resubmitting it once"))


if __name__ == "__main__":
    unittest.main()
