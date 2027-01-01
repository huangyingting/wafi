"""Every allocation rule of docs/development/machines.md, on hand-made
snapshots (allocation is a pure function)."""
import dataclasses
import unittest

from machinelib import alloc, config
from machinelib.alloc import Create, Machine, Request, Slot, Snapshot, Ticket, Unavailable, Use, Wait

# The rules are tested with fixed class limits (two build machines), not
# whatever infra/machines.toml sets today.
INV = config.load()
INV = dataclasses.replace(INV, classes={**INV.classes, "build": dataclasses.replace(INV.classes["build"], max=2)})
# One build machine at most: a request behind a ticket cannot create one.
INV1 = dataclasses.replace(INV, classes={**INV.classes, "build": dataclasses.replace(INV.classes["build"], max=1)})
T0 = 1_800_000_000.0
REGIONS = INV.regions
BUILD = INV.classes["build"].sizes


def everywhere(n):
    return {r: n for r in REGIONS}


def create(klass="build", regions=REGIONS, sizes=BUILD, cpu=None, skipped=()):
    return Create(klass, f"{klass}-tok", tuple(regions), tuple(sizes), cpu, tuple(skipped))


def allocate(inv, r, snap):
    return alloc.allocate(inv, r, snap, token="tok")


def machine(name, state="ready", slots=2, labels=(), klass="build", cpu=""):
    return Machine(name=name, klass=klass, state=state, slots=slots, labels=tuple(labels), cpu=cpu,
                   created=T0, heartbeat=T0)


def slots(name, n=2, busy=None):
    """Slots of a machine; busy maps a slot index to (owner, label)."""
    busy = busy or {}
    return [Slot(name, i, i in busy, job=f"job-{name}-{i}" if i in busy else "",
                 owner=busy.get(i, ("", ""))[0], label=busy.get(i, ("", ""))[1]) for i in range(n)]


def req(owner="a", label="wt-a", priority="interactive", ticket=None, created=float("inf"), klass="build",
        cpu=None, exclusive=False):
    return Request(klass=klass, owner=owner, label=label, priority=priority, cpu=cpu, ticket=ticket,
                   created=created, exclusive=exclusive)


def ticket(name, priority="interactive", created=T0, owner="x", live=True, klass="build", cpu="", exclusive=False):
    return Ticket(name=f"{klass}/{name}", klass=klass, priority=priority, created=created, owner=owner,
                  live=live, cpu=cpu, exclusive=exclusive)


class AllocateTest(unittest.TestCase):
    def test_free_slot_is_used(self):
        snap = Snapshot(machines=(machine("wafi-build-1"),), slots=tuple(slots("wafi-build-1")))
        self.assertEqual(alloc.allocate(INV, req(), snap), Use("wafi-build-1", 0, False))

    def test_no_machine_creates_the_first(self):
        d = allocate(INV, req(), Snapshot(quota=everywhere(240)))
        self.assertEqual(d, create())

    def test_machine_names_are_new_each_time(self):
        a = alloc.allocate(INV, req(), Snapshot()).machine
        b = alloc.allocate(INV, req(), Snapshot()).machine
        self.assertRegex(a, r"^build-[0-9a-f]{6}$")
        self.assertNotEqual(a, b)

    def test_keeps_place(self):
        ms = (machine("build-b", state="ready"), machine("build-c", state="creating"),
              machine("build-a", state="deleting"))
        ms = tuple(dataclasses.replace(m, created=T0 + i) for i, m in enumerate(ms))
        self.assertTrue(alloc.keeps_place(INV, "build", ms, "build-c"))
        late = ms + (dataclasses.replace(machine("build-d", state="creating"), created=T0 + 9),)
        self.assertFalse(alloc.keeps_place(INV, "build", late, "build-d"))
        self.assertTrue(alloc.keeps_place(INV, "build", late, "build-c"))

    # Priority, then arrival order.

    def test_older_ticket_goes_first(self):
        snap = Snapshot(machines=(machine("m", slots=1),), slots=tuple(slots("m", 1)),
                        tickets=(ticket("1-old", created=T0),))
        d = alloc.allocate(INV1, req(ticket="build/1-new", created=T0 + 5), snap)
        self.assertIsInstance(d, Wait)
        # The older one gets it.
        d = alloc.allocate(INV1, req(owner="x", ticket="build/1-old", created=T0), snap)
        self.assertEqual(d, Use("m", 0, False))

    def test_a_request_without_ticket_queues_behind_tickets(self):
        snap = Snapshot(machines=(machine("m", slots=1),), slots=tuple(slots("m", 1)),
                        tickets=(ticket("3-batch", priority="batch"),))
        # Higher priority than the waiting batch ticket: goes first.
        self.assertIsInstance(alloc.allocate(INV1, req(priority="gate"), snap), Use)
        # Same priority: behind it.
        self.assertIsInstance(alloc.allocate(INV1, req(priority="batch"), snap), Wait)

    def test_priority_beats_arrival(self):
        snap = Snapshot(machines=(machine("m", slots=1),), slots=tuple(slots("m", 1)),
                        tickets=(ticket("3-old", priority="batch", created=T0),
                                 ticket("0-new", priority="gate", created=T0 + 100, owner="y")))
        d = alloc.allocate(INV1, req(owner="x", priority="batch", ticket="build/3-old", created=T0), snap)
        self.assertIsInstance(d, Wait)
        d = alloc.allocate(INV1, req(owner="y", priority="gate", ticket="build/0-new", created=T0 + 100), snap)
        self.assertIsInstance(d, Use)

    def test_behind_a_ticket_with_room_creates_a_machine(self):
        # The ticket ahead takes the free slot; this request needs another.
        snap = Snapshot(machines=(machine("wafi-build-1", slots=1),), slots=tuple(slots("wafi-build-1", 1)),
                        tickets=(ticket("1-old"),), quota=everywhere(240))
        d = allocate(INV, req(ticket="build/1-new", created=T0 + 5), snap)
        self.assertEqual(d, create())

    def test_enough_free_slots_serve_newer_requests_too(self):
        # One ticket ahead, two free slots: the newer request takes one.
        snap = Snapshot(machines=(machine("m"),), slots=tuple(slots("m")), tickets=(ticket("1-old"),))
        self.assertIsInstance(alloc.allocate(INV, req(ticket="build/1-new", created=T0 + 5), snap), Use)

    def test_dead_tickets_hold_nobody_back(self):
        snap = Snapshot(machines=(machine("m", slots=1),), slots=tuple(slots("m", 1)),
                        tickets=(ticket("1-old", live=False),))
        self.assertIsInstance(alloc.allocate(INV, req(), snap), Use)

    def test_tickets_of_other_classes_do_not_count(self):
        snap = Snapshot(machines=(machine("m", slots=1),), slots=tuple(slots("m", 1)),
                        tickets=(ticket("1-old", klass="fuzz"),))
        self.assertIsInstance(alloc.allocate(INV, req(), snap), Use)

    def test_stale_tickets(self):
        old = ticket("1-a", live=False, created=T0)
        young = ticket("1-b", live=False, created=T0 + 200)
        live = ticket("1-c", live=True, created=T0)
        self.assertEqual(alloc.stale_tickets([old, young, live], T0 + 230, 60), [old])

    # Warm-label affinity and packing.

    def test_warm_machine_preferred(self):
        snap = Snapshot(machines=(machine("wafi-build-1", labels=("other",)),
                                  machine("wafi-build-2", labels=("x", "wt-a"))),
                        slots=tuple(slots("wafi-build-1") + slots("wafi-build-2")))
        self.assertEqual(alloc.allocate(INV, req(), snap), Use("wafi-build-2", 0, True))

    def test_most_recent_warm_label_wins(self):
        snap = Snapshot(machines=(machine("wafi-build-1", labels=("x", "y", "wt-a")),
                                  machine("wafi-build-2", labels=("wt-a",))),
                        slots=tuple(slots("wafi-build-1") + slots("wafi-build-2")))
        self.assertEqual(alloc.allocate(INV, req(), snap).machine, "wafi-build-2")

    def test_busy_machine_preferred_when_none_warm(self):
        # Packing jobs lets the other machine go idle and delete itself.
        snap = Snapshot(machines=(machine("wafi-build-1"), machine("wafi-build-2")),
                        slots=tuple(slots("wafi-build-1") + slots("wafi-build-2", busy={0: ("p", "l")})))
        self.assertEqual(alloc.allocate(INV, req(), snap), Use("wafi-build-2", 1, False))

    def test_one_job_per_label_per_machine(self):
        # The label's source and target directories are in use there.
        snap = Snapshot(machines=(machine("wafi-build-1", labels=("wt-a",)), machine("wafi-build-2")),
                        slots=tuple(slots("wafi-build-1", busy={0: ("b", "wt-a")}) + slots("wafi-build-2")))
        self.assertEqual(alloc.allocate(INV, req(), snap), Use("wafi-build-2", 0, False))
        only = Snapshot(machines=(machine("wafi-build-1", labels=("wt-a",)),),
                        slots=tuple(slots("wafi-build-1", busy={0: ("b", "wt-a")})), quota=everywhere(240))
        d = allocate(INV, req(), only)
        self.assertEqual(d, create())

    # Per-owner cap.

    def test_owner_cap(self):
        snap = Snapshot(machines=(machine("wafi-build-1"), machine("wafi-build-2")),
                        slots=tuple(slots("wafi-build-1", busy={0: ("a", "l1"), 1: ("a", "l2")})
                                    + slots("wafi-build-2")))
        d = alloc.allocate(INV, req(owner="a", label="l3"), snap)
        self.assertIsInstance(d, Wait)
        self.assertIn("already runs 2 jobs", d.reason)
        self.assertIsInstance(alloc.allocate(INV, req(owner="b"), snap), Use)

    def test_capped_owners_ticket_does_not_block(self):
        snap = Snapshot(machines=(machine("wafi-build-1"), machine("wafi-build-2", slots=1)),
                        slots=tuple(slots("wafi-build-1", busy={0: ("a", "l1"), 1: ("a", "l2")})
                                    + slots("wafi-build-2", 1)),
                        tickets=(ticket("1-a", owner="a"),))
        self.assertEqual(alloc.allocate(INV, req(owner="b", created=T0 + 9), snap), Use("wafi-build-2", 0, False))

    def test_owner_cap_from_inventory(self):
        inv = dataclasses.replace(INV, max_jobs_per_owner=1)
        snap = Snapshot(machines=(machine("m"),), slots=tuple(slots("m", busy={0: ("a", "l1")})))
        self.assertIsInstance(alloc.allocate(inv, req(owner="a"), snap), Wait)

    # Max per class, machines being created.

    def test_class_full_waits(self):
        busy = {0: ("p", "l1"), 1: ("q", "l2")}
        snap = Snapshot(machines=(machine("wafi-build-1"), machine("wafi-build-2")),
                        slots=tuple(slots("wafi-build-1", busy=busy) + slots("wafi-build-2", busy=busy)), quota=everywhere(240))
        d = alloc.allocate(INV, req(), snap)
        self.assertIsInstance(d, Wait)
        self.assertIn("all 2 build machines are busy", d.reason)

    def test_deleted_machines_do_not_count_toward_max(self):
        snap = Snapshot(machines=(machine("wafi-build-1", state="evicted"), machine("wafi-build-2", state="deleting")),
                        quota=everywhere(240))
        d = allocate(INV, req(), snap)
        self.assertEqual(d, create())

    def test_machine_being_created_counts_as_capacity(self):
        snap = Snapshot(machines=(machine("wafi-build-1", state="creating"),), quota=everywhere(240))
        d = alloc.allocate(INV, req(), snap)
        self.assertIsInstance(d, Wait)
        self.assertIn("wafi-build-1", d.reason)
        # Two slots coming: a third waiting request creates a second machine.
        snap = dataclasses.replace(snap, tickets=(ticket("1-a", created=T0), ticket("1-b", created=T0 + 1, owner="y")))
        d = allocate(INV, req(ticket="build/1-c", created=T0 + 2), snap)
        self.assertEqual(d, create())

    # Size fallback and quota.

    def test_region_order_and_capacity_fallback(self):
        snap = Snapshot(quota=everywhere(240), no_capacity=frozenset({REGIONS[0]}))
        self.assertEqual(allocate(INV, req(), snap),
                         create(regions=REGIONS[1:], skipped=(f"{REGIONS[0]}: no Spot capacity or quota",)))

    def test_no_capacity_anywhere(self):
        snap = Snapshot(quota=everywhere(240), no_capacity=frozenset(REGIONS))
        d = alloc.allocate(INV, req(), snap)
        self.assertIsInstance(d, Unavailable)
        self.assertIn(f"{REGIONS[0]}: no Spot capacity or quota", d.reason)
        # With a busy machine of the class, waiting for it helps.
        busy = {0: ("p", "l1"), 1: ("q", "l2")}
        snap = dataclasses.replace(snap, machines=(machine("wafi-build-1"),),
                                   slots=tuple(slots("wafi-build-1", busy=busy)))
        self.assertIsInstance(alloc.allocate(INV, req(), snap), Wait)

    def test_quota_skips_regions(self):
        # 32 vCPUs is the smallest build size: a region with less is skipped.
        quota = {REGIONS[0]: 16, REGIONS[1]: 32, REGIONS[2]: 0}
        d = allocate(INV, req(), Snapshot(quota=quota))
        self.assertEqual(d.regions, (REGIONS[1],) + REGIONS[3:])
        self.assertEqual(d.skipped, (f"{REGIONS[0]}: 16 Spot vCPUs of quota free, 32 needed",
                                     f"{REGIONS[2]}: 0 Spot vCPUs of quota free, 32 needed"))

    def test_quota_exhausted(self):
        d = alloc.allocate(INV, req(), Snapshot(quota=everywhere(16)))
        self.assertIsInstance(d, Unavailable)
        self.assertIn(f"{REGIONS[0]}: 16 Spot vCPUs of quota free, 32 needed", d.reason)

    def test_unknown_quota_does_not_block(self):
        self.assertEqual(allocate(INV, req(), Snapshot(quota={})), create())

    # Classes with CPU families, a pinned region, roles.

    def test_quiet_by_cpu_in_its_region(self):
        region = INV.classes["quiet"].region
        self.assertIsNotNone(region)
        snap = Snapshot(machines=(machine("quiet-1", slots=1, klass="quiet", cpu="icelake"),),
                        slots=tuple(slots("quiet-1", 1)), quota=everywhere(240))
        d = allocate(INV, req(klass="quiet", cpu="zen4"), snap)
        self.assertEqual(d, create("quiet", (region,), ("Standard_D8ads_v6",), "zen4"))
        self.assertEqual(alloc.allocate(INV, req(klass="quiet", cpu="icelake"), snap), Use("quiet-1", 0, False))
        self.assertEqual(alloc.allocate(INV, req(klass="quiet"), snap), Use("quiet-1", 0, False))

    def test_pinned_region_without_capacity(self):
        region = INV.classes["quiet"].region
        d = alloc.allocate(INV, req(klass="quiet"), Snapshot(no_capacity=frozenset({region})))
        self.assertIsInstance(d, Unavailable)
        # Other regions' capacity does not help a pinned class.
        other = next(r for r in REGIONS if r != region)
        d = alloc.allocate(INV, req(klass="quiet"), Snapshot(quota={region: 0, other: 240}))
        self.assertIsInstance(d, Unavailable)

    def test_rig(self):
        d = allocate(INV, req(klass="rig"), Snapshot(quota=everywhere(240)))
        self.assertEqual(d.machine, "rig-tok")
        self.assertEqual(config.vcpus(d.sizes[0]), 28)
        self.assertIsInstance(alloc.allocate(INV, req(klass="rig"), Snapshot(quota=everywhere(20))), Unavailable)

    # Whole-machine (privileged, end-to-end) jobs.

    def test_whole_machine_takes_every_slot(self):
        snap = Snapshot(machines=(machine("m1"), machine("m2")),
                        slots=tuple(slots("m1", busy={0: ("p", "l")}) + slots("m2")))
        self.assertEqual(alloc.allocate(INV, req(exclusive=True), snap), Use("m2", 0, False, (0, 1)))

    def test_whole_machine_never_shares(self):
        busy = Snapshot(machines=(machine("m1"), machine("m2")),
                        slots=tuple(slots("m1", busy={0: ("p", "l")}) + slots("m2", busy={1: ("q", "l")})),
                        quota=everywhere(240))
        d = alloc.allocate(INV, req(exclusive=True), busy)
        self.assertIsInstance(d, Wait)
        # With room in the class, a new machine is created for it.
        one = dataclasses.replace(busy, machines=(machine("m1"),), slots=tuple(slots("m1", busy={0: ("p", "l")})))
        self.assertEqual(allocate(INV, req(exclusive=True), one), create())

    def test_whole_machine_needs_registered_slots(self):
        # A machine whose slot blobs are not all there yet is not whole.
        snap = Snapshot(machines=(machine("m1"),), slots=tuple(slots("m1")[:1]), quota=everywhere(240))
        self.assertIsInstance(alloc.allocate(INV1, req(exclusive=True), snap), Wait)

    def test_a_waiting_whole_machine_job_keeps_its_machine(self):
        # An older whole-machine request waits for m2; a newer one-slot
        # request does not take m2's slots, but may use m1's free one.
        snap = Snapshot(machines=(machine("m1"), machine("m2")),
                        slots=tuple(slots("m1", busy={0: ("p", "l")}) + slots("m2")),
                        tickets=(ticket("1-e2e", exclusive=True, created=T0),))
        self.assertEqual(alloc.allocate(INV, req(created=T0 + 5, ticket="build/1-new"), snap), Use("m1", 1, False))
        snap = dataclasses.replace(snap, slots=tuple(slots("m1", busy={0: ("p", "l"), 1: ("q", "l2")}) + slots("m2")))
        self.assertIsInstance(alloc.allocate(INV, req(created=T0 + 5, ticket="build/1-new"), snap), Wait)
        # The whole-machine request itself gets m2.
        self.assertEqual(alloc.allocate(INV, req(owner="x", created=T0, ticket="build/1-e2e", exclusive=True), snap),
                         Use("m2", 0, False, (0, 1)))

    def test_whole_machine_job_counts_once_for_its_owner(self):
        snap = Snapshot(machines=(machine("m1"), machine("m2")),
                        slots=tuple(Slot("m1", i, True, job="e2e", owner="a", label="l") for i in range(2))
                        + tuple(slots("m2")))
        self.assertEqual(alloc.owner_jobs(snap, "a"), 1)
        self.assertIsInstance(alloc.allocate(INV, req(owner="a", label="l2"), snap), Use)

    def test_new_features_need_a_new_supervisor(self):
        # A feature newer than the minimum (persist is 3, below today's
        # minimum) never lowers what a job needs.
        old = dataclasses.replace(machine("m-old"), supervisor=alloc.MIN_SUPERVISOR - 1)
        new = dataclasses.replace(machine("m-new"), supervisor=alloc.MIN_SUPERVISOR)
        r = dataclasses.replace(req(), min_supervisor=alloc.needed_supervisor({"persist": [{"name": "c"}]}))
        self.assertEqual(r.min_supervisor, max(alloc.MIN_SUPERVISOR, alloc.FEATURES["persist"]))
        snap = Snapshot(machines=(old, new), slots=tuple(slots("m-old") + slots("m-new")), quota=everywhere(240))
        self.assertEqual(alloc.allocate(INV, r, snap).machine, "m-new")
        self.assertEqual(alloc.needed_supervisor({"persist": []}), alloc.MIN_SUPERVISOR)

    def test_machines_below_the_minimum_supervisor_get_no_jobs(self):
        # Before 4, a job's apt-get on the host could restart Docker and the
        # supervisor under running jobs: such machines only wait to delete
        # themselves.
        old = dataclasses.replace(machine("m-old"), supervisor=alloc.MIN_SUPERVISOR - 1)
        snap = Snapshot(machines=(old,), slots=tuple(slots("m-old")), quota=everywhere(240))
        r = dataclasses.replace(req(), min_supervisor=alloc.needed_supervisor({}))
        self.assertEqual(allocate(INV, r, snap), create())

    # Races: the decision is advice; the lease decides (tests/test_jobs.py
    # runs the race through the lease).

    def test_two_requests_same_snapshot_get_same_slot(self):
        snap = Snapshot(machines=(machine("m", slots=1),), slots=tuple(slots("m", 1)))
        a = alloc.allocate(INV, req(owner="a", label="la"), snap)
        b = alloc.allocate(INV, req(owner="b", label="lb"), snap)
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
