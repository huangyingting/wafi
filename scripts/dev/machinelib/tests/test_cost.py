"""The cost guard and `machine cost`: machine-hours split over months, the
monthly cap that stops new machines, prices per size and region."""
import calendar
import dataclasses
import unittest

from machinelib import alloc, config, cost, jobs, records
from machinelib.alloc import Request, Snapshot, Unavailable, Wait
from machinelib.tests.fakes import Clock, FakeCloud, FakeStore, FakeSupervisors, add_machine

INV = config.load()
JAN = float(calendar.timegm((2027, 1, 1, 0, 0, 0)))


def entry(machine="build-a", hours=1.0, start=JAN, klass="build", owner="o", size="Standard_D48ds_v5",
          region="centralindia"):
    return cost.Entry(machine, klass, size, region, owner, start, start + hours * 3600)


class HoursTest(unittest.TestCase):
    def test_months(self):
        self.assertEqual(cost.month_of(JAN), "2027-01")
        self.assertEqual(cost.previous_month("2027-01"), "2026-12")
        self.assertEqual(cost.previous_month("2027-03"), "2027-02")
        start, end = cost.month_bounds("2026-12")
        self.assertEqual((end - start) / 86400, 31)

    def test_hours_split_over_months(self):
        e = entry(hours=4, start=JAN - 3600)  # 23:00 on 31 December to 03:00
        self.assertAlmostEqual(cost.hours_in(e, "2026-12"), 1)
        self.assertAlmostEqual(cost.hours_in(e, "2027-01"), 3)
        self.assertEqual(cost.hours_in(e, "2027-02"), 0)
        never_seen = dataclasses.replace(e, last_seen=0.0)
        self.assertEqual(cost.month_hours([never_seen], "2027-01"), 0)

    def test_report_per_class_and_owner(self):
        es = [entry("b1", 2, owner="a"), entry("b2", 1, owner="a"), entry("q1", 3, klass="quiet", owner="b",
                                                                          size="Standard_D8ads_v6"),
              entry("r1", 1, klass="rig", size="proxy=Standard_D4ds_v5+client=Standard_D16ds_v5"),
              entry("x1", 1, size="Standard_D48ds_v5", region="westeurope")]
        rep = cost.report(INV, es, "2027-01")
        rows = {(r["class"], r["owner"]): r for r in rep["rows"]}
        p48 = INV.prices.hourly("Standard_D48ds_v5", "centralindia")
        self.assertEqual(rows[("build", "a")]["hours"], 3)
        self.assertAlmostEqual(rows[("build", "a")]["usd"], round(3 * p48, 2))
        self.assertEqual(rows[("quiet", "b")]["machines"], 1)
        rig = INV.prices.hourly("Standard_D4ds_v5", "centralindia") + INV.prices.hourly("Standard_D16ds_v5",
                                                                                        "centralindia")
        self.assertAlmostEqual(rows[("rig", "o")]["usd"], round(rig, 2))
        self.assertEqual(rep["missing_prices"], ["Standard_D48ds_v5 in westeurope"])
        self.assertEqual(rep["hours"], 8)
        self.assertEqual(rep["prices"]["date"], INV.prices.date)

    def test_prices_table_round_trips(self):
        import tomllib
        text = cost.prices_toml({"Standard_D8ds_v5": {"centralindia": 0.09}}, "2027-01-02")
        p = config._prices("x", tomllib.loads(text)["prices"])
        self.assertEqual(p.hourly("Standard_D8ds_v5", "centralindia"), 0.09)
        self.assertEqual(p.date, "2027-01-02")


class CapTest(unittest.TestCase):
    def req(self):
        return Request(klass="build", owner="a", label="l")

    def test_cap_stops_new_machines(self):
        d = alloc.allocate(INV, self.req(), Snapshot(month_hours=float(INV.monthly_machine_hours)))
        self.assertIsInstance(d, Unavailable)
        self.assertIn("reached the cap of 400", d.reason)
        self.assertIsInstance(alloc.allocate(INV, self.req(), Snapshot(month_hours=399.0)), alloc.Create)

    def test_cap_still_lets_existing_machines_work(self):
        m = alloc.Machine("build-a", "build", "ready", 2)
        busy = (alloc.Slot("build-a", 0, True, "j", "p", "x"), alloc.Slot("build-a", 1, True, "k", "q", "y"))
        snap = Snapshot(machines=(m,), slots=busy, month_hours=1e6)
        self.assertIsInstance(alloc.allocate(INV, self.req(), snap), Wait)
        free = Snapshot(machines=(m,), slots=(alloc.Slot("build-a", 0, False), busy[1]), month_hours=1e6)
        self.assertIsInstance(alloc.allocate(INV, self.req(), free), alloc.Use)

    def test_cap_from_inventory(self):
        inv = dataclasses.replace(INV, monthly_machine_hours=10)
        self.assertIsInstance(alloc.allocate(inv, self.req(), Snapshot(month_hours=10.5)), Unavailable)


class LedgerTest(unittest.TestCase):
    def world(self, **kw):
        clock = Clock(JAN + 3600)
        store = FakeStore(clock)
        cloud = FakeCloud(store, **kw)
        sup = FakeSupervisors(store)
        svc = jobs.Services(INV, store, cloud, clock=clock, sleep=clock.sleep, say=lambda m: None, threads=False)
        return clock, store, svc, sup

    def spec(self, clock):
        return jobs.JobSpec(id=records.new_job_id(clock()), klass="build", label="l", owner="me",
                            priority="interactive", command=["true"])

    def test_creation_writes_the_ledger(self):
        clock, store, svc, _ = self.world()
        spec = self.spec(clock)
        jobs.submit(svc, spec, b"")
        [b] = store.list("usage")
        self.assertEqual(b.name, f"2027-01/{spec.machine}")
        self.assertEqual((b.metadata["owner"], b.metadata["region"], b.metadata["size"]),
                         ("me", INV.regions[0], "Standard_D48ds_v5"))

    def test_failed_creation_costs_nothing(self):
        clock, store, svc, _ = self.world(outcomes={r: "capacity" for r in INV.regions})
        with self.assertRaises(Exception):
            jobs.submit(svc, self.spec(clock), b"")
        self.assertEqual(store.list("usage"), [])

    def test_refresh_moves_last_seen_and_the_cap_bites(self):
        clock, store, svc, _ = self.world()
        inv = dataclasses.replace(INV, monthly_machine_hours=2)
        svc.inv = inv
        cost.record(store, "build-old", "build", "Standard_D48ds_v5", "centralindia", "x", JAN)
        add_machine(store, "build-old")  # its record: created now, so another incarnation
        md = dict(store.show("machines", "build-old").metadata, created=records.iso(JAN),
                  heartbeat=records.iso(JAN + 3 * 3600))
        store.set_metadata("machines", "build-old", md)
        snap, infos = records.read_snapshot(store, inv)
        snap = jobs.with_azure(svc, snap, "build", infos)
        self.assertAlmostEqual(snap.month_hours, 3)
        self.assertEqual(store.show("usage", "2027-01/build-old").metadata["last_seen"], records.iso(JAN + 3 * 3600))
        # The machine is whole and free, so the job may still use it ...
        self.assertIsInstance(alloc.allocate(inv, Request(klass="build", owner="me", label="l2"), snap), alloc.Use)
        # ... but no new machine is created beyond the cap.
        busy = dataclasses.replace(snap, slots=tuple(dataclasses.replace(s, leased=True, job="j")
                                                     for s in snap.slots))
        self.assertIsInstance(alloc.allocate(inv, Request(klass="build", owner="me", label="l2"), busy), Wait)


if __name__ == "__main__":
    unittest.main()
