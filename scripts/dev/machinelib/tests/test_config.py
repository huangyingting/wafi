import os
import tempfile
import tomllib
import unittest

from machinelib import config
from machinelib.config import ConfigError


def base() -> dict:
    with open(config.DEFAULT_PATH, "rb") as f:
        return tomllib.load(f)


class InventoryTest(unittest.TestCase):
    def test_repository_inventory_loads(self):
        inv = config.load()
        self.assertEqual(set(inv.classes), {"build", "quiet", "rig", "fuzz", "soak"})
        self.assertEqual(inv.classes["build"].slots, 2)
        self.assertEqual(inv.classes["build"].sizes[0], "Standard_D48ds_v5")
        self.assertEqual(inv.classes["fuzz"].max_hours, 12)
        quiet = inv.classes["quiet"]
        self.assertEqual(quiet.size_choices("zen4"), ("Standard_D8ads_v6",))
        self.assertEqual(quiet.size_choices(None), ("Standard_D8ds_v5",))  # default_cpu icelake
        self.assertEqual(quiet.cpu_of("Standard_D8ads_v6"), "zen4")
        self.assertRegex(inv.classes["build"].image, r"^ghcr\.io/huangyingting/wafi-build@sha256:[0-9a-f]{64}$")
        self.assertRegex(inv.classes["rig"].image, r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(inv.lease_seconds, 60)
        self.assertEqual(inv.regions[0], "centralindia")
        self.assertEqual(inv.regions_of("build"), inv.regions)
        self.assertEqual(inv.regions_of("quiet"), (inv.classes["quiet"].region,))

    def error(self, data) -> str:
        with self.assertRaises(ConfigError) as cm:
            config.parse(data, config.DEFAULT_PATH)
        return str(cm.exception)

    def test_unknown_key(self):
        d = base()
        d["class"]["build"]["sizez"] = []
        msg = self.error(d)
        self.assertIn("infra/machines.toml [class.build]: unknown key 'sizez'", msg)

    def test_unknown_table(self):
        d = base()
        d["clas"] = {}
        self.assertIn("unknown table [clas]", self.error(d))

    def test_wrong_type(self):
        d = base()
        d["class"]["build"]["max"] = "2"
        self.assertIn("max must be an integer", self.error(d))
        d = base()
        d["class"]["build"]["max"] = True
        self.assertIn("max must be an integer", self.error(d))

    def test_missing(self):
        d = base()
        del d["defaults"]["storage_account"]
        self.assertIn("[defaults]: missing key 'storage_account'", self.error(d))
        d = base()
        del d["defaults"]
        self.assertIn("missing table [defaults]", self.error(d))
        d = base()
        del d["class"]["rig"]["image"]
        self.assertIn("[class.rig]: missing key 'image'", self.error(d))

    def test_sizes_kinds(self):
        d = base()
        d["class"]["build"]["roles"] = {"client": "Standard_D4s_v5"}
        self.assertIn("exactly one of sizes, sizes_by_cpu or roles", self.error(d))
        d = base()
        d["class"]["build"]["sizes"] = ["D48ds_v5"]
        self.assertIn("is not a VM size", self.error(d))
        d = base()
        d["class"]["build"]["sizes"] = []
        self.assertIn("sizes is empty", self.error(d))
        d = base()
        d["class"]["build"]["sizes"] = ["Standard_D48ds_v5", "Standard_D48ds_v5"]
        self.assertIn("lists a size twice", self.error(d))

    def test_limits(self):
        d = base()
        d["defaults"]["lease_seconds"] = 90
        self.assertIn("lease_seconds must be 15 to 60", self.error(d))
        d = base()
        d["class"]["build"]["max"] = 0
        self.assertIn("max must be at least 1", self.error(d))
        d = base()
        d["class"]["rig"]["slots"] = 2
        self.assertIn("a rig (roles) has one slot", self.error(d))
        d = base()
        d["class"]["quiet"]["default_cpu"] = "m1"
        self.assertIn("default_cpu 'm1' is not in sizes_by_cpu", self.error(d))
        d = base()
        d["class"]["build"]["default_cpu"] = "icelake"
        self.assertIn("default_cpu needs sizes_by_cpu", self.error(d))
        d = base()
        d["class"]["quiet"]["images_by_cpu"] = {"m1": "x"}
        self.assertIn("images_by_cpu", self.error(d))
        for ref in ("ghcr.io/huangyingting/wafi-machine:latest", "wafi-machine@sha256:" + "0" * 64,
                    "ghcr.io/x/y@sha256:abc"):
            d = base()
            d["class"]["build"]["image"] = ref
            self.assertIn("must be a container image pinned by digest", self.error(d))
        d = base()
        d["class"]["rig"]["image"] = "no-such"
        self.assertIn("image 'no-such' is not in [images]", self.error(d))
        d = base()
        d["images"]["build"] = "ghcr.io/huangyingting/wafi-build:20270101"
        self.assertIn("must be a container image pinned by digest", self.error(d))
        d = base()
        d["class"]["rig"]["image"] = "ghcr.io/x/rig@sha256:" + "1" * 64
        self.assertEqual(config.parse(d).classes["rig"].image, "ghcr.io/x/rig@sha256:" + "1" * 64)
        d = base()
        d["defaults"]["regions"] = []
        self.assertIn("regions must list Azure region names", self.error(d))
        d = base()
        d["defaults"]["regions"] = ["centralindia", "centralindia"]
        self.assertIn("regions lists a region twice", self.error(d))
        d = base()
        d["class"]["quiet"]["region"] = "South East Asia"
        self.assertIn("is not an Azure region name", self.error(d))

    def test_toml_syntax_error_names_the_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write("[defaults\n")
        try:
            with self.assertRaises(ConfigError) as cm:
                config.load(f.name)
            self.assertIn(f.name, str(cm.exception))
        finally:
            os.unlink(f.name)

    def test_class_idle_and_down(self):
        inv = config.load()
        self.assertTrue(inv.classes["fuzz"].down)
        self.assertFalse(inv.classes["build"].down)
        self.assertEqual(inv.classes["quiet"].idle_minutes, 5)
        d = base()
        d["class"]["build"]["idle_minutes"] = 0
        self.assertIn("idle_minutes must be 1 to 1440", self.error(d))
        d = base()
        d["class"]["build"]["down"] = "yes"
        self.assertIn("down must be bool", self.error(d))

    def test_no_account_ids_in_the_repository_file(self):
        with open(config.DEFAULT_PATH) as f:
            text = f.read()
        self.assertNotIn("subscription =", text)
        self.assertNotIn("tenant =", text)
        d = base()
        d["defaults"]["subscription"] = "x"
        self.assertIn("unknown key 'subscription'", self.error(d))

    def test_trial_image_allow_list(self):
        ok = ("ghcr.io/huangyingting/wafi-machine-build:try-1",
              "ghcr.io/huangyingting/tools/fuzz:v2.1",
              "ghcr.io/huangyingting/wafi-machine-build@sha256:" + "a" * 64)
        for ref in ok:
            self.assertEqual(config.trial_image(ref), ref)
        bad = {
            "ghcr.io/someone/wafi-machine-build:1": "only images from",
            "docker.io/huangyingting/wafi-machine-build:1": "only images from",
            "ghcr.io/huangyingting.evil.example/x:1": "only images from",
            "GHCR.io/huangyingting/x:1": "only images from",
            "ghcr.io/huangyingting/x": "not an image reference",  # no tag: no implicit latest
            "ghcr.io/huangyingting/": "not an image reference",
            "ghcr.io/huangyingting/../x:1": "not an image reference",
            "ghcr.io/huangyingting/x:1 --privileged": "not an image reference",
            "ghcr.io/huangyingting/x@sha256:abc": "not an image reference",
            "ghcr.io/huangyingting/X:1": "not an image reference",
        }
        for ref, why in bad.items():
            with self.assertRaises(ConfigError) as cm:
                config.trial_image(ref)
            self.assertIn(why, str(cm.exception), ref)

    def test_testdata_suites_from_fetch_sh(self):
        suites = config.testdata_suites()
        for name in ("json", "crs", "guard_model"):
            self.assertIn(name, suites)

    def test_vcpus(self):
        self.assertEqual(config.vcpus("Standard_D48ds_v5"), 48)
        self.assertEqual(config.vcpus("Standard_D8pds_v6"), 8)
        self.assertEqual(config.vcpus("Standard_E104ids_v5"), 104)
        self.assertEqual(config.vcpus(config.load().classes["rig"].size_choices(None)[0]), 28)


if __name__ == "__main__":
    unittest.main()
