#!/usr/bin/env python3
"""Canaries: a marker one account owns, so the IDOR oracle is "X's marker in Y's answer".

`cbh accounts seed` mints `cbh-c-<account>-<8 hex>` once per account and keeps it in the
account's identity.json row. sweep reads it per principal-swap side (A/B); class_proof's
idor rule reads it inside a PoC. A write that places it is gated like every sweep write.
No network: fire_fn is injected.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import accounts as A  # noqa: E402
import sweep  # noqa: E402


class Broker:
    def __init__(self, writes):
        self.allow_writes = writes


class _Eng(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "Targets"
        self.eng = self.root / "plat" / "prog"
        self.eng.mkdir(parents=True)
        (self.eng / "scope.md").write_text("- *.shop.test\n")
        (self.eng / "identity.json").write_text(json.dumps({"email": "x@y", "buyer": {"note": "legacy"}}))
        self._env = dict(os.environ)
        os.environ["CBH_TARGETS_ROOT"] = str(self.root)
        for k in ("CBH_CANARY_A", "CBH_CANARY_B"):
            os.environ.pop(k, None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)

    def _jar(self, name, host=".shop.test", value="sid-" + "x" * 8):
        d = A.account_dir(self.eng, name)
        d.mkdir(parents=True, exist_ok=True)
        (d / A.COOKIES_FILE).write_text(
            "# Netscape HTTP Cookie File\n\n" + "\t".join(
                ["#HttpOnly_" + host, "TRUE", "/", "TRUE", "0", "sid", value]) + "\n")
        A.upsert(self.eng, name, role="user")


class Seed(_Eng):
    def test_a_canary_names_its_owner_and_is_stable(self):
        v = A.seed(self.eng, "buyer1")
        self.assertRegex(v, r"^cbh-c-buyer1-[0-9a-f]{8}$")
        self.assertEqual(A.owner_of(v), "buyer1")
        self.assertEqual(A.seed(self.eng, "buyer1"), v, "a second seed must not move the marker")

    def test_rotate_keeps_the_old_value_registered(self):
        v1 = A.seed(self.eng, "buyer1")
        v2 = A.seed(self.eng, "buyer1", rotate=True)
        self.assertNotEqual(v1, v2)
        self.assertEqual(A.canaries(self.eng)["buyer1"], [v2, v1])

    def test_legacy_identity_keys_survive(self):
        A.seed(self.eng, "buyer1")
        doc = json.loads((self.eng / "identity.json").read_text())
        self.assertEqual(doc["buyer"], {"note": "legacy"})
        self.assertEqual(oct((self.eng / "identity.json").stat().st_mode & 0o777), "0o600")

    def test_slots_feed_the_principal_swap_sides(self):
        a = A.seed(self.eng, "buyer1", slot="A")
        b = A.seed(self.eng, "buyer2", slot="b")
        self.assertEqual(A.canary_slots(self.eng), {"A": [a], "B": [b]})
        # An explicit mapping wins over the stored slot.
        self.assertEqual(A.canary_slots(self.eng, {"A": "buyer2", "B": "buyer1"}), {"A": [b], "B": [a]})

    def test_a_bad_slot_is_refused(self):
        with self.assertRaises(ValueError):
            A.seed(self.eng, "buyer1", slot="C")

    def test_owner_of_rejects_lookalikes(self):
        self.assertEqual(A.owner_of("cbh-c-buyer-1-0a1b2c3d"), "buyer-1")
        for bad in ("cbh-c-buyer1-xyz", "cbh-c--0a1b2c3d", "cbh-c-buyer1-0a1b2c3d9"):
            self.assertEqual(A.owner_of(bad), "", bad)

    def test_sweep_loads_them_from_the_registry_and_env(self):
        a = A.seed(self.eng, "buyer1", slot="A")
        os.environ["CBH_PROJECT"] = "plat/prog"
        os.environ["CBH_CANARY_B"] = "cbh-c-buyer2-0000aaaa"
        got = sweep.load_canaries()
        self.assertEqual(got, {"A": [a], "B": ["cbh-c-buyer2-0000aaaa"]})


class Place(_Eng):
    def test_refused_without_allow_write_probes(self):
        self._jar("buyer1")
        calls = []
        with self.assertRaises(ValueError) as e:
            A.place(self.eng, "buyer1", "https://www.shop.test/api/me", "bio",
                    broker=Broker(False), fire_fn=lambda s: calls.append(s))
        self.assertIn("allow_write_probes", str(e.exception))
        self.assertEqual(calls, [])

    def test_destructive_path_refused_even_with_writes(self):
        self._jar("buyer1")
        with self.assertRaises(ValueError):
            A.place(self.eng, "buyer1", "https://www.shop.test/api/me/delete", "bio",
                    broker=Broker(True), fire_fn=lambda s: None)

    def test_get_is_not_a_write_method(self):
        with self.assertRaises(ValueError):
            A.place(self.eng, "buyer1", "https://www.shop.test/api/me", "bio", method="GET",
                    broker=Broker(True), fire_fn=lambda s: None)

    def test_no_credentials_no_request(self):
        A.upsert(self.eng, "buyer1", role="user")
        calls = []
        with self.assertRaises(ValueError):
            A.place(self.eng, "buyer1", "https://www.shop.test/api/me", "bio",
                    broker=Broker(True), fire_fn=lambda s: calls.append(s))
        self.assertEqual(calls, [])

    def test_write_uses_the_accounts_own_jar_and_reads_back(self):
        self._jar("buyer1")
        store = {}
        sent = []

        def fire(spec):
            sent.append(spec)
            if spec["method"] == "PATCH":
                store.update(json.loads(spec["body"]))
                return {"status": 200, "body": "{}", "headers": {}, "bytes": 2}
            return {"status": 200, "body": json.dumps(store), "headers": {}, "bytes": 9}
        got = A.place(self.eng, "buyer1", "https://www.shop.test/api/me", "bio",
                      verify_url="https://www.shop.test/api/me", broker=Broker(True), fire_fn=fire)
        self.assertTrue(got["verified"])
        self.assertEqual(sent[0]["headers"]["Cookie"], "sid=sid-xxxxxxxx")
        self.assertEqual(sent[1]["method"], "GET")
        row = A.registry(self.eng)["buyer1"]["canaries"][-1]
        self.assertEqual((row["field"], row["placed"]), ("bio", "verified"))

    def test_a_cookie_for_another_host_is_not_sent(self):
        self._jar("buyer1", host="other.test")
        with self.assertRaises(ValueError):
            A.place(self.eng, "buyer1", "https://www.shop.test/api/me", "bio",
                    broker=Broker(True), fire_fn=lambda s: None)


class Cli(_Eng):
    def test_seed_prints_the_value_and_where_it_goes(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = A.main(["seed", "buyer1", "--slot", "A", "--field", "bio", "--program", "plat/prog"])
        self.assertEqual(rc, 0)
        self.assertRegex(buf.getvalue(), r"cbh-c-buyer1-[0-9a-f]{8}")
        self.assertIn("bio", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
