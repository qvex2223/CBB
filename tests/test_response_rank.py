"""cbh rarity (response_rank): self-information ranking over many similar responses, and
its wiring into sweep and diffprobe. No network: sweep's fire_fn is injected."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import differential_probe as DP  # noqa: E402
import response_rank as RR  # noqa: E402
import sweep  # noqa: E402

HDR = {"Content-Type": "application/json", "Date": "Mon", "Content-Length": "1", "Cache-Control": "max-age=60"}


def item(n, **extra):
    body = {"sku": f"s{n}", "name": "bolt " + "x" * (n % 7), "price": n % 9}
    body.update(extra)
    return json.dumps(body)


def obs(status, headers, body, **kw):
    return dict(kw, fp=RR.fingerprint(status, headers, body))


def population(n=60):
    return [obs(200, dict(HDR, Date=f"d{i}", **{"X-Request-Id": str(i)}), item(i), url=f"/i/{i}") for i in range(n)]


class Fingerprint(unittest.TestCase):
    def test_json_keys_nested_and_lists(self):
        fp = RR.fingerprint(200, HDR, '{"a":{"b":1},"c":[{"d":2}]}')
        self.assertEqual(fp["kind"], "json-dict")
        self.assertEqual(fp["keys"], ["a", "a.b", "c", "c[].d"])

    def test_volatile_headers_ignored_and_names_lowercased(self):
        fp = RR.fingerprint(200, {"Date": "x", "ETag": "y", "X-Debug": "1", "Set-Cookie": "s"}, "{}")
        self.assertEqual(fp["headers"], ["x-debug"])

    def test_html_text_empty_unknown(self):
        self.assertEqual(RR.fingerprint(200, {}, "<html><body><p>x</p></body></html>")["kind"], "html")
        self.assertEqual(RR.fingerprint(200, {}, "plain words\nline")["kind"], "text")
        self.assertEqual(RR.fingerprint(204, {}, "")["kind"], "empty")
        self.assertEqual(RR.fingerprint(200, {}, None, 10)["kind"], "unknown")
        self.assertEqual(RR.fingerprint(200, {}, b'{"a":1}')["keys"], ["a"])

    def test_size_classes_absorb_small_variance_not_large(self):
        self.assertEqual(RR._size_class(100), RR._size_class(120))
        self.assertNotEqual(RR._size_class(100), RR._size_class(600))


class Ranking(unittest.TestCase):
    def test_extra_json_key_ranks_first_and_says_why(self):
        pop = population()
        pop.insert(17, obs(200, HDR, item(17, supplier_email="a@b"), url="planted"))
        top = RR.rank(pop, top=3)
        self.assertEqual(top[0]["url"], "planted")
        self.assertTrue(any("supplier_email" in w for w in top[0]["why"]), top[0]["why"])

    def test_rare_header_ranks_first(self):
        pop = population()
        pop.insert(40, obs(200, dict(HDR, **{"X-Debug-Query": "SELECT"}), item(40), url="planted"))
        self.assertEqual(RR.rank(pop, top=1)[0]["url"], "planted")

    def test_missing_common_header_counts(self):
        pop = population()
        h = dict(HDR)
        h.pop("Cache-Control")
        pop.insert(5, obs(200, h, item(5), url="planted"))
        top = RR.rank(pop, top=1)[0]
        self.assertEqual(top["url"], "planted")
        self.assertTrue(any("lacks header cache-control" in w for w in top["why"]))

    def test_a_different_object_under_the_same_route_ranks_by_what_it_lacks(self):
        pop = population()
        # same status, same size class, same headers: only the shape says it is another object
        pop.insert(30, obs(200, HDR, json.dumps({"sku": "s30", "note": "x" * 12, "owner": 7}), url="planted"))
        top = RR.rank(pop, top=1)[0]
        self.assertEqual(top["url"], "planted")
        self.assertTrue(any(w.startswith("lacks json key") for w in top["why"]), top["why"])

    def test_nested_novelty_counts_once(self):
        pop = population()
        pop.insert(3, obs(200, HDR, item(3, bundle={"of": [1, 2], "kind": "x"}), url="nested"))
        pop.insert(9, obs(200, HDR, item(9, debug=1, trace=2), url="flat"))
        top = RR.rank(pop, top=2)
        self.assertEqual(top[0]["url"], "flat")   # two independent novelties beat one sub-object

    def test_status_and_size(self):
        pop = population()
        pop.append(obs(500, HDR, item(1), url="status"))
        pop.append(obs(200, HDR, json.dumps({"sku": "s", "name": "n" * 900, "price": 1}), url="size"))
        urls = [r["url"] for r in RR.rank(pop, top=2)]
        self.assertEqual(set(urls), {"status", "size"})

    def test_uniform_population_scores_zero_and_keeps_order(self):
        pop = [obs(200, HDR, '{"a":1}', url=str(i)) for i in range(20)]
        ranked = RR.rank(pop)
        self.assertTrue(all(r["rarity"] == 0 for r in ranked))
        self.assertEqual([r["url"] for r in ranked], [str(i) for i in range(20)])

    def test_natural_length_variance_does_not_outrank_a_planted_key(self):
        pop = [obs(200, HDR, json.dumps({"sku": i, "name": "n" * (40 + i % 25)}), url=str(i)) for i in range(100)]
        pop.insert(63, obs(200, HDR, json.dumps({"sku": 63, "name": "n" * 50, "cost": 1}), url="planted"))
        self.assertEqual(RR.rank(pop, top=1)[0]["url"], "planted")

    def test_groups_are_scored_apart_and_small_groups_pooled(self):
        a = [dict(o, group="axis-a") for o in population(30)]
        b = [dict(obs(404, HDR, '{"error":"x"}', url=f"b{i}"), group="axis-b") for i in range(30)]
        # within its own group a 404 is ordinary; scored as one pool, every 404 would be "rare"
        grouped = RR.rank(a + b)
        self.assertTrue(all(r["rarity"] < 1 for r in grouped if r["url"].startswith("b")))
        pooled = RR.rank(a + b, group="none")
        self.assertTrue(any(r["rarity"] >= 1 for r in pooled if r["url"].startswith("b")))
        tiny = [dict(obs(500, HDR, "{}", url="t"), group="tiny")]
        self.assertEqual(len(RR.rank(a + tiny)), 31)

    def test_empty(self):
        self.assertEqual(RR.rank([]), [])


class Inputs(unittest.TestCase):
    def _write(self, doc):
        d = Path(tempfile.mkdtemp())
        p = d / "in.json"
        p.write_text(json.dumps(doc))
        return p

    def test_ffuf(self):
        res = [{"status": 200, "length": 120, "words": 10, "lines": 3, "content-type": "text/html",
                "url": f"https://t/{i}", "input": {"FUZZ": f"w{i}"}} for i in range(30)]
        res.append({"status": 200, "length": 4800, "words": 600, "lines": 90, "content-type": "text/html",
                    "url": "https://t/backup", "input": {"FUZZ": "backup"}})
        rows = RR.rank(RR.load(self._write({"commandline": "ffuf ...", "results": res})), top=1)
        self.assertEqual(rows[0]["input"], "backup")

    def test_har(self):
        entries = [{"request": {"method": "GET", "url": f"https://t/{i}"},
                    "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
                                 "content": {"size": 20, "text": item(i)}}} for i in range(20)]
        entries[9]["response"]["headers"].append({"name": "X-Backend", "value": "legacy"})
        rows = RR.rank(RR.load(self._write({"log": {"entries": entries}})), top=1)
        self.assertEqual(rows[0]["url"], "https://t/9")

    def test_old_diffprobe_report_without_fingerprints(self):
        results = [{"name": f"v{i}", "url": "u", "status": "404", "bytes": 80, "layer": {"server": "a"}}
                   for i in range(12)]
        results[4] = {"name": "path:semicolon", "url": "u;x", "status": "200", "bytes": 900, "layer": {"server": "b"}}
        rows = RR.rank(RR.load(self._write({"baseline_stable": True, "results": results})), top=1)
        self.assertEqual(rows[0]["name"], "path:semicolon")

    def test_unknown_format_refused(self):
        with self.assertRaises(ValueError):
            RR.load(self._write({"something": 1}))

    def test_cli(self):
        doc = {"observations": [dict(o, axis="auth-strip") for o in population(20)]}
        doc["observations"][3] = dict(obs(200, dict(HDR, **{"X-Debug": "1"}), item(3), url="odd"), axis="auth-strip")
        p = self._write(doc)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(RR.main([str(p), "--top", "2"]), 0)
        self.assertIn("odd", buf.getvalue().splitlines()[1])


class Broker:
    allow_writes = False


def resp(status, body, headers=None):
    return {"status": status, "headers": headers or {"Content-Type": "application/json"},
            "body": body, "bytes": len(body), "ms": 1}


class SweepWiring(unittest.TestCase):
    def manifest(self, n):
        return {"operations": [{"id": f"o{i}", "method": "GET", "host": "t.example",
                                "path": f"/api/products/sku-{i:03d}",
                                "url": f"https://t.example/api/products/sku-{i:03d}",
                                "secured": True, "risk_hints": [], "fields": [], "parameters": []}
                               for i in range(n)]}

    def fake(self, spec):
        if "cbh-nx-" in spec["url"]:
            return resp(404, '{"error":"nx"}')
        n = int(spec["url"].rsplit("-", 1)[1])
        body = json.loads(item(n))
        hdr = {"Content-Type": "application/json"}
        if n == 21:
            body["supplier_email"] = "x@y"
        if n == 33:
            hdr["X-Debug-Query"] = "SELECT"
        return resp(200, json.dumps(body), hdr)

    def test_every_answered_probe_is_observed_and_ranked(self):
        res = sweep.run(self.manifest(50), axes=["auth-strip"], broker=Broker(), fire_fn=self.fake, limit=100)
        self.assertEqual(len(res["observations"]), 50)
        self.assertEqual(len(res["anomalies"]), 50)                 # the flood: every row equal
        self.assertEqual({r["url"].rsplit("-", 1)[1] for r in res["rare"][:2]}, {"021", "033"})
        # before: the anomaly list is plan order, so the planted rows sit where the manifest put them
        before = [a["url"].rsplit("-", 1)[1] for a in res["anomalies"]].index("033") + 1
        self.assertEqual(before, 34)

    def test_negatives_are_observed_too(self):
        def fake(spec):
            r = self.fake(spec)
            if "sku-" in spec["url"] and int(spec["url"].rsplit("-", 1)[1]) != 7:
                return resp(401, '{"error":"login"}')
            return r
        res = sweep.run(self.manifest(20), axes=["auth-strip"], broker=Broker(), fire_fn=fake, limit=100)
        self.assertEqual(res["rare"][0]["url"].rsplit("-", 1)[1], "007")
        self.assertTrue(any(not o["flagged"] for o in res["observations"]))

    def test_off_switch_and_cap(self):
        res = sweep.run(self.manifest(10), axes=["auth-strip"], broker=Broker(), fire_fn=self.fake,
                        limit=100, rare_top=0)
        self.assertEqual(res["rare"], [])
        old = sweep.MAX_OBSERVATIONS
        sweep.MAX_OBSERVATIONS = 4
        try:
            res = sweep.run(self.manifest(10), axes=["auth-strip"], broker=Broker(), fire_fn=self.fake, limit=100)
        finally:
            sweep.MAX_OBSERVATIONS = old
        self.assertEqual(len(res["observations"]), 4)
        self.assertEqual(res["fired"], 10)

    def test_a_broken_fingerprint_never_costs_the_sweep(self):
        orig = RR.fingerprint
        RR.fingerprint = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x"))
        try:
            res = sweep.run(self.manifest(5), axes=["auth-strip"], broker=Broker(), fire_fn=self.fake, limit=100)
        finally:
            RR.fingerprint = orig
        self.assertEqual(res["fired"], 5)
        self.assertEqual(res["observations"], [])


class DiffprobeWiring(unittest.TestCase):
    def test_judge_keeps_a_fingerprint_and_drops_the_body(self):
        def r(name, status, body, control=False, hdr=None):
            return {"name": name, "url": "u", "headers": [], "control": control, "status": status, "exit": 0,
                    "bytes": len(body), "sha": name, "layer": {}, "_body": body,
                    "_headers": hdr or {"content-type": "application/json"}}
        res = [r("baseline", "200", b'{"a":1}'), r("baseline-repeat", "200", b'{"a":1}'),
               r("control-impossible-path", "404", b'{"e":1}', True),
               r("path:semicolon", "200", b'{"a":1,"debug":true}', hdr={"x-backend": "legacy"})]
        rep = DP.judge(res, "cbhq")
        by = {x["name"]: x for x in rep["results"]}
        self.assertIn("debug", by["path:semicolon"]["fp"]["keys"])
        self.assertIn("x-backend", by["path:semicolon"]["fp"]["headers"])
        self.assertTrue(all("_body" not in x and "_headers" not in x for x in rep["results"]))
        json.dumps(rep)  # still serialisable


if __name__ == "__main__":
    unittest.main()
