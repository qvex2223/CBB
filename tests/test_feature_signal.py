"""cbh features (feature_signal): changelog entries -> new-feature terms -> recon delta priority.
Offline only: every changelog is a local fixture, and the one fetch path is tested with a
stub opener and a stub broker — no socket is opened."""
import datetime as dt
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
import api_manifest as AM  # noqa: E402
import feature_signal as FS  # noqa: E402
import recon_delta as RD  # noqa: E402
from request_broker import RequestBlocked  # noqa: E402

TODAY = dt.date(2026, 12, 15)
CHANGELOG = """# What's new

## 2026-12-01 - Release 2.0

- New: Shared wishlists - share a wishlist with friends by link and invite collaborators.
- Introducing the referral program: claim your bonus and climb the leaderboard.
- Fixed a typo in the order receipt email.
- Improved search performance.

## 2025-03-02 - Release 1.4

- New: gift cards.
"""
H = "https://shop.example"
R1 = [AM.make_operation("GET", f"{H}/api/orders/{{id}}", "openapi"),
      AM.make_operation("GET", f"{H}/api/search", "openapi", parameters=["q"])]
R2 = R1[:1] + [
    AM.make_operation("GET", f"{H}/api/search", "openapi", parameters=["q", "in_stock"]),
    AM.make_operation("GET", f"{H}/api/wishlists/shared", "openapi", parameters=["share_code"]),
    AM.make_operation("GET", f"{H}/api/referrals/leaderboard", "openapi"),
    AM.make_operation("POST", f"{H}/api/referrals/claim", "openapi", fields=["code"]),
    AM.make_operation("GET", f"{H}/api/orders/{{id}}/receipt/pdf", "openapi"),
    AM.make_operation("GET", f"{H}/api/stickers/catalog", "openapi"),
    AM.make_operation("GET", f"{H}/api/giftcards/{{id}}", "openapi"),
]


def write(dirpath: Path, name: str, text: str) -> Path:
    dirpath.mkdir(parents=True, exist_ok=True)
    p = dirpath / name
    p.write_text(text)
    return p


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def tmap(self, text=CHANGELOG, name="changelog.md", **kw):
        return FS.terms(FS.load_entries([write(self.d, name, text)]), TODAY, **kw)


class Words(unittest.TestCase):
    def test_stem_and_camel_case(self):
        self.assertEqual(FS.stem("wishlists"), "wishlist")
        self.assertEqual(FS.stem("categories"), "category")
        self.assertEqual(FS.stem("address"), "address")
        self.assertEqual(FS.words("giftCardBalance"), ["gift", "card", "balance"])

    def test_entry_kinds(self):
        self.assertEqual(FS.kind_of("New: shared wishlists"), "new")
        self.assertEqual(FS.kind_of("Introducing referrals (and fixed a crash)"), "new")
        self.assertEqual(FS.kind_of("Fixed a typo in the receipt email"), "fix")
        self.assertEqual(FS.kind_of("Improved search performance"), "fix")
        self.assertEqual(FS.kind_of("Wishlists can be renamed"), "other")


class Entries(Tmp):
    def test_markdown_sections_give_bullets_their_date(self):
        es = FS.load_entries([write(self.d, "c.md", CHANGELOG)])
        wl = next(e for e in es if "wishlists" in e["text"])
        self.assertEqual(wl["date"], dt.date(2026, 12, 1))
        self.assertEqual(wl["kind"], "new")
        gift = next(e for e in es if "gift" in e["text"])
        self.assertEqual(gift["date"], dt.date(2025, 3, 2))
        self.assertFalse(any(e["text"].startswith("2026-12-01") for e in es))   # heading is not an entry

    def test_html(self):
        page = ("<html><body><h2>December 1, 2026</h2><ul><li>New: shared <b>wishlists</b></li>"
                "<li>Fixed a typo</li></ul><script>var leaderboard=1</script></body></html>")
        es = FS.load_entries([write(self.d, "c.html", page)])
        self.assertEqual([e["kind"] for e in es], ["new", "fix"])
        self.assertEqual(es[0]["date"], dt.date(2026, 12, 1))
        self.assertNotIn("leaderboard", " ".join(e["text"] for e in es))

    def test_rss(self):
        feed = ("<?xml version='1.0'?><rss><channel><item><title>Introducing gift cards</title>"
                "<pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>")
        es = FS.load_entries([write(self.d, "c.xml", feed)])
        self.assertEqual(es[0]["date"], dt.date(2026, 12, 1))
        self.assertEqual(es[0]["kind"], "new")

    def test_json_list_and_app_store_notes(self):
        es = FS.load_entries([write(self.d, "a.json", json.dumps([{"date": "2026-11-30", "title": "New: loyalty points"}]))])
        self.assertEqual((es[0]["kind"], es[0]["date"]), ("new", dt.date(2026, 11, 30)))
        store = {"results": [{"currentVersionReleaseDate": "2026-12-02T08:00:00Z",
                              "releaseNotes": "- New: split payments\n- Bug fixes"}]}
        es = FS.load_entries([write(self.d, "b.json", json.dumps(store))])
        self.assertEqual([e["kind"] for e in es], ["new", "fix"])

    def test_unreadable_and_unknown_files_are_skipped(self):
        self.assertEqual(FS.load_entries([self.d / "missing.md", write(self.d, "x.bin", "New: x")]), [])
        self.assertEqual(FS.load_entries([write(self.d, "bad.json", "{not json")]), [])


class Terms(Tmp):
    def test_recent_new_entries_only(self):
        t = self.tmap()
        self.assertIn("wishlist", t)
        self.assertIn("leaderboard", t)
        self.assertNotIn("receipt", t)       # a fix entry counts zero
        self.assertNotIn("search", t)        # "improved performance" is a fix
        self.assertNotIn("gift", t)          # 21 months old
        self.assertNotIn("share_code", t)

    def test_window_and_half_weight(self):
        t = self.tmap(window_days=10)                      # 14 days old: inside 2x window -> half
        self.assertEqual(t["wishlist"]["weight"], 0.5)
        self.assertNotIn("wishlist", self.tmap(window_days=5))   # past 2x window -> nothing
        t = self.tmap("- New: undated loyalty points\n")
        self.assertEqual(t["loyalty"]["weight"], 0.5)

    def test_generic_terms_are_dropped_against_the_manifest(self):
        t = self.tmap("## 2026-12-10\n- New: order notes on every order\n")
        ops = [AM.make_operation("GET", f"{H}/api/orders/{i}/x{i}", "x") for i in range(6)] + \
              [AM.make_operation("GET", f"{H}/api/other{i}", "x") for i in range(6)]
        self.assertIn("order", t)
        self.assertNotIn("order", FS.usable_terms(t, ops))


class Delta(Tmp):
    def test_without_changelog_the_delta_is_unchanged(self):
        self.assertEqual(RD.compare({"operations": R1}, {"operations": R2}),
                         RD.compare({"operations": R1}, {"operations": R2}, None))

    def test_announced_routes_are_raised_and_explained(self):
        delta = RD.compare({"operations": R1}, {"operations": R2}, self.tmap())
        by = {o["path"]: o for o in delta["operations_added"]}
        self.assertEqual(by["/api/wishlists/shared"]["risk_score_before_feature"], 30)
        self.assertEqual(by["/api/wishlists/shared"]["risk_score"], 80)
        self.assertIn("wishlists", by["/api/wishlists/shared"]["feature_signal"]["terms"])
        self.assertEqual(by["/api/referrals/claim"]["risk_score"], 99)                 # capped
        for quiet in ("/api/stickers/catalog", "/api/orders/{id}/receipt/pdf", "/api/giftcards/{id}"):
            self.assertNotIn("feature_signal", by[quiet], quiet)
        self.assertEqual(delta["counts"]["feature_boosted"], 3)
        risks = [o["risk_score"] for o in delta["operations_added"]]
        self.assertEqual(risks, sorted(risks, reverse=True))

    def test_changed_operation_is_raised_too(self):
        t = self.tmap("## 2026-12-10\n- New: filter search results by in-stock items\n")
        delta = RD.compare({"operations": R1}, {"operations": R2}, t)
        ch = delta["operations_changed"][0]
        self.assertEqual(ch["operation"]["path"], "/api/search")
        self.assertIn("feature_signal", ch)

    def test_recon_delta_cli_flag(self):
        old, new = write(self.d, "o.json", json.dumps({"operations": R1})), write(self.d, "n.json", json.dumps({"operations": R2}))
        cl = write(self.d, "changelog.md", CHANGELOG.replace("2026-12-01", dt.date.today().isoformat()))
        out = self.d / "delta.json"
        RD.main([str(old), str(new), "--changelog", str(cl), "--out", str(out)])
        self.assertEqual(json.loads(out.read_text())["counts"]["feature_boosted"], 3)


class Snapshot(Tmp):
    def _rs(self):
        spec = importlib.util.spec_from_file_location("recon_snapshot_fs", ROOT / "scripts" / "recon-snapshot.py")
        rs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rs)
        rs.seed_vectors = lambda *a, **k: 0
        return rs

    def _engagement(self, with_changelog):
        proj = self.d / ("with" if with_changelog else "without")
        t = proj / "recon" / "shop.example"
        write(t / "snapshots", "manifest.20261101T000000Z.json", json.dumps({"operations": R1}))
        m = write(t, "manifest.json", json.dumps({"operations": R2}))
        if with_changelog:
            write(proj / "recon" / "changelog", "notes.md",
                  CHANGELOG.replace("2026-12-01", dt.date.today().isoformat()))
        return m

    def test_hunt_queue_gains_the_announced_routes_only_with_a_changelog(self):
        rs = self._rs()
        res0 = rs.process("shop.example", self._engagement(False))
        q0 = Path(res0["queue_file"]).read_text()
        self.assertNotIn("/api/wishlists/shared", q0)
        res1 = rs.process("shop.example", self._engagement(True))
        q1 = Path(res1["queue_file"]).read_text()
        self.assertIn("`GET /api/wishlists/shared`", q1)
        self.assertIn("NEW FEATURE per changelog", q1)
        self.assertNotIn("stickers", q1)
        self.assertEqual(res1["feature_boosted"], 3)

    def test_profile_named_changelog_is_read(self):
        proj = self.d / "prof"
        write(proj, "profile.json", json.dumps({"changelogs": [{"path": "notes/rn.md"}]}))
        write(proj / "notes", "rn.md", CHANGELOG)
        self.assertEqual([p.name for p in FS.changelog_files(proj)], ["rn.md"])


class Fetch(Tmp):
    class Broker:
        def __init__(self, block=None):
            self.block, self.recorded = block, []

        def before_request(self, url, headers=None):
            if self.block:
                raise RequestBlocked(self.block)
            return dict(headers or {}), 0.0

        def record_response(self, url, method, status, body, headers=None, elapsed_ms=None):
            self.recorded.append((url, status))

    class Opener:
        def __init__(self):
            self.calls = []

        def open(self, req, timeout=None):
            self.calls.append(req.full_url)
            outer = self

            class R:
                status = 200
                headers = {"Content-Type": "text/html"}

                def read(self, n=-1):
                    return b"<h2>2026-12-01</h2><ul><li>New: shared wishlists</li></ul>"

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False
            outer.r = R()
            return outer.r

    def test_fetch_goes_through_the_broker_and_saves_locally(self):
        b, o = self.Broker(), self.Opener()
        dest = FS.fetch("https://shop.example/changelog", self.d / "cl", broker=b, opener=o)
        self.assertEqual(b.recorded, [("https://shop.example/changelog", 200)])
        self.assertTrue(dest.name.endswith(".html"))
        self.assertIn("wishlist", FS.terms(FS.load_entries([dest]), TODAY))

    def test_a_refused_url_is_never_opened(self):
        o = self.Opener()
        with self.assertRaises(RequestBlocked):
            FS.fetch("https://blog.other.example/notes", self.d, broker=self.Broker("OUT-OF-SCOPE"), opener=o)
        self.assertEqual(o.calls, [])

    def test_cli_fetch_is_opt_in(self):
        with mock.patch.object(FS, "fetch") as f, mock.patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(FS.main(["fetch", "https://shop.example/changelog", "--project", str(self.d)]), 2)
        f.assert_not_called()
        self.assertIn("--live", err.getvalue())

    def test_cli_fetch_reports_a_broker_refusal(self):
        with mock.patch.object(FS, "fetch", side_effect=RequestBlocked("OUT-OF-SCOPE x")), \
                mock.patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(FS.main(["fetch", "https://x.example/", "--live", "--project", str(self.d)]), 3)
        self.assertIn("save the page by hand", err.getvalue())

    def test_terms_cli(self):
        cl = write(self.d, "changelog.md", CHANGELOG)
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(FS.main(["terms", "--changelog", str(cl), "--today", "2026-12-15",
                                      "--project", str(self.d / "none")]), 0)
        self.assertIn("leaderboard", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
