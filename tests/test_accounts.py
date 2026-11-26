#!/usr/bin/env python3
"""One browser profile per account, remembered across sessions (engine/accounts.py).

2026-11-20, standoff365/acmeshop: the operator handed over two accounts and the
orchestrator invented `browser-profile-firefox-buyer1`, `browser-state-buyer2.json` and
`.secrets/buyer1-*` by hand. Nothing recorded which file was whose, so the next session
could not reuse them, and a dead token was found only by firing at it.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "engine"))

import accounts as A  # noqa: E402
import lead_queue as LQ  # noqa: E402


def _jwt(exp: float) -> str:
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{seg({'alg': 'HS256'})}.{seg({'exp': int(exp), 'sub': 'u'})}.sig"


def _state(exp_live: float, exp_dead: float) -> dict:
    return {
        "cookies": [
            {"name": "sid", "value": "s3cr3t", "domain": ".shop.test", "path": "/",
             "expires": time.time() + 86400, "httpOnly": True, "secure": True},
            {"name": "pref", "value": "1", "domain": "www.shop.test", "path": "/",
             "expires": -1, "httpOnly": False, "secure": False},
        ],
        "origins": [{"origin": "https://www.shop.test", "localStorage": [
            {"name": "access", "value": json.dumps({"token": _jwt(exp_live)})},
            {"name": "old", "value": _jwt(exp_dead)},
        ]}],
    }


class _Eng(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "Targets"
        self.eng = self.root / "plat" / "prog"
        self.eng.mkdir(parents=True)
        (self.eng / "scope.md").write_text("- *.shop.test\n")
        (self.eng / "identity.json").write_text(json.dumps({"email": "x@y", "role": "user",
                                                            "buyer": {"note": "legacy"}}))
        self._env = dict(os.environ)
        os.environ["CBH_TARGETS_ROOT"] = str(self.root)
        os.environ.pop(A.ACCOUNT_ENV, None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._env)

    def _register(self, name: str, live_h: float = 2, dead_h: float = -1) -> Path:
        d = A.account_dir(self.eng, name)
        d.mkdir(parents=True)
        st = d / A.STATE_FILE
        st.write_text(json.dumps(_state(time.time() + live_h * 3600,
                                        time.time() + dead_h * 3600)))
        A.upsert(self.eng, name, role="user", user="42")
        return st


class Registry(_Eng):
    def test_a_row_lands_beside_the_legacy_keys_without_touching_them(self):
        self._register("buyer1")
        doc = json.loads((self.eng / "identity.json").read_text())
        self.assertEqual("legacy", doc["buyer"]["note"])
        self.assertEqual("x@y", doc["email"])
        self.assertEqual("42", doc["accounts"]["buyer1"]["user"])
        self.assertEqual(0o600, (self.eng / "identity.json").stat().st_mode & 0o777)

    def test_a_bad_name_is_refused(self):
        for bad in ("", "../x", "A B", "x" * 40):
            with self.assertRaises(ValueError):
                A.check_name(bad)

    def test_each_account_gets_its_own_profile(self):
        a, b = A.paths(self.eng, "buyer1", "firefox"), A.paths(self.eng, "buyer2", "firefox")
        self.assertNotEqual(a["profile"], b["profile"])
        self.assertEqual("browser-profile-firefox", a["profile"].name)
        self.assertEqual(self.eng / "accounts" / "buyer1", a["dir"])

    def test_an_adopted_legacy_profile_is_used_where_it_is(self):
        legacy = self.eng / "browser-profile-firefox-buyer1"
        legacy.mkdir()
        A.upsert(self.eng, "buyer1", profile="browser-profile-firefox-buyer1",
                 state="browser-state-buyer1.json")
        p = A.paths(self.eng, "buyer1")
        self.assertEqual(legacy, p["profile"])
        self.assertEqual(self.eng / "browser-state-buyer1.json", p["state"])

    def test_the_queue_counts_registered_accounts(self):
        self._register("admin1")
        A.upsert(self.eng, "admin1", role="admin")
        self.assertIn("admin", LQ.accounts_held(self.eng))


class Export(_Eng):
    def test_the_state_becomes_a_curl_jar_and_a_localstorage_map(self):
        self._register("buyer1")
        counts = A.export(self.eng, "buyer1")
        self.assertEqual({"cookies": 2, "origins": 1, "keys": 2}, counts)
        p = A.paths(self.eng, "buyer1")
        jar = p["cookies"].read_text()
        self.assertIn("#HttpOnly_.shop.test\tTRUE\t/\tTRUE\t", jar)
        self.assertIn("www.shop.test\tFALSE\t/\tFALSE\t0\tpref\t1", jar)
        ls = json.loads(p["localstorage"].read_text())
        self.assertIn("access", ls["https://www.shop.test"])
        for f in (p["cookies"], p["localstorage"]):
            self.assertEqual(0o600, f.stat().st_mode & 0o777)

    def test_curl_reads_the_jar(self):
        self._register("buyer1")
        A.export(self.eng, "buyer1")
        jar = A.paths(self.eng, "buyer1")["cookies"]
        r = subprocess.run(["curl", "-s", "-b", str(jar), "-c", "/dev/null",
                            "--max-time", "1", "http://127.0.0.1:9/"],
                           capture_output=True, text=True)
        self.assertNotIn("malformed", r.stderr.lower())


class Freshness(_Eng):
    def test_a_dead_token_is_named_without_its_value(self):
        self._register("buyer1", live_h=-2, dead_h=-1)
        f = A.freshness(self.eng, "buyer1")
        self.assertEqual(0, f["jwt_live"])
        self.assertEqual("tokens EXPIRED", A.token_text(f))
        line = A.summary_line(self.eng)
        self.assertIn("buyer1", line)
        self.assertIn("EXPIRED", line)
        self.assertNotIn("s3cr3t", line)
        self.assertNotIn("eyJ", line)

    def test_the_soonest_live_token_is_the_one_reported(self):
        self._register("buyer1", live_h=3, dead_h=-1)
        f = A.freshness(self.eng, "buyer1")
        self.assertEqual(1, f["jwt_live"])
        self.assertIn("1 of 2 tokens live, soonest 3.0h", A.token_text(f))

    def test_no_state_is_no_session(self):
        A.upsert(self.eng, "ghost")
        self.assertIn("ghost (user, NO SESSION)", A.summary_line(self.eng))


class TheBrowserLaneOpensTheChosenAccount(_Eng):
    def _storage_state(self, env_extra=None) -> list[str]:
        env = dict(os.environ, CBH_PROJECT="plat/prog", **(env_extra or {}))
        r = subprocess.run([sys.executable, str(REPO / "engine" / "identity.py"),
                            "storage-state", "--with-profile"], capture_output=True,
                           text=True, env=env, cwd=str(self.root), timeout=60)
        return r.stdout.strip().splitlines()

    def test_without_a_choice_the_engagement_profile_is_unchanged(self):
        self._register("buyer1")
        lines = self._storage_state()
        self.assertEqual([str(self.eng / "browser-state.json")], lines)

    def test_use_points_the_lane_at_that_accounts_profile(self):
        self._register("buyer1")
        self._register("buyer2")
        A.set_default(self.eng, "buyer2")
        state, profile = self._storage_state()
        self.assertEqual(str(A.paths(self.eng, "buyer2")["state"]), state)
        self.assertIn("accounts/buyer2/browser-profile", profile)

    def test_the_env_overrides_the_default(self):
        self._register("buyer1")
        self._register("buyer2")
        A.set_default(self.eng, "buyer2")
        state, _ = self._storage_state({A.ACCOUNT_ENV: "buyer1"})
        self.assertIn("accounts/buyer1/", state)

    def test_launched_from_the_repo_root_the_sessions_engagement_is_used(self):
        """2026-11-20: the MCP server starts in the repo root; `cbh accounts use`
        had no effect even after /mcp, because only the cwd was consulted."""
        self._register("mail0")
        A.set_default(self.eng, "mail0")
        mem = Path(self._tmp.name) / "hunt-memory"
        (mem / "sessions").mkdir(parents=True)
        (mem / "sessions" / "mode-s-1.json").write_text(json.dumps(
            {"armed": True, "since": "2026-11-20T00:00:00+00:00", "engagement": "plat/prog"}))
        env = dict(os.environ, CBH_MEMORY_DIR=str(mem), CLAUDE_CODE_SESSION_ID="s-1")
        env.pop("CBH_PROJECT", None)
        r = subprocess.run([sys.executable, str(REPO / "engine" / "identity.py"),
                            "storage-state", "--with-profile"], capture_output=True,
                           text=True, env=env, cwd=self._tmp.name, timeout=60)
        state, profile = r.stdout.strip().splitlines()
        self.assertIn("accounts/mail0/", state)
        self.assertIn("accounts/mail0/browser-profile", profile)

    def test_an_unknown_account_falls_back_rather_than_breaking_the_launch(self):
        lines = self._storage_state({A.ACCOUNT_ENV: "nobody"})
        self.assertEqual([str(self.eng / "browser-state.json")], lines)


class Cli(_Eng):
    def test_list_and_paths_run_through_cbh(self):
        self._register("buyer1")
        env = dict(os.environ)
        r = subprocess.run([sys.executable, "-m", "cbh.cli", "accounts", "list", "plat/prog"],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=120)
        self.assertEqual(0, r.returncode, r.stderr)
        self.assertIn("buyer1", r.stdout)


class NamesAndTheLoginPageAreRemembered(_Eng):
    def test_the_next_name_follows_the_existing_ones(self):
        self.assertEqual("acct1", A.next_name(self.eng))
        self.assertEqual("seller1", A.next_name(self.eng, "seller"))
        A.upsert(self.eng, "buyer1")
        A.upsert(self.eng, "buyer2")
        self.assertEqual("buyer3", A.next_name(self.eng))
        self.assertEqual("admin1", A.next_name(self.eng, "admin"))

    def test_the_login_page_is_given_once(self):
        self.assertEqual(("", ""), A.remembered_login(self.eng))
        A.upsert(self.eng, "buyer1", login_url="https://www.shop.test/login",
                 login_cookie="sid", logged_in="2026-11-20T10:00:00+00:00")
        self.assertEqual(("https://www.shop.test/login", "sid"), A.remembered_login(self.eng))

    def test_login_without_a_known_page_refuses_before_opening_anything(self):
        rc = A.login(self.eng, "", "")
        self.assertEqual(2, rc)
        self.assertEqual({}, A.registry(self.eng))


class TheHandoverPhraseOpensTheProcedure(_Eng):
    HOOK = REPO / "scripts" / "hunt-arm.py"

    def _hook(self, prompt: str, cwd: Path) -> str:
        mem = Path(self._tmp.name) / "hunt-memory"
        mem.mkdir(exist_ok=True)
        env = dict(os.environ, CBH_MEMORY_DIR=str(mem), CBH_CAIDO_AUTOSTART="off")
        env.pop("CBH_PROJECT", None)
        r = subprocess.run([sys.executable, str(self.HOOK)],
                           input=json.dumps({"session_id": "acct-hook", "prompt": prompt,
                                             "cwd": str(cwd)}),
                           capture_output=True, text=True, env=env, cwd=str(cwd), timeout=60)
        self.assertEqual(0, r.returncode, r.stderr)
        return r.stdout

    def test_two_accounts_inside_an_engagement_gets_the_procedure(self):
        out = self._hook("вот у меня два аккаунта давай я введу данные", self.eng)
        self.assertIn("ACCOUNT HANDOVER", out)
        self.assertIn("cbh accounts login --program plat/prog --url", out)
        self.assertIn("run_in_background", out)
        self.assertNotIn("HUNT MODE ARMED", out, "a handover is not a hunting order")

    def test_a_remembered_login_page_drops_the_url_flag(self):
        A.upsert(self.eng, "buyer1", login_url="https://www.shop.test/login")
        out = self._hook("есть второй аккаунт", self.eng)
        self.assertIn("cbh accounts login --program plat/prog`", out)
        self.assertIn("Already registered: ACCOUNTS 1: buyer1", out)

    def test_negations_hypotheticals_and_questions_say_nothing(self):
        for prompt in ("у меня нет второго аккаунта", "не у меня нету селлер аккаунта",
                       "если я ему даю несколько аккаунтов, сделай профили",
                       "как работает аккаунт гейт?", "посмотри логи аккаунта"):
            with self.subTest(prompt=prompt):
                self.assertNotIn("ACCOUNT HANDOVER", self._hook(prompt, self.eng))

    def test_outside_an_engagement_it_says_nothing(self):
        outside = Path(self._tmp.name) / "elsewhere"
        outside.mkdir()
        self.assertNotIn("ACCOUNT HANDOVER", self._hook("у меня два аккаунта", outside))


if __name__ == "__main__":
    unittest.main()
