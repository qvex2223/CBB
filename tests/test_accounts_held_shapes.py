"""A credential-less identity.json entry must not manufacture a held account.

`cbh leads` printed `accounts held: user` for standoff365/paywallet in the same minute as
`cbh accounts list` printed `no accounts registered for paywallet`: the engagement's
identity.json carries its accounts as a LIST, which `engine/accounts.py` `registry()` does
not read, while `lead_queue.accounts_held` unwrapped the dict form only and then graded the
document's own envelope (status "ready", no "role") through its `or "user"` default. The
queue counted account-blocked leads as waiting on a credential nothing stands behind.
"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "engine"))
import accounts as A  # noqa: E402
import lead_queue as LQ  # noqa: E402


class AccountsHeldShapes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.eng = pathlib.Path(self.tmp.name) / "plat" / "prog"
        (self.eng / "primitives").mkdir(parents=True)
        self.addCleanup(self.tmp.cleanup)

    def _identity(self, doc: dict) -> None:
        (self.eng / "identity.json").write_text(json.dumps(doc), encoding="utf-8")

    def test_a_list_accounts_member_with_no_session_holds_nothing(self):
        # The paywallet shape, synthetic: an envelope with credentials for a signup that was
        # refused, and labelled rows in a LIST with no session behind any of them.
        self._identity({
            "status": "ready", "project": "prog", "email": "throwaway@example.com",
            "password": "synthetic-not-a-credential", "storage_state": "browser-state.json",
            "accounts": [
                {"label": "signup-attempt", "email": "a@example.com",
                 "password": "synthetic", "notes": "NO ACCOUNT EXISTS"},
                {"label": "mint-attempt", "role": "NONE — no account exists",
                 "email": "b@example.com", "password": "synthetic"},
            ],
        })
        self.assertEqual(set(), LQ.accounts_held(self.eng))
        # and the queue agrees with the ledger, which reads the dict form only
        self.assertEqual({}, A.registry(self.eng))

    def test_a_list_row_with_a_session_keeps_the_engagements_old_reading(self):
        # Deliberately narrow: where one list row DOES have a session behind it the
        # engagement really holds something, and this fix changes nothing there (the
        # intigriti/pwmanager shape). Re-labelling that case moves its own queue, which is
        # the operator's decision, not this bug's.
        self._identity({"status": "signed-in-browser", "accounts": [
            {"role": "owner-trial", "host": "my.example.com", "signed_in": "2026-11-17"}]})
        self.assertEqual({"user"}, LQ.accounts_held(self.eng))

    def test_a_dict_registry_row_still_counts_and_so_does_the_envelope(self):
        self._identity({"status": "ready", "accounts": {
            "buyer1": {"role": "buyer", "login_cookie": "sid"},
            "admin1": {"login_cookie": "sid"}}})
        # a named row with no role defaults to `user`, exactly as `cbh accounts list` prints it
        self.assertEqual({"user", "buyer"}, LQ.accounts_held(self.eng))

    def test_an_envelope_with_no_accounts_member_is_unchanged(self):
        self._identity({"status": "ready", "email": "a@example.com"})
        self.assertEqual({"user"}, LQ.accounts_held(self.eng))
        self._identity({"status": "ready", "accounts": []})
        self.assertEqual({"user"}, LQ.accounts_held(self.eng))
        self._identity({"role": "patient", "status": "ready"})
        self.assertEqual({"patient"}, LQ.accounts_held(self.eng))

    def test_a_dead_row_is_not_held(self):
        self._identity({"status": "ready", "accounts": [
            {"role": "seller", "login_cookie": "sid", "status": "dead"}]})
        self.assertEqual(set(), LQ.accounts_held(self.eng))


if __name__ == "__main__":
    unittest.main()
