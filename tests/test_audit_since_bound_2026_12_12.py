"""A --since bound must be compared as a TIME, not as text.

2026-12-12: a lane built `--since` from `date -u +%Y-%m-%dT%H:%M:%SZ` and
`cbh audit … --count` reported 34 rows for 36 fired requests. The rows were all
there; `match()` compared `timestamp < since` as strings, and "Z" sorts after
".", so every row inside the bound's own second looked earlier than the bound.
The worker could not tell that from an audit trail that was under-recording,
which is exactly the question an audit has to be able to answer.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
import audit_query  # noqa: E402

ROW = "2026-12-12T01:33:45.637563+00:00"


class SinceBoundIsATime(unittest.TestCase):
    def test_a_z_suffixed_bound_keeps_rows_in_its_own_second(self):
        # The regression: this returned True while the row is 0.6 s LATER.
        self.assertFalse(audit_query._before(ROW, "2026-12-12T01:33:45Z"))

    def test_an_earlier_row_is_still_earlier(self):
        self.assertTrue(audit_query._before("2026-12-12T01:33:44.000000+00:00",
                                            "2026-12-12T01:33:45Z"))

    def test_the_same_bound_without_z_agrees(self):
        self.assertFalse(audit_query._before(ROW, "2026-12-12T01:33:45"))

    def test_an_offset_bound_is_converted_not_compared_as_text(self):
        # 06:33:45+05:00 is 01:33:45Z, so it is NOT before 01:40Z.
        self.assertTrue(audit_query._before("2026-12-12T06:33:45+05:00",
                                            "2026-12-12T01:40:00Z"))
        self.assertFalse(audit_query._before("2026-12-12T06:33:45+05:00",
                                             "2026-12-12T01:00:00Z"))

    def test_a_partial_bound_still_behaves_as_a_prefix(self):
        self.assertTrue(audit_query._before("2026-12-11T23:00:00+00:00", "2026-12-12"))
        self.assertFalse(audit_query._before(ROW, "2026-12-12"))

    def test_an_unparseable_value_falls_back_to_string_order(self):
        self.assertFalse(audit_query._before("garbage", "2026-12-12T01:33:45Z"))
        self.assertIsNone(audit_query._ts("not-a-time"))
        self.assertIsNone(audit_query._ts(""))

    def test_until_is_inclusive_of_nothing_past_the_bound(self):
        class A:
            engagement = source = needle = ""
            since = ""
            until = "2026-12-12T01:33:45Z"
        self.assertFalse(audit_query.match({"timestamp": ROW}, A))
        self.assertTrue(audit_query.match({"timestamp": "2026-12-12T01:33:44+00:00"}, A))


if __name__ == "__main__":
    unittest.main()
