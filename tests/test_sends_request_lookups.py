"""sends_request: asking whether a sender is installed is not sending; a sender by path is.

2026-11-30: the crew gate denied the orchestrator a toolstand check
(`command -v dnsx >/dev/null && echo "dnsx: present"`), zero packets. The replay of
51 141 historical commands also showed the opposite gap: `/…/scripts/bbcurl -s https://…`
and `B=/…/bbcurl; $B …` were never recognised, and were caught only when a `which bbcurl`
happened to sit earlier on the same line.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from skill_signals import sends_request  # noqa: E402


class Lookups(unittest.TestCase):
    def test_lookups_and_versions_do_not_send(self):
        for c in ['grep -in "whois" skills/x.md | head -5; command -v whois || echo no; '
                  'command -v dnsx >/dev/null && echo "dnsx: present"',
                  "which nuclei", "type -a httpx", "nuclei -version", "ffuf -V 2>&1 | head -1",
                  "httpx --help | head", "man curl", "readlink -f $(which bbcurl)",
                  'head -5 "$(command -v bbcurl)"', "/usr/bin/curl --version",
                  "cat scripts/bbcurl", "grep -n x scripts/bbcurl | head",
                  "B=/h/scripts/bbcurl; echo $B"]:
            self.assertFalse(sends_request(c), c)

    def test_real_senders_still_send(self):
        for c in ["which curl && curl https://x.example/", "katana -u https://x.example -d 2",
                  "CBH_PROJECT=a bbcurl -s https://x.example/", "dnsx -l hosts.txt -resp",
                  "curl https://x.example/ -o y; which jq"]:
            self.assertTrue(sends_request(c), c)

    def test_senders_by_path_and_by_variable(self):
        for c in ["/home/x/scripts/bbcurl -s https://a",
                  "CBH_PROJECT=a timeout 30 ./scripts/bbcurl -s https://a",
                  "for h in a b; do ~/bin/curl https://$h; done",
                  "B=/home/x/scripts/bbcurl; $B -s https://a",
                  'B="/h/scripts/bbcurl"; for u in a b; do "$B" -s $u; done']:
            self.assertTrue(sends_request(c), c)


if __name__ == "__main__":
    unittest.main()
