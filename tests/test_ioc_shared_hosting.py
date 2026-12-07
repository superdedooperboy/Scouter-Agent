#!/usr/bin/env python3
"""A domain-level indicator on shared hosting is dropped; the exact URL still matches.

URLhaus lists malicious URLs and the agent derives a domain indicator from each one's host. When that
host is shared (a Google Docs export node, GitHub raw files, a Discord or Dropbox attachment host),
the derived domain would flag every unrelated download from the platform. Same file in both agents.

Pure stdlib. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


class NoSecrets:
    keychain = False

    def get(self, *_a):
        return None

    def set(self, *_a):
        return None

    def backend_for(self, *_a):
        return None


def feeds():
    d = tempfile.mkdtemp()
    f = agent.IOCFeeds(enabled=False, config_file=os.path.join(d, "c.json"), cache_file=os.path.join(d, "x.json"),
                       custom_file=os.path.join(d, "u.json"), secrets=NoSecrets())
    bad = "https://doc-08-ao-docstext.googleusercontent.com/export/abc/def?format=pdf&id=EVIL"
    f._install("urlhaus", agent.parse_urlhaus_csv(
        '1,2026-12-01,"%s",online,,malware_download,,x,y\n'
        '2,2026-12-01,"http://evil-payload.example/a.exe",online,,malware_download,,x,y\n'
        '3,2026-12-01,"https://raw.githubusercontent.com/bad/repo/main/stage2.sh",online,,,,x,y\n' % bad),
        persist=False)
    return f, bad


class SharedHosting(unittest.TestCase):
    def test_which_hosts_are_shared(self):
        S = agent.ioc_shared_host
        self.assertTrue(S("doc-08-ao-docstext.googleusercontent.com"))
        self.assertTrue(S("RAW.githubusercontent.com."))
        self.assertTrue(S("download1234.mediafire.com"))
        self.assertFalse(S("evil-payload.example"))
        self.assertFalse(S("notgoogleusercontent.com"))
        self.assertFalse(S(""))

    def test_an_unrelated_file_on_the_same_shared_host_does_not_match(self):
        f, bad = feeds()
        mine = "https://doc-08-ao-docstext.googleusercontent.com/export/zzz/yyy?format=pdf&id=MY-RESUME"
        self.assertEqual(f.match_url(mine), [])
        self.assertEqual(f.match_url("https://raw.githubusercontent.com/me/dotfiles/main/install.sh"), [])

    def test_the_listed_url_itself_still_matches(self):
        f, bad = feeds()
        self.assertEqual([h["feed"] for h in f.match_url(bad)], ["urlhaus"])

    def test_a_dedicated_bad_host_still_matches_by_domain(self):
        f, _ = feeds()
        self.assertEqual([h["feed"] for h in f.match_url("http://evil-payload.example/other.bin")], ["urlhaus"])

    def test_a_cached_feed_is_cleaned_on_load(self):
        """Indicators cached before this change are filtered too: the filter runs at install."""
        f, _ = feeds()
        self.assertNotIn("doc-08-ao-docstext.googleusercontent.com", f.idx["domain"])
        self.assertIn("evil-payload.example", f.idx["domain"])


if __name__ == "__main__":
    unittest.main()
