"""Tests for the local evidence feeds. Run with:  python -m unittest -v

The store reads small fixture files under fixtures/feeds and never downloads
anything, so these are fast and need no network.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.feeds import FeedStore, FEEDS  # noqa: E402

FEED_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "feeds")


class TestFeedLookups(unittest.TestCase):
    def setUp(self):
        self.store = FeedStore(feed_dir=FEED_DIR)

    def test_all_fixture_feeds_present(self):
        self.assertEqual(self.store.missing(), [])

    def test_kev_known_and_ransomware_flag(self):
        samba = self.store.known_exploited("CVE-2007-2447")
        self.assertIsNotNone(samba)
        self.assertTrue(samba.ransomware)
        self.assertEqual(samba.date_added, "2022-03-25")

        vsftpd = self.store.known_exploited("CVE-2011-2523")
        self.assertIsNotNone(vsftpd)
        self.assertFalse(vsftpd.ransomware)

    def test_kev_unknown_is_none(self):
        self.assertIsNone(self.store.known_exploited("CVE-9999-0000"))

    def test_epss_parsed_and_comment_line_skipped(self):
        self.assertAlmostEqual(self.store.epss("CVE-2011-2523"), 0.97253)
        self.assertIsNone(self.store.epss("CVE-9999-0000"))

    def test_exploitdb_two_ids_for_one_cve(self):
        self.assertEqual(self.store.exploitdb("CVE-2011-2523"), ["17491", "9999"])

    def test_exploitdb_ignores_non_cve_codes(self):
        # the samba row carries CVE-2007-2447;OSVDB-34700 - only the CVE counts
        self.assertEqual(self.store.exploitdb("CVE-2007-2447"), ["16320"])
        # a row whose only code is OSVDB maps to no CVE at all
        self.assertEqual(self.store.exploitdb("OSVDB-99999"), [])

    def test_metasploit_fields(self):
        mods = self.store.metasploit("CVE-2011-2523")
        self.assertEqual(len(mods), 1)
        m = mods[0]
        self.assertEqual(m.fullname, "exploit/unix/ftp/vsftpd_234_backdoor")
        self.assertEqual(m.rank, 600)
        self.assertEqual(m.rank_name, "excellent")
        self.assertEqual(m.type, "exploit")
        self.assertFalse(m.post_auth)

    def test_metasploit_skips_modules_without_cve(self):
        # the auxiliary module has no references and must not appear anywhere
        for mods in (self.store.metasploit("CVE-2011-2523"),
                     self.store.metasploit("CVE-2007-2447")):
            self.assertTrue(all(
                m.fullname != "auxiliary/scanner/ftp/anonymous" for m in mods))

    def test_lookup_is_case_insensitive(self):
        self.assertIsNotNone(self.store.known_exploited("cve-2007-2447"))

    def test_evidence_aggregates_every_feed(self):
        ev = self.store.evidence("CVE-2011-2523")
        self.assertIsNotNone(ev.kev)
        self.assertAlmostEqual(ev.epss, 0.97253)
        self.assertEqual(ev.exploitdb_ids, ["17491", "9999"])
        self.assertEqual(len(ev.msf_modules), 1)
        self.assertTrue(ev.has_public_exploit)

    def test_evidence_for_many(self):
        evs = self.store.evidence_for(["CVE-2011-2523", "CVE-9999-0000"])
        self.assertTrue(evs["CVE-2011-2523"].has_public_exploit)
        self.assertFalse(evs["CVE-9999-0000"].has_public_exploit)


class TestMissingFeedsDegrade(unittest.TestCase):
    """With nothing downloaded, lookups return no evidence instead of failing."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = FeedStore(feed_dir=self.tmp)

    def test_missing_lists_every_feed(self):
        self.assertEqual(set(self.store.missing()), set(FEEDS))

    def test_lookups_return_empty(self):
        self.assertIsNone(self.store.known_exploited("CVE-2011-2523"))
        self.assertIsNone(self.store.epss("CVE-2011-2523"))
        self.assertEqual(self.store.exploitdb("CVE-2011-2523"), [])
        self.assertEqual(self.store.metasploit("CVE-2011-2523"), [])

    def test_evidence_has_no_exploit(self):
        self.assertFalse(self.store.evidence("CVE-2011-2523").has_public_exploit)


if __name__ == "__main__":
    unittest.main()
