"""Tests for the foothold ranking. Run with:  python -m unittest -v

score_finding is checked with hand-built evidence; rank() is checked against
the feed fixtures. No network.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.baseline import Cve  # noqa: E402
from foothold.feeds import Evidence, FeedStore, KevEntry, MsfModule  # noqa: E402
from foothold.match import Applicability  # noqa: E402
from foothold.screen import Finding  # noqa: E402
from foothold.rank import not_a_way_in, rank, score_finding  # noqa: E402

FEED_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "feeds")


def finding(cve_id, cvss=5.0, applic=Applicability.AFFECTED):
    return Finding(Cve(cve_id, cvss, "", "", []), applic)


def msf(rank_, post_auth=False, mtype="exploit", default_credential=False):
    return MsfModule("exploit/x", rank_, mtype, post_auth, default_credential)


class TestScoreFinding(unittest.TestCase):
    def test_reliable_no_login_exploit_scores_high(self):
        ev = Evidence("CVE-X", msf_modules=[msf(600, post_auth=False)])
        score, reasons = score_finding(finding("CVE-X"), ev)
        self.assertGreater(score, 50)
        self.assertIn("Metasploit module (excellent)", reasons)
        self.assertIn("no login needed", reasons)

    def test_login_required_scores_below_no_login(self):
        f = finding("CVE-X")
        no_login = score_finding(f, Evidence("CVE-X", msf_modules=[msf(600, False)]))[0]
        login = score_finding(f, Evidence("CVE-X", msf_modules=[msf(600, True)]))[0]
        self.assertGreater(no_login, login)

    def test_kev_and_ransomware_add_weight(self):
        f = finding("CVE-X")
        plain = score_finding(f, Evidence("CVE-X"))[0]
        kev = score_finding(f, Evidence(
            "CVE-X", kev=KevEntry("CVE-X", "2022-01-01", ransomware=True)))
        self.assertGreater(kev[0], plain)
        self.assertIn("used by ransomware", kev[1])

    def test_exploitdb_used_when_no_msf(self):
        ev = Evidence("CVE-X", exploitdb_ids=["17491"])
        _, reasons = score_finding(finding("CVE-X"), ev)
        self.assertTrue(any("Exploit-DB" in r for r in reasons))

    def test_unknown_version_is_penalised(self):
        ev = Evidence("CVE-X", msf_modules=[msf(600)])
        affected = score_finding(finding("CVE-X", applic=Applicability.AFFECTED), ev)[0]
        unknown = score_finding(finding("CVE-X", applic=Applicability.UNKNOWN), ev)
        self.assertGreater(affected, unknown[0])
        self.assertIn("version not confirmed", unknown[1])

    def test_local_flaw_is_penalised_and_flagged(self):
        # a local privilege escalation is not a way IN: it must score below the
        # same flaw reachable over the network, and say why.
        remote = finding("CVE-X")
        local = finding("CVE-Y")
        local.cve.attack_vector = "LOCAL"
        ev = Evidence("CVE", msf_modules=[msf(600, post_auth=False)])
        s_remote = score_finding(remote, ev)[0]
        s_local, reasons = score_finding(local, ev)
        self.assertLess(s_local, s_remote)
        self.assertTrue(any("local" in r.lower() for r in reasons))

    def test_outage_and_user_flaws_score_below_a_way_in(self):
        ev = Evidence("CVE", msf_modules=[msf(600, post_auth=False)])
        way_in = score_finding(finding("CVE-X"), ev)[0]
        for flag in ("outage_only", "needs_user"):
            f = finding("CVE-Y")
            setattr(f.cve, flag, True)
            score, reasons = score_finding(f, ev)
            self.assertEqual(score, way_in - 30.0, flag)
            self.assertIn(not_a_way_in(f.cve), reasons)

    def test_no_evidence_scores_near_zero(self):
        score, reasons = score_finding(finding("CVE-X", cvss=0.0), Evidence("CVE-X"))
        self.assertEqual(reasons, [])
        self.assertEqual(score, 0.0)


class TestRankOrdering(unittest.TestCase):
    def setUp(self):
        self.store = FeedStore(feed_dir=FEED_DIR)

    def test_evidence_beats_raw_cvss(self):
        # CVE-2011-2523 (real: msf + kev + epss) must outrank a higher-CVSS
        # flaw that the feeds know nothing about.
        findings = {21: [
            finding("CVE-9999-0000", cvss=9.9),          # noise, no evidence
            finding("CVE-2011-2523", cvss=9.8),          # the real backdoor
        ]}
        ranked = self.store and rank(findings, self.store)
        ids = [rf.cve.id for rf in ranked[21]]
        self.assertEqual(ids[0], "CVE-2011-2523")
        self.assertEqual(ids[1], "CVE-9999-0000")

    def test_reasons_are_attached(self):
        ranked = rank({139: [finding("CVE-2007-2447", cvss=6.0)]}, self.store)
        top = ranked[139][0]
        self.assertIn("Metasploit module (excellent)", top.reasons)
        self.assertIn("in CISA KEV (exploited in the wild)", top.reasons)
        self.assertIn("used by ransomware", top.reasons)


if __name__ == "__main__":
    unittest.main()
