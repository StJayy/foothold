"""Tests for the version-check cut. Run with:  python -m unittest -v

Builds CVEs with affected ranges by hand (no network) and checks that the
ones that don't apply to the service version are dropped, while affected and
can't-tell flaws are kept.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.nmap_parse import parse_file  # noqa: E402
from foothold.identify import identify_all  # noqa: E402
from foothold.baseline import Cve  # noqa: E402
from foothold.match import Applicability, VersionRange  # noqa: E402
from foothold.screen import screen  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample_scan.nmap")


class TestScreen(unittest.TestCase):
    def setUp(self):
        self.idents = identify_all(parse_file(FIXTURE))

    def test_drops_false_positive_keeps_the_rest(self):
        # port 22 is OpenSSH 4.7p1 in the fixture
        cves = [
            Cve("CVE-AFFECTED", 7.0, "HIGH", "applies",
                ranges=[VersionRange(exact="4.7p1")]),
            Cve("CVE-OLD", 10.0, "CRITICAL", "only 1.2.27",
                ranges=[VersionRange(exact="1.2.27")]),
            Cve("CVE-NOVER", 5.0, "MEDIUM", "no version pinned", ranges=[]),
        ]
        kept = screen(self.idents, {22: cves})
        ids = [f.cve.id for f in kept[22]]
        self.assertEqual(ids, ["CVE-AFFECTED", "CVE-NOVER"])  # CVE-OLD dropped

    def test_applicability_labels(self):
        cves = [
            Cve("CVE-AFFECTED", 7.0, "HIGH", "", ranges=[VersionRange(exact="4.7p1")]),
            Cve("CVE-NOVER", 5.0, "MEDIUM", "", ranges=[]),
        ]
        kept = {f.cve.id: f.applicability for f in screen(self.idents, {22: cves})[22]}
        self.assertIs(kept["CVE-AFFECTED"], Applicability.AFFECTED)
        self.assertIs(kept["CVE-NOVER"], Applicability.UNKNOWN)

    def test_cuts_a_long_noisy_list_down(self):
        # 20 old flaws for versions this box isn't running, 1 that applies
        noise = [Cve(f"CVE-OLD-{i}", 9.0, "", "",
                     ranges=[VersionRange(exact=f"1.{i}.0")]) for i in range(20)]
        real = Cve("CVE-REAL", 10.0, "CRITICAL", "",
                   ranges=[VersionRange(exact="4.7p1")])
        kept = screen(self.idents, {22: noise + [real]})
        self.assertEqual(len(kept[22]), 1)
        self.assertEqual(kept[22][0].cve.id, "CVE-REAL")

    def test_empty_when_all_dropped(self):
        cves = [Cve("CVE-X", 9.0, "", "", ranges=[VersionRange(exact="0.0.1")])]
        kept = screen(self.idents, {22: cves})
        self.assertEqual(kept[22], [])


if __name__ == "__main__":
    unittest.main()
