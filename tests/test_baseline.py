"""Tests for the plain CVE list. Run with:  python -m unittest -v

A fake CveSource stands in for NVD, so these are fast and need no network.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.nmap_parse import parse_file, parse_scan  # noqa: E402
from foothold.identify import identify_all  # noqa: E402
from foothold.baseline import baseline, Cve, _paginate, _parse_nvd  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample_scan.nmap")


def fake_source(table):
    """Build a CveSource that answers from a dict keyed by (vendor, product)."""
    def source(vendor, product, version, part="a"):
        return list(table.get((vendor, product), []))
    return source


class TestPaginate(unittest.TestCase):
    """NVD returns results in pages; _paginate walks startIndex to the end."""

    def test_collects_every_page_in_order(self):
        pages = {
            0: {"totalResults": 3, "resultsPerPage": 2,
                "vulnerabilities": [{"cve": {"id": "A"}}, {"cve": {"id": "B"}}]},
            2: {"totalResults": 3, "resultsPerPage": 2,
                "vulnerabilities": [{"cve": {"id": "C"}}]},
        }
        seen = []

        def fetch(start):
            seen.append(start)
            return pages[start]

        vulns = _paginate(fetch)
        self.assertEqual(seen, [0, 2])  # asked for both pages, no more
        self.assertEqual([v["cve"]["id"] for v in vulns], ["A", "B", "C"])

    def test_single_page(self):
        def fetch(start):
            return {"totalResults": 1, "resultsPerPage": 2000,
                    "vulnerabilities": [{"cve": {"id": "A"}}]}
        self.assertEqual(len(_paginate(fetch)), 1)

    def test_no_results(self):
        def fetch(start):
            return {"totalResults": 0, "resultsPerPage": 0, "vulnerabilities": []}
        self.assertEqual(_paginate(fetch), [])


class TestCpePart(unittest.TestCase):
    def test_os_product_is_queried_as_o(self):
        # a Windows OS lives under an :o: CPE; the query must say so
        from foothold.identify import identify
        from foothold.nmap_parse import parse_scan
        seen = {}

        def source(vendor, product, version, part="a"):
            seen[product] = part
            return []

        ident = identify(parse_scan(
            "445/tcp open microsoft-ds Microsoft Windows Server 2008 "
            "R2 - 2012 microsoft-ds")[0])
        baseline([ident], source)
        self.assertEqual(seen["windows_server_2008"], "o")


class TestParseNvd(unittest.TestCase):
    def test_reads_attack_vector(self):
        cvss = {"baseScore": 7.8, "baseSeverity": "HIGH", "attackVector": "LOCAL"}
        cve_obj = {
            "id": "CVE-L",
            "descriptions": [{"lang": "en", "value": "a local flaw"}],
            "metrics": {"cvssMetricV31": [{"cvssData": cvss}]},
            "configurations": [],
        }
        payload = {"vulnerabilities": [{"cve": cve_obj}]}
        cve = _parse_nvd(payload, "apache", "http_server")[0]
        self.assertEqual(cve.attack_vector, "LOCAL")

    def _parse(self, metrics):
        payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-X", "metrics": metrics, "configurations": []}}]}
        return _parse_nvd(payload, "f5", "nginx")[0]

    def test_reads_outage_only(self):
        def cvss(c, i, a):
            return {"cvssMetricV31": [{"cvssData": {
                "baseScore": 7.5, "confidentialityImpact": c,
                "integrityImpact": i, "availabilityImpact": a}}]}
        self.assertTrue(self._parse(cvss("NONE", "NONE", "HIGH")).outage_only)
        self.assertFalse(self._parse(cvss("HIGH", "NONE", "HIGH")).outage_only)
        self.assertFalse(self._parse({}).outage_only)

    def test_reads_user_interaction_in_v3_and_v2(self):
        v3 = {"cvssMetricV31": [{"cvssData": {"userInteraction": "REQUIRED"}}]}
        v2 = {"cvssMetricV2": [{"cvssData": {},
                                "userInteractionRequired": True}]}
        self.assertTrue(self._parse(v3).needs_user)
        self.assertTrue(self._parse(v2).needs_user)
        self.assertFalse(self._parse({}).needs_user)


class TestBaseline(unittest.TestCase):
    def setUp(self):
        self.idents = identify_all(parse_file(FIXTURE))
        # baseline keys by (host, proto, port); map the ports we assert on
        self.k = {i.service.port: i.service.key for i in self.idents}

    def test_lists_cves_for_known_services(self):
        table = {
            ("vsftpd_project", "vsftpd"): [
                Cve("CVE-2011-2523", 10.0, "CRITICAL", "backdoor"),
                Cve("CVE-2021-3618", 7.4, "HIGH", "alpaca"),
            ],
            ("samba", "samba"): [Cve("CVE-2007-2447", 6.0, "MEDIUM", "usermap")],
        }
        found = baseline(self.idents, fake_source(table))
        self.assertEqual(len(found[self.k[21]]), 2)      # vsftpd
        self.assertEqual(len(found[self.k[445]]), 1)     # Samba

    def test_sorted_by_cvss_desc(self):
        table = {("vsftpd_project", "vsftpd"): [
            Cve("CVE-A", 7.4, "HIGH", ""),
            Cve("CVE-B", 10.0, "CRITICAL", ""),
            Cve("CVE-C", None, "", ""),
        ]}
        found = baseline(self.idents, fake_source(table))
        ids = [c.id for c in found[self.k[21]]]
        self.assertEqual(ids, ["CVE-B", "CVE-A", "CVE-C"])

    def test_unknown_services_skipped(self):
        # a service with no vendor/product has nothing to look up and is skipped
        idents = identify_all(parse_scan(
            "Nmap scan report for h\n"
            "21/tcp   open ftp          vsftpd 2.3.4\n"
            "9999/tcp open some-service UnknownThing 1.0\n"))
        found = baseline(idents, fake_source({("vsftpd_project", "vsftpd"): []}))
        ports = {key[2] for key in found}
        self.assertIn(21, ports)       # known: present even with no CVEs
        self.assertNotIn(9999, ports)  # unknown: skipped

    def test_one_program_on_two_ports_is_counted_once(self):
        # the fixture has Samba on both 139 and 445
        found = baseline(self.idents, fake_source({("samba", "samba"): [
            Cve("CVE-2007-2447", 6.0, "MEDIUM", "usermap")]}))
        listed = [c.id for cves in found.values() for c in cves]
        self.assertEqual(listed, ["CVE-2007-2447"])

    def test_flaw_filed_under_a_neighbour_goes_to_its_own_program(self):
        # NVD files distcc's CVE-2004-2687 under samba:samba
        idents = identify_all(parse_scan(
            "Nmap scan report for h\n"
            "445/tcp  open netbios-ssn Samba smbd 3.0.20\n"
            "3632/tcp open distccd     distccd v1 ((GNU) 4.2.4)\n"))
        found = baseline(idents, fake_source({("samba", "samba"): [
            Cve("CVE-2004-2687", 9.3, "HIGH", "distcc 2.x, as used in XCode"),
            Cve("CVE-2007-2447", 6.0, "MEDIUM", "The MS-RPC functionality"),
        ]}))
        ids = {key[2]: [c.id for c in cves] for key, cves in found.items()}
        self.assertEqual(ids, {445: ["CVE-2007-2447"], 3632: ["CVE-2004-2687"]})

    def test_naive_list_is_long_and_undifferentiated(self):
        # The whole point: it hands back everything, high and low together.
        many = [Cve(f"CVE-X-{i}", float(i % 11), "", "") for i in range(90)]
        found = baseline(self.idents, fake_source({("samba", "samba"): many}))
        self.assertEqual(len(found[self.k[445]]), 90)


if __name__ == "__main__":
    unittest.main()
