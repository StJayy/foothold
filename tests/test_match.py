"""Tests for the version-match engine. Run with:  python -m unittest -v

Pure logic, no network. Covers the headline case: OpenSSH 4.7p1 against a
flaw that only affected 1.2.27 must read NOT_AFFECTED.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.match import (  # noqa: E402
    Applicability, VersionRange, applicability, assess, banner_platforms,
    is_generic_version,
    normalize_version, parse_ranges, version_in_range,
)


class TestNormalize(unittest.TestCase):
    def test_strips_distro(self):
        self.assertEqual(normalize_version("3.0.20-Debian"), "3.0.20")

    def test_keeps_patch_letter(self):
        self.assertEqual(normalize_version("4.7p1"), "4.7p1")

    def test_empty(self):
        self.assertEqual(normalize_version(""), "")


class TestVersionInRange(unittest.TestCase):
    def test_exact_match(self):
        r = VersionRange(exact="2.3.4")
        self.assertTrue(version_in_range("2.3.4", r))
        self.assertFalse(version_in_range("2.3.5", r))

    def test_exact_old_flaw_does_not_match_new_version(self):
        # the headline false positive: openssh 1.2.27 flaw vs 4.7p1
        r = VersionRange(exact="1.2.27")
        self.assertFalse(version_in_range("4.7p1", r))

    def test_bounded_range_inclusive_start_exclusive_end(self):
        r = VersionRange(start="3.0.0", start_inclusive=True,
                         end="3.0.25", end_inclusive=False)
        self.assertTrue(version_in_range("3.0.0", r))     # start, inclusive
        self.assertTrue(version_in_range("3.0.20", r))    # inside
        self.assertFalse(version_in_range("3.0.25", r))   # end, exclusive
        self.assertFalse(version_in_range("2.9.9", r))    # below
        self.assertFalse(version_in_range("3.1.0", r))    # above

    def test_patch_letter_orders_after_base(self):
        # 4.7p1 must sort after 4.7 (the patch is later)
        r = VersionRange(start="4.7", start_inclusive=False, end=None)
        self.assertTrue(version_in_range("4.7p1", r))
        self.assertFalse(version_in_range("4.7", r))      # equals start, excl

    def test_no_bounds_no_exact_matches_everything(self):
        r = VersionRange()
        self.assertTrue(version_in_range("9.9.9", r))

    def test_empty_version_never_matches(self):
        self.assertFalse(version_in_range("", VersionRange(exact="1.0")))


class TestApplicability(unittest.TestCase):
    def test_affected(self):
        ranges = [VersionRange(exact="2.3.4")]
        self.assertIs(applicability("2.3.4", ranges), Applicability.AFFECTED)

    def test_not_affected_when_ranges_exist_but_none_match(self):
        ranges = [VersionRange(exact="1.2.27")]
        self.assertIs(applicability("4.7p1", ranges), Applicability.NOT_AFFECTED)

    def test_unknown_without_ranges(self):
        self.assertIs(applicability("4.7p1", []), Applicability.UNKNOWN)

    def test_unknown_without_version(self):
        self.assertIs(applicability("", [VersionRange(exact="1.0")]),
                      Applicability.UNKNOWN)

    def test_affected_if_any_range_matches(self):
        ranges = [VersionRange(exact="1.2.27"), VersionRange(exact="4.7p1")]
        self.assertIs(applicability("4.7p1", ranges), Applicability.AFFECTED)

    def test_generic_version_is_unknown_not_affected(self):
        # 'Samba 3.X' is a whole release line: an open-ended "before 4.0.0"
        # range would wrongly swallow it, so it must read UNKNOWN instead.
        ranges = [VersionRange(end="4.0.0", end_inclusive=False)]
        self.assertIs(applicability("3.X", ranges), Applicability.UNKNOWN)


class TestGenericVersion(unittest.TestCase):
    def test_wildcard_component_is_generic(self):
        self.assertTrue(is_generic_version("3.X"))
        self.assertTrue(is_generic_version("3.x"))
        self.assertTrue(is_generic_version("3.X - 4.X"))  # banner range form

    def test_concrete_versions_are_not_generic(self):
        for v in ("2.3.4", "4.7p1", "3.0.20-Debian", "18.1.37.13946", ""):
            self.assertFalse(is_generic_version(v), v)


class TestPlatformCondition(unittest.TestCase):
    # shaped like NVD's block for CVE-2026-123158: OpenSSH AND Alpine Linux
    CFG = [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "versionEndExcluding": "10.6",
             "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"}]},
        {"operator": "OR", "cpeMatch": [
            {"vulnerable": False, "versionEndExcluding": "3.21.10",
             "criteria": "cpe:2.3:o:alpinelinux:alpine_linux:*:*:*:*:*:*:*:*"}]},
    ]}]

    def setUp(self):
        self.ranges = parse_ranges(self.CFG, "openbsd", "openssh")

    def check(self, banner):
        return assess("8.9p1", self.ranges, banner_platforms(banner))

    def test_condition_is_read(self):
        self.assertEqual(self.ranges[0].needs, ("alpinelinux:alpine_linux",))

    def test_another_system_rules_it_out(self):
        for banner in ("OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux)",
                       "OpenSSH 8.9p1 Debian 5", "OpenSSH for_Windows_8.9"):
            with self.subTest(banner):
                self.assertIs(self.check(banner)[0], Applicability.NOT_AFFECTED)

    def test_the_right_system_confirms_it(self):
        self.assertIs(self.check("OpenSSH 8.9p1 Alpine")[0],
                      Applicability.AFFECTED)

    def test_silent_banner_leaves_it_open_and_says_why(self):
        applies, why = self.check("OpenSSH 8.9p1 (protocol 2.0)")
        self.assertIs(applies, Applicability.UNKNOWN)
        self.assertIn("Alpine Linux", why)

    def test_unix_rules_out_windows_only(self):
        win = [VersionRange(needs=("microsoft:windows",))]
        alpine = [VersionRange(needs=("alpinelinux:alpine_linux",))]
        unix = banner_platforms("Apache httpd 2.4.49 ((Unix))")
        self.assertIs(applicability("2.4.49", win, unix),
                      Applicability.NOT_AFFECTED)
        self.assertIs(applicability("2.4.49", alpine, unix),
                      Applicability.UNKNOWN)

    def test_products_listed_side_by_side_are_not_a_condition(self):
        # without the AND, the other entries are just other affected things
        cfg = [{"nodes": self.CFG[0]["nodes"]}]
        self.assertEqual(parse_ranges(cfg, "openbsd", "openssh")[0].needs, ())


class TestParseRanges(unittest.TestCase):
    # shaped like NVD's real block for the vsftpd backdoor: the app pinned to
    # one version, plus Debian OS entries that must be ignored.
    VSFTPD_CFG = [
        {"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True,
             "criteria": "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"},
        ]}]},
        {"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True,
             "criteria": "cpe:2.3:o:debian:debian_linux:8.0:*:*:*:*:*:*:*"},
            {"vulnerable": True,
             "criteria": "cpe:2.3:o:debian:debian_linux:9.0:*:*:*:*:*:*:*"},
        ]}]},
    ]

    def test_keeps_only_the_named_product(self):
        ranges = parse_ranges(self.VSFTPD_CFG, "vsftpd_project", "vsftpd")
        self.assertEqual(len(ranges), 1)
        self.assertEqual(ranges[0].exact, "2.3.4")

    def test_ignores_os_entries(self):
        # querying for debian would only find the OS rows, not vsftpd's
        ranges = parse_ranges(self.VSFTPD_CFG, "vsftpd_project", "vsftpd")
        self.assertTrue(all(r.exact != "8.0" for r in ranges))

    def test_reads_version_bounds(self):
        cfg = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True,
             "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "9.0.0",
             "versionEndExcluding": "9.0.40"},
        ]}]}]
        ranges = parse_ranges(cfg, "apache", "tomcat")
        self.assertEqual(len(ranges), 1)
        r = ranges[0]
        self.assertIsNone(r.exact)
        self.assertEqual(r.start, "9.0.0")
        self.assertTrue(r.start_inclusive)
        self.assertEqual(r.end, "9.0.40")
        self.assertFalse(r.end_inclusive)

    def test_skips_non_vulnerable_matches(self):
        cfg = [{"nodes": [{"cpeMatch": [
            {"vulnerable": False,
             "criteria": "cpe:2.3:a:apache:tomcat:9.0.0:*:*:*:*:*:*:*"},
        ]}]}]
        self.assertEqual(parse_ranges(cfg, "apache", "tomcat"), [])

    def test_dash_version_is_not_every_version(self):
        # NVD's "-" means the version was never recorded. Reading it as "all
        # versions" pinned flaws from 1999 on Apache 2.4.49 as confirmed.
        cfg = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True,
             "criteria": "cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*"},
        ]}]}]
        ranges = parse_ranges(cfg, "apache", "http_server")
        self.assertTrue(ranges[0].unspecified)
        self.assertIs(applicability("2.4.49", ranges), Applicability.UNKNOWN)

    def test_empty_configurations(self):
        self.assertEqual(parse_ranges([], "vsftpd_project", "vsftpd"), [])


if __name__ == "__main__":
    unittest.main()
