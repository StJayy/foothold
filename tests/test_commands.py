"""Every step the README documents must run end to end - no network.

The other tests call the functions directly; these run the command-line entry
points, which is where a leftover name after a refactor hides.
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold import (  # noqa: E402
    baseline, identify, nmap_parse, rank, report, screen,
)
from foothold.feeds import FeedStore  # noqa: E402
from foothold.match import VersionRange  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample_scan.nmap")
FEED_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "feeds")


def _fake_nvd(*_args, **_kwargs):
    def source(vendor, product, version, part="a"):
        if product == "vsftpd":
            return [baseline.Cve("CVE-2011-2523", 9.8, "CRITICAL", "backdoor",
                                 [VersionRange(exact="2.3.4")])]
        return []
    return source


def _fixture_feeds():
    return FeedStore(FEED_DIR)


def run(module, *args):
    """Run a module's command line; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(baseline, "nvd_source", _fake_nvd), \
            mock.patch.object(rank, "FeedStore", _fixture_feeds), \
            mock.patch.object(report, "FeedStore", _fixture_feeds), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module._main(["prog", *args])
    return code, out.getvalue(), err.getvalue()


class TestEveryStepRuns(unittest.TestCase):
    def test_parse_and_identify(self):
        for module in (nmap_parse, identify):
            with self.subTest(module.__name__):
                code, out, _ = run(module, FIXTURE)
                self.assertEqual(code, 0)
                self.assertIn("vsftpd", out)

    def test_steps_that_list_flaws(self):
        for module in (baseline, screen, rank, report):
            with self.subTest(module.__name__):
                code, out, _ = run(module, FIXTURE)
                self.assertEqual(code, 0)
                self.assertIn("CVE-2011-2523", out)


class TestNothingToReport(unittest.TestCase):
    def test_scan_without_open_ports_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "closed.nmap")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("Nmap scan report for h\n21/tcp closed ftp\n")
            code, out, err = run(report, path)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no open ports found", err)

    def test_missing_file_is_a_message_not_a_crash(self):
        code, _, err = run(report, "no-such-file.nmap")
        self.assertEqual(code, 1)
        self.assertIn("could not read no-such-file.nmap", err)


if __name__ == "__main__":
    unittest.main()
