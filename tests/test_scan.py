"""Running nmap for the user - with a stand-in for nmap, nothing is scanned."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold import report, scan  # noqa: E402

CLOSED = "Nmap scan report for h\n22/tcp closed ssh\n"
DOWN = "Note: Host seems down. If it is really up, try -Pn\n"


class FakeNmap:
    """Writes ``text`` where nmap was told to, and remembers the command."""

    def __init__(self, text="", code=0):
        self.text, self.code, self.cmd = text, code, None

    def __call__(self, cmd, **_kwargs):
        self.cmd = cmd
        if self.code == 0:
            with open(cmd[cmd.index("-oN") + 1], "w", encoding="utf-8") as fh:
                fh.write(self.text)
        return subprocess.CompletedProcess(cmd, self.code)


class ScanCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.join(tmp.name, "scans")

    def nmap(self, fake, installed=True):
        for p in (mock.patch.object(scan.shutil, "which",
                                    lambda _n: "nmap" if installed else None),
                  mock.patch.object(scan.subprocess, "run", fake)):
            p.start()
            self.addCleanup(p.stop)
        return fake


class TestRunScan(ScanCase):
    def test_runs_a_plain_service_scan_and_keeps_the_file(self):
        fake = self.nmap(FakeNmap(CLOSED))
        path = scan.run_scan("192.168.1.1", out_dir=self.dir)
        self.assertEqual(fake.cmd, ["nmap", "-sV", "-oN", path, "192.168.1.1"])
        self.assertTrue(os.path.exists(path))

    def test_no_ping(self):
        fake = self.nmap(FakeNmap(CLOSED))
        scan.run_scan("10.0.0.1", no_ping=True, out_dir=self.dir)
        self.assertIn("-Pn", fake.cmd)

    def test_network_range_makes_a_valid_file_name(self):
        self.nmap(FakeNmap(CLOSED))
        path = scan.run_scan("192.168.1.0/24", out_dir=self.dir)
        self.assertTrue(os.path.basename(path).startswith("192.168.1.0_24_"))

    def test_an_option_is_not_a_target(self):
        fake = self.nmap(FakeNmap(CLOSED))
        for bad in ("--script=vuln", "", "  ", "10.0.0.1 --script=vuln"):
            with self.subTest(bad), self.assertRaises(scan.ScanError):
                scan.run_scan(bad, out_dir=self.dir)
        self.assertIsNone(fake.cmd)

    def test_nmap_missing(self):
        self.nmap(FakeNmap(), installed=False)
        with self.assertRaisesRegex(scan.ScanError, "not installed"):
            scan.run_scan("10.0.0.1", out_dir=self.dir)

    def test_nmap_failing(self):
        self.nmap(FakeNmap(code=1))
        with self.assertRaisesRegex(scan.ScanError, "exit code 1"):
            scan.run_scan("10.0.0.1", out_dir=self.dir)


class TestCommandLine(ScanCase):
    def run_report(self, *args):
        err = io.StringIO()
        real = scan.run_scan
        here = lambda t, no_ping=False: real(t, no_ping, self.dir)  # noqa: E731
        with mock.patch.object(scan, "run_scan", here), \
                contextlib.redirect_stderr(err):
            try:
                code = report._main(["prog", *args])
            except SystemExit as exc:       # argparse
                code = exc.code
        return code, err.getvalue()

    def test_host_that_ignores_ping_gets_a_hint(self):
        self.nmap(FakeNmap(DOWN))
        code, err = self.run_report("--scan", "10.0.0.1")
        self.assertEqual(code, 1)
        self.assertIn("--no-ping", err)

    def test_no_open_ports(self):
        self.nmap(FakeNmap(CLOSED))
        code, err = self.run_report("--scan", "10.0.0.1")
        self.assertEqual(code, 1)
        self.assertIn("no open ports found", err)

    def test_nmap_missing_is_a_message(self):
        self.nmap(FakeNmap(), installed=False)
        code, err = self.run_report("--scan", "10.0.0.1")
        self.assertEqual(code, 1)
        self.assertIn("nmap is not installed", err)

    def test_file_or_target_not_both_not_neither(self):
        self.assertEqual(self.run_report()[0], 2)
        self.assertEqual(self.run_report("a.nmap", "--scan", "h")[0], 2)
        self.assertEqual(self.run_report("a.nmap", "--no-ping")[0], 2)


if __name__ == "__main__":
    unittest.main()
