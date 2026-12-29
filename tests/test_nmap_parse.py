"""Tests for the nmap scan reader. Run with:  python -m unittest -v"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.nmap_parse import parse_scan, parse_file  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample_scan.nmap")


class TestSplitBanner(unittest.TestCase):
    def _one(self, line):
        # Wrap a bare banner in a minimal port line and parse it back.
        services = parse_scan(f"1/tcp open svc {line}")
        self.assertEqual(len(services), 1)
        return services[0]

    def test_product_and_version(self):
        s = self._one("vsftpd 2.3.4")
        self.assertEqual(s.product, "vsftpd")
        self.assertEqual(s.version, "2.3.4")
        self.assertEqual(s.extrainfo, "")

    def test_no_version(self):
        s = self._one("Apache Tomcat")
        self.assertEqual(s.product, "Apache Tomcat")
        self.assertEqual(s.version, "")

    def test_version_with_letters(self):
        s = self._one("OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0)")
        self.assertEqual(s.product, "OpenSSH")
        self.assertEqual(s.version, "4.7p1")
        self.assertEqual(s.extrainfo, "Debian 8ubuntu1 (protocol 2.0)")

    def test_parentheses_kept_in_extrainfo(self):
        # The real program (PRTG) lives in the parentheses; a later step
        # reads it, so the reader must keep it verbatim.
        s = self._one("Indy httpd 18.1.37.13946 (Paessler PRTG bandwidth monitor)")
        self.assertEqual(s.product, "Indy httpd")
        self.assertEqual(s.version, "18.1.37.13946")
        self.assertIn("PRTG", s.extrainfo)

    def test_number_inside_parentheses_is_not_the_version(self):
        # 4.2.4 is the GCC that built distcc, not distcc
        s = self._one("distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4))")
        self.assertEqual(s.product, "distccd v1")
        self.assertEqual(s.version, "")
        self.assertIn("Ubuntu", s.extrainfo)

    def test_version_range(self):
        s = self._one("Samba smbd 3.X - 4.X (workgroup: WORKGROUP)")
        self.assertEqual(s.product, "Samba smbd")
        self.assertEqual(s.version, "3.X")

    def test_raw_banner_always_kept(self):
        s = self._one("Samba smbd 3.0.20-Debian (workgroup: WORKGROUP)")
        self.assertEqual(s.banner, "Samba smbd 3.0.20-Debian (workgroup: WORKGROUP)")


class TestParseScan(unittest.TestCase):
    def setUp(self):
        self.services = parse_file(FIXTURE)
        self.by_port = {s.port: s for s in self.services}

    def test_only_open_ports_parsed(self):
        # Six open ports; the one closed row and all prose/script lines are out.
        self.assertEqual(len(self.services), 6)
        self.assertTrue(all(s.state == "open" for s in self.services))

    def test_script_and_header_lines_ignored(self):
        self.assertNotIn(0, self.by_port)
        for s in self.services:
            self.assertNotEqual(s.service, "SERVICE")  # header row not parsed

    def test_fields_of_a_known_port(self):
        s = self.by_port[445]
        self.assertEqual(s.proto, "tcp")
        self.assertEqual(s.state, "open")
        self.assertEqual(s.service, "netbios-ssn")
        self.assertEqual(s.product, "Samba smbd")
        self.assertEqual(s.version, "3.0.20-Debian")

    def test_closed_port_is_dropped(self):
        # 3306 is closed in the fixture, so it must not appear at all.
        self.assertNotIn(3306, self.by_port)

    def test_port_is_int(self):
        self.assertIsInstance(self.by_port[80].port, int)

    def test_utf16_file_reads_the_same(self):
        # what "nmap ... > scan.nmap" leaves behind in Windows PowerShell
        with open(FIXTURE, encoding="utf-8") as fh:
            text = fh.read()
        with tempfile.TemporaryDirectory() as tmp:
            for encoding in ("utf-16", "utf-8-sig"):
                path = os.path.join(tmp, encoding)
                with open(path, "w", encoding=encoding) as fh:
                    fh.write(text)
                with self.subTest(encoding):
                    self.assertEqual(parse_file(path), self.services)

    def test_empty_input(self):
        self.assertEqual(parse_scan(""), [])


class TestMultiHost(unittest.TestCase):
    # one scan file, two hosts, both with port 80 - these must not merge
    SCAN = (
        "Nmap scan report for 10.0.0.1\n"
        "PORT   STATE SERVICE VERSION\n"
        "80/tcp open  http    Apache httpd 2.4.49\n"
        "22/tcp open  ssh     OpenSSH 7.6\n"
        "Nmap scan report for 10.0.0.2\n"
        "PORT   STATE SERVICE VERSION\n"
        "80/tcp open  http    nginx 1.18.0\n"
    )

    def setUp(self):
        self.services = parse_scan(self.SCAN)

    def test_host_is_captured(self):
        self.assertEqual({s.host for s in self.services},
                         {"10.0.0.1", "10.0.0.2"})

    def test_same_port_on_two_hosts_stays_distinct(self):
        port80 = [s for s in self.services if s.port == 80]
        self.assertEqual(len(port80), 2)
        # keyed by port alone they collapse to one; host+proto+port keeps both
        self.assertEqual(len({s.port for s in port80}), 1)
        self.assertEqual(len({s.key for s in port80}), 2)

    def test_address_that_resolves_to_itself_is_shown_once(self):
        def host(line):
            return parse_scan(f"Nmap scan report for {line}\n"
                              "23/tcp open telnet Linux telnetd\n")[0].host
        self.assertEqual(host("10.129.34.248 (10.129.34.248)"), "10.129.34.248")
        self.assertEqual(host("router (192.168.1.1)"), "router (192.168.1.1)")

    def test_host_empty_before_any_report_line(self):
        svc = parse_scan("80/tcp open http Apache httpd 2.4.49")
        self.assertEqual(svc[0].host, "")


class TestOnlyOpenPorts(unittest.TestCase):
    # a closed or filtered port is not a way in; only "open" should survive.
    SCAN = (
        "Nmap scan report for 10.0.0.9\n"
        "PORT     STATE         SERVICE VERSION\n"
        "21/tcp   open          ftp     vsftpd 2.3.4\n"
        "22/tcp   closed        ssh\n"
        "23/tcp   filtered      telnet\n"
        "80/tcp   open|filtered http\n"
    )

    def test_only_open_ports_kept(self):
        services = parse_scan(self.SCAN)
        self.assertEqual({s.port for s in services}, {21})
        self.assertTrue(all(s.state == "open" for s in services))


if __name__ == "__main__":
    unittest.main()
