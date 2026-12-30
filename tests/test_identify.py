"""Tests for real-program detection. Run with:  python -m unittest -v"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from foothold.nmap_parse import parse_scan, parse_file  # noqa: E402
from foothold.identify import identify, identify_all  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "sample_scan.nmap")


def _ident(port_line):
    services = parse_scan(port_line)
    assert len(services) == 1
    return identify(services[0])


class TestRealProgram(unittest.TestCase):
    def test_prtg_behind_indy_httpd(self):
        # The headline case: nmap says "Indy httpd", the real program is PRTG.
        i = _ident("80/tcp open http Indy httpd 18.1.37.13946 "
                   "(Paessler PRTG bandwidth monitor)")
        self.assertEqual(i.product, "PRTG Network Monitor")
        self.assertEqual(i.vendor, "paessler")
        self.assertEqual(i.cpe_product, "prtg_network_monitor")
        self.assertEqual(i.version, "18.1.37.13946")
        self.assertEqual(i.source, "parentheses")
        self.assertIn("Indy httpd", i.note)
        self.assertTrue(i.known)

    def test_distcc(self):
        i = _ident("3632/tcp open distccd distccd v1 "
                   "((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4))")
        self.assertEqual(i.product, "distcc")
        self.assertEqual(i.vendor, "distcc")
        self.assertEqual(i.cpe_product, "distcc")
        self.assertTrue(i.known)

    def test_plain_banner_has_no_misleading_note(self):
        i = _ident("21/tcp open ftp vsftpd 2.3.4")
        self.assertEqual(i.product, "vsftpd")
        self.assertEqual(i.vendor, "vsftpd_project")
        self.assertEqual(i.source, "banner")
        self.assertEqual(i.note, "")

    def test_samba(self):
        i = _ident("445/tcp open netbios-ssn Samba smbd 3.0.20-Debian "
                   "(workgroup: WORKGROUP)")
        self.assertEqual(i.product, "Samba")
        self.assertEqual(i.vendor, "samba")
        self.assertEqual(i.cpe_product, "samba")

    def test_tomcat_without_version(self):
        i = _ident("8080/tcp open http Apache Tomcat")
        self.assertEqual(i.product, "Apache Tomcat")
        self.assertEqual(i.vendor, "apache")
        self.assertEqual(i.cpe_product, "tomcat")
        self.assertEqual(i.version, "")
        self.assertTrue(i.known)

    def test_nginx(self):
        i = _ident("80/tcp open http nginx 1.24.0")
        self.assertEqual(i.product, "nginx")
        self.assertEqual(i.vendor, "f5")       # NVD files nginx CVEs under f5
        self.assertEqual(i.cpe_product, "nginx")
        self.assertEqual(i.version, "1.24.0")
        self.assertTrue(i.known)

    def test_apache_httpd_is_not_tomcat(self):
        i = _ident("80/tcp open http Apache httpd 2.4.41 ((Ubuntu))")
        self.assertEqual(i.cpe_product, "http_server")

    def test_microsoft_sql_server(self):
        i = _ident("1433/tcp open ms-sql-s Microsoft SQL Server 2017 "
                   "14.00.1000.00; RTM")
        self.assertEqual(i.product, "Microsoft SQL Server")
        self.assertEqual(i.vendor, "microsoft")
        self.assertEqual(i.cpe_product, "sql_server")
        self.assertEqual(i.version, "2017")
        self.assertTrue(i.known)

    def test_windows_server_behind_smb(self):
        # the OS name carries the version number, which the parser splits off:
        # the match has to see the whole banner
        i = _ident("445/tcp open microsoft-ds Microsoft Windows Server 2008 "
                   "R2 - 2012 microsoft-ds")
        self.assertEqual(i.vendor, "microsoft")
        self.assertEqual(i.cpe_product, "windows_server_2008")
        self.assertTrue(i.is_os)                   # not an application
        self.assertEqual(i.version, "")            # "2008" is a name
        self.assertTrue(i.known)
        self.assertEqual(i.source, "banner")       # nmap named it, not misleading
        self.assertEqual(i.note, "")

    def test_windows_client_behind_smb(self):
        i = _ident("445/tcp open microsoft-ds Microsoft Windows 7 Professional "
                   "7601 Service Pack 1 microsoft-ds")
        self.assertEqual(i.cpe_product, "windows_7")
        self.assertEqual(i.cpe_part, "o")

    def test_windows_rpc_without_an_os_stays_unknown(self):
        # 135/139 name Windows but no OS version: nothing to look up, so honest
        i = _ident("135/tcp open msrpc Microsoft Windows RPC")
        self.assertFalse(i.known)

    def test_unknown_program_is_not_pinned(self):
        # Must NOT be promoted to some look-alike: this was a false positive
        # in the throwaway trial.
        i = _ident("21/tcp open ftp Microsoft ftpd")
        self.assertFalse(i.known)
        self.assertEqual(i.vendor, "")
        self.assertEqual(i.product, "Microsoft ftpd")


class TestOneProgramTwoPorts(unittest.TestCase):
    def _samba(self, on_139, on_445, host_445="h"):
        idents = identify_all(parse_scan(
            f"Nmap scan report for h\n139/tcp open netbios-ssn {on_139}\n"
            f"Nmap scan report for {host_445}\n445/tcp open netbios-ssn {on_445}\n"))
        return idents

    def test_precise_version_is_shared(self):
        a, b = self._samba("Samba smbd 3.X - 4.X", "Samba smbd 3.0.20-Debian")
        self.assertEqual(a.version, "3.0.20-Debian")
        self.assertEqual(a.same_as, b.service.key)
        self.assertIsNone(b.same_as)

    def test_same_version_is_listed_once(self):
        a, b = self._samba("Samba smbd 4.5.9", "Samba smbd 4.5.9")
        self.assertIsNone(a.same_as)
        self.assertEqual(b.same_as, a.service.key)

    def test_different_versions_stay_apart(self):
        for i in self._samba("Samba smbd 4.5.9", "Samba smbd 3.0.20"):
            self.assertIsNone(i.same_as)

    def test_different_hosts_stay_apart(self):
        a, b = self._samba("Samba smbd 3.X - 4.X", "Samba smbd 3.0.20", "h2")
        self.assertEqual(a.version, "3.X")
        self.assertIsNone(a.same_as)
        self.assertIsNone(b.same_as)

    def test_two_web_servers_are_not_merged(self):
        # only programs we know run once per host; two httpds can be two apps
        for i in identify_all(parse_scan("80/tcp open http Apache httpd\n"
                                         "8080/tcp open http Apache httpd 2.4.49\n")):
            self.assertIsNone(i.same_as)


class TestOnFixture(unittest.TestCase):
    def setUp(self):
        self.idents = {i.service.port: i for i in identify_all(parse_file(FIXTURE))}

    def test_every_service_has_identity(self):
        # six open ports in the fixture (the closed one is dropped at parse)
        self.assertEqual(len(self.idents), 6)

    def test_known_vs_unknown(self):
        self.assertTrue(self.idents[21].known)    # vsftpd
        self.assertTrue(self.idents[445].known)   # Samba
        self.assertTrue(self.idents[8080].known)  # Tomcat


if __name__ == "__main__":
    unittest.main()
