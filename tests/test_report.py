"""The traffic-light verdict and the colour plumbing - no network."""

import unittest

from foothold.baseline import Cve
from foothold.feeds import Evidence, KevEntry, MsfModule
from foothold.identify import identify
from foothold.match import Applicability
from foothold.nmap_parse import parse_scan
from foothold.rank import RankedFinding
from foothold.screen import Finding
from foothold.report import (
    Verdict, verdict, use_color, _paint, render, legend, start_here,
)


def _rf(applicability=Applicability.AFFECTED, score=0.0, *,
        msf=None, exploitdb=None, kev=None, epss=None, cvss=5.0):
    cve = Cve(id="CVE-0000-0001", score=cvss, severity="", description="")
    ev = Evidence(cve="CVE-0000-0001", kev=kev, epss=epss,
                  exploitdb_ids=exploitdb or [], msf_modules=msf or [])
    return RankedFinding(Finding(cve, applicability), ev, score, [])


def _module(type="exploit", post_auth=False, rank=600):
    return MsfModule(fullname=f"{type}/x", rank=rank, type=type,
                     post_auth=post_auth, default_credential=None)


class TestVerdict(unittest.TestCase):
    def test_no_login_exploit_is_green(self):
        rf = _rf(msf=[_module(post_auth=False)])
        self.assertIs(verdict(rf), Verdict.EXPLOITABLE)

    def test_local_flaw_is_never_green(self):
        # a no-login exploit would normally be green, but a local privesc
        # needs you already on the box: not a way in
        rf = _rf(msf=[_module(post_auth=False)])
        rf.finding.cve.attack_vector = "LOCAL"
        self.assertIsNot(verdict(rf), Verdict.EXPLOITABLE)
        self.assertIs(verdict(rf), Verdict.EVALUATE)  # still has evidence

    def test_outage_and_user_flaws_are_never_green_nor_a_start(self):
        for flag in ("outage_only", "needs_user"):
            rf = _rf(msf=[_module(post_auth=False)])
            setattr(rf.finding.cve, flag, True)
            self.assertIs(verdict(rf), Verdict.EVALUATE, flag)
            key = TestRender.KEY
            out = start_here({key: [rf]}, TestRender()._idents(), color=False)
            self.assertNotIn(rf.cve.id, out, flag)

    def test_local_flaw_without_evidence_folds(self):
        rf = _rf(cvss=7.8)
        rf.finding.cve.attack_vector = "LOCAL"
        self.assertIs(verdict(rf), Verdict.NO_FOOTHOLD)

    def test_exploit_that_needs_login_is_yellow(self):
        rf = _rf(msf=[_module(post_auth=True)])
        self.assertIs(verdict(rf), Verdict.EVALUATE)

    def test_exploit_with_silent_auth_is_yellow(self):
        rf = _rf(msf=[_module(post_auth=None)])
        self.assertIs(verdict(rf), Verdict.EVALUATE)

    def test_exploitdb_only_is_yellow(self):
        rf = _rf(exploitdb=["12345"])
        self.assertIs(verdict(rf), Verdict.EVALUATE)

    def test_unknown_version_without_evidence_is_folded(self):
        # not knowing if it applies is not, by itself, a reason to look
        rf = _rf(applicability=Applicability.UNKNOWN)
        self.assertIs(verdict(rf), Verdict.NO_FOOTHOLD)

    def test_unknown_version_with_exploit_is_yellow(self):
        # a strong exploit on an unconfirmed version is worth evaluating
        rf = _rf(applicability=Applicability.UNKNOWN,
                 msf=[_module(post_auth=False)])
        self.assertIs(verdict(rf), Verdict.EVALUATE)

    def test_no_login_exploit_on_unconfirmed_version_is_not_green(self):
        rf = _rf(applicability=Applicability.UNKNOWN,
                 msf=[_module(post_auth=False)])
        self.assertIsNot(verdict(rf), Verdict.EXPLOITABLE)

    def test_kev_without_local_exploit_is_yellow(self):
        rf = _rf(kev=KevEntry("CVE-0000-0001", "2022-01-01", False))
        self.assertIs(verdict(rf), Verdict.EVALUATE)

    def test_applies_but_no_evidence_is_red(self):
        rf = _rf()
        self.assertIs(verdict(rf), Verdict.NO_FOOTHOLD)

    def test_auxiliary_module_does_not_count_as_exploit(self):
        # an auxiliary scanner is not a way in on its own
        rf = _rf(msf=[_module(type="auxiliary", post_auth=False)])
        self.assertIs(verdict(rf), Verdict.NO_FOOTHOLD)


class TestOperatingSystem(unittest.TestCase):
    """Windows named on a banner: useful as a lead, never a confirmed match."""

    WIN = ("445/tcp open microsoft-ds Microsoft Windows Server 2008 R2 - 2012 "
           "microsoft-ds")

    def _case(self, *banners):
        idents = {}
        for s in parse_scan("\n".join(banners)):
            idents[s.key] = identify(s)
        ranked = {}
        for key, ident in idents.items():
            applic = (Applicability.UNKNOWN if ident.is_os
                      else Applicability.AFFECTED)
            rfs = []
            for k in range(6):
                rf = _rf(applic, 120.0 - k if ident.is_os else 60.0 - k,
                         msf=[_module(post_auth=not ident.is_os)])
                rf.finding.cve.id = f"CVE-{'OS' if ident.is_os else 'APP'}-{k}"
                rfs.append(rf)
            ranked[key] = rfs
        return ranked, idents

    def test_named_in_start_here_when_there_is_nothing_else(self):
        out = start_here(*self._case(self.WIN), color=False)
        self.assertIn("CVE-OS-0", out)
        self.assertIn("to evaluate", out)
        self.assertIn("updates unknown", out)

    def test_left_out_of_start_here_when_a_program_has_a_lead(self):
        out = start_here(*self._case("80/tcp open http nginx 1.14.0", self.WIN),
                         color=False)
        self.assertIn("CVE-APP-0", out)
        self.assertNotIn("CVE-OS", out)

    def test_port_lists_only_a_few_and_says_why(self):
        out = render(*self._case(self.WIN), color=False)
        self.assertEqual(out.count("CVE-OS"), 3)
        self.assertIn("3 more to evaluate", out)
        self.assertIn("which updates are installed", out)
        self.assertNotIn("exploitable", out)


class TestColorPlumbing(unittest.TestCase):
    def test_override_always_and_never(self):
        self.assertTrue(use_color(None, "always"))
        self.assertFalse(use_color(None, "never"))

    def test_no_color_env_wins(self, ):
        import os
        old = os.environ.get("NO_COLOR")
        os.environ["NO_COLOR"] = "1"
        try:
            self.assertFalse(use_color(None, "auto"))
        finally:
            if old is None:
                del os.environ["NO_COLOR"]
            else:
                os.environ["NO_COLOR"] = old

    def test_non_tty_stream_is_plain(self):
        class Fake:
            def isatty(self):
                return False
        self.assertFalse(use_color(Fake(), "auto"))

    def test_paint_off_is_plain(self):
        self.assertEqual(_paint("hi", "32", False), "hi")

    def test_paint_on_wraps_in_ansi(self):
        self.assertEqual(_paint("hi", "32", True), "\033[32mhi\033[0m")


class TestRender(unittest.TestCase):
    KEY = ("10.0.0.5", "tcp", 445)

    def _idents(self):
        class I:
            class service:
                host = "10.0.0.5"
                proto = "tcp"
                port = 445
            product = "Samba"
            version = "3.0.20"
            known = True
            same_as = None
            is_os = False
        return {self.KEY: I}

    def _ident(self, port, product, known, version=""):
        key = ("10.0.0.5", "tcp", port)

        class I:
            class service:
                host = "10.0.0.5"
                proto = "tcp"
            product = ""
            version = ""
            known = False
            same_as = None
            is_os = False
        I.service.port = port
        I.product = product
        I.version = version
        I.known = known
        return key, I

    def test_no_color_output_has_no_escapes(self):
        green = _rf(msf=[_module(post_auth=False)], score=90)
        out = render({self.KEY: [green]}, self._idents(), color=False)
        self.assertNotIn("\033", out)
        self.assertIn("exploitable", out)
        self.assertIn("CVE-0000-0001", out)

    def test_host_is_shown(self):
        green = _rf(msf=[_module(post_auth=False)], score=90)
        out = render({self.KEY: [green]}, self._idents(), color=False)
        self.assertIn("10.0.0.5", out)
        self.assertIn("445/tcp", out)

    def test_red_findings_are_folded_into_a_count(self):
        red1, red2 = _rf(score=1), _rf(score=2)
        out = render({self.KEY: [red1, red2]}, self._idents(), color=False)
        self.assertIn("2 more with no public exploit (folded)", out)

    def test_long_yellow_list_is_cut_but_greens_never_are(self):
        greens = [_rf(msf=[_module(post_auth=False)], score=90)] * 7
        yellows = [_rf(exploitdb=["1"], score=s) for s in range(12)]
        found = {self.KEY: greens + yellows}
        out = render(found, self._idents(), color=False)
        self.assertEqual(out.count("[exploitable]"), 7)
        self.assertEqual(out.count("[to evaluate]"), 5)
        self.assertIn("7 more to evaluate", out)
        self.assertIn("score 11.0", out)        # the best ones are kept
        self.assertNotIn("score 6.0", out)

        full = render(found, self._idents(), color=False, show_all=True)
        self.assertEqual(full.count("[to evaluate]"), 12)
        self.assertNotIn("more to evaluate", full)

    def test_greens_sort_above_yellows(self):
        green = _rf(msf=[_module(post_auth=False)], score=10)   # low score
        yellow = _rf(kev=KevEntry("CVE-0000-0001", "2022-01-01", False),
                     score=99)                                  # high score
        out = render({self.KEY: [yellow, green]}, self._idents(), color=False)
        # despite its lower score, the green (no-login exploit) is listed first
        self.assertLess(out.index("exploitable"), out.index("to evaluate"))

    def test_unknown_service_shown_as_not_checked(self):
        # an unrecognised program is listed, not silently dropped
        key, ident = self._ident(3632, "distccd", known=False)
        out = render({}, {key: ident}, color=False)
        self.assertIn("3632/tcp", out)
        self.assertIn("not checked", out)

    def test_second_port_of_a_program_points_to_the_first(self):
        key, ident = self._ident(139, "Samba", known=True, version="3.0.20")
        ident.same_as = self.KEY
        out = render({}, {key: ident}, color=False)
        self.assertIn("139/tcp", out)
        self.assertIn("same program as 445/tcp", out)

    def test_render_flags_no_version_when_blind(self):
        # banner gave no version: the check can't run, so say the ranking is
        # going on the product's reputation, not a confirmed match
        key, ident = self._ident(8080, "Apache Tomcat", known=True, version="")
        lead = _rf(applicability=Applicability.UNKNOWN,
                   msf=[_module(post_auth=False)], score=100)
        out = render({key: [lead]}, {key: ident}, color=False)
        self.assertIn("no version", out)

    def test_no_blind_flag_when_version_is_present(self):
        green = _rf(msf=[_module(post_auth=False)], score=90)
        out = render({self.KEY: [green]}, self._idents(), color=False)
        self.assertNotIn("no version", out)

    def test_vague_version_is_not_treated_as_no_version(self):
        # "3.X" is a vague version, not an absent one: not the blind case
        key, ident = self._ident(445, "Samba", known=True, version="3.X")
        lead = _rf(applicability=Applicability.UNKNOWN,
                   msf=[_module(post_auth=False)], score=100)
        out = render({key: [lead]}, {key: ident}, color=False)
        self.assertNotIn("no version", out)

    def test_known_service_with_no_findings_says_so(self):
        key, ident = self._ident(25, "Exim", known=True, version="4.90")
        out = render({key: []}, {key: ident}, color=False)
        self.assertIn("25/tcp", out)
        self.assertIn("no known flaw for this version", out)

    def _scan(self, *ports):
        """ranked + idents for (host, port, product, findings) tuples."""
        ranked, idents = {}, {}
        for host, port, product, rfs in ports:
            _, ident = self._ident(port, product, known=True)
            ranked[(host, "tcp", port)] = rfs
            idents[(host, "tcp", port)] = ident
        return ranked, idents

    def test_start_here_names_the_best_flaw_of_each_port(self):
        green = _rf(msf=[_module(post_auth=False)], score=80)
        second = _rf(msf=[_module(post_auth=False)], score=70)
        yellow = _rf(exploitdb=["1"], score=95)
        out = start_here(*self._scan(
            ("h", 22, "OpenSSH", [yellow]),
            ("h", 445, "Samba", [green, second]),
            ("h", 80, "Apache httpd", [_rf(score=99)])), color=False)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)         # title and two ports, no red
        self.assertIn("445/tcp", lines[1])      # green first, once
        self.assertIn("80.0", lines[1])
        self.assertIn("22/tcp", lines[2])
        self.assertNotIn("h ", out)             # one host: no need to name it

    def test_start_here_stops_at_three_and_names_hosts_when_several(self):
        rf = _rf(exploitdb=["1"], score=10)
        out = start_here(*self._scan(
            *[(f"10.0.0.{n}", 80, "Apache httpd", [rf]) for n in range(1, 6)]),
            color=False)
        self.assertEqual(len(out.splitlines()), 4)
        self.assertIn("10.0.0.1", out)

    def test_start_here_flags_a_no_version_entry(self):
        # a scary CVE on a version we couldn't read shouldn't look authoritative
        lead = _rf(applicability=Applicability.UNKNOWN,
                   msf=[_module(post_auth=False)], score=114)
        out = start_here(*self._scan(("h", 8080, "Apache Tomcat", [lead])),
                         color=False)
        self.assertIn("no version", out)

    def test_start_here_says_when_there_is_nothing(self):
        out = start_here(*self._scan(("h", 80, "Apache httpd", [_rf()])),
                         color=False)
        self.assertIn("no flaw with a public exploit", out)

    def test_start_here_does_not_reassure_when_nothing_was_checked(self):
        # HTB Meow: telnet is the only open port, and we don't know telnetd
        key, ident = self._ident(23, "Linux telnetd", known=False)
        out = start_here({}, {key: ident}, color=False)
        self.assertIn("nothing was checked", out)
        self.assertNotIn("no flaw", out)

    def test_missing_feeds_are_not_read_as_no_exploit(self):
        ranked, idents = self._scan(("h", 80, "Apache httpd", [_rf()]))
        missing = ["exploitdb", "metasploit"]
        out = (start_here(ranked, idents, False, missing)
               + render(ranked, idents, False, missing=missing))
        self.assertIn("incomplete", out)
        self.assertIn("exploitdb, metasploit", out)
        self.assertIn("exploits not checked", out)
        self.assertNotIn("no flaw", out)
        self.assertNotIn("no public exploit", out)

    def test_legend_lists_all_three(self):
        text = legend(color=False)
        for v in Verdict:
            self.assertIn(v.value, text)


if __name__ == "__main__":
    unittest.main()
