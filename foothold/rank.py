"""Rank the surviving flaws by what actually gets you in.

Version-checking (:mod:`foothold.screen`) says which flaws apply. It does not
say which are worth your time. A CVSS 9.8 that needs a login and has no
public exploit is a worse starting point than a CVSS 6.0 with a reliable
Metasploit module that needs no password and has been seen in real attacks -
that 6.0 is the Samba usermap flaw, the real way into Metasploitable.

So we score each flaw by the things that make a foothold, pulled from the
local feeds (:mod:`foothold.feeds`):

- a reliable public exploit (a Metasploit module, weighted by its rank;
  failing that, an Exploit-DB entry),
- that needs no password (Metasploit's ``post_auth`` / default-credential),
- seen exploited in the wild (CISA KEV, more if ransomware uses it),
- likely to be exploited at all (EPSS).

CVSS is only a faint tie-breaker, and a version we couldn't confirm
(``UNKNOWN``) is pushed down, not out. Every score carries the plain-English
reasons behind it, so the ranking explains itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .feeds import Evidence, FeedStore, MsfModule
from .match import UNCONFIRMED, Applicability
from .screen import Finding

# how much each Metasploit rank is worth; higher rank = more reliable
_RANK_BONUS = {600: 20.0, 500: 15.0, 400: 10.0, 300: 5.0}


@dataclass
class RankedFinding:
    finding: Finding
    evidence: Evidence
    score: float
    reasons: list[str] = field(default_factory=list)

    @property
    def cve(self):
        return self.finding.cve


def _best_exploit_module(ev: Evidence) -> MsfModule | None:
    exploits = [m for m in ev.msf_modules if m.type == "exploit"]
    return max(exploits, key=lambda m: m.rank, default=None)


def is_local(cve) -> bool:
    """True when the flaw needs local access - a privilege escalation, not a
    remote way in. NVD's attack vector says so (LOCAL / PHYSICAL)."""
    return (getattr(cve, "attack_vector", "") or "").upper() in {"LOCAL", "PHYSICAL"}


def not_a_way_in(cve) -> str:
    """Why this flaw can't be a way in from the network, "" when it can.

    Read from NVD's CVSS vector. Whatever exploit exists for it, a flaw that
    needs you already on the box, only takes the service down, or waits for
    someone on the target to open something is not a door you can try.
    """
    if is_local(cve):
        return "local only (privilege escalation)"
    if cve.outage_only:
        return "only takes the service down"
    if cve.needs_user:
        return "needs someone on the target to open something"
    return ""


def score_finding(finding: Finding, ev: Evidence) -> tuple[float, list[str]]:
    """Score one flaw as a starting point, with the reasons behind it."""
    score = 0.0
    reasons: list[str] = []

    msf = _best_exploit_module(ev)
    if msf is not None:
        score += 40.0 + _RANK_BONUS.get(msf.rank, 0.0)
        reasons.append(f"Metasploit module ({msf.rank_name})")
        if msf.post_auth is False:
            score += 15.0
            reasons.append("no login needed")
        elif msf.post_auth is True:
            score -= 15.0
            reasons.append("needs a login")
        if msf.default_credential:
            score += 5.0
            reasons.append("default credentials")
    elif ev.exploitdb_ids:
        score += 20.0
        reasons.append(f"public exploit (Exploit-DB {', '.join(ev.exploitdb_ids)})")

    if ev.kev is not None:
        score += 25.0
        reasons.append("in CISA KEV (exploited in the wild)")
        if ev.kev.ransomware:
            score += 10.0
            reasons.append("used by ransomware")

    if ev.epss is not None:
        score += ev.epss * 20.0
        if ev.epss >= 0.5:
            reasons.append(f"EPSS {ev.epss:.0%}")

    no_door = not_a_way_in(finding.cve)
    if no_door:
        score -= 30.0
        reasons.append(no_door)

    if finding.applicability is Applicability.UNKNOWN:
        score -= 10.0
        reasons.append(finding.why or UNCONFIRMED)

    # faint tie-breaker so, all else equal, the heavier flaw sits higher
    if finding.cve.score is not None:
        score += finding.cve.score * 0.5

    return score, reasons


def _sort_key(rf: RankedFinding):
    cvss = rf.cve.score if rf.cve.score is not None else -1.0
    return (-rf.score, -cvss, rf.cve.id)


def rank(findings_by_port: dict[int, list[Finding]],
         store: FeedStore) -> dict[int, list[RankedFinding]]:
    """Score and sort each port's flaws, best starting point first."""
    result: dict[int, list[RankedFinding]] = {}
    for port, findings in findings_by_port.items():
        ranked = []
        for f in findings:
            ev = store.evidence(f.cve.id)
            s, reasons = score_finding(f, ev)
            ranked.append(RankedFinding(f, ev, s, reasons))
        ranked.sort(key=_sort_key)
        result[port] = ranked
    return result


def _main(argv: list[str]) -> int:
    import sys
    from .nmap_parse import parse_file
    from .identify import identify_all
    from .baseline import baseline, nvd_source
    from .screen import screen

    if len(argv) != 2:
        print("usage: python -m foothold.rank <scan.nmap>", file=sys.stderr)
        return 2
    store = FeedStore()
    if store.missing():
        print(f"note: feeds not downloaded ({', '.join(store.missing())}); "
              f"run 'python -m foothold.feeds --download'", file=sys.stderr)

    idents = identify_all(parse_file(argv[1]))
    by_key = {i.service.key: i for i in idents}
    try:
        plain = baseline(idents, nvd_source())
    except Exception as exc:
        print(f"could not reach NVD: {exc}", file=sys.stderr)
        return 1
    ranked = rank(screen(idents, plain), store)

    for key in sorted(ranked):
        ident = by_key[key]
        s = ident.service
        host = f"{s.host}  " if s.host else ""
        ver = f" {ident.version}" if ident.version else ""
        print(f"\n{host}{s.port}/{s.proto}  {ident.product}{ver}")
        for rf in ranked[key][:5]:
            score = rf.cve.score if rf.cve.score is not None else "?"
            why = "; ".join(rf.reasons) if rf.reasons else "no exploit evidence"
            print(f"    [{rf.score:5.1f}] {rf.cve.id}  CVSS {score}")
            print(f"            {why}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(__import__("sys").argv))
