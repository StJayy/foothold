"""Apply the version check to the plain list, and drop what doesn't apply.

:mod:`foothold.baseline` gives every CVE NVD ties to a service.
:mod:`foothold.match` says, for one CVE, whether the service's version is in
its affected range. This joins the two: it keeps the flaws that apply
(``AFFECTED``) and the ones it can't rule out (``UNKNOWN``), and drops the
false positives (``NOT_AFFECTED``) - the old flaws for versions the box
isn't running.

This is where the tool first does something the plain list can't.
"""

from __future__ import annotations

from dataclasses import dataclass

from .baseline import Cve
from .identify import Identity
from .match import Applicability, assess, banner_platforms
from .nmap_parse import ServiceKey


@dataclass
class Finding:
    cve: Cve
    applicability: Applicability
    why: str = ""   # what we couldn't confirm, when applicability is UNKNOWN


def screen(identities: list[Identity],
           by_key: dict[ServiceKey, list[Cve]]) -> dict[ServiceKey, list[Finding]]:
    """Version-check each service's CVEs, dropping the ones that don't apply."""
    ident_by_key = {i.service.key: i for i in identities}
    result: dict[ServiceKey, list[Finding]] = {}
    for key, cves in by_key.items():
        ident = ident_by_key[key]
        platforms = banner_platforms(ident.service.banner)
        findings = [Finding(c, *assess(ident.version, c.ranges, platforms))
                    for c in cves]
        result[key] = [f for f in findings
                       if f.applicability is not Applicability.NOT_AFFECTED]
    return result


def _main(argv: list[str]) -> int:
    import sys
    from .nmap_parse import parse_file
    from .identify import identify_all
    from .baseline import baseline, nvd_source

    if len(argv) != 2:
        print("usage: python -m foothold.screen <scan.nmap>", file=sys.stderr)
        return 2
    idents = identify_all(parse_file(argv[1]))
    by_key = {i.service.key: i for i in idents}
    try:
        plain = baseline(idents, nvd_source())
    except Exception as exc:
        print(f"could not reach NVD: {exc}", file=sys.stderr)
        return 1

    kept = screen(idents, plain)
    for key, findings in kept.items():
        ident = by_key[key]
        s = ident.service
        host = f"{s.host}  " if s.host else ""
        ver = f" {ident.version}" if ident.version else ""
        before = len(plain[key])
        affected = sum(1 for f in findings
                       if f.applicability is Applicability.AFFECTED)
        unknown = sum(1 for f in findings
                      if f.applicability is Applicability.UNKNOWN)
        print(f"\n{host}{s.port}/{s.proto}  {ident.product}{ver}")
        print(f"    plain list: {before}  ->  kept {len(findings)} "
              f"({affected} affected, {unknown} unknown, "
              f"{before - len(findings)} dropped)")
        for f in findings[:8]:
            score = f.cve.score if f.cve.score is not None else "?"
            print(f"    [{f.applicability.value:12}] {f.cve.id}  CVSS {score}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(__import__("sys").argv))
