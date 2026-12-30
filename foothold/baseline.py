"""The plain CVE list: for each known service, every flaw NVD ties to it.

This is deliberately the naive tool: it scopes by product and version and
sorts by CVSS, and that is all. No sense of what gets you in, no weeding of
flaws that don't apply. It exists to be the yardstick the real ranking has
to beat on day two.

The CVE lookup is a swappable seam (:data:`CveSource`): here it calls NVD
live (cached on disk), on day two the same seam reads a local corpus. Tests
pass a fake source, so they need no network.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from .identify import Identity, misfiled_here
from .match import VersionRange, parse_ranges
from .nmap_parse import ServiceKey

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class Cve:
    id: str
    score: float | None       # CVSS base score, None if NVD has none
    severity: str             # LOW/MEDIUM/HIGH/CRITICAL, "" if none
    description: str
    ranges: list[VersionRange] = field(default_factory=list)  # affected versions
    attack_vector: str = ""   # NETWORK/ADJACENT_NETWORK/LOCAL/PHYSICAL, "" if none
    outage_only: bool = False   # takes the service down, exposes nothing
    needs_user: bool = False    # someone on the target has to open something


# (vendor, product, version, part) -> list of CVEs. version may be ""; part is
# the CPE part, "a" (application) or "o" (operating system).
CveSource = Callable[[str, str, str, str], list[Cve]]


def _paginate(fetch: Callable[[int], dict]) -> list[dict]:
    """Collect vulnerabilities across NVD's pages.

    ``fetch(start_index)`` returns one page of an NVD 2.0 response. NVD caps a
    page (2000 results) and reports ``totalResults``, so we walk ``startIndex``
    until every result has been seen.
    """
    vulns: list[dict] = []
    start = 0
    while True:
        payload = fetch(start)
        page = payload.get("vulnerabilities", [])
        vulns.extend(page)
        total = payload.get("totalResults", len(vulns))
        per = payload.get("resultsPerPage", len(page)) or len(page)
        start += per
        if not page or start >= total:
            break
    return vulns


def _parse_nvd(payload: dict, vendor: str, product: str) -> list[Cve]:
    out: list[Cve] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id", "?")
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score, severity, attack_vector = None, "", ""
        outage_only = needs_user = False
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                data = metrics[key][0]["cvssData"]
                score = data.get("baseScore")
                severity = data.get("baseSeverity") or metrics[key][0].get("baseSeverity", "")
                # v3.x calls it attackVector; v2 calls it accessVector
                attack_vector = data.get("attackVector") or data.get("accessVector") or ""
                outage_only = (data.get("confidentialityImpact") == "NONE"
                               and data.get("integrityImpact") == "NONE"
                               and data.get("availabilityImpact", "NONE") != "NONE")
                needs_user = (data.get("userInteraction") == "REQUIRED"
                              or bool(metrics[key][0].get("userInteractionRequired")))
                break
        ranges = parse_ranges(cve.get("configurations", []), vendor, product)
        out.append(Cve(id=cid, score=score, severity=severity,
                       description=desc, ranges=ranges, attack_vector=attack_vector,
                       outage_only=outage_only, needs_user=needs_user))
    return out


def nvd_source(cache_dir: str = "data/feeds/nvd_cache",
               pace_seconds: float = 6.0, timeout: int = 30) -> CveSource:
    """A CveSource that queries NVD live and caches each answer on disk.

    Without an API key NVD allows 5 requests per 30 seconds, so calls are
    paced ~6s apart. Cached lookups don't count and return at once.
    """
    os.makedirs(cache_dir, exist_ok=True)
    last = {"t": 0.0}

    def source(vendor: str, product: str, version: str,
               part: str = "a") -> list[Cve]:
        # Query by product, never by version: NVD indexes many flaws by a
        # version range, and pinning the version in the query misses those.
        # We fetch everything for the product and let screen() do the version
        # check (the `version` argument is unused here on purpose).
        safe = re.sub(r"[^A-Za-z0-9._*-]", "_", f"{vendor}_{product}")
        cache = os.path.join(cache_dir, safe + ".json")
        if os.path.exists(cache):
            with open(cache, encoding="utf-8") as fh:
                return _parse_nvd(json.load(fh), vendor, product)

        cpe = f"cpe:2.3:{part}:{vendor}:{product}"

        def fetch(start_index: int) -> dict:
            params = {"virtualMatchString": cpe, "startIndex": start_index}
            url = NVD_API + "?" + urllib.parse.urlencode(params)
            wait = pace_seconds - (time.monotonic() - last["t"])
            if wait > 0:
                time.sleep(wait)
            req = urllib.request.Request(url, headers={"User-Agent": "foothold"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.load(resp)
            last["t"] = time.monotonic()
            return payload

        merged = {"vulnerabilities": _paginate(fetch)}
        with open(cache, "w", encoding="utf-8") as fh:
            json.dump(merged, fh)
        return _parse_nvd(merged, vendor, product)

    return source


def _score_key(c: Cve) -> float:
    return c.score if c.score is not None else -1.0


def _is_about(cve: Cve, name: str) -> bool:
    """Does the description open with this program's name?"""
    return cve.description.lower().startswith(name.lower() + " ")


def _cves_for(ident: Identity, source: CveSource) -> list[Cve]:
    """The program's CVEs, with the ones NVD files under a neighbour put back.

    A flaw filed under another product goes to the program its description
    opens with, and only there: distcc's flaw belongs on the distcc port, not
    on the Samba one.
    """
    strangers = misfiled_here(ident.vendor, ident.cpe_product)
    cves = [c for c in source(ident.vendor, ident.cpe_product, ident.version,
                              ident.cpe_part)
            if not any(_is_about(c, name) for name in strangers)]
    have = {c.id for c in cves}
    for vendor, product in ident.filed_under:
        cves += [c for c in source(vendor, product, ident.version, "a")
                 if c.id not in have and _is_about(c, ident.product)]
    return cves


def baseline(identities: list[Identity],
             source: CveSource) -> dict[ServiceKey, list[Cve]]:
    """Every CVE for every known service, sorted by CVSS (highest first).

    Keyed by (host, proto, port) so two hosts in one scan never merge. Unknown
    services are skipped: with no vendor/product there is nothing to look up.
    So is a second port of a program already listed, or its flaws would count
    twice.
    """
    result: dict[ServiceKey, list[Cve]] = {}
    for ident in identities:
        if not ident.known or ident.same_as:
            continue
        cves = _cves_for(ident, source)
        cves.sort(key=_score_key, reverse=True)
        result[ident.service.key] = cves
    return result


def _main(argv: list[str]) -> int:
    import sys
    from .nmap_parse import parse_file
    from .identify import identify_all

    if len(argv) != 2:
        print("usage: python -m foothold.baseline <scan.nmap>", file=sys.stderr)
        return 2
    idents = identify_all(parse_file(argv[1]))
    by_key = {i.service.key: i for i in idents}
    try:
        found = baseline(idents, nvd_source())
    except Exception as exc:  # network/NVD trouble: say so plainly
        print(f"could not reach NVD: {exc}", file=sys.stderr)
        return 1

    for key, cves in found.items():
        ident = by_key[key]
        s = ident.service
        host = f"{s.host}  " if s.host else ""
        ver = f" {ident.version}" if ident.version else ""
        print(f"\n{host}{s.port}/{s.proto}  {ident.product}{ver}"
              f"  -  {len(cves)} known CVEs")
        for c in cves[:5]:
            score = c.score if c.score is not None else "?"
            print(f"    {c.id}  CVSS {score}  {c.severity}")
        if len(cves) > 5:
            print(f"    ... and {len(cves) - 5} more")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(__import__("sys").argv))
