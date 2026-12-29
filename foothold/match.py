"""Does the service version actually fall in a flaw's affected range?

This is the heart of it. NVD hands back every flaw ever tied to a product,
across all its versions: query OpenSSH 4.7p1 and you also get a 1999 flaw
that only ever affected OpenSSH 1.2.27. A plain list keeps them all. Here we
read each flaw's affected versions from NVD's own ``configurations`` block
and compare the service's version against them, so the ones that don't apply
can be dropped.

The answer is three-valued on purpose:

- ``AFFECTED``     - the version falls in an affected range.
- ``NOT_AFFECTED`` - it is outside every affected range; a false positive.
- ``UNKNOWN``      - we can't tell (no version on the banner, or NVD pins no
  version for this product). Kept, not dropped - honesty over a clean list.

Version comparison is deliberately simple (numbers as numbers, letters as
letters, left to right). It handles the shapes these services use - 2.3.4,
4.7p1, 3.0.20 - and does not try to be a full semver/pre-release engine.

Pure logic: no network, no project imports.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass


class Applicability(enum.Enum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not affected"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class VersionRange:
    """One affected-version statement from an NVD ``cpeMatch`` entry.

    Either ``exact`` is set (the CPE pinned a single version) or it is a
    range given by optional bounds. No bounds and no exact means every
    version of the product is affected.
    """

    exact: str | None = None
    start: str | None = None
    start_inclusive: bool = True
    end: str | None = None
    end_inclusive: bool = False


# A version component that is a wildcard, e.g. the 'X' in nmap's "3.X": a
# whole release line, not a point release.
_WILDCARD_COMPONENT = re.compile(r"^[xX]+$")


def is_generic_version(version: str) -> bool:
    """True for a wildcarded version like '3.X' - a release line, not a point.

    nmap reports a version range it couldn't pin down as '3.X' (or '3.X -
    4.X'). We can't honestly say such a thing falls in a flaw's range, so it
    must read UNKNOWN rather than be compared as if it were a real version.
    """
    v = normalize_version(version)
    if not v:
        return False
    return any(_WILDCARD_COMPONENT.match(part) for part in v.split("."))


def normalize_version(version: str) -> str:
    """Trim a banner/CPE version to the upstream number to compare.

    '3.0.20-Debian' -> '3.0.20', '4.7p1' -> '4.7p1', '' -> ''. Matches what
    the NVD lookup does, so banner and CPE versions line up.
    """
    if not version:
        return ""
    return version.split()[0].split("-")[0]


def _key(version: str) -> list[tuple[int, int, str]]:
    """A comparison key: split into number and letter runs, left to right.

    '4.7p1' -> [(1,4,''),(1,7,''),(0,0,'p'),(1,1,'')]. Numbers outrank
    letters at the same position, so '4.7p1' > '4.7' (the patch is later).
    """
    key: list[tuple[int, int, str]] = []
    for run in re.findall(r"\d+|[A-Za-z]+", version):
        if run.isdigit():
            key.append((1, int(run), ""))
        else:
            key.append((0, 0, run.lower()))
    return key


def _cmp(a: str, b: str) -> int:
    ka, kb = _key(a), _key(b)
    return (ka > kb) - (ka < kb)


def version_in_range(version: str, r: VersionRange) -> bool:
    v = normalize_version(version)
    if not v:
        return False
    if r.exact is not None:
        return _cmp(v, normalize_version(r.exact)) == 0
    if r.start is not None:
        c = _cmp(v, normalize_version(r.start))
        if c < 0 or (c == 0 and not r.start_inclusive):
            return False
    if r.end is not None:
        c = _cmp(v, normalize_version(r.end))
        if c > 0 or (c == 0 and not r.end_inclusive):
            return False
    # exact is None: a bounded range, or (no bounds) every version
    return True


def applicability(version: str, ranges: list[VersionRange]) -> Applicability:
    """Does ``version`` fall in any affected range?"""
    if is_generic_version(version):
        # a release line like '3.X': we can't place it, so don't guess
        return Applicability.UNKNOWN
    if not ranges:
        # NVD tied the flaw to this product but pinned no version of it
        return Applicability.UNKNOWN
    if not normalize_version(version):
        return Applicability.UNKNOWN
    if any(version_in_range(version, r) for r in ranges):
        return Applicability.AFFECTED
    return Applicability.NOT_AFFECTED


def parse_ranges(configurations: list, vendor: str, product: str) -> list[VersionRange]:
    """Pull the affected ranges for one vendor/product from NVD's config block.

    Only ``vulnerable`` cpeMatch entries whose CPE names this exact
    vendor/product count; the OS and companion-product entries NVD lists
    alongside (``debian_linux``, ``caldera``, ...) are left out.
    """
    out: list[VersionRange] = []
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                # cpe:2.3:<part>:<vendor>:<product>:<version>:...
                if len(parts) < 6 or parts[3] != vendor or parts[4] != product:
                    continue
                ver = parts[5]
                exact = ver if ver not in ("*", "-", "") else None
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                end = m.get("versionEndIncluding") or m.get("versionEndExcluding")
                out.append(VersionRange(
                    exact=exact,
                    start=start,
                    start_inclusive="versionStartIncluding" in m,
                    end=end,
                    end_inclusive="versionEndIncluding" in m,
                ))
    return out
