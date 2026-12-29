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
    # what else must be there for the flaw to exist, as "vendor:product" (any
    # one of them is enough); empty when NVD asks for nothing else
    needs: tuple[str, ...] = ()
    # NVD wrote "-" for the version: the flaw is tied to the product, but
    # nobody recorded which versions have it
    unspecified: bool = False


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


# --- the platform a flaw is tied to ----------------------------------------

# How a service banner gives its operating system away -> the platforms that
# answers for. Ubuntu packages come from Debian, so it answers for both.
_BANNER_OS: tuple[tuple[str, frozenset[str]], ...] = (
    ("ubuntu", frozenset({"ubuntu", "debian", "linux", "unix"})),
    ("debian", frozenset({"debian", "linux", "unix"})),
    ("alpine", frozenset({"alpine", "linux", "unix"})),
    ("centos", frozenset({"redhat", "linux", "unix"})),
    ("red hat", frozenset({"redhat", "linux", "unix"})),
    ("fedora", frozenset({"fedora", "linux", "unix"})),
    ("suse", frozenset({"suse", "linux", "unix"})),
    ("freebsd", frozenset({"freebsd", "unix"})),
    ("windows", frozenset({"windows"})),
    ("win32", frozenset({"windows"})),
    ("win64", frozenset({"windows"})),
    ("(unix)", frozenset({"unix"})),
)

# NVD's product token starts with ... -> the platform it means
_NVD_OS: tuple[tuple[str, str], ...] = (
    ("alpine_linux", "alpine"), ("debian_linux", "debian"),
    ("ubuntu_linux", "ubuntu"), ("enterprise_linux", "redhat"),
    ("fedora", "fedora"), ("suse_linux", "suse"),
    ("linux_enterprise", "suse"), ("linux_kernel", "linux"),
    ("windows", "windows"), ("mac_os", "macos"), ("macos", "macos"),
    ("freebsd", "freebsd"), ("hp-ux", "hp-ux"), ("os2", "os2"),
    ("netware", "netware"), ("unix", "unix"),
)


def banner_platforms(banner: str) -> frozenset[str]:
    """The platforms a banner answers for; empty when it doesn't say."""
    low = banner.lower()
    found: frozenset[str] = frozenset()
    for word, platforms in _BANNER_OS:
        if word in low:
            found |= platforms
    return found


def _fits(need: str, platforms: frozenset[str]) -> bool | None:
    """Is ``need`` met by this service? None when we can't tell."""
    product = need.split(":")[1]
    want = next((os for tok, os in _NVD_OS if product.startswith(tok)), "")
    if not want or not platforms:
        return None
    if want in platforms:
        return True
    if platforms == {"unix"} and want != "windows":
        return None     # "Unix" rules out Windows, not a particular Unix
    return False


def _platform_check(needs: tuple[str, ...],
                    platforms: frozenset[str]) -> bool | None:
    if not needs:
        return True
    answers = [_fits(n, platforms) for n in needs]
    if True in answers:
        return True
    return None if None in answers else False


def _pretty(needs: tuple[str, ...]) -> str:
    names = [n.split(":")[1].replace("_", " ").title() for n in needs]
    more = "" if len(names) <= 2 else ", ..."
    return ", ".join(names[:2]) + more


UNCONFIRMED = "version not confirmed"


def assess(version: str, ranges: list[VersionRange],
           platforms: frozenset[str] = frozenset()) -> tuple[Applicability, str]:
    """Does the flaw apply here? The answer, and why when it is UNKNOWN.

    Two things have to hold: the version falls in an affected range, and the
    platform NVD ties that range to is the one the banner shows. A platform
    the banner contradicts rules the range out; one it doesn't mention leaves
    the answer open.
    """
    if not ranges:
        # NVD tied the flaw to this product but pinned no version of it
        return Applicability.UNKNOWN, UNCONFIRMED
    # a release line like '3.X' can't be placed in a range, so don't guess
    vague = is_generic_version(version) or not normalize_version(version)
    why = ""
    for r in ranges:
        fits = _platform_check(r.needs, platforms)
        if fits is False:
            continue
        if vague or r.unspecified:
            why = why or UNCONFIRMED
        elif version_in_range(version, r):
            if fits:
                return Applicability.AFFECTED, ""
            why = why or f"only with {_pretty(r.needs)}, not confirmed"
    if why:
        return Applicability.UNKNOWN, why
    return Applicability.NOT_AFFECTED, ""


def applicability(version: str, ranges: list[VersionRange],
                  platforms: frozenset[str] = frozenset()) -> Applicability:
    """:func:`assess` without the reason."""
    return assess(version, ranges, platforms)[0]


def parse_ranges(configurations: list, vendor: str, product: str) -> list[VersionRange]:
    """Pull the affected ranges for one vendor/product from NVD's config block.

    Only ``vulnerable`` cpeMatch entries whose CPE names this exact
    vendor/product count. The other entries (``debian_linux``, ``caldera``,
    ...) are left out, unless NVD joins them with an AND: then the flaw needs
    them too, and they are kept as the range's ``needs``.
    """
    def ours(m: dict) -> bool:
        parts = m.get("criteria", "").split(":")
        return (bool(m.get("vulnerable")) and len(parts) >= 6
                and parts[3] == vendor and parts[4] == product)

    out: list[VersionRange] = []
    for cfg in configurations or []:
        nodes = cfg.get("nodes", [])
        needs: tuple[str, ...] = ()
        if cfg.get("operator") == "AND":
            needs = tuple(sorted({
                ":".join(m["criteria"].split(":")[3:5])
                for node in nodes
                if not any(ours(m) for m in node.get("cpeMatch", []))
                for m in node.get("cpeMatch", [])}))
        for node in nodes:
            for m in node.get("cpeMatch", []):
                if not ours(m):
                    continue
                # cpe:2.3:<part>:<vendor>:<product>:<version>:...
                ver = m["criteria"].split(":")[5]
                exact = ver if ver not in ("*", "-", "") else None
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                end = m.get("versionEndIncluding") or m.get("versionEndExcluding")
                out.append(VersionRange(
                    exact=exact,
                    start=start,
                    start_inclusive="versionStartIncluding" in m,
                    end=end,
                    end_inclusive="versionEndIncluding" in m,
                    needs=needs,
                    unspecified=ver == "-",
                ))
    return out
