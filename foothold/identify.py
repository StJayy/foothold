"""Work out the real program behind an nmap banner.

nmap names the thing that answers the socket, which is not always the thing
worth attacking. On a PRTG box it reports the web engine ``Indy httpd`` and
tucks ``Paessler PRTG`` into the parentheses; the known flaws are PRTG's, not
Indy's. This step reads that, gives each service a canonical identity
(product name and vendor), and flags where nmap's label was misleading.

The identity's vendor/product follow NVD's own naming (for example
``vsftpd_project:vsftpd``), so the next step can look flaws up directly.

Still no lookups and no network.
"""

from __future__ import annotations

from dataclasses import dataclass

from .match import is_generic_version
from .nmap_parse import Service, ServiceKey


@dataclass(frozen=True)
class _Rule:
    keys: tuple[str, ...]   # substrings to look for, lower-case
    name: str               # human name
    vendor: str             # NVD vendor
    product: str            # NVD product
    # "a" for an application, "o" for an operating system: it picks the CPE
    # part the NVD lookup queries. Windows itself is an OS.
    part: str = "a"
    # other NVD (vendor, product) pairs this program's flaws are filed under
    filed_under: tuple[tuple[str, str], ...] = ()
    # True when its ports on one host are all the same running program
    one_per_host: bool = False


# Small on purpose. Each entry is one program we can name with confidence;
# the list grows as real scans turn up new ones. Order matters: more
# specific keys first.
_KNOWN: tuple[_Rule, ...] = (
    _Rule(("prtg",), "PRTG Network Monitor", "paessler", "prtg_network_monitor"),
    _Rule(("vsftpd",), "vsftpd", "vsftpd_project", "vsftpd"),
    _Rule(("openssh",), "OpenSSH", "openbsd", "openssh"),
    # 139 and 445 are two doors into the same smbd
    _Rule(("samba",), "Samba", "samba", "samba", one_per_host=True),
    _Rule(("microsoft sql server",), "Microsoft SQL Server", "microsoft", "sql_server"),
    _Rule(("apache tomcat", "tomcat"), "Apache Tomcat", "apache", "tomcat"),
    _Rule(("apache httpd", "apache http"), "Apache httpd", "apache", "http_server"),
    # F5 owns nginx now, and NVD files its CVEs (old and new) under f5:nginx -
    # the fuller list; nginx:nginx holds only a stray couple already in it
    _Rule(("nginx",), "nginx", "f5", "nginx"),
    # distcc is hosted by the Samba project, and NVD files its big flaw
    # (CVE-2004-2687) under samba:samba
    _Rule(("distcc",), "distcc", "distcc", "distcc",
          filed_under=(("samba", "samba"),)),
    # Windows itself, behind SMB. nmap puts the OS name (with its version) on
    # 445; its worst flaws (EternalBlue and kin) are OS-level, so they live
    # under an :o: CPE, not an application. The name is not a version: "2008"
    # doesn't say which updates are installed, so identify() leaves the version
    # empty and nothing here can ever read as confirmed. 135/139 don't name an
    # edition, so they stay unknown rather than guess.
    _Rule(("windows server 2003",), "Windows Server 2003", "microsoft", "windows_server_2003", part="o"),
    _Rule(("windows server 2008",), "Windows Server 2008", "microsoft", "windows_server_2008", part="o"),
    _Rule(("windows server 2012",), "Windows Server 2012", "microsoft", "windows_server_2012", part="o"),
    _Rule(("windows server 2016",), "Windows Server 2016", "microsoft", "windows_server_2016", part="o"),
    _Rule(("windows server 2019",), "Windows Server 2019", "microsoft", "windows_server_2019", part="o"),
    _Rule(("windows server 2022",), "Windows Server 2022", "microsoft", "windows_server_2022", part="o"),
    _Rule(("windows xp",), "Windows XP", "microsoft", "windows_xp", part="o"),
    _Rule(("windows vista",), "Windows Vista", "microsoft", "windows_vista", part="o"),
    _Rule(("windows 7",), "Windows 7", "microsoft", "windows_7", part="o"),
    _Rule(("windows 8.1",), "Windows 8.1", "microsoft", "windows_8.1", part="o"),
    _Rule(("windows 8",), "Windows 8", "microsoft", "windows_8", part="o"),
    _Rule(("windows 10",), "Windows 10", "microsoft", "windows_10", part="o"),
    _Rule(("windows 11",), "Windows 11", "microsoft", "windows_11", part="o"),
)


@dataclass
class Identity:
    """What a service really is, as best we can tell."""

    service: Service        # the original parsed service
    product: str            # canonical product name
    version: str            # version, as read from the banner
    vendor: str = ""        # NVD vendor, "" when unknown
    cpe_product: str = ""   # NVD product token, "" when unknown
    cpe_part: str = "a"     # "a" application or "o" operating system
    source: str = "banner"  # "banner", "parentheses" or "nmap-service"
    note: str = ""          # set when nmap's label was misleading
    filed_under: tuple[tuple[str, str], ...] = ()  # see _Rule.filed_under
    one_per_host: bool = False
    same_as: ServiceKey | None = None   # the port that already covers this one

    @property
    def is_os(self) -> bool:
        """True for an operating system: its banner can't confirm any flaw."""
        return self.cpe_part == "o"

    @property
    def known(self) -> bool:
        """True when we matched a program we can look flaws up for."""
        return bool(self.vendor and self.cpe_product)


def misfiled_here(vendor: str, product: str) -> tuple[str, ...]:
    """Names of programs whose flaws NVD files under this vendor/product."""
    return tuple(r.name for r in _KNOWN if (vendor, product) in r.filed_under)


def identify(service: Service) -> Identity:
    """Give one parsed service its real identity."""
    # The whole banner, version included: an OS name like "Windows Server 2008"
    # carries its version number, which the parser splits off into .version, so
    # product + extrainfo alone would miss it.
    hay = f"{service.product} {service.version} {service.extrainfo}".lower()
    # the name nmap gave (product + version), to tell a real banner match from
    # one that only turned up in the parentheses (the PRTG case)
    name_l = f"{service.product} {service.version}".lower()

    for rule in _KNOWN:
        for key in rule.keys:
            if key not in hay:
                continue
            in_product = key in name_l
            note = ""
            source = "banner"
            if not in_product:
                # The match came from the parentheses: nmap's product label
                # named something else.
                source = "parentheses"
                note = (
                    f"nmap labelled this '{service.product}'; "
                    f"the real program is {rule.name}"
                )
            return Identity(
                service=service,
                product=rule.name,
                version="" if rule.part == "o" else service.version,
                vendor=rule.vendor,
                cpe_product=rule.product,
                cpe_part=rule.part,
                source=source,
                note=note,
                filed_under=rule.filed_under,
                one_per_host=rule.one_per_host,
            )

    # Nothing we recognise: keep nmap's own words so the output still reads,
    # but mark it unknown (no vendor/product) so no flaw is pinned to it.
    if service.product:
        return Identity(service=service, product=service.product,
                        version=service.version, source="banner")
    return Identity(service=service, product=service.service,
                    version=service.version, source="nmap-service")


def _is_precise(version: str) -> bool:
    return bool(version) and not is_generic_version(version)


def _merge_doors(idents: list[Identity]) -> None:
    """Recognise one program answering on several ports of a host.

    nmap often pins Samba's version on 445 and only manages "3.X - 4.X" on
    139. It is the same program, so the precise version holds for both, and
    its flaws are worth listing (and counting) once.
    """
    groups: dict[tuple[str, str], list[Identity]] = {}
    for i in idents:
        if i.one_per_host:
            groups.setdefault((i.service.host, i.product), []).append(i)
    for group in groups.values():
        precise = {i.version for i in group if _is_precise(i.version)}
        if len(precise) > 1:
            continue    # really different versions: not one program after all
        # the port that told us the version speaks for the others
        main = min(group, key=lambda i: (not _is_precise(i.version),
                                         i.service.port))
        for i in group:
            if i is not main:
                i.version = main.version
                i.same_as = main.service.key


def identify_all(services: list[Service]) -> list[Identity]:
    idents = [identify(s) for s in services]
    _merge_doors(idents)
    return idents


def _main(argv: list[str]) -> int:
    import sys
    from .nmap_parse import parse_file

    if len(argv) != 2:
        print("usage: python -m foothold.identify <scan.nmap>", file=sys.stderr)
        return 2
    for ident in identify_all(parse_file(argv[1])):
        s = ident.service
        tag = "" if ident.known else "   (unknown)"
        ver = f" {ident.version}" if ident.version else ""
        print(f"{s.port}/{s.proto:<3} {ident.product}{ver}{tag}")
        if ident.note:
            print(f"        -> {ident.note}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(__import__("sys").argv))
