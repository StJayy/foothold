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

from .nmap_parse import Service


@dataclass(frozen=True)
class _Rule:
    keys: tuple[str, ...]   # substrings to look for, lower-case
    name: str               # human name
    vendor: str             # NVD vendor
    product: str            # NVD product
    # other NVD (vendor, product) pairs this program's flaws are filed under
    filed_under: tuple[tuple[str, str], ...] = ()


# Small on purpose. Each entry is one program we can name with confidence;
# the list grows as real scans turn up new ones. Order matters: more
# specific keys first.
_KNOWN: tuple[_Rule, ...] = (
    _Rule(("prtg",), "PRTG Network Monitor", "paessler", "prtg_network_monitor"),
    _Rule(("vsftpd",), "vsftpd", "vsftpd_project", "vsftpd"),
    _Rule(("openssh",), "OpenSSH", "openbsd", "openssh"),
    _Rule(("samba",), "Samba", "samba", "samba"),
    _Rule(("apache tomcat", "tomcat"), "Apache Tomcat", "apache", "tomcat"),
    _Rule(("apache httpd", "apache http"), "Apache httpd", "apache", "http_server"),
    # distcc is hosted by the Samba project, and NVD files its big flaw
    # (CVE-2004-2687) under samba:samba
    _Rule(("distcc",), "distcc", "distcc", "distcc", (("samba", "samba"),)),
)


@dataclass
class Identity:
    """What a service really is, as best we can tell."""

    service: Service        # the original parsed service
    product: str            # canonical product name
    version: str            # version, as read from the banner
    vendor: str = ""        # NVD vendor, "" when unknown
    cpe_product: str = ""   # NVD product token, "" when unknown
    source: str = "banner"  # "banner", "parentheses" or "nmap-service"
    note: str = ""          # set when nmap's label was misleading
    filed_under: tuple[tuple[str, str], ...] = ()  # see _Rule.filed_under

    @property
    def known(self) -> bool:
        """True when we matched a program we can look flaws up for."""
        return bool(self.vendor and self.cpe_product)


def misfiled_here(vendor: str, product: str) -> tuple[str, ...]:
    """Names of programs whose flaws NVD files under this vendor/product."""
    return tuple(r.name for r in _KNOWN if (vendor, product) in r.filed_under)


def identify(service: Service) -> Identity:
    """Give one parsed service its real identity."""
    product_l = service.product.lower()
    banner_l = f"{service.product} {service.extrainfo}".lower()

    for rule in _KNOWN:
        for key in rule.keys:
            if key not in banner_l:
                continue
            in_product = key in product_l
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
                version=service.version,
                vendor=rule.vendor,
                cpe_product=rule.product,
                source=source,
                note=note,
                filed_under=rule.filed_under,
            )

    # Nothing we recognise: keep nmap's own words so the output still reads,
    # but mark it unknown (no vendor/product) so no flaw is pinned to it.
    if service.product:
        return Identity(service=service, product=service.product,
                        version=service.version, source="banner")
    return Identity(service=service, product=service.service,
                    version=service.version, source="nmap-service")


def identify_all(services: list[Service]) -> list[Identity]:
    return [identify(s) for s in services]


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
