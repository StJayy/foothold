"""Read an nmap service scan into structured services.

Works on nmap's normal output (``-oN`` / the ``.nmap`` file), which is what
most people keep. Each open port becomes one :class:`Service`; closed and
filtered ports are a dead end for a foothold and are skipped. The raw
version banner is always kept untouched, so later steps can re-read it (for
example the product in parentheses, handled in the next step).

This module does no lookups and makes no network calls.
"""

from __future__ import annotations

import codecs
import re
import sys
from dataclasses import dataclass, field, asdict

# e.g. "21/tcp  open  ftp         vsftpd 2.3.4"
#      "8080/tcp open  http    Apache Tomcat"      (no version banner)
_PORT_LINE = re.compile(
    r"^(?P<port>\d{1,5})/(?P<proto>tcp|udp)\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<service>\S+)"
    r"(?:\s+(?P<banner>.*\S))?\s*$"
)

# "Nmap scan report for 10.0.0.5" or "... for name (10.0.0.5)". One scan file
# can hold several of these, each followed by that host's ports. Kept verbatim
# (name and/or IP) so the output can name the host a port belongs to.
_HOST_LINE = re.compile(r"^Nmap scan report for (?P<host>.+?)\s*$")

# A version token starts with a digit: "2.3.4", "4.7p1", "18.1.37.13946",
# "3.X". A product name ("Samba", "OpenSSH") never does.
_VERSION_TOKEN = re.compile(r"^\d[\w.\-]*$")


@dataclass
class Service:
    """One open port from the scan."""

    port: int
    proto: str
    state: str
    service: str            # nmap's own service label (ftp, http, ...)
    banner: str = ""        # raw version column, kept verbatim
    product: str = ""       # best-effort product name from the banner
    version: str = ""       # best-effort version string from the banner
    extrainfo: str = ""     # whatever trails the version (incl. parentheses)
    host: str = ""          # the scanned host this port belongs to

    @property
    def key(self) -> "ServiceKey":
        """What makes a port unique across a whole scan: host, protocol, port.

        Keying results by port alone merges two hosts that share a port (and
        tcp/80 with udp/80); this keeps them apart.
        """
        return (self.host, self.proto, self.port)

    def to_dict(self) -> dict:
        return asdict(self)


# (host, protocol, port) - how every later step joins results back to a port.
ServiceKey = tuple[str, str, int]


def _split_banner(banner: str) -> tuple[str, str, str]:
    """Split a version banner into (product, version, extrainfo).

    Conservative on purpose: the version is the first digit-led token that
    follows at least one word. Anything before it is the product, anything
    after it is extra info and is kept as-is. A number inside parentheses is
    about something else - "distccd v1 ((GNU) 4.2.4 ..." gives the compiler's
    version - so the search stops at the first one.
    """
    banner = banner.strip()
    if not banner:
        return "", "", ""
    tokens = banner.split()
    for i in range(1, len(tokens)):
        if tokens[i].startswith("("):
            return " ".join(tokens[:i]), "", " ".join(tokens[i:])
        if _VERSION_TOKEN.match(tokens[i]):
            product = " ".join(tokens[:i])
            version = tokens[i]
            extrainfo = " ".join(tokens[i + 1:])
            return product, version, extrainfo
    # No version found: the whole banner is the product name.
    return banner, "", ""


def parse_scan(text: str) -> list[Service]:
    """Parse the text of an nmap normal-output scan into services."""
    services: list[Service] = []
    host = ""  # updated by each "Nmap scan report for ..." line we pass
    for line in text.splitlines():
        line = line.rstrip()
        hm = _HOST_LINE.match(line)
        if hm:
            host = hm.group("host")
            name, _, address = host.partition(" ")
            if address == f"({name})":
                host = name     # an address that resolves to itself
            continue
        # Script output is indented with "|"; the table header and other
        # prose never match the port pattern, so they fall away here.
        m = _PORT_LINE.match(line)
        if not m:
            continue
        # Only "open" is a way in. "closed", "filtered" and even
        # "open|filtered" (nmap unsure) are not worth ranking.
        if m.group("state") != "open":
            continue
        banner = (m.group("banner") or "").strip()
        product, version, extrainfo = _split_banner(banner)
        services.append(
            Service(
                port=int(m.group("port")),
                proto=m.group("proto"),
                state=m.group("state"),
                service=m.group("service"),
                banner=banner,
                product=product,
                version=version,
                extrainfo=extrainfo,
                host=host,
            )
        )
    return services


def parse_file(path: str) -> list[Service]:
    """Parse an nmap normal-output file into services.

    ``nmap ... > scan.nmap`` in Windows PowerShell writes UTF-16, so the byte
    order mark decides the encoding.
    """
    with open(path, "rb") as fh:
        raw = fh.read()
    utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    encoding = "utf-16" if utf16 else "utf-8-sig"
    return parse_scan(raw.decode(encoding, errors="replace"))


def _main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m foothold.nmap_parse <scan.nmap>", file=sys.stderr)
        return 2
    last_host = None
    for s in parse_file(argv[1]):
        if s.host and s.host != last_host:
            print(f"\n{s.host}")
            last_host = s.host
        ver = f" {s.version}" if s.version else ""
        print(f"  {s.port}/{s.proto:<3} {s.state:<12} {s.product}{ver}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(sys.argv))
