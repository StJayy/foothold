"""Local evidence about CVEs: is a flaw actually worth trying?

NVD (in :mod:`foothold.baseline`) says which flaws touch a service. That is
not the same as which flaws get you in. These feeds add that second layer,
all keyed by CVE id:

- **CISA KEV** - flaws seen exploited in real attacks.
- **EPSS** - a daily estimate of how likely a flaw is to be exploited.
- **Exploit-DB** - whether a public exploit exists, and its id.
- **Metasploit** - whether a module exists, how reliable (its rank), whether
  it needs a login.

Each feed is one public file. :meth:`FeedStore.download_all` fetches them
once into ``data/feeds`` (git-ignored); after that every lookup is offline.
A lookup against a feed that was never downloaded returns *no evidence*
rather than failing - use :meth:`FeedStore.present` to see what is actually
on disk. Tests point the store at a directory of small fixtures and never
touch the network.
"""

from __future__ import annotations

import csv
import gzip
import json
import os
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable

# name -> (url, cache filename). URLs are public bulk feeds; kept here so a
# moved feed is a one-line fix and the CLI can report which one failed.
FEEDS: dict[str, tuple[str, str]] = {
    "kev": (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json",
        "cisa_kev.json",
    ),
    "epss": (
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        "epss_scores.csv",
    ),
    "exploitdb": (
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
        "exploitdb_files.csv",
    ),
    "metasploit": (
        "https://raw.githubusercontent.com/rapid7/metasploit-framework/"
        "master/db/modules_metadata_base.json",
        "msf_modules.json",
    ),
}

# Metasploit reliability, high to low. The number is what the metadata stores.
MSF_RANKS: dict[int, str] = {
    600: "excellent",
    500: "great",
    400: "good",
    300: "normal",
    200: "average",
    100: "low",
    0: "manual",
}


@dataclass
class KevEntry:
    cve: str
    date_added: str
    ransomware: bool          # knownRansomwareCampaignUse == "Known"


@dataclass
class MsfModule:
    fullname: str             # e.g. exploit/multi/samba/usermap_script
    rank: int                 # see MSF_RANKS; higher is more reliable
    type: str                 # exploit, auxiliary, post, ...
    post_auth: bool | None    # True = needs a login; None = metadata silent
    default_credential: bool | None

    @property
    def rank_name(self) -> str:
        return MSF_RANKS.get(self.rank, str(self.rank))


@dataclass
class Evidence:
    """Everything the feeds know about one CVE, gathered together."""

    cve: str
    kev: KevEntry | None = None
    epss: float | None = None
    exploitdb_ids: list[str] = field(default_factory=list)
    msf_modules: list[MsfModule] = field(default_factory=list)

    @property
    def has_public_exploit(self) -> bool:
        return bool(self.exploitdb_ids or self.msf_modules)


def _norm(cve: str) -> str:
    return cve.strip().upper()


def _download(url: str, timeout: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "foothold"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


class FeedStore:
    """Downloads the feeds once, then answers lookups from the local files."""

    def __init__(self, feed_dir: str = "data/feeds", timeout: int = 60):
        self.feed_dir = feed_dir
        self.timeout = timeout
        # built on first use, kept for the life of the store
        self._kev: dict[str, KevEntry] | None = None
        self._epss: dict[str, float] | None = None
        self._edb: dict[str, list[str]] | None = None
        self._msf: dict[str, list[MsfModule]] | None = None

    # -- files ------------------------------------------------------------

    def _path(self, name: str) -> str:
        return os.path.join(self.feed_dir, FEEDS[name][1])

    def present(self, name: str) -> bool:
        return os.path.exists(self._path(name))

    def missing(self) -> list[str]:
        return [n for n in FEEDS if not self.present(n)]

    def download_all(self, force: bool = False) -> dict[str, str]:
        """Fetch every feed into ``feed_dir``. Returns name -> 'ok' or error.

        EPSS arrives gzipped; it is stored decompressed so every cached feed
        is plain text or JSON. Existing files are kept unless ``force``.
        """
        os.makedirs(self.feed_dir, exist_ok=True)
        result: dict[str, str] = {}
        for name, (url, _fname) in FEEDS.items():
            path = self._path(name)
            if os.path.exists(path) and not force:
                result[name] = "ok (cached)"
                continue
            try:
                raw = _download(url, self.timeout)
                if url.endswith(".gz"):
                    raw = gzip.decompress(raw)
                with open(path, "wb") as fh:
                    fh.write(raw)
                result[name] = "ok"
            except Exception as exc:  # report, don't abort the other feeds
                result[name] = f"failed: {exc}"
        # a refreshed download invalidates the in-memory indexes
        self._kev = self._epss = self._edb = self._msf = None
        return result

    # -- indexes (lazy; missing file -> empty, so lookups never crash) ----

    def _load_kev(self) -> dict[str, KevEntry]:
        if self._kev is None:
            self._kev = {}
            if self.present("kev"):
                with open(self._path("kev"), encoding="utf-8") as fh:
                    data = json.load(fh)
                for v in data.get("vulnerabilities", []):
                    cve = _norm(v.get("cveID", ""))
                    if not cve:
                        continue
                    self._kev[cve] = KevEntry(
                        cve=cve,
                        date_added=v.get("dateAdded", ""),
                        ransomware=v.get("knownRansomwareCampaignUse") == "Known",
                    )
        return self._kev

    def _load_epss(self) -> dict[str, float]:
        if self._epss is None:
            self._epss = {}
            if self.present("epss"):
                with open(self._path("epss"), encoding="utf-8", newline="") as fh:
                    # the file opens with a '#model_version,...' comment line
                    rows = (line for line in fh if not line.startswith("#"))
                    for row in csv.DictReader(rows):
                        cve = _norm(row.get("cve", ""))
                        try:
                            self._epss[cve] = float(row["epss"])
                        except (KeyError, ValueError, TypeError):
                            continue
        return self._epss

    def _load_edb(self) -> dict[str, list[str]]:
        if self._edb is None:
            self._edb = {}
            if self.present("exploitdb"):
                with open(self._path("exploitdb"), encoding="utf-8",
                          newline="") as fh:
                    for row in csv.DictReader(fh):
                        edb_id = row.get("id", "").strip()
                        codes = row.get("codes", "") or ""
                        for token in codes.split(";"):
                            token = token.strip().upper()
                            if token.startswith("CVE-"):
                                self._edb.setdefault(token, []).append(edb_id)
        return self._edb

    def _load_msf(self) -> dict[str, list[MsfModule]]:
        if self._msf is None:
            self._msf = {}
            if self.present("metasploit"):
                with open(self._path("metasploit"), encoding="utf-8") as fh:
                    data = json.load(fh)
                for meta in data.values():
                    mod = MsfModule(
                        fullname=meta.get("fullname", meta.get("name", "?")),
                        rank=int(meta.get("rank", 0) or 0),
                        type=meta.get("type", ""),
                        post_auth=meta.get("post_auth"),
                        default_credential=meta.get("default_credential"),
                    )
                    for ref in meta.get("references", []) or []:
                        ref = str(ref).strip().upper()
                        if ref.startswith("CVE-"):
                            self._msf.setdefault(ref, []).append(mod)
        return self._msf

    # -- lookups ----------------------------------------------------------

    def known_exploited(self, cve: str) -> KevEntry | None:
        return self._load_kev().get(_norm(cve))

    def epss(self, cve: str) -> float | None:
        return self._load_epss().get(_norm(cve))

    def exploitdb(self, cve: str) -> list[str]:
        return list(self._load_edb().get(_norm(cve), []))

    def metasploit(self, cve: str) -> list[MsfModule]:
        return list(self._load_msf().get(_norm(cve), []))

    def evidence(self, cve: str) -> Evidence:
        cve = _norm(cve)
        return Evidence(
            cve=cve,
            kev=self.known_exploited(cve),
            epss=self.epss(cve),
            exploitdb_ids=self.exploitdb(cve),
            msf_modules=self.metasploit(cve),
        )

    def evidence_for(self, cves: Iterable[str]) -> dict[str, Evidence]:
        return {_norm(c): self.evidence(c) for c in cves}


def _main(argv: list[str]) -> int:
    import sys

    store = FeedStore()
    if len(argv) >= 2 and argv[1] == "--download":
        for name, status in store.download_all(force="--force" in argv).items():
            print(f"  {name:12} {status}")
        return 0
    if len(argv) >= 2 and argv[1] == "--status":
        for name in FEEDS:
            print(f"  {name:12} {'present' if store.present(name) else 'missing'}")
        return 0
    if len(argv) != 2:
        print("usage: python -m foothold.feeds --download [--force]", file=sys.stderr)
        print("       python -m foothold.feeds --status", file=sys.stderr)
        print("       python -m foothold.feeds <CVE-ID>", file=sys.stderr)
        return 2

    if store.missing():
        print(f"note: feeds not downloaded: {', '.join(store.missing())}",
              file=sys.stderr)
    ev = store.evidence(argv[1])
    print(f"{ev.cve}")
    print(f"  known exploited (KEV): "
          f"{ev.kev.date_added if ev.kev else 'no'}"
          f"{'  [ransomware]' if ev.kev and ev.kev.ransomware else ''}")
    print(f"  EPSS: {ev.epss if ev.epss is not None else 'n/a'}")
    print(f"  Exploit-DB: {', '.join(ev.exploitdb_ids) or 'none'}")
    if ev.msf_modules:
        print("  Metasploit:")
        for m in ev.msf_modules:
            auth = "" if m.post_auth is None else (
                " (needs login)" if m.post_auth else " (no login)")
            print(f"    {m.fullname}  [{m.rank_name}]{auth}")
    else:
        print("  Metasploit: none")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(__import__("sys").argv))
