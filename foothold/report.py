"""Colour the ranked flaws like a traffic light: where do I start?

The ranking (:mod:`foothold.rank`) already scored each flaw as a starting
point. This turns that into the view you actually read, grouped by port and
coloured by a one-word verdict:

- **green  - exploitable**: a reliable public exploit that needs no login.
  Go here first.
- **yellow - to evaluate**: something to work with, but with a catch - it
  needs a login, it is only a rough PoC, the version could not be confirmed,
  or it is known-exploited in the wild with nothing local to hand.
- **red    - no foothold**: it applies, but there is no public exploit to
  use. Not a way in, so it is folded away into a count.

The verdict is read from the same evidence the score is, so colour and score
always tell the same story. Colour is ANSI, on only when writing to a real
terminal (honours ``NO_COLOR`` and a ``--color`` override), so piping the
output stays clean.
"""

from __future__ import annotations

import os
from enum import Enum

from .feeds import FeedStore
from .match import Applicability, normalize_version
from .rank import RankedFinding, not_a_way_in, rank


class Verdict(Enum):
    EXPLOITABLE = "exploitable"
    EVALUATE = "to evaluate"
    NO_FOOTHOLD = "no foothold"


# traffic-light order: green first, red last
_ORDER = {Verdict.EXPLOITABLE: 0, Verdict.EVALUATE: 1, Verdict.NO_FOOTHOLD: 2}
_COLOR = {
    Verdict.EXPLOITABLE: "32",   # green
    Verdict.EVALUATE: "33",      # yellow
    Verdict.NO_FOOTHOLD: "31",   # red
}
# yellow flaws listed per port before the rest become a count: past the first
# few they are weak leads, and a service with no version can have dozens
_TOP = 5
_TOP_OS = 3     # fewer for an operating system, where nothing is confirmed
_START = 3      # how many ports the "start here" summary names
_NOT_CHECKED = "36"              # cyan: a service we didn't recognise, not a verdict
_NO_VERSION = "35"               # magenta: recognised, but the banner gave no version


def _blind(ident) -> bool:
    """True when a recognised service gave no version at all.

    Without a version the version check can't run, so nothing can be screened:
    the flaws shown are just the product's worst known ones, ranked on
    reputation. That is a different, weaker footing from a confirmed match or
    even a vague version like '3.X', and worth saying out loud.
    """
    return bool(ident.known) and not ident.same_as and not normalize_version(ident.version)


def verdict(rf: RankedFinding) -> Verdict:
    """The traffic-light call for one ranked flaw, from its evidence.

    Yellow is kept for flaws with a real reason to look - an exploit, or
    known-exploited in the wild. A flaw with nothing to use is folded away
    whether or not we could confirm its version, so an unconfirmed version is
    not, on its own, a reason to spend attention on it.
    """
    ev = rf.evidence
    affected = rf.finding.applicability is Applicability.AFFECTED
    exploits = [m for m in ev.msf_modules if m.type == "exploit"]

    if not_a_way_in(rf.finding.cve):
        # local, outage-only or waiting for a user: never a green foothold, at
        # most something to know about
        if exploits or ev.exploitdb_ids or ev.kev is not None:
            return Verdict.EVALUATE
        return Verdict.NO_FOOTHOLD

    if affected and any(m.post_auth is False for m in exploits):
        return Verdict.EXPLOITABLE          # reliable exploit, no login, confirmed
    if exploits or ev.exploitdb_ids:
        return Verdict.EVALUATE             # an exploit, but with a catch
    if ev.kev is not None:
        return Verdict.EVALUATE             # exploited in the wild, nothing local
    return Verdict.NO_FOOTHOLD              # nothing to use - fold it away


# --- colour plumbing -------------------------------------------------------

def _enable_windows_vt() -> None:
    """Best-effort: let an old Windows console understand ANSI. Harmless else."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass


def use_color(stream, override: str = "auto") -> bool:
    if override == "always":
        return True
    if override == "never":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _paint(text: str, code: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


# --- rendering -------------------------------------------------------------

def _best_first(rf: RankedFinding):
    """Green before yellow before red, then by score."""
    return (_ORDER[verdict(rf)], -rf.score)


def start_here(ranked_by_key: dict, idents_by_key: dict, color: bool,
               missing: list[str] | None = None) -> str:
    """The short answer: the best flaw of the few most promising ports.

    One line per port, so it reads as different doors to try rather than
    several flaws behind the same one. An operating system is named only when
    its host has nothing better, and after every program. ``missing`` names the feeds that aren't
    downloaded: without them "no public exploit" would be a guess.
    """
    best = []
    for key, rfs in ranked_by_key.items():
        # a flaw that can't let you in can't be the port's entry, even when
        # it's the strongest one there
        leads = [rf for rf in rfs if not not_a_way_in(rf.finding.cve)]
        top = min(leads, key=_best_first, default=None)
        if top is not None and verdict(top) is not Verdict.NO_FOOTHOLD:
            best.append((key, top))
    programs = {key[0] for key, _ in best if not idents_by_key[key].is_os}
    best = [(key, rf) for key, rf in best
            if not idents_by_key[key].is_os or key[0] not in programs]
    best.sort(key=lambda pair: (idents_by_key[pair[0]].is_os,
                                _best_first(pair[1]), pair[0]))

    lines = [_paint("start here", "1", color)]
    if missing:
        lines.append("  " + _paint(
            f"incomplete: exploit data not downloaded ({', '.join(missing)})",
            _COLOR[Verdict.EVALUATE], color))
        lines.append("  run 'python -m foothold.feeds --download', then try "
                     "again")
    if not any(i.known for i in idents_by_key.values()):
        lines.append("  no program recognised on the open ports: nothing was "
                     "checked, look at them by hand")
        return "\n".join(lines)
    if not best:
        if not missing:
            lines.append("  no flaw with a public exploit in the programs "
                         "checked")
        return "\n".join(lines)

    several_hosts = len({key[0] for key in idents_by_key}) > 1
    rows = []
    for key, rf in best[:_START]:
        host, proto, port = key
        rows.append(([host] if several_hosts else [])
                    + [f"{port}/{proto}", idents_by_key[key].product,
                       rf.cve.id, f"{rf.score:.1f}"])
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for n, (row, (key, rf)) in enumerate(zip(rows, best), start=1):
        v = verdict(rf)
        cells = "  ".join(c.ljust(w) for c, w in zip(row, widths))
        tail = _paint(v.value, _COLOR[v], color)
        if _blind(idents_by_key[key]) and rf.finding.applicability is Applicability.UNKNOWN:
            # a high score on a version we couldn't read isn't authoritative
            what = ("updates unknown" if idents_by_key[key].is_os
                    else "no version")
            tail += "  " + _paint(f"! {what}, confirm by hand", _NO_VERSION, color)
        lines.append(f"  {n}. {cells}  {tail}")
    return "\n".join(lines)


def render(ranked_by_key: dict, idents_by_key: dict, color: bool,
           show_all: bool = False, missing: list[str] | None = None) -> str:
    """The grouped, coloured 'where do I start' view, as one string.

    Grouped by host (when the scan named one) and then by port, so two hosts
    in one scan read as two sections instead of merging. Every green flaw is
    listed; yellow ones stop at the best few unless ``show_all``.
    """
    lines: list[str] = []
    last_host = None
    for key in sorted(idents_by_key):
        ident = idents_by_key[key]
        svc = ident.service
        if svc.host != last_host:
            if svc.host:
                lines.append("")
                lines.append(_paint(svc.host, "1", color))
            last_host = svc.host
        ver = f" {ident.version}" if ident.version else ""
        lines.append("")
        lines.append(_paint(f"{svc.port}/{svc.proto}  {ident.product}{ver}",
                            "1", color))

        if not ident.known:
            # program not recognised, so nothing was looked up - say so rather
            # than drop the port and leave the reader guessing.
            mark = _paint("?", _NOT_CHECKED, color)
            lines.append(f"  {mark} "
                         + _paint("not checked (program not recognised)",
                                  "2", color))
            continue

        if ident.same_as:
            _host, proto, port = ident.same_as
            lines.append("  " + _paint(f"same program as {port}/{proto}, "
                                       "listed there", "2", color))
            continue

        rfs = sorted(ranked_by_key.get(key, []), key=_best_first)
        if _blind(ident) and any(
                rf.finding.applicability is Applicability.UNKNOWN
                and verdict(rf) is not Verdict.NO_FOOTHOLD for rf in rfs):
            mark = _paint("!", _NO_VERSION, color)
            what = ("the banner doesn't say which updates are installed: these "
                    "are leads, not matches - check the updates by hand"
                    if ident.is_os else
                    "no version on the banner: not screened, just the "
                    "product's worst known flaws - confirm the version by hand")
            lines.append(f"  {mark} " + _paint(what, _NO_VERSION, color))
        top = _TOP_OS if ident.is_os else _TOP
        shown = hidden = yellow = 0
        for rf in rfs:
            v = verdict(rf)
            if v is Verdict.NO_FOOTHOLD:
                hidden += 1
                continue
            shown += 1
            if v is Verdict.EVALUATE:
                yellow += 1
                if yellow > top and not show_all:
                    continue
            dot = _paint("*", _COLOR[v], color)
            label = _paint(v.value, _COLOR[v], color)
            cvss = rf.cve.score if rf.cve.score is not None else "?"
            lines.append(f"  {dot} {rf.cve.id}  CVSS {cvss}  "
                         f"[{label}]  score {rf.score:.1f}")
            why = "; ".join(rf.reasons) or "no exploit evidence"
            lines.append("      " + _paint(why, "2", color))
        if yellow > top and not show_all:
            dot = _paint("*", _COLOR[Verdict.EVALUATE], color)
            lines.append(_paint(
                f"  {dot} {yellow - top} more to evaluate (--all lists them)",
                "2", color))
        if hidden:
            dot = _paint("*", _COLOR[Verdict.NO_FOOTHOLD], color)
            what = ("exploits not checked" if missing
                    else "with no public exploit")
            lines.append(_paint(
                f"  {dot} {hidden} more {what} (folded)",
                "2", color))
        if shown == 0 and hidden == 0:
            # known, but every flaw was ruled out (or NVD listed none)
            lines.append("  " + _paint("no known flaw for this version",
                                       "2", color))
    return "\n".join(lines)


def legend(color: bool) -> str:
    parts = [_paint(f"* {v.value}", _COLOR[v], color) for v in Verdict]
    parts.append(_paint("? not checked", _NOT_CHECKED, color))
    parts.append(_paint("! no version", _NO_VERSION, color))
    return "legend:  " + "    ".join(parts)


def _main(argv: list[str]) -> int:
    import argparse
    import sys

    from .baseline import baseline, nvd_source
    from .identify import identify_all
    from .nmap_parse import parse_file
    from .scan import ScanError, looks_down, run_scan
    from .screen import screen

    parser = argparse.ArgumentParser(
        prog="python -m foothold",
        description="Read an nmap scan and say where to start to get in.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("scan", nargs="?",
                        help="a saved nmap -sV scan (normal output)")
    source.add_argument("--scan", dest="target", metavar="TARGET",
                        help="scan TARGET with nmap first (needs nmap); the "
                             "scan is kept under scans/")
    parser.add_argument("--no-ping", action="store_true",
                        help="with --scan: scan even if the host doesn't "
                             "answer ping (nmap -Pn)")
    parser.add_argument("--color", choices=("auto", "always", "never"),
                        default="auto", help="when to colour the output")
    parser.add_argument("--no-color", action="store_true",
                        help="never colour the output (same as --color never)")
    parser.add_argument("--all", action="store_true",
                        help="list every flaw worth evaluating, not just "
                             f"the best {_TOP} per port")
    ns = parser.parse_args(argv[1:])
    if ns.no_ping and not ns.target:
        parser.error("--no-ping only goes with --scan")
    override = "never" if ns.no_color else ns.color

    _enable_windows_vt()
    color = use_color(sys.stdout, override)

    store = FeedStore()
    missing = store.missing()
    if missing:
        print(f"note: feeds not downloaded ({', '.join(missing)}); "
              f"run 'python -m foothold.feeds --download'", file=sys.stderr)

    if ns.target:
        print(f"scanning {ns.target} with nmap, this can take a few minutes...",
              file=sys.stderr)
        try:
            ns.scan = run_scan(ns.target, no_ping=ns.no_ping)
        except ScanError as exc:
            print(exc, file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("scan stopped", file=sys.stderr)
            return 130
        print(f"scan saved in {ns.scan}\n", file=sys.stderr)

    try:
        services = parse_file(ns.scan)
    except OSError as exc:
        print(f"could not read {ns.scan}: {exc.strerror}", file=sys.stderr)
        return 1
    if not services and ns.target:
        hint = ("the host didn't answer ping; if it is up, add --no-ping"
                if looks_down(ns.scan) else "no open ports found")
        print(f"{ns.target}: {hint}", file=sys.stderr)
        return 1
    if not services:
        print(f"no open ports found in {ns.scan} - is it nmap's normal output "
              f"(nmap -sV -oN)?", file=sys.stderr)
        return 1

    idents = identify_all(services)
    idents_by_key = {i.service.key: i for i in idents}
    try:
        plain = baseline(idents, nvd_source())
    except Exception as exc:
        print(f"could not reach NVD: {exc}", file=sys.stderr)
        return 1

    ranked = rank(screen(idents, plain), store)
    print(start_here(ranked, idents_by_key, color, missing))
    print(render(ranked, idents_by_key, color, show_all=ns.all,
                 missing=missing))
    print("\n" + legend(color))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main(__import__("sys").argv))
