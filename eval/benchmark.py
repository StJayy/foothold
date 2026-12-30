"""The GO/NO-GO gate: does foothold beat a plain CVE list?

This is the honest test the project was allowed to live or die by. For each
well-known target we take, from public write-ups, the flaw an attacker
actually uses to get the first shell - the *entry path*, set here before any
score is computed. Then we ask one question:

    scanning the box top-down, how far must you read before you reach the
    real way in?

We measure that position in two lists:

- *baseline*  - every CVE NVD ties to the detected services, sorted by CVSS
  (:mod:`foothold.baseline`). This is the naive "just list the CVEs" tool.
- *foothold*  - the same CVEs, version-screened (:mod:`foothold.screen`) and
  evidence-ranked (:mod:`foothold.rank`).

foothold earns its keep only if the entry path sits reliably nearer the top
of its list than of the plain one. Where it does not - or where the entry
path never reaches the list at all - the box says so plainly.

Run:  python -m eval.benchmark      (needs the feeds and an NVD reach/cache)
"""

from __future__ import annotations

from dataclasses import dataclass

from foothold.baseline import Cve, baseline, nvd_source
from foothold.identify import identify_all
from foothold.match import Applicability
from foothold.nmap_parse import parse_file
from foothold.rank import RankedFinding, rank, _sort_key
from foothold.screen import screen
from foothold.feeds import FeedStore


@dataclass
class Box:
    name: str
    scan: str
    # entry-path CVE -> what it is, from public write-ups (set before scoring)
    entry: dict[str, str]


BOXES = [
    Box("HTB Lame", "eval/scans/lame.nmap",
        {"CVE-2007-2447": "Samba usermap_script command execution"}),
    Box("HTB Netmon", "eval/scans/netmon.nmap",
        {"CVE-2018-9276": "PRTG authenticated command injection"}),
    Box("Vulhub httpd 2.4.49", "eval/scans/apache_2449.nmap",
        {"CVE-2021-41773": "Apache path traversal to RCE"}),
    Box("Vulhub Tomcat Ghostcat", "eval/scans/tomcat_ghostcat.nmap",
        {"CVE-2020-1938": "Tomcat AJP file read/inclusion (Ghostcat) to RCE"}),
    Box("Vulhub SambaCry", "eval/scans/sambacry.nmap",
        {"CVE-2017-7494": "Samba writable-share arbitrary library load"}),
]


def _cvss(c: Cve) -> float:
    return c.score if c.score is not None else -1.0


def baseline_rank(all_cves: list[Cve], entry: str) -> tuple[int, int, int] | None:
    """Entry's best-case position in a CVSS-sorted list, with its tie bucket.

    Baseline sorts by CVSS alone, so an entry shares its place with every CVE
    of equal score. We report the optimistic rank (how many strictly outrank
    it, plus one) and how big that tie bucket is, to be fair to the baseline.
    """
    match = next((c for c in all_cves if c.id == entry), None)
    if match is None:
        return None
    s = _cvss(match)
    strictly_above = sum(1 for c in all_cves if _cvss(c) > s)
    tie = sum(1 for c in all_cves if _cvss(c) == s)
    return strictly_above + 1, tie, len(all_cves)


def foothold_rank(all_ranked: list[RankedFinding], entry: str
                  ) -> tuple[int, int, RankedFinding] | None:
    """Entry's position in the evidence-ranked list (1-based)."""
    for i, rf in enumerate(all_ranked, start=1):
        if rf.cve.id == entry:
            return i, len(all_ranked), rf
    return None


def run_box(box: Box, source, store: FeedStore) -> dict:
    idents = identify_all(parse_file(box.scan))
    plain = baseline(idents, source)                 # {port: [Cve] by CVSS}
    screened = screen(idents, plain)                 # {port: [Finding]}
    ranked = rank(screened, store)                   # {port: [RankedFinding]}

    all_cves = [c for cves in plain.values() for c in cves]
    # as in the report, an operating system comes after every program: its
    # banner can't confirm a single flaw
    is_os = {i.service.key: i.is_os for i in idents}
    pairs = sorted(((is_os[key], rf) for key, rfs in ranked.items()
                    for rf in rfs), key=lambda p: (p[0], _sort_key(p[1])))
    all_ranked = [rf for _, rf in pairs]

    n_before = len(all_cves)
    n_after = len(all_ranked)

    rows = []
    for cve_id, what in box.entry.items():
        rows.append({
            "cve": cve_id,
            "what": what,
            "baseline": baseline_rank(all_cves, cve_id),
            "foothold": foothold_rank(all_ranked, cve_id),
        })

    return {
        "box": box,
        "idents": idents,
        "n_before": n_before,
        "n_after": n_after,
        "rows": rows,
        "top": all_ranked[:3],
    }


def _fmt_baseline(r) -> str:
    if r is None:
        return "not in NVD list"
    rank_, tie, total = r
    tie_note = f" (tied with {tie - 1} others)" if tie > 1 else ""
    return f"#{rank_} of {total}{tie_note}"


def _fmt_foothold(r) -> str:
    if r is None:
        return "not surfaced"
    rank_, total, rf = r
    appl = rf.finding.applicability.value
    return f"#{rank_} of {total}  [{appl}]  score {rf.score:.1f}"


def main() -> int:
    store = FeedStore()
    missing = store.missing()
    if missing:
        print(f"note: feeds missing ({', '.join(missing)}) - evidence will be "
              f"thinner than a full run; see eval/RESULTS.md\n")
    source = nvd_source()

    wins = partial = gaps = 0

    for box in BOXES:
        res = run_box(box, source, store)
        print("=" * 68)
        print(f"{box.name}   ({box.scan})")
        recognised = [i for i in res["idents"] if i.known]
        print("  recognised services: " +
              ", ".join(f"{i.product} {i.version}".strip() for i in recognised))
        print(f"  CVEs box-wide: baseline {res['n_before']}  ->  "
              f"foothold {res['n_after']} "
              f"(cut {res['n_before'] - res['n_after']})")
        for row in res["rows"]:
            print(f"\n  entry path: {row['cve']}  - {row['what']}")
            print(f"      plain CVSS list : {_fmt_baseline(row['baseline'])}")
            print(f"      foothold        : {_fmt_foothold(row['foothold'])}")
            fr = row["foothold"]
            if fr is not None:
                why = "; ".join(fr[2].reasons) or "no evidence"
                print(f"                        why: {why}")
            # verdict for this entry
            br, fr2 = row["baseline"], row["foothold"]
            if fr2 is None:
                print("      -> GAP: foothold never surfaces it")
                gaps += 1
            elif fr2[0] <= 3 and (br is None or fr2[0] <= br[0]):
                print("      -> WIN: foothold puts it at the top")
                wins += 1
            else:
                print("      -> partial: surfaced but not clearly better")
                partial += 1
        print("\n  foothold top 3 box-wide:")
        for rf in res["top"]:
            print(f"      [{rf.score:5.1f}] {rf.cve.id}  "
                  f"({'; '.join(rf.reasons) or 'no evidence'})")
        print()

    print("=" * 68)
    print(f"SUMMARY: {wins} win, {partial} partial, {gaps} gap "
          f"(across {sum(len(b.entry) for b in BOXES)} entry paths)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
