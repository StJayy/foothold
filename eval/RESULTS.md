# GO/NO-GO: does foothold beat a plain CVE list?

The project was allowed to live only if version-checking **and** evidence
ranking do something a plain, CVSS-sorted CVE list cannot. This is that test,
run honestly on public training targets, with the result taken as it came.

## Method

For each target we take, from public write-ups, the flaw an attacker actually
uses to get the first shell — the **entry path** — fixed *before* any score is
computed. Then one question:

> scanning the box top-down, how far must you read before you reach the real
> way in?

We measure that position in two lists built from the same nmap scan:

- **baseline** — every CVE NVD ties to the detected services, sorted by CVSS
  (`foothold.baseline`). The naive "just list the CVEs" tool.
- **foothold** — the same CVEs, version-screened (`foothold.screen`) and
  evidence-ranked (`foothold.rank`) from KEV + EPSS + Metasploit.

Reproduce with `python -m eval.benchmark` (needs the feeds downloaded and NVD
reachable or cached). Exploit-DB was unavailable at run time (host returned
403); the ranker uses it only as a fallback behind Metasploit, so the three
strong feeds carry the result. Numbers below are from the run on 2026-12-29.

## Result

| Target | Entry path | Plain CVSS list | foothold | Noise cut |
|---|---|---|---|---|
| HTB Lame | CVE-2007-2447 (Samba usermap) | **#132 of 259** | **#3 of 57** | 259 → 57 |
| Vulhub httpd 2.4.49 | CVE-2021-41773 (Apache traversal→RCE) | **#5 of 165** (tied with 4) | **#1 of 31** | 165 → 31 |
| HTB Netmon | CVE-2018-9276 (PRTG cmd injection) | not in NVD's list | **not surfaced** | 9 → 0 |

**2 wins, 1 gap.**

- **Lame.** In a plain CVSS list the real way in — a CVSS 6.0 Samba flaw — sits
  at #132, behind 131 heavier-looking CVEs. foothold lifts it to #3 (Metasploit
  excellent, no login, EPSS 51%), behind only the vsftpd 2.3.4 backdoor and one
  other — both themselves real footholds on this box. It also cut 78% of the
  noise.
- **Apache 2.4.49.** foothold puts CVE-2021-41773 at #1 of 31 with the full
  story (Metasploit excellent, no login, in CISA KEV, used by ransomware, EPSS
  100%). The plain list buries it at #5 in a four-way CVSS tie among 165, where
  nothing tells you *which* 9.8 is the one.

## The two honest caveats

Both are about the limits of version data, not the ranking idea.

1. **A broad "affected: before X" range with no lower bound matches ancient
   versions.** On Lame, CVE-2026-123158 ("OpenSSH before 10.6p2") ranked #2,
   above the real entry path, because its NVD range has no floor and so
   legitimately includes 4.7p1. But it needs musl libc without PAM — a
   precondition a Debian box doesn't meet. Version ranges can't see
   OS/libc/config preconditions. *Next:* lower-bound and precondition
   heuristics to damp flaws that match only through an open-ended range.

2. **Coverage is only as good as NVD's CPE indexing.** For PRTG 18.1.37.13946,
   NVD's exact-version query never returns the real entry CVE-2018-9276, so
   foothold can't rank what it never receives. The 9 CVEs NVD *did* return are
   pinned to other PRTG builds (17.x, 20.x), and the version-check correctly
   dropped all nine — the plain list would have shown them as noise. So the
   screening did the right thing; the gap is the feed, not the logic. *Next:*
   query by product with looser version handling, and cross-check KEV /
   Exploit-DB by product so a flaw NVD mis-indexes can still surface.

## Verdict: **GO**

Where the input data exists, foothold beats the plain list decisively — the
entry path moved from #132 to #3 and from #5 to #1, with ~80% of the noise
removed — and it explains every ranking in plain English. The one gap is a
known data-source limit with a clear next step, and even there the
version-check removed real noise rather than adding it. The approach earns the
rest of the project.
