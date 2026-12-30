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
  (`foothold.baseline`). The naive "just list the CVEs" tool. CVSS ties are
  common, so we give the baseline its *best* case: the rank is how many CVEs
  strictly outrank the entry, plus one, and we note how big the tie bucket is.
- **foothold** — the same CVEs, version-screened (`foothold.screen`) and
  evidence-ranked (`foothold.rank`) from KEV + EPSS + Exploit-DB + Metasploit.

A program that answers on two ports (Samba on 139 and 445) is counted once in
both lists.

Only programs are counted, in both lists. foothold also gives leads on Windows,
but its banner can't confirm any of them, and they are listed after every
program. Counting them on Netmon would add over 4,000 flaws and take the plain
list from #8 of 39 to #2557 of 4117, with foothold still first: a bigger gap
that would say nothing about the ranking.

The scans: Lame and Netmon are scans of the Hack The Box machines, kept to the
lines foothold reads. The three Vulhub ones are short sample scans with the
version each lab runs, not captures.

Reproduce with `python -m eval.benchmark` (needs the feeds downloaded and NVD
reachable or cached). Numbers below are from the run on 2026-12-30; NVD and
EPSS change daily, so a later run can differ by a few places.

## Result

| Target | Entry path | Plain CVSS list | foothold | Flaws cut |
|---|---|---|---|---|
| HTB Lame | CVE-2007-2447 (Samba usermap) | #211 of 369 (tied with 3) | **#2 of 135** | 63% |
| HTB Netmon | CVE-2018-9276 (PRTG command injection) | #8 of 39 (tied with 4) | **#1 of 25** | 36% |
| Vulhub httpd 2.4.49 | CVE-2021-41773 (Apache traversal to RCE) | #10 of 372 (tied with 23) | **#1 of 114** | 69% |
| Vulhub Tomcat Ghostcat | CVE-2020-1938 (AJP read to RCE) | #1 of 276 (tied with 12) | #2 of 81 | 71% |
| Vulhub SambaCry | CVE-2017-7494 (writable-share RCE) | #14 of 215 (tied with 3) | **#1 of 74** | 66% |

**4 wins, 1 partial, 0 gaps.** A win means the entry path is in the top three
and no lower than in the plain list. Every ranking carries its reasons in plain
English.

- **Lame** is the widest gap. The way in is a CVSS 6.0, so the plain list puts
  210 flaws above it; foothold puts one.
- **Netmon** reads *to evaluate*, not *exploitable*, because the flaw needs a
  login. It is still the first thing to try.
- **Apache 2.4.49** and **SambaCry** are first in their lists, each with a
  reliable exploit, a KEV entry and a high EPSS.

### What sits above the entry path

- **Lame, #1: the vsftpd 2.3.4 backdoor.** The version matches and the exploit
  is reliable, so it is a fair first try. On this box, though, public write-ups
  report that it does not give a shell. Nothing in a version scan shows that.
  Third is distcc's CVE-2004-2687, which the same write-ups do use to get in.
- **Ghostcat, #1: CVE-2025-24813.** A later Tomcat flaw with an excellent,
  no-login Metasploit module. NVD ties it to this version, but it also needs a
  server set up to accept uploads, which a version scan can't show either. We
  count this target as a partial.

## The caveats

1. **Five targets, all famous.** Each has a well-documented flaw, and most have
   a Metasploit module, which is what the score rewards most. The weights and
   several fixes were made while looking at these same targets. This shows the
   idea works here; it does not prove it holds everywhere.

2. **A version is not a configuration.** foothold checks the version, and the
   operating system when both NVD and the banner name one. It can't see
   settings, firewalls or enabled modules.

3. **Fixes backported by the distribution are invisible.** Debian, Ubuntu and
   Red Hat patch a flaw without changing the version number, so a patched
   server can still be listed.

4. **The Windows rule was written while looking at Netmon.** Windows leads first
   pushed the real way in down to #32; since they can't be confirmed, they now
   come after the programs.

5. **A vague version stays unconfirmed.** On "3.X" or no version at all,
   nothing is ruled out: flaws read *version not confirmed* and lose ten
   points.

6. **Coverage follows NVD.** A flaw NVD files under another product is missed
   unless we know about it. One such case is handled: distcc's CVE-2004-2687,
   which NVD files under Samba.

## Verdict: **GO**

On these five targets the real way in is always first or second, from as deep
as #211 in the plain list, and between 36% and 71% of the flaws are ruled out.
That is enough to justify the approach, within the limits above.
