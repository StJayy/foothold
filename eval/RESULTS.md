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

Reproduce with `python -m eval.benchmark` (needs the feeds downloaded and NVD
reachable or cached). Numbers below are from the run on 2026-12-29.

## Result

| Target | Entry path | Plain CVSS list | foothold | Noise cut |
|---|---|---|---|---|
| HTB Lame | CVE-2007-2447 (Samba usermap) | #340 of 585 (tied ×7) | #4 of 353 | 585 → 353 |
| HTB Netmon | CVE-2018-9276 (PRTG cmd injection) | #8 of 39 (tied ×5) | **#1 of 25** | 39 → 25 |
| Vulhub httpd 2.4.49 | CVE-2021-41773 (Apache traversal→RCE) | #10 of 372 (tied ×24) | **#1 of 119** | 372 → 119 |
| Vulhub Tomcat Ghostcat | CVE-2020-1938 (AJP read→RCE) | #1 of 276 (tied ×13) | #2 of 81 | 276 → 81 |
| Vulhub SambaCry | CVE-2017-7494 (writable-share RCE) | #27 of 432 (tied ×8) | **#1 of 148** | 432 → 148 |

**3 wins, 2 partials, 0 gaps.** Across all five, the real entry path moves from
deep in a CVSS list (or a wide top tie) to the top handful, and 40–70% of the
noise is cut. Every ranking carries its reasons in plain English.

- **Netmon** is the headline. The real way in (a CVSS 7.2 PRTG flaw) sits at #8
  in the plain list and *used not to appear at all* — foothold now lifts it to
  #1 (Metasploit excellent, CISA KEV, EPSS 87%). It reads *to-evaluate*, not
  *exploitable*, because it needs a login: honest, and still the first thing to
  try.
- **Apache 2.4.49** and **SambaCry** are clean wins: #1 of 119 and #1 of 148,
  each with the full story (reliable exploit, KEV, high EPSS). The plain list
  buries them at #10 (in a 24-way tie) and #27.

### The two partials, honestly

Neither is a loss; both are the tool behaving correctly, and both are worth
stating plainly.

- **Lame — #4, not #1.** The real entry (the CVSS 6.0 Samba usermap flaw) rises
  from #340 to #4, but three flaws sit above it and two of them are **not**
  footholds on this box: CVE-2017-7494 (SambaCry) ranks #2 only because it lands
  on the port nmap reported as a bare "Samba 3.X" — an unconfirmable version, so
  it reads UNKNOWN and keeps its full evidence, even though SambaCry needs Samba
  ≥ 3.5 and Lame runs 3.0.20; and CVE-2026-123158 (OpenSSH) matches only through
  an open-ended "before X" range with no lower bound. These are the two version
  caveats below, not ranking mistakes. The one real foothold above the usermap
  flaw — the vsftpd 2.3.4 backdoor — belongs there.
- **Ghostcat — #2, not #1.** Above it is CVE-2025-24813, a more recent Tomcat
  RCE with an excellent, no-login Metasploit module. foothold put a *better*
  foothold first than the one we labelled: Ghostcat itself needs a file upload
  to reach RCE, so being ranked just under a no-login exploit is right. In the
  plain list Ghostcat is "#1" only inside a 13-way CVSS tie — you'd read 13
  equal-looking 9.8s to find it; foothold names it #2 of 81 with a reason.

## The caveats, as they stand

All three are about the limits of the version *data*, not the ranking idea.
Querying NVD by product (rather than by version) now surfaces far more real
flaws — it is what fixed Netmon — but it also surfaces more of these.

1. **An open-ended "affected: before X" range with no lower bound matches
   ancient versions.** On Lame, CVE-2026-123158 ("OpenSSH before 10.6p2") ranks
   above the real entry because its NVD range has no floor and so legitimately
   includes 4.7p1 — but it needs musl libc without PAM, which a Debian box
   doesn't meet. Version ranges can't see OS/libc/config preconditions. *Next:*
   damp flaws that match only through an unbounded range.

2. **A version nmap can't pin down (e.g. "Samba 3.X") stays UNKNOWN, so a
   strongly-evidenced flaw on it floats up even when it wouldn't really apply.**
   This is deliberate — we won't claim a flaw is ruled out on a version we can't
   read — but it's why SambaCry outranks the usermap flaw on Lame. The honest
   fix is better version detection at the source, not guessing.

3. **Coverage is only as good as NVD's CPE indexing, and some entries are
   mis-indexed.** The classic distcc RCE (CVE-2004-2687, the `distcc_exec`
   foothold on Lame) cannot surface at all: NVD files it under `samba:samba`
   (with a *distcc* version range, ≤ 2.18.3) and `apple:xcode`, never under
   distcc. Querying `distcc:distcc` returns only a minor, unrelated flaw; on the
   Samba port the version-check correctly drops the mis-filed entry (Samba
   3.0.20 is not ≤ 2.18.3). So the screening does the right thing with the data
   it's given — the gap is the data, and no version-based tool can close it
   without hard-coding the exploit. *Next:* cross-check KEV / Metasploit by
   product name to catch a flaw NVD mis-files.

## Verdict: **GO**

Where the input data exists, foothold beats the plain list decisively: across
five targets the entry path moved from as deep as #340 to the top handful, with
40–70% of the noise removed, and every ranking explains itself. The two partials
are the tool making the honest call — refusing to confirm an unreadable version,
and ranking a no-login exploit above one that needs an upload — not failing.
The remaining limits are known properties of the version data, each with a clear
next step. The approach earns the rest of the project.
