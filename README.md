# Foothold

Reads an `nmap -sV` service scan and points to where to start to get in: the
services most likely to let you in, in order, each with the reason. It turns a
long list of ports and version numbers into a short, ranked answer.

It never runs an exploit. It says *try this first*, never *this is
vulnerable*.

```
80/tcp  Apache httpd 2.4.49
  * CVE-2021-41773  CVSS 9.8  [exploitable]  score 134.9
      Metasploit module (excellent); no login needed; in CISA KEV
      (exploited in the wild); used by ransomware; EPSS 100%
  * CVE-2021-42013  CVSS 9.8  [exploitable]  score 134.9
      Metasploit module (excellent); no login needed; in CISA KEV
      (exploited in the wild); used by ransomware; EPSS 100%
  * 29 more with no public exploit (folded)

legend:  * exploitable    * to evaluate    * no foothold
```

---

## The problem

A plain version-to-CVE lookup drowns you. Samba carries over 200 known flaws;
Apache httpd, several hundred. Two things are wrong with that list:

1. **Most of it doesn't apply.** A CVE is tied to a product, but it only bites
   a *range* of versions. The list happily shows you flaws fixed three
   releases before the version in front of you.
2. **Sorting by CVSS is the wrong order.** CVSS measures how bad a flaw is *if*
   you exploit it — not how likely you are to exploit it at all. A denial of
   service rated CVSS 10.0 gives you no shell. A CVSS 6.0 with a reliable,
   no-password Metasploit module is the real way in. Sorted by CVSS, the way in
   sits far down the page, behind heavier-looking flaws that lead nowhere.

Foothold reads the scan, works out the real program behind the banner, drops
the flaws that don't apply to this version, and ranks what's left by how likely
it is to *actually get you in*.

## How it works

Six small steps, each its own module and its own tests:

| Step | Module | What it does |
|---|---|---|
| 1. Parse | `nmap_parse` | nmap's normal output → structured services (port, banner, version) |
| 2. Identify | `identify` | the real program behind the banner — PRTG behind `Indy httpd`, Samba behind `netbios-ssn` — with an NVD-style vendor/product identity. Unknowns stay unknown; they are never guessed into a lookalike |
| 3. Baseline | `baseline` | every CVE NVD ties to that product/version, sorted by CVSS. This is the plain list — the thing the ranking has to beat |
| 4. Screen | `screen` | keep a CVE only if the version really falls in its affected range (CPE `versionStart`/`versionEnd`). Tri-state: AFFECTED / NOT_AFFECTED / UNKNOWN. This is where the false positives are cut |
| 5. Rank | `rank` | score each surviving flaw by what makes a foothold, from the local feeds, and sort best-first |
| 6. Report | `report` | group by port and colour by a one-word verdict — the view you actually read |

Everything runs locally. The nmap scan never leaves the machine; the only
network calls are to public vulnerability feeds, cached on disk after the first
download.

## The score: why a CVSS 6.0 can beat a CVSS 10.0

This is the heart of the tool, so it's worth spelling out.

A foothold is a flaw you can actually turn into access. Four things make one:

- **a reliable public exploit** — ideally a Metasploit module (weighted by its
  own reliability rank), or failing that an Exploit-DB entry;
- **that needs no password** — Metasploit records whether a module is
  post-auth, and whether it uses default credentials;
- **seen exploited in the wild** — CISA KEV, more so if ransomware crews use it;
- **likely to be exploited at all** — EPSS, the probability of exploitation.

Each flaw is scored by summing those signals. The weights:

| Signal | Points | Why |
|---|---:|---|
| Metasploit exploit module exists | **+40** | a packaged, repeatable exploit is the strongest single signal |
| &nbsp;&nbsp;…rank `excellent` / `great` / `good` / `normal` | **+20 / +15 / +10 / +5** | a reliable module beats a flaky one |
| …needs no login | **+15** | an unauthenticated flaw is a real starting point |
| …needs a login | **−15** | post-auth means you already need to be in |
| …uses default credentials | **+5** | often as good as unauthenticated in practice |
| *else* a public PoC exists (Exploit-DB) | **+20** | code to adapt, but no guarantee it just runs |
| in CISA KEV (exploited in the wild) | **+25** | proof it works in real attacks, not just on paper |
| &nbsp;&nbsp;…used by ransomware | **+10** | the loudest "this really gets used" signal there is |
| EPSS probability *p* | **+20 × *p*** | a smooth nudge: a 90%-likely flaw gets +18, a 2% one gets +0.4 |
| version could not be confirmed (UNKNOWN) | **−10** | pushed down, never dropped — a maybe isn't a no |
| CVSS base score *s* | **+0.5 × *s*** | a *faint* tie-breaker only: enough to break a tie between otherwise-equal flaws, never enough to float a severe-but-useless flaw to the top |

Worked example, both real flaws on Metasploitable's Samba 3.0.20:

- **CVE-2007-2447** (usermap, CVSS **6.0**) → score **≈ 88**: Metasploit
  excellent (+60), no login (+15), EPSS 51% (+10), CVSS (+3). This is the real
  way in.
- **CVE-1999-0810** (an nmbd denial of service, CVSS **10.0**) → score **≈ 5**:
  no exploit module, not in KEV, EPSS ~2% (+0.4), CVSS (+5). A perfect 10 that
  gives you nothing.

The CVSS 6.0 ends up ~17× higher. That gap *is* the tool: it's the difference
between "most severe" and "where do I start".

### Honesty about the weights

These numbers are **hand-tuned heuristics, not a trained model.** They encode a
judgement about what matters for a foothold — a working exploit beats raw
severity, no-login beats post-auth, real-world use beats theory — and that
judgement is the opinion the tool is making.

They aren't pulled from nowhere, though: they were validated by the go/no-go
measurement in [`eval/RESULTS.md`](eval/RESULTS.md), which checks that on real
targets the ranking lifts the true entry path to the top. If the weights were
nonsense, that test would have failed and the project would have stopped. It
passed — see below. A learned model over labelled breach data would be the next
step, not a claim this already is one.

## Does it actually beat the plain list?

Yes — measured, not asserted. Full method and caveats in
[`eval/RESULTS.md`](eval/RESULTS.md); the headline (run 2026-12-29):

| Target | Entry path | Plain CVSS list | Foothold | Noise cut |
|---|---|---|---|---|
| HTB Lame | CVE-2007-2447 (Samba usermap) | #340 of 585 | #4 of 353 | 585 → 353 |
| HTB Netmon | CVE-2018-9276 (PRTG) | #8 of 39 | **#1 of 25** | 39 → 25 |
| Vulhub httpd 2.4.49 | CVE-2021-41773 (Apache RCE) | #10 of 372 | **#1 of 119** | 372 → 119 |
| Vulhub Tomcat Ghostcat | CVE-2020-1938 (AJP→RCE) | #1 of 276 (13-way tie) | #2 of 81 | 276 → 81 |
| Vulhub SambaCry | CVE-2017-7494 (share→RCE) | #27 of 432 | **#1 of 148** | 432 → 148 |

**3 wins, 2 partials, 0 gaps.** The real way in moves from as deep as #340 to
the top handful, with 40–70% of the noise removed. The two partials are the tool
making the honest call, not failing: on Lame two flaws outrank the entry only
because of a version we can't confirm and an open-ended range (neither is a real
foothold on that box); on Ghostcat it ranks a *better* no-login exploit above
the labelled entry. Full numbers and the three version-data caveats are in
[`eval/RESULTS.md`](eval/RESULTS.md).

---

## Use it locally

Pure Python standard library — **nothing to install.** Needs Python 3.12+
(developed on 3.14).

### 1. Get a scan

Point nmap at a target with service/version detection and save the normal
output:

```bash
nmap -sV -oN scan.nmap <target>
```

No target handy? The repo ships real sample scans under `eval/scans/`
(`lame.nmap`, `netmon.nmap`, `apache_2449.nmap`) you can run straight away.

### 2. Download the feeds (once)

Fetched once and cached under `data/feeds/` (git-ignored); after that it runs
offline. Sources: CISA KEV, EPSS, Exploit-DB, Metasploit module metadata.

```bash
python -m foothold.feeds --download
python -m foothold.feeds --status      # check what's present
```

NVD is queried live per product and cached the same way, so the first run on a
new service reaches out to NVD; later runs on it are offline.

### 3. Run it

```bash
python -m foothold eval/scans/apache_2449.nmap
```

Output is grouped by port, best starting point first, coloured like a traffic
light:

- **green — exploitable**: a reliable public exploit that needs no login. Go
  here first.
- **yellow — to evaluate**: something to work with, but with a catch — it needs
  a login, it's only a rough PoC, the version couldn't be confirmed, or it's
  known-exploited with nothing local to hand.
- **red — no foothold**: it applies, but there's no public exploit to use. Not a
  way in, so it's folded away into a count instead of cluttering the page.

Colour is on only when writing to a real terminal, so piping stays clean.
Override it:

```bash
python -m foothold scan.nmap --color always   # force colour (e.g. into less -R)
python -m foothold scan.nmap --no-color        # or set NO_COLOR=1
```

### Look at one CVE

Handy for understanding a ranking — shows the raw evidence behind a single flaw:

```bash
python -m foothold.feeds CVE-2021-41773
```

### Peek at an intermediate step

Each stage runs on its own, which is how the pipeline was built and tested:

```bash
python -m foothold.nmap_parse scan.nmap    # step 1: parsed services
python -m foothold.rank scan.nmap          # step 5: ranked, plain text, no colour
```

## Reproduce the measurement

```bash
python -m eval.benchmark
```

Builds the plain list and the ranked list from the same scans and prints where
the real entry path lands in each. Needs the feeds downloaded and NVD reachable
(or already cached).

## Tests

```bash
python -m unittest discover -s tests -v
```

Standard library only, no dependencies, no network — the feeds are faked from
fixtures under `tests/fixtures/`.

## Rules

- It never runs an exploit. It says *try this first*, never *this is vulnerable*.
- Everything runs locally; no scan target ever leaves the machine.
- Only public data: NVD, CISA KEV, EPSS, Exploit-DB, Metasploit metadata.

## Layout

```
foothold/      the tool, one module per step (parse → identify → baseline →
               screen → rank → report)
eval/          the go/no-go measurement and the sample scans
tests/         one test module per step, run with unittest
data/feeds/    downloaded feeds + NVD cache (git-ignored)
```
