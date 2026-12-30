# Foothold

Reads an `nmap -sV` service scan and points to where to start to get in: the
services most likely to let you in, in order, each with the reason. It turns a
long list of ports and version numbers into a short, ranked answer.

It never runs an exploit. It says *try this first*, never *this is
vulnerable*.

```
start here
  1. 80/tcp  Apache httpd  CVE-2021-41773  134.9  exploitable

127.0.0.1

80/tcp  Apache httpd 2.4.49
  * CVE-2021-41773  CVSS 9.8  [exploitable]  score 134.9
      Metasploit module (excellent); no login needed; in CISA KEV
      (exploited in the wild); used by ransomware; EPSS 100%
  * CVE-2021-42013  CVSS 9.8  [exploitable]  score 134.9
      Metasploit module (excellent); no login needed; in CISA KEV
      (exploited in the wild); used by ransomware; EPSS 100%
  * CVE-2024-38475  CVSS 9.1  [to evaluate]  score 49.5
      in CISA KEV (exploited in the wild); EPSS 100%
  ...
  * 5 more to evaluate (--all lists them)
  * 102 more with no public exploit (folded)

legend:  * exploitable    * to evaluate    * no foothold    ? not checked    ! no version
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

## What it finds — and what it doesn't

Foothold answers one question: **which running service has a known, remotely
exploitable flaw in its version?** That's the whole job. It's a common way in on
real networks and on machines built around an outdated service — and it is *not*
how most curated easy CTF boxes are meant to be solved, which are usually built
around a misconfiguration or a web bug instead.

It **finds**, when the service is recognised and the version is in range:

- a daemon with a reliable public exploit — OpenSSH, Samba, Apache httpd/Tomcat,
  nginx, vsftpd, PRTG, Microsoft SQL Server, and so on.

It also gives **leads on Windows itself**, when nmap names the edition behind
SMB. They are leads, not matches: the name doesn't say which updates are
installed, so they are never green and *start here* names one only when that
host has nothing better.

It does **not** find — by design, because none of these is a service version:

- **misconfiguration** — anonymous FTP, an open share, a default or guessable
  password, a dangerous setting;
- **web-application flaws** — SQL injection, file upload, IDOR, auth bypass: the
  logic bugs that are the real way into most easy boxes;
- **bundled-library flaws** — e.g. Log4Shell, which lives in a library inside a
  Java app, not in the service the banner names;
- **the password** — a flaw that needs a login is listed in yellow and says so,
  but getting the login is up to you;
- **any step after the foothold** — a local privilege escalation is flagged and
  set aside, not ranked as a way in.

So a quiet, all-yellow result is itself an answer: *there's no service-version
foothold here — pivot to the web app, the credentials, or the configuration.*
Green is kept for flaws whose version was confirmed.

## How it works

Six small steps, each its own module and its own tests:

| Step | Module | What it does |
|---|---|---|
| 1. Parse | `nmap_parse` | nmap's normal output → structured services (port, banner, version) |
| 2. Identify | `identify` | the real program behind the banner — PRTG behind `Indy httpd`, Samba behind `netbios-ssn` — with an NVD-style vendor/product identity. Unknowns stay unknown; they are never guessed into a lookalike |
| 3. Baseline | `baseline` | every CVE NVD ties to that product, whatever the version, sorted by CVSS. This is the plain list — the thing the ranking has to beat |
| 4. Screen | `screen` | keep a CVE only if the version really falls in its affected range (CPE `versionStart`/`versionEnd`) and the banner doesn't contradict the operating system NVD asks for. Tri-state: AFFECTED / NOT_AFFECTED / UNKNOWN. This is where the false positives are cut |
| 5. Rank | `rank` | score each surviving flaw by what makes a foothold, from the local feeds, and sort best-first |
| 6. Report | `report` | name the best places to start, then group by host and port and colour by a one-word verdict — the view you actually read |

Everything runs locally. The scan never leaves the machine: the only network
calls are to public vulnerability feeds, cached on disk after the first
download, and to the target you name if you ask for a scan with `--scan`.

### What it recognises

Nine programs so far — vsftpd, OpenSSH, Samba, Apache httpd, Apache Tomcat,
nginx, PRTG Network Monitor, distcc and Microsoft SQL Server — plus Windows
itself behind SMB, for leads only. Any other open port is still listed, marked
`? not checked`, so a silent port is never mistaken for a safe one. Adding a
program is one line in `foothold/identify.py`.

## The score: why a CVSS 6.0 can beat a CVSS 10.0

This is the heart of the tool, so it's worth spelling out.

A foothold is a flaw you can actually turn into access. Four things make one:

- **a reliable public exploit** — ideally a Metasploit module (weighted by its
  own reliability rank), or failing that an Exploit-DB entry;
- **that needs no password** — Metasploit records whether a module is
  post-auth, and whether it uses default credentials;
- **seen exploited in the wild** — CISA KEV, more so if ransomware crews use it;
- **likely to be exploited at all** — EPSS, the probability of exploitation.

Each flaw is scored by summing those signals. The three −30 rows don't add up:
a flaw loses 30 points once. The weights:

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
| version or operating system could not be confirmed (UNKNOWN) | **−10** | pushed down, never dropped — a maybe isn't a no |
| needs local access (a privilege escalation, attack vector LOCAL) | **−30**, and kept out of *start here* | you must already be on the box: a step after the foothold, not a way in |
| only takes the service down (no impact on confidentiality or integrity) | **−30**, and kept out of *start here* | an outage is a real problem, but it lets nobody in |
| needs someone on the target to open something (user interaction) | **−30**, and kept out of *start here* | nothing you can try against an open port |
| CVSS base score *s* | **+0.5 × *s*** | a *faint* tie-breaker only: enough to break a tie between otherwise-equal flaws, never enough to float a severe-but-useless flaw to the top |

Worked example, both real flaws on Metasploitable's Samba 3.0.20:

- **CVE-2007-2447** (usermap, CVSS **6.0**) → score **≈ 88**: Metasploit
  excellent (+60), no login (+15), EPSS 51% (+10), CVSS (+3). This is the real
  way in.
- **CVE-2007-4572** (an nmbd overflow, CVSS **9.3**) → score **≈ 6**: no public
  exploit, not in KEV, EPSS 6% (+1), CVSS (+5). Severe on paper, nothing to
  start from.

The CVSS 6.0 ends up ~15× higher. That gap *is* the tool: it's the difference
between "most severe" and "where do I start".

### Honesty about the weights

These numbers are **hand-tuned heuristics, not a trained model.** They encode a
judgement about what matters for a foothold — a working exploit beats raw
severity, no-login beats post-auth, real-world use beats theory — and that
judgement is the opinion the tool is making.

They were checked by the go/no-go measurement in
[`eval/RESULTS.md`](eval/RESULTS.md): on five public training targets, does the
ranking lift the true entry path to the top? It does — see below. Five famous
targets are a sanity check, not a proof. A learned model over labelled breach
data would be the next step, not a claim this already is one.

## Does it actually beat the plain list?

Yes, on the five targets measured. Full method and caveats are in
[`eval/RESULTS.md`](eval/RESULTS.md); the headline (run 2026-12-30):

Two scans are of Hack The Box machines; the three Vulhub ones are short sample
scans with the version each lab runs. Only programs are counted, in both lists:
Windows' thousands of flaws would make the plain list look worse than it is.

| Target | Entry path | Plain CVSS list | Foothold | Flaws cut |
|---|---|---|---|---|
| HTB Lame | CVE-2007-2447 (Samba usermap) | #211 of 369 | **#2 of 135** | 63% |
| HTB Netmon | CVE-2018-9276 (PRTG) | #8 of 39 | **#1 of 25** | 36% |
| Vulhub httpd 2.4.49 | CVE-2021-41773 (Apache RCE) | #10 of 372 | **#1 of 114** | 69% |
| Vulhub Tomcat Ghostcat | CVE-2020-1938 (AJP to RCE) | #1 of 276 (13-way tie) | #2 of 81 | 71% |
| Vulhub SambaCry | CVE-2017-7494 (share to RCE) | #14 of 215 | **#1 of 74** | 66% |

**4 wins, 1 partial, 0 gaps.** The real way in is always first or second. The
partial is Ghostcat, where a later Tomcat flaw with a no-login exploit ranks
above the one the lab was built for.

### What it can't see

- **Backported fixes.** Debian, Ubuntu and Red Hat patch a flaw without
  changing the version number, so a fully updated server can still be listed.
  Check the package's changelog before believing it.
- **Configuration.** A firewall, a disabled module or a hardened setting can
  close a flaw that the version says is open.
- **Windows updates.** The banner names the edition, not the patches, so every
  Windows flaw stays unconfirmed. Check the installed updates by hand.

---

## Use it locally

### Requirements

- **Python 3.12+** (developed on 3.14). Standard library only, so there is
  nothing to `pip install`.
- **nmap**, *optional*: only to scan from Foothold with `--scan`. Reading a
  saved scan doesn't need it. Kali ships with it; on Debian or Ubuntu
  `sudo apt install nmap`, elsewhere see [nmap.org](https://nmap.org/download).

```bash
git clone https://github.com/StJayy/foothold
cd foothold
```

On Linux the command may be `python3` instead of `python`.

### 1. Download the feeds (once)

Fetched once and cached under `data/feeds/` (git-ignored); after that it runs
offline. Sources: CISA KEV, EPSS, Exploit-DB, Metasploit module metadata.

```bash
python -m foothold.feeds --download
python -m foothold.feeds --status      # check what's present
```

NVD is queried live per product and cached the same way, so the first run on a
new service reaches out to NVD; later runs on it are offline. To refresh
everything, delete `data/feeds/nvd_cache/` and run `--download --force`.

### 2. Run it

On one of the five sample scans of public training targets that ship with the
repo:

```bash
python -m foothold eval/scans/lame.nmap
```

On a scan you already have, saved in nmap's normal output:

```bash
nmap -sV -oN scan.nmap <target>
python -m foothold scan.nmap
```

Or let Foothold run nmap for you:

```bash
python -m foothold --scan <target>
python -m foothold --scan <target> --no-ping   # the host doesn't answer ping
```

`--scan` runs a plain `nmap -sV` and keeps the file under `scans/`
(git-ignored), so you can read it again later. For anything more, such as all
65535 ports, run nmap yourself and pass the file.

**Only scan machines you own or have permission to test.**

### 3. Read the output

It opens with *start here*: the best flaw of the three most promising ports.
Below, everything is grouped by host and port, best first, coloured like a
traffic light:

- **green — exploitable**: a reliable public exploit that needs no login. Go
  here first.
- **yellow — to evaluate**: something to work with, but with a catch — it needs
  a login, it's only a rough PoC, the version couldn't be confirmed, or it's
  known-exploited with nothing local to hand.
- **red — no foothold**: it applies, but there's no public exploit to use. Not a
  way in, so it's folded away into a count instead of cluttering the page.
- **cyan — not checked**: the program wasn't recognised, so nothing was looked
  up.
- **magenta — no version**: the program was recognised but the banner carried no
  version, so nothing could be screened. The scores are leads on the product's
  worst known flaws, not confirmed matches — confirm the version by hand.

A flaw that can't let you in is never green and never in *start here*, whatever
exploit exists for it: a local privilege escalation, one that only takes the
service down, or one that waits for someone to open something.

Each port lists every green flaw and the best five yellow ones, or three for
Windows; `--all` lists the rest. Colour is on only when writing to a real
terminal, so piping stays clean. Override it:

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
- Everything runs locally; what you scan is never sent anywhere.
- It touches a target only with `--scan`, and only with nmap's service probes.
- Only public data: NVD, CISA KEV, EPSS, Exploit-DB, Metasploit metadata.

## Layout

```
foothold/      the tool, one module per step (parse → identify → baseline →
               screen → rank → report), plus the optional nmap run (scan)
eval/          the go/no-go measurement and the sample scans
tests/         one test module per step, run with unittest
data/feeds/    downloaded feeds + NVD cache (git-ignored)
```
