# Plan

Where this is going, built one working piece at a time.

The heart of it is matching the service version against each flaw's affected
range, and ranking what actually gets you in. That has to beat a plain CVE
list — the baseline below — or it isn't worth shipping.

## Roadmap

- [x] Read an nmap scan into structured services
- [x] Name the real program behind the banner (e.g. PRTG behind `Indy httpd`)
- [x] A plain CVE list, to measure the ranking against
- [x] Local flaw data, offline after the first download: NVD, CISA KEV, EPSS,
  Exploit-DB, Metasploit modules
- [x] Match the version against each flaw's affected range — cut the false
  positives
- [x] Rank by what gets you in: a public, reliable exploit, usable remotely,
  without a password, seen in real attacks
- [x] Show the ranking beats the plain list, on real scans and on Vulhub
  (see `eval/RESULTS.md`)
- [x] Readable, coloured output
- [ ] A page on the site with a sample scan

## Rules

- It never runs an exploit. It says *try this first*, never *this is vulnerable*.
- Everything runs locally; no scan target ever leaves the machine.
- Tests are standard library only: `python -m unittest discover -s tests -v`
