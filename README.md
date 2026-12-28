# Foothold

Reads an nmap service scan and points to where to start: the services most
likely to let you in, in order, each with the reason. It turns a long list of
ports and version numbers into a short, ranked answer.

It never runs an exploit. It says *try this first*, never *this is
vulnerable*.

## Why

A plain version-to-CVE lookup drowns you: one old Samba can carry 90 known
flaws. Most of them don't help you get a foothold, and some don't even apply
to the version in front of you. Foothold reads the scan, works out the real
program behind the banner, drops the noise, and ranks what's left by how
likely it is to actually get you in.

## Status

Early, built in small steps.

- [x] Read an nmap scan into structured services
- [ ] Work out the real program behind the banner (e.g. PRTG behind `Indy httpd`)
- [ ] Look up known flaws from local data (NVD, CISA KEV, EPSS, Exploit-DB, Metasploit)
- [ ] Match the version against the affected range, to cut false positives
- [ ] Rank "where do I start", with a reason per line
- [ ] Measure the ranking against a plain CVE list

## Use

Point it at nmap's normal output (`nmap -sV -oN scan.nmap <target>`):

```bash
python -m foothold.nmap_parse scan.nmap
```

## Tests

```bash
python -m unittest discover -s tests -v
```

Pure standard library, no dependencies to install.
