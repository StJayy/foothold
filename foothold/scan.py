"""Run the nmap scan for you, when nmap is installed.

A convenience, not a dependency: Foothold reads any saved scan without nmap.
This runs the same service scan the README suggests (``nmap -sV``) and keeps
the file, so it can be read again without touching the target.

It sends nmap's ordinary service probes to the target you name and nothing
else: no scripts, no exploits.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time


class ScanError(Exception):
    """The scan could not be run; the message says why."""


def run_scan(target: str, no_ping: bool = False, out_dir: str = "scans") -> str:
    """Scan ``target`` with nmap and return the path of the saved file."""
    target = target.strip()
    # nmap would read a leading dash as an option, not as a target
    if not target or target.startswith("-") or len(target.split()) != 1:
        raise ScanError(f"not a scan target: {target!r}")
    nmap = shutil.which("nmap")
    if nmap is None:
        raise ScanError("nmap is not installed (https://nmap.org/download). "
                        "Without it, pass a saved scan instead.")

    os.makedirs(out_dir, exist_ok=True)
    name = re.sub(r"[^A-Za-z0-9.-]", "_", target)
    path = os.path.join(out_dir, f"{name}_{time.strftime('%Y%m%d-%H%M%S')}.nmap")
    cmd = [nmap, "-sV", *(["-Pn"] if no_ping else []), "-oN", path, target]
    try:
        # nmap repeats the report on stdout; its errors still reach the screen
        code = subprocess.run(cmd, stdout=subprocess.DEVNULL).returncode
    except OSError as exc:
        raise ScanError(f"could not run nmap: {exc.strerror}") from exc
    if code != 0 or not os.path.exists(path):
        raise ScanError(f"nmap stopped with an error (exit code {code})")
    return path


def looks_down(path: str) -> bool:
    """Did nmap give up because the host didn't answer its ping?"""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return "Host seems down" in fh.read()
