"""`python -m foothold <scan.nmap>` - the whole tool, from scan to verdict."""

from __future__ import annotations

import sys

from .report import _main

if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
