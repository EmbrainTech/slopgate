"""Module entrypoint for `python -m slopgate`."""
from __future__ import annotations

from slopgate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
