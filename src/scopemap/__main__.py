"""Entry point for running the package with python -m."""

from __future__ import annotations

import sys

from scopemap.cli import main

if __name__ == "__main__":
    sys.exit(main())
