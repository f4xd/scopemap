"""Regenerate the example run in examples/ from the fixtures in examples/fixtures.

Nothing is sent anywhere: every DNS lookup and HTTP request is answered from
the fixture files, on a virtual clock, so the output is the same every time.

    uv run python scripts/record_example.py           rewrite the examples
    uv run python scripts/record_example.py --check   fail if they are out of date
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from scopemap.cli import main as run_cli

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
OUTPUTS = ("recorded-run.jsonl", "report.html")
SEED = "20261222"


def record(directory: Path) -> int:
    """Run the example into a directory. Returns the exit status of the run."""
    with tempfile.TemporaryDirectory() as workspace:
        return run_cli(
            [
                "run",
                "--scope",
                str(EXAMPLES / "scope.yaml"),
                "--fixtures",
                str(EXAMPLES / "fixtures"),
                "--virtual-time",
                "--seed",
                SEED,
                "--active",
                "--workspace",
                workspace,
                "--events",
                str(directory / "recorded-run.jsonl"),
                "--report",
                str(directory / "report.html"),
                "--quiet",
            ]
        )


def stale(directory: Path) -> list[str]:
    """The example files that differ from a fresh recording in the given directory."""
    different = []
    for name in OUTPUTS:
        committed = EXAMPLES / name
        if not committed.is_file() or committed.read_bytes() != (directory / name).read_bytes():
            different.append(name)
    return different


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="do not write; fail if the examples are out of date"
    )
    args = parser.parse_args()
    if not args.check:
        status = record(EXAMPLES)
        if status == 0:
            sys.stdout.write("".join(f"wrote examples/{name}\n" for name in OUTPUTS))
        return status
    with tempfile.TemporaryDirectory() as fresh:
        status = record(Path(fresh))
        if status != 0:
            return status
        different = stale(Path(fresh))
    if different:
        sys.stderr.write(
            f"out of date: {', '.join(different)}; run scripts/record_example.py to refresh\n"
        )
        return 1
    sys.stdout.write("the examples are up to date\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
