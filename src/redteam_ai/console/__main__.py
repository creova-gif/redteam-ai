"""Serve the console: ``python -m redteam_ai.console [--port 8420]``."""

import argparse
import threading
from pathlib import Path

import uvicorn

from redteam_ai.console.app import _record_run, create_console
from redteam_ai.console.store import RunStore


def run_continuous(
    store: RunStore, interval_seconds: float, stop: threading.Event
) -> None:
    """Re-run the demo suite on an interval until ``stop`` is set.
    Continuous adversarial coverage: each cycle persists a run dir."""
    while not stop.wait(interval_seconds):
        _record_run(store, "", {})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="redteam_ai.console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8420)
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=Path("runs"),
        help="directory holding one report dir per run",
    )
    parser.add_argument(
        "--interval-minutes",
        type=float,
        default=0.0,
        help="re-run the demo suite every N minutes (0 = manual only)",
    )
    args = parser.parse_args(argv)
    if args.interval_minutes > 0:
        threading.Thread(
            target=run_continuous,
            args=(
                RunStore(args.results_dir),
                args.interval_minutes * 60,
                threading.Event(),
            ),
            daemon=True,
        ).start()
    uvicorn.run(create_console(args.results_dir), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
