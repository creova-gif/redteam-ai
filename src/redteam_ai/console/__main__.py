"""Serve the console: ``python -m redteam_ai.console [--port 8420]``."""

import argparse
from pathlib import Path

import uvicorn

from redteam_ai.console.app import create_console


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
    args = parser.parse_args(argv)
    uvicorn.run(create_console(args.results_dir), host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
