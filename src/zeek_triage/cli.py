"""Command line interface for zeek-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from zeek_triage import __version__
from zeek_triage.logs import (
    DEFAULT_LONG_BYTES,
    DEFAULT_LONG_DURATION,
    DEFAULT_RARE_THRESHOLD,
    DEFAULT_REPEAT_THRESHOLD,
    InputError,
    Thresholds,
    analyze_files,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zeek-triage",
        description="Triage Zeek conn.log and dns.log TSV files.",
    )
    parser.add_argument("paths", nargs="+", type=Path, help="Zeek conn.log or dns.log TSV")
    parser.add_argument(
        "--long-duration",
        type=float,
        default=DEFAULT_LONG_DURATION,
        help="Conversation duration threshold in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--long-bytes",
        type=int,
        default=DEFAULT_LONG_BYTES,
        help="Total conversation bytes threshold (default: %(default)s)",
    )
    parser.add_argument(
        "--repeat-threshold",
        type=int,
        default=DEFAULT_REPEAT_THRESHOLD,
        help="Minimum connections to a destination to report it as repeated (default: %(default)s)",
    )
    parser.add_argument(
        "--rare-threshold",
        type=int,
        default=DEFAULT_RARE_THRESHOLD,
        help="Maximum query count to report a DNS query as rare (default: %(default)s)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    thresholds = Thresholds(
        long_duration_seconds=args.long_duration,
        long_bytes=args.long_bytes,
        repeat_threshold=args.repeat_threshold,
        rare_threshold=args.rare_threshold,
    )
    try:
        report = analyze_files(list(args.paths), thresholds)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0
