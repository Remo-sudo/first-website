"""Command-line interface for scanning emails and reviewing scan history."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from phishing_detector.database import Database
from phishing_detector.logging_config import configure_logging, get_logger
from phishing_detector.models import ScanRecord
from phishing_detector.scanner import Scanner

logger = get_logger(__name__)


def _cmd_scan(args: argparse.Namespace) -> int:
    path = Path(args.path)
    raw = path.read_bytes()

    scanner = Scanner()
    result = scanner.scan(raw, source_filename=path.name)

    if args.json:
        payload = {
            "record_id": result.record_id,
            "sender": result.parsed.from_address,
            "subject": result.parsed.subject,
            "score": result.score.score,
            "verdict": result.score.verdict,
            "findings": [
                {
                    "category": f.category,
                    "name": f.name,
                    "description": f.description,
                    "severity": f.severity,
                }
                for f in result.score.findings
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"Scan #{result.record_id}: {result.parsed.subject!r}")
        print(f"  From:    {result.parsed.from_address}")
        print(f"  Score:   {result.score.score}/100")
        print(f"  Verdict: {result.score.verdict}")
        if result.score.findings:
            print("  Findings:")
            for f in result.score.findings:
                print(f"    - [{f.category}] {f.name} (+{f.severity}): {f.description}")
        else:
            print("  Findings: none")

    return 1 if result.score.verdict in {"HIGH", "CRITICAL"} else 0


def _cmd_list(args: argparse.Namespace) -> int:
    db = Database()
    with db.session() as session:
        records = (
            session.query(ScanRecord)
            .order_by(ScanRecord.created_at.desc())
            .limit(args.limit)
            .all()
        )
        for record in records:
            print(
                f"#{record.id:<5} {record.created_at.isoformat(timespec='seconds'):<20} "
                f"{record.verdict:<9} {record.risk_score:>6.1f}  "
                f"{record.sender or '-':<30} {record.subject!r}"
            )
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    db = Database()
    with db.session() as session:
        record = session.get(ScanRecord, args.scan_id)
        if record is None:
            print(f"No scan found with id {args.scan_id}", file=sys.stderr)
            return 1
        print(f"Scan #{record.id}: {record.subject!r}")
        print(f"  From:      {record.sender}")
        print(f"  Timestamp: {record.created_at.isoformat()}")
        print(f"  Score:     {record.risk_score}/100")
        print(f"  Verdict:   {record.verdict}")
        print("  Findings:")
        for f in record.findings:
            print(f"    - [{f.category}] {f.name} (+{f.severity}): {f.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-detector", description="Analyze emails for phishing indicators."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a raw .eml file")
    scan_parser.add_argument("path", help="Path to a raw email (.eml) file")
    scan_parser.add_argument("--json", action="store_true", help="Output result as JSON")
    scan_parser.set_defaults(func=_cmd_scan)

    list_parser = subparsers.add_parser("list", help="List recent scans")
    list_parser.add_argument("--limit", type=int, default=20)
    list_parser.set_defaults(func=_cmd_list)

    show_parser = subparsers.add_parser("show", help="Show details of a single scan")
    show_parser.add_argument("scan_id", type=int)
    show_parser.set_defaults(func=_cmd_show)

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
