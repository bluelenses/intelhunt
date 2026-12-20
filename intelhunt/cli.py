"""Command-line interface: ``intelhunt threat-intel <advisory>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from intelhunt import __version__
from intelhunt.agents.threat_intel import ThreatIntelAgent
from intelhunt.governance import AuditLog


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="intelhunt", description="IntelHunt agent runner")
    parser.add_argument("--version", action="version", version=f"intelhunt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    ti = sub.add_parser("threat-intel", help="Turn a threat advisory into a hunting package")
    ti.add_argument("advisory", help="Path to an advisory (text or Markdown), or - for stdin")
    ti.add_argument("-o", "--out", help="Write the JSON report to this file")
    ti.add_argument("--sigma", help="Also write the draft Sigma rule to this file")
    ti.add_argument("--audit-log", default="out/audit.jsonl", help="Audit log path (JSON Lines)")

    args = parser.parse_args(argv)

    if args.command == "threat-intel":
        if args.advisory == "-":
            text, source = sys.stdin.read(), "stdin"
        else:
            path = Path(args.advisory)
            text, source = path.read_text(encoding="utf-8"), path.name
        report = ThreatIntelAgent().run(text, source=source)
        payload = json.dumps(report.to_dict(), indent=2)
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(payload + "\n", encoding="utf-8")
        else:
            print(payload)
        if args.sigma:
            Path(args.sigma).parent.mkdir(parents=True, exist_ok=True)
            Path(args.sigma).write_text(report.hypothesis.sigma_rule, encoding="utf-8")
        AuditLog(args.audit_log).record(
            agent=report.agent,
            action="generate_intel_report",
            detail={
                "source": source,
                "source_sha256": report.source_sha256,
                "indicators": len(report.indicators),
                "techniques": [t.technique_id for t in report.techniques],
            },
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
