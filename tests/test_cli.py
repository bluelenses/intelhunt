import json
from pathlib import Path

from intelhunt.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_cli_writes_report_sigma_and_audit(tmp_path):
    out, sigma, audit = tmp_path / "r.json", tmp_path / "r.yml", tmp_path / "audit.jsonl"
    rc = main([
        "threat-intel", str(ROOT / "examples/advisories/synthetic-ransomware-advisory.md"),
        "--out", str(out), "--sigma", str(sigma), "--audit-log", str(audit),
    ])
    assert rc == 0
    assert json.loads(out.read_text())["agent"] == "threat-intel"
    assert sigma.read_text().startswith("title:")
    assert json.loads(audit.read_text().splitlines()[0])["action"] == "generate_intel_report"
