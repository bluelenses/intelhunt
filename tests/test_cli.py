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


def test_cli_writes_markdown(tmp_path):
    md = tmp_path / "r.md"
    rc = main([
        "threat-intel", str(ROOT / "examples/advisories/synthetic-ransomware-advisory.md"),
        "--out", str(tmp_path / "r.json"), "--markdown", str(md), "--audit-log", str(tmp_path / "a.jsonl"),
    ])
    assert rc == 0
    text = md.read_text()
    assert "## Hypothesis" in text and "T1486" in text and "```yaml" in text


def test_cli_writes_spl(tmp_path):
    spl = tmp_path / "r.spl"
    rc = main([
        "threat-intel", str(ROOT / "examples/advisories/synthetic-ransomware-advisory.md"),
        "--out", str(tmp_path / "r.json"), "--spl", str(spl), "--audit-log", str(tmp_path / "a.jsonl"),
    ])
    assert rc == 0
    text = spl.read_text()
    assert 'sourcetype=dns query IN ("cdn-glasswing.top", "update-glasswing.xyz")' in text
    assert '"198.51.100.23"' in text


def test_spl_falls_back_to_command_line_hints():
    from intelhunt.agents.threat_intel import ThreatIntelAgent
    from intelhunt.outputs.spl import to_spl

    report = ThreatIntelAgent().run("Operators ran vssadmin delete shadows /all /quiet to inhibit recovery.")
    out = to_spl(report)
    assert "CommandLine=" in out and "sourcetype=dns" not in out
