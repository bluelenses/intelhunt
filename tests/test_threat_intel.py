from pathlib import Path

from intelhunt.agents.threat_intel import ThreatIntelAgent, extract_indicators, map_techniques, refang

ROOT = Path(__file__).resolve().parents[1]
ADVISORY = (ROOT / "examples/advisories/synthetic-ransomware-advisory.md").read_text(encoding="utf-8")


def test_refang():
    assert refang("hxxp://evil[.]xyz") == "http://evil.xyz"


def test_extracts_expected_indicators():
    values = {(i.type, i.value) for i in extract_indicators(ADVISORY)}
    assert ("cve", "CVE-2099-12345") in values
    assert ("ipv4", "198.51.100.23") in values
    assert ("ipv4", "203.0.113.77") in values
    assert ("domain", "cdn-glasswing.top") in values
    assert ("domain", "update-glasswing.xyz") in values
    assert ("url", "http://update-glasswing.xyz/payload.bin") in values
    assert ("sha256", "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea") in values
    assert ("md5", "9e107d9d372bb6826bd81d3542a419d6") in values


def test_ignores_reference_and_internal_indicators():
    values = {i.value for i in extract_indicators(ADVISORY + "\nInternal host 10.0.0.5 and 127.0.0.1\n")}
    assert not any("mitre.org" in v for v in values)
    assert "10.0.0.5" not in values
    assert "127.0.0.1" not in values


def test_maps_core_techniques():
    ids = {t.technique_id for t in map_techniques(ADVISORY)}
    for expected in ["T1190", "T1566", "T1003.001", "T1059.001", "T1053.005", "T1021.002", "T1486", "T1490"]:
        assert expected in ids, expected


def test_every_claim_has_evidence():
    report = ThreatIntelAgent().run(ADVISORY, source="synthetic.md")
    assert report.indicators and report.techniques
    for item in [*report.indicators, *report.techniques]:
        assert item.evidence, item
        for ev in item.evidence:
            assert ev.source == "synthetic.md" and ev.line >= 1 and ev.excerpt


def test_report_is_advisory_only():
    report = ThreatIntelAgent().run(ADVISORY)
    assert report.autonomy_level == 0
    assert report.requires_human_review
    assert report.hypothesis.requires_human_review


def test_sigma_rule_is_valid_yaml():
    import yaml

    rule = yaml.safe_load(ThreatIntelAgent().run(ADVISORY).hypothesis.sigma_rule)
    assert rule["status"] == "experimental"
    assert rule["detection"]["condition"] == "selection"
    assert "attack.t1486" in rule["tags"]
