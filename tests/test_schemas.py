import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from intelhunt.agents.threat_intel import ThreatIntelAgent

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"


def _registry() -> Registry:
    resources = []
    for path in SCHEMAS.glob("*.json"):
        resource = Resource.from_contents(json.loads(path.read_text()))
        resources += [(path.name, resource), (resource.id(), resource)]
    return Registry().with_resources(resources)


def test_report_validates_against_schema():
    schema = json.loads((SCHEMAS / "intel_report.schema.json").read_text())
    advisory = (ROOT / "examples/advisories/synthetic-ransomware-advisory.md").read_text()
    report = ThreatIntelAgent().run(advisory).to_dict()
    errors = list(Draft202012Validator(schema, registry=_registry()).iter_errors(report))
    assert not errors, [e.message for e in errors]
