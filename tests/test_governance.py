import json

import pytest

from intelhunt.governance import AuditLog, AutonomyLevel, require_approval
from intelhunt.governance.controls import ApprovalRequired


def test_action_above_autonomy_needs_approval():
    with pytest.raises(ApprovalRequired):
        require_approval(AutonomyLevel.ADVISE, AutonomyLevel.ACT_WITH_APPROVAL, approver=None)
    require_approval(AutonomyLevel.ADVISE, AutonomyLevel.ACT_WITH_APPROVAL, approver="analyst@example.com")
    require_approval(AutonomyLevel.INVESTIGATE, AutonomyLevel.ADVISE, approver=None)


def test_audit_log_appends(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.record("threat-intel", "a", {"n": 1})
    log.record("threat-intel", "b", {"n": 2})
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert [json.loads(line)["action"] for line in lines] == ["a", "b"]
