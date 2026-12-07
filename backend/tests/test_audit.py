import json
import logging
from datetime import UTC
from uuid import uuid4

import pytest

from app.guardrails.audit import record_decision
from app.guardrails.scope import TargetScope
from app.schemas.security import Decision


def test_audit_logs_only_fixed_fields(caplog):
    scope = TargetScope(["http://127.0.0.1:8001"])
    scan_id = uuid4()
    with caplog.at_level(logging.INFO, logger="app.guardrails.audit"):
        denied = record_decision(scan_id, scope.check_url(
            "http://user:fixture-password@127.0.0.1:8001/?token=fixture-token"
        ))
        allowed = record_decision(scan_id, scope.check_url(
            "http://127.0.0.1:8001/?session=fixture-cookie"
        ))
    assert denied.decision is Decision.DENY
    assert allowed.decision is Decision.ALLOW
    assert denied.timestamp.tzinfo is UTC
    assert len(caplog.records) == 2
    for record, event in zip(caplog.records, (denied, allowed), strict=True):
        payload = json.loads(record.getMessage())
        assert payload == event.model_dump(mode="json")
        assert set(payload) == {"timestamp", "scan_id", "policy_type", "decision", "reason"}
        assert payload["scan_id"] == str(scan_id)
        assert "fixture" not in record.getMessage()


def test_audit_rejects_free_form_scan_ids(caplog):
    with pytest.raises(TypeError, match="UUID"):
        record_decision("fixture-api-key", TargetScope().check_url("http://127.0.0.1"))
    assert not caplog.records
