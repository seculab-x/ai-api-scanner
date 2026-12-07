import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import TypeAdapter

from app.discovery import discover
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import (
    AccessDecision,
    AuthenticationState,
    Category,
    Completeness,
    EndpointReference,
    EvidenceSource,
    ExpectedAccessPolicy,
    ObservedEvidence,
    OwnershipState,
    Reason,
    ValidationStatus,
)
from app.validation import validate
from app.validation.__main__ import main

STAMP = datetime(2026, 12, 7, tzinfo=UTC)
CAPTURE = Path(__file__).resolve().parents[1] / (
    "artifacts/traffic/21c1355b-8b56-406d-a0d8-74a918374d31-a15b20b7-eb6a-4c38-8e26-442173d2143b.json"
)


def fixture_case(category="MISSING_AUTHENTICATION", expected="DENY", observed="ALLOW", *, status=None):
    scan_id, case_id, role_id = uuid4(), uuid4(), uuid4()
    status = status if status is not None else (200 if observed == "ALLOW" else 403)
    traffic = TrafficRecord(
        traffic_id=uuid4(), scan_id=scan_id, session_id=uuid4(), timestamp=STAMP, page_url=None,
        request_url="http://127.0.0.1:8080/resources/42", method="GET", resource_type="fetch",
        request_headers={}, response_status_code=status, response_content_type="application/json",
        duration_ms=1, collection_status="complete",
    )
    inventory = discover([traffic])
    endpoint = EndpointReference.from_endpoint(inventory.endpoints[0])
    policy = ExpectedAccessPolicy(
        policy_id=uuid4(), case_id=case_id, endpoint=endpoint, category=category,
        expected_access=expected, authentication_requirement="REQUIRED",
        ownership_requirement="OWNER_ONLY" if category in {"IDOR", "BOLA"} else "NOT_REQUIRED",
        allowed_roles=(role_id,) if category == "BFLA" else (), source="SYNTHETIC_FIXTURE",
    )
    row = ObservedEvidence(
        evidence_id=uuid4(), case_id=case_id, endpoint=endpoint, category=category,
        traffic_id=traffic.traffic_id, subject_id=uuid4(), http_status=status,
        authentication=("UNAUTHENTICATED" if category == "MISSING_AUTHENTICATION" and expected == "DENY"
                        else "AUTHENTICATED"),
        role_id=(role_id if expected == "ALLOW" else uuid4()) if category == "BFLA" else None,
        resource_id=uuid4() if category in {"IDOR", "BOLA"} else None,
        ownership=("OWNER" if expected == "ALLOW" else "NON_OWNER")
        if category in {"IDOR", "BOLA"} else "UNKNOWN",
        observed_access=observed,
        access_proof="PROTECTED_ACCESS_VERIFIED" if observed == "ALLOW" else "ACCESS_DENIAL_VERIFIED",
        source="SYNTHETIC_FIXTURE", completeness="COMPLETE",
    )
    return inventory, policy, row, traffic


@pytest.mark.parametrize("category", ["MISSING_AUTHENTICATION", "BOLA", "BFLA"])
@pytest.mark.parametrize(("expected", "observed", "outcome"), [
    ("DENY", "ALLOW", ValidationStatus.VULNERABLE),
    ("DENY", "DENY", ValidationStatus.PASS),
    ("ALLOW", "ALLOW", ValidationStatus.PASS),
    ("ALLOW", "DENY", ValidationStatus.POLICY_MISMATCH),
])
def test_decision_matrix(category, expected, observed, outcome):
    inventory, policy, row, traffic = fixture_case(category, expected, observed)
    result = validate(inventory, [policy], [row], traffic=[traffic], created_at=STAMP)
    finding, = result.findings
    assert finding.status is outcome
    assert finding.expected_access is AccessDecision(expected)
    assert finding.observed_access is AccessDecision(observed)
    assert finding.evidence_sources == (EvidenceSource.SYNTHETIC_FIXTURE,)
    assert finding.policy_id == policy.policy_id
    assert finding.evidence_ids == (row.evidence_id,)
    assert finding.traffic_ids == (traffic.traffic_id,)
    assert finding.severity is None
    assert bool(finding.remediation_guidance) == (outcome is ValidationStatus.VULNERABLE)
    assert result.status_counts[outcome] == 1
    assert result.category_counts[Category(category)][outcome] == 1
    assert result == validate(inventory, [policy], [row], traffic=[traffic], created_at=STAMP)


@pytest.mark.parametrize(("category", "observed", "status", "update", "reason"), [
    ("MISSING_AUTHENTICATION", "ALLOW", 200, {"access_proof": "UNKNOWN"}, Reason.ACCESS_UNVERIFIED),
    ("MISSING_AUTHENTICATION", "DENY", 404, {"access_proof": "UNKNOWN"}, Reason.ACCESS_UNVERIFIED),
    ("MISSING_AUTHENTICATION", "ALLOW", 503, {}, Reason.EVIDENCE_INCOMPLETE),
    ("MISSING_AUTHENTICATION", "ALLOW", 200, {"completeness": "TIMED_OUT"}, Reason.EVIDENCE_INCOMPLETE),
    ("MISSING_AUTHENTICATION", "ALLOW", 200, {"completeness": "FAILED"}, Reason.EVIDENCE_INCOMPLETE),
    ("MISSING_AUTHENTICATION", "ALLOW", 200, {"authentication": "UNKNOWN"}, Reason.AUTHENTICATION_UNKNOWN),
    ("BOLA", "ALLOW", 200, {"ownership": "UNKNOWN"}, Reason.OWNERSHIP_UNKNOWN),
    ("BOLA", "ALLOW", 200, {"resource_id": None}, Reason.OWNERSHIP_UNKNOWN),
    ("BFLA", "ALLOW", 200, {"role_id": None}, Reason.ROLE_UNKNOWN),
    ("BFLA", "ALLOW", 200, {"traffic_id": None}, Reason.TRAFFIC_UNVERIFIED),
    ("BFLA", "ALLOW", 200, {"subject_id": None}, Reason.SUBJECT_MISSING),
])
def test_inconclusive_evidence(category, observed, status, update, reason):
    inventory, policy, row, traffic = fixture_case(category, observed=observed, status=status)
    row = ObservedEvidence.model_validate(row.model_dump() | update)
    finding, = validate(inventory, [policy], [row], traffic=[traffic]).findings
    assert finding.status is ValidationStatus.INCONCLUSIVE
    assert finding.observed_access is AccessDecision.UNKNOWN
    assert reason in finding.missing_evidence


def test_policy_absence_unknown_and_disagreement():
    inventory, policy, row, _ = fixture_case()
    tests = [
        ([], Reason.POLICY_MISSING),
        ([policy.model_copy(update={"expected_access": AccessDecision.UNKNOWN})], Reason.POLICY_UNSPECIFIED),
        ([policy.model_copy(update={"expected_access": AccessDecision.ALLOW})], Reason.POLICY_CONTEXT_CONFLICT),
        ([policy, policy.model_copy(update={"policy_id": uuid4()})], Reason.POLICY_AMBIGUOUS),
    ]
    for policies, reason in tests:
        finding, = validate(inventory, policies, [row]).findings
        assert finding.status is ValidationStatus.INCONCLUSIVE
        assert finding.expected_access is AccessDecision.UNKNOWN
        assert reason in finding.decision_reasons
    finding, = validate(inventory, [policy], []).findings
    assert Reason.EVIDENCE_MISSING in finding.missing_evidence


@pytest.mark.parametrize("field,value", [
    ("method", "POST"),
    ("normalized_path", "/another"),
    ("origin", "http://127.0.0.1:8081"),
    ("scan_id", uuid4()),
])
def test_endpoint_reference_mismatch(field, value):
    inventory, policy, row, _ = fixture_case()
    mismatch = row.model_copy(update={"endpoint": row.endpoint.model_copy(update={field: value})})
    finding, = validate(inventory, [policy], [mismatch]).findings
    assert finding.status is ValidationStatus.INCONCLUSIVE
    assert Reason.REFERENCE_MISMATCH in finding.missing_evidence


def test_inconsistent_evidence_and_source_are_inconclusive():
    inventory, policy, row, _ = fixture_case()
    contradiction = row.model_copy(update={
        "evidence_id": uuid4(), "authentication": AuthenticationState.AUTHENTICATED,
        "observed_access": AccessDecision.DENY,
    })
    finding, = validate(inventory, [policy], [row, contradiction]).findings
    assert Reason.EVIDENCE_CONFLICT in finding.missing_evidence
    assert finding.status is ValidationStatus.INCONCLUSIVE

    relabeled = row.model_copy(update={"source": EvidenceSource.OPERATOR_OBSERVATION})
    finding, = validate(inventory, [policy], [relabeled]).findings
    assert Reason.SOURCE_CONFLICT in finding.missing_evidence


def test_individual_traffic_is_checked_if_supplied():
    inventory, policy, row, traffic = fixture_case()
    for wrong in (
        [],
        [traffic.model_copy(update={"response_status_code": 201})],
        [traffic.model_copy(update={"request_url": "http://127.0.0.1:8080/wrong/42"})],
    ):
        finding, = validate(inventory, [policy], [row], traffic=wrong).findings
        assert finding.status is ValidationStatus.INCONCLUSIVE
        assert Reason.TRAFFIC_UNVERIFIED in finding.missing_evidence


def test_idor_is_same_category_and_duplicate_case_is_counted_once():
    inventory, policy, row, traffic = fixture_case("IDOR")
    assert policy.category is row.category is Category.BOLA
    duplicate = ObservedEvidence.model_validate(row.model_dump() | {"category": "BOLA"})
    result = validate(inventory, [policy, policy], [row, duplicate], traffic=[traffic])
    assert result.total_cases == 1
    assert result.findings[0].evidence_ids == (row.evidence_id,)
    assert result.category_counts[Category.BOLA][ValidationStatus.VULNERABLE] == 1


def test_synthetic_cli_output_and_export_are_redacted(tmp_path, capsys, monkeypatch):
    inventory, policy, row, traffic = fixture_case()
    row = ObservedEvidence.model_validate(row.model_dump() | {"description": "password=fixture-secret"})
    assert row.description == "[REDACTED]"
    files = [tmp_path / name for name in ("inventory.json", "policies.json", "evidence.json", "traffic.json")]
    contents = [inventory.model_dump_json(), json.dumps([policy.model_dump(mode="json")]),
                json.dumps([row.model_dump(mode="json")]), json.dumps([traffic.model_dump(mode="json")])]
    for path, data in zip(files, contents, strict=True):
        path.write_text(data, encoding="utf-8")
    monkeypatch.setattr("app.validation.__main__.EXPORT_DIRECTORY", tmp_path / "output")
    monkeypatch.setattr("sys.argv", ["validation", *(str(path) for path in files[:3]),
                                    "--traffic", str(files[3]), "--export"])
    main()
    output = capsys.readouterr().out
    assert "VULNERABLE 1" in output and "SYNTHETIC_FIXTURE" in output
    assert "fixture-secret" not in output
    report, = (tmp_path / "output").glob("*.json")
    assert "fixture-secret" not in report.read_text(encoding="utf-8")


@pytest.mark.skipif(not CAPTURE.is_file(), reason="operator capture is unavailable")
def test_real_capture_without_operator_access_proof_is_inconclusive():
    raw = CAPTURE.read_bytes()
    rows = TypeAdapter(list[TrafficRecord]).validate_json(raw)
    inventory = discover(rows)
    by_id = {row.traffic_id: row for row in rows}
    evidence = [
        ObservedEvidence(
            evidence_id=uuid4(), case_id=uuid4(), endpoint=EndpointReference.from_endpoint(endpoint),
            category=Category.MISSING_AUTHENTICATION, traffic_id=endpoint.traffic_ids[0],
            http_status=by_id[endpoint.traffic_ids[0]].response_status_code,
            source=EvidenceSource.OPERATOR_OBSERVATION, completeness=Completeness.PARTIAL,
        )
        for endpoint in inventory.endpoints
    ]
    result = validate(inventory, [], evidence, traffic=rows)
    assert result.status_counts[ValidationStatus.VULNERABLE] == 0
    assert result.status_counts[ValidationStatus.INCONCLUSIVE] == 4
    assert all(Reason.POLICY_MISSING in item.missing_evidence for item in result.findings)
    assert hashlib.sha256(CAPTURE.read_bytes()).digest() == hashlib.sha256(raw).digest()
