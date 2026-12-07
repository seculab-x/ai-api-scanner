import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import TypeAdapter

from app.discovery import discover
from app.discovery.engine import normalize_path
from app.schemas.discovery import ClassificationReason, DiscoveryResult, TrafficCategory
from app.schemas.traffic import TrafficRecord

BACKEND = Path(__file__).resolve().parents[1]
CAPTURE = BACKEND / "artifacts/traffic/21c1355b-8b56-406d-a0d8-74a918374d31-a15b20b7-eb6a-4c38-8e26-442173d2143b.json"


@pytest.fixture
def record():
    scan_id = uuid4()

    def build(path="/widgets", **overrides):
        fields = {
            "traffic_id": uuid4(), "scan_id": scan_id, "session_id": uuid4(),
            "timestamp": datetime.now(UTC), "request_url": "http://127.0.0.1:8989" + path,
            "page_url": None, "method": "GET", "resource_type": "fetch",
            "request_headers": {}, "response_status_code": 200,
            "response_content_type": "application/json", "duration_ms": 1,
            "collection_status": "complete",
        }
        return TrafficRecord(**(fields | overrides))

    return build


def test_classification_uses_observed_metadata(record):
    rows = [
        record("/widgets", resource_type="xhr", response_content_type="Application/Problem+Json; charset=utf-8",
               response_status_code=403),
        record("/json", resource_type="document"),
        record("/home", resource_type="document", response_content_type="text/html"),
        record("/asset", resource_type="stylesheet", response_content_type="text/css"),
        record("/html-error", response_content_type="text/html"),
        record("/unknown", collection_status="timed_out", response_status_code=None),
        record(request_url="http://example.invalid/widgets"),
    ]
    result = discover(rows)
    assert [item.category for item in result.observations] == [
        TrafficCategory.API_CANDIDATE, TrafficCategory.API_CANDIDATE, TrafficCategory.HTML_DOCUMENT,
        TrafficCategory.STATIC_RESOURCE, TrafficCategory.UNCLASSIFIED, TrafficCategory.UNCLASSIFIED,
        TrafficCategory.UNCLASSIFIED,
    ]
    assert [item.reason for item in result.observations] == [
        ClassificationReason.JSON_FETCH_OR_XHR, ClassificationReason.JSON_HTTP_RESPONSE,
        ClassificationReason.HTML_DOCUMENT, ClassificationReason.STATIC_RESOURCE_TYPE,
        ClassificationReason.INSUFFICIENT_EVIDENCE, ClassificationReason.INCOMPLETE_RESPONSE,
        ClassificationReason.INVALID_REQUEST_IDENTITY,
    ]


def test_grouping_keeps_provenance_method_origin_and_scan_boundaries(record):
    first = record("/widgets/15?private=value")
    second = record("/widgets/21", response_status_code=404)
    rows = [first, second, record("/widgets/15", method="POST"),
            record(request_url="http://127.0.0.1:8990/widgets/15"),
            record("/widgets/15", scan_id=uuid4())]
    result = discover(rows)
    assert result.summary.unique_endpoints == 4
    assert result.summary.duplicates_removed == 1
    group = next(endpoint for endpoint in result.endpoints if endpoint.observation_count == 2)
    assert group.normalized_path == "/widgets/{int}"
    assert group.observed_paths == ("/widgets/15", "/widgets/21")
    assert group.traffic_ids == (first.traffic_id, second.traffic_id)
    assert group.status_codes == (200, 404)
    assert "private" not in result.model_dump_json()


def test_path_normalization_is_conservative():
    assert normalize_path("/v1/a/fe16753b-93f8-413f-b5ee-f857601af72c/") == "/v1/a/{uuid}/"
    assert normalize_path("/v2/a/abc-12") == "/v2/a/abc-12"
    assert normalize_path("/a/{int}") != normalize_path("/a/12")


def test_cli_rejects_invalid_input_without_echoing_data(tmp_path):
    data = tmp_path / "input.json"
    data.write_text(json.dumps([{"unexpected": "fixture-secret"}]), encoding="utf-8")
    process = subprocess.run(
        [sys.executable, "-X", "utf8", "-m", "app.discovery", str(data)], cwd=BACKEND,
        capture_output=True, encoding="utf-8", check=False,
    )
    assert process.returncode == 1
    assert "TrafficRecord" in process.stderr
    assert "fixture-secret" not in process.stderr


@pytest.mark.skipif(not CAPTURE.is_file(), reason="operator's Git-ignored capture is unavailable")
def test_actual_capture_engine_and_cli():
    raw = CAPTURE.read_bytes()
    before = sha256(raw).digest()
    records = TypeAdapter(list[TrafficRecord]).validate_json(raw)
    result = discover(records)
    assert result.summary.model_dump() == {
        "total_records": 10, "api_candidates": 4, "html_documents": 2, "static_resources": 4,
        "unclassified": 0, "unique_endpoints": 4, "duplicates_removed": 0,
    }
    assert {(endpoint.method, endpoint.normalized_path) for endpoint in result.endpoints} == {
        ("POST", "/api/session"), ("GET", "/api/profile"),
        ("GET", "/api/accounts"), ("GET", "/api/transactions"),
    }
    process = subprocess.run(
        [sys.executable, "-X", "utf8", "-m", "app.discovery", str(CAPTURE), "--json"],
        cwd=BACKEND, capture_output=True, encoding="utf-8", check=True,
    )
    assert DiscoveryResult.model_validate_json(process.stdout) == result
    assert sha256(CAPTURE.read_bytes()).digest() == before
