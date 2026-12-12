import json
import sqlite3
from uuid import uuid4

from fastapi.testclient import TestClient

from app.web import ORIGIN, create_app
from app.web_store import ScanStore


def insert_scan(path, *, different_alias=False, legacy=False):
    scan_id = str(uuid4())
    endpoint = "ep2" if different_alias else "ep1"
    observations = [{"number": 1, "traffic_id": str(uuid4()), "status": 200}]
    summary = {"target": "http://127.0.0.1:8001/", "provider": "mock", "traffic_count": 1,
               "api_count": 1, "proposal_count": 1, "held_count": 1}
    result = {"inventory": [{"endpoint_ref": endpoint, "normalized_path": "/api/items/{int}",
                             "method": "GET", "status_codes": [200], "observation_count": 1,
                             "observations": observations}],
              "analysis": {"comparison": {"endpoints": [{"endpoint_ref": endpoint,
                  "baseline": [{"category": "BOLA", "basis": ["possible_object_scope"]}],
                  "model_reviews": [{"proposal": {"category": "BOLA", "priority": "low"},
                                     "outcome": "held", "risk_summary": "검토 후보",
                                     "defensive_direction": "객체 범위를 확인하세요."}]}]}}}
    if legacy:
        with sqlite3.connect(path) as connection:
            connection.execute("CREATE TABLE scans (id TEXT PRIMARY KEY, created TEXT, status TEXT, summary JSON, result JSON)")
            connection.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?)",
                               (scan_id, "2026-01-01T00:00:00+00:00", "completed", json.dumps(summary), json.dumps(result)))
    else:
        store = ScanStore(path)
        store.save(scan_id, "completed", summary, result=result)
        store.engine.dispose()
    return f"/api/scans/{scan_id}", result


def client_for(path):
    return TestClient(create_app(path), base_url=ORIGIN, client=("127.0.0.1", 5000))


def headers(client):
    return {"Origin": ORIGIN, "X-Scan-CSRF": client.get("/api/session").json()["csrf"]}


def verdict(**changes):
    return {"revision": 0, "verdict": "vulnerable", "severity": "High", "reason": "검증 기록 등록",
            "policy": "소유자에게만 조회를 허용한다.", "evidence": "검증 기록에서 정책과 관찰을 비교했다.",
            "observations": [1]} | changes


def test_reviewer_decision_history_and_legacy_database(tmp_path):
    database = tmp_path / "legacy.sqlite3"
    path, result = insert_scan(database, legacy=True)
    finding = path + "/findings/ep1/BOLA"
    with client_for(database) as client:
        csrf = headers(client)
        assert client.get(path + "/findings").json()[0]["review"]["verdict"] == "unreviewed"
        assert client.post(finding, json=verdict()).status_code == 403
        for invalid in (verdict(evidence=""), verdict(policy=""), verdict(observations=[]),
                        verdict(verdict="healthy", severity="High"), verdict(severity=None)):
            assert client.post(finding, headers=csrf, json=invalid).status_code == 422
        assert client.post(finding, headers=csrf, json=verdict(observations=[2])).status_code == 422
        saved = client.post(finding, headers=csrf, json=verdict(notes="연락처: fixture@example.net")).json()
        assert saved["revision"] == 1 and saved["severity"] == "High"
        assert "fixture@example.net" not in json.dumps(saved)
        assert client.post(finding, headers=csrf, json=verdict()).status_code == 409
        amended = client.post(finding, headers=csrf, json=verdict(revision=1, severity="Medium",
                              reason="위험도 재평가")).json()
        assert amended["revision"] == 2
        assert client.get(path + "/result").json()["result"] == result
    with client_for(database) as restarted:
        history = restarted.get(finding + "/history").json()
        assert [event["revision"] for event in history] == [2, 1]
        assert history[0]["before"]["severity"] == "High" and history[0]["after"]["severity"] == "Medium"
        assert history[1]["before"]["verdict"] == "unreviewed" and history[0]["reason"] == "위험도 재평가"
        assert restarted.get(path + "/findings").json()[0]["review"]["severity"] == "Medium"
    assert b"fixture@example.net" not in database.read_bytes()


def test_finding_scope_escaping_and_report_counts(tmp_path):
    database = tmp_path / "scans.sqlite3"
    path, _ = insert_scan(database)
    other, _ = insert_scan(database, different_alias=True)
    finding = path + "/findings/ep1/BOLA"
    with client_for(database) as client:
        csrf = headers(client)
        assert client.post(other + "/findings/ep1/BOLA", headers=csrf, json=verdict()).status_code == 404
        assert client.post(path + "/findings/ep1/BFLA", headers=csrf, json=verdict()).status_code == 404
        assert client.get("/api/scans/" + str(uuid4()) + "/report").status_code == 404
        assert client.get(path + "/report?format=other").status_code == 422
        assert "확정 건수가 0이어도" in client.get(path + "/report").text
        assert "<td>1</td><td>0</td>" not in client.get(path + "/report").text
        malicious = '<script>alert(1)</script><img src="file:///private.txt">'
        saved = client.post(finding, headers=csrf, json=verdict(notes=malicious,
                            evidence="관찰 근거\ntoken: fixture-private-value")).json()
        assert saved["verdict"] == "vulnerable"
        report = client.get(path + "/report?download=true")
        assert report.status_code == 200 and report.headers["content-disposition"].startswith("attachment;")
        assert "default-src 'none'" in report.headers["content-security-policy"]
        assert "<script>alert" not in report.text and "&lt;script&gt;" in report.text
        assert "fixture-private-value" not in report.text and "private.txt" not in report.text
        assert "<td>0</td><td>1</td><td>0</td><td>0</td><td>0</td>" in report.text
        assert "Mock" in report.text and "관찰 근거" in report.text
        saved = client.post(finding, headers=csrf, json=verdict(revision=1, verdict="deferred",
                            severity=None, policy="", evidence="", observations=[])).json()
        assert saved["verdict"] == "deferred"
        assert "<td>0</td><td>0</td><td>0</td><td>0</td><td>0</td>" in client.get(path + "/report").text


def test_generated_pdf_has_pdf_signature_and_report_headers(tmp_path):
    database = tmp_path / "pdf.sqlite3"
    path, _ = insert_scan(database)
    with client_for(database) as client:
        report = client.get(path + "/report?format=pdf&download=true")
        assert report.status_code == 200
        assert report.content.startswith(b"%PDF-") and len(report.content) > 1024
        assert report.headers["content-type"] == "application/pdf"
        assert report.headers["content-disposition"].startswith("attachment;")


def assert_synthetic_values_absent(content, markers, surface):
    if any(marker in content for marker in markers):
        raise AssertionError(f"synthetic value survived in {surface}")


def test_review_sanitizes_all_write_and_export_paths(tmp_path, caplog):
    database = tmp_path / "sanitization.sqlite3"
    path, _ = insert_scan(database)
    finding = path + "/findings/ep1/BOLA"
    markers = ("fixture-policy-a7", "fixture-evidence-b8", "fixture-notes-c9", "fixture-reason-d0")
    with client_for(database) as client:
        csrf = headers(client)
        response = client.post(finding, headers=csrf, json=verdict(
            policy=f'소유자만 허용\n{{"password":"{markers[0]}"}}',
            evidence=f'관찰 증거 확인\n[{{"nested":{{"Access Token":"{markers[1]}"}}}}]',
            notes=f'검토 의견\nSet-Cookie: sid={markers[2]}',
            reason=f'판정 등록\nClient Secret = "{markers[3]}"',
        ))
        assert response.status_code == 200
        assert response.json()["policy"].startswith("소유자만 허용")
        for surface, content in (
            ("save response", response.text),
            ("findings", client.get(path + "/findings").text),
            ("history", client.get(finding + "/history").text),
            ("HTML", client.get(path + "/report").text),
        ):
            assert_synthetic_values_absent(content, markers, surface)
        rejected = client.post(finding, headers=csrf, json=verdict(
            notes=f'Authorization: {markers[2]}', reason=f'Cookie: {markers[3]}',
        ))
        assert rejected.status_code == 422
        assert_synthetic_values_absent(rejected.text + caplog.text, markers, "error and logs")
    assert_synthetic_values_absent(database.read_bytes(), tuple(value.encode() for value in markers), "SQLite")


def test_legacy_review_is_redacted_on_read_without_rewriting_history(tmp_path):
    database = tmp_path / "legacy-sanitization.sqlite3"
    path, _ = insert_scan(database)
    finding = path + "/findings/ep1/BOLA"
    marker = "fixture-legacy-value"
    with client_for(database) as client:
        csrf = headers(client)
        assert client.post(finding, headers=csrf, json=verdict()).status_code == 200
        old_decision = json.dumps(verdict(notes=f'{{"Cookie":"{marker}"}}'))
        old_reason = f"Password: {marker}"
        with sqlite3.connect(database) as connection:
            connection.execute("UPDATE reviewer_findings SET decision = ?", (old_decision,))
            connection.execute("UPDATE reviewer_finding_events SET before = ?, after = ?, reason = ?",
                               (old_decision, old_decision, old_reason))
        for route in (path + "/findings", finding + "/history", path + "/report"):
            response = client.get(route)
            assert response.status_code == 200
            assert_synthetic_values_absent(response.text, (marker,), "legacy projection")
        assert client.post(finding, headers=csrf, json=verdict(revision=1)).status_code == 200
        with sqlite3.connect(database) as connection:
            previous, current = connection.execute(
                "SELECT after, reason, before FROM reviewer_finding_events ORDER BY revision"
            ).fetchall()
        assert previous == (old_decision, old_reason, old_decision)
        assert_synthetic_values_absent(" ".join(current), (marker,), "new revision snapshot")
