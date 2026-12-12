import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from time import monotonic, sleep
from uuid import UUID

from fastapi import Request
from fastapi.testclient import TestClient
import pytest

from app.web import ORIGIN, create_app
from app.web_scan import DashboardBrowser
from app.web_views import display_path
from app.schemas.crawl import CrawlLimits


def headers(client):
    return {"Origin": ORIGIN, "X-Scan-CSRF": client.get("/api/session").json()["csrf"]}


def create(client, csrf, url="http://127.0.0.1:8001/"):
    return client.post("/api/scans", headers=csrf, json={"url": url, "authorized": True})


def test_dashboard_boundary_and_single_active_scan(tmp_path):
    app = create_app(tmp_path / "dashboard.sqlite3")
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000)) as client:
        csrf = headers(client)
        assert client.get("/api/session", headers={"Host": "evil.invalid"}).status_code == 400
        assert client.get("/api/session", headers={"Origin": "http://evil.invalid"}).status_code == 403
        assert client.options("/api/scans", headers={"Origin": "http://evil.invalid"}).status_code == 403
        assert client.post("/api/scans", json={"url": "http://127.0.0.1"}).status_code == 403
        assert create(client, csrf | {"Origin": "http://evil.invalid"}).status_code == 403
        for target in ("https://example.invalid", "http://localhost:8001", ORIGIN, "http://127.0.0.1:8001/?x=secret"):
            invalid = create(client, csrf, target)
            assert invalid.status_code == 422
            assert target not in invalid.text
        assert client.post("/api/scans", headers=csrf, json={"url": "file:///PRIVATE-VALUE"}).status_code == 422
        result = create(client, csrf)
        assert result.status_code == 201
        scan_id = result.json()["id"]
        assert create(client, csrf).status_code == 409
        assert client.post(f"/api/scans/{scan_id}/start", headers=csrf, json={"mode": "manual"}).status_code == 409
        assert client.post(f"/api/scans/{scan_id}/cancel", headers=csrf, json={}).json()["status"] == "cancelled"
        events = client.get(f"/api/scans/{scan_id}/events")
        assert "text/event-stream" in events.headers["content-type"]
        assert "scan_created" in events.text and "cancelled" in events.text and "event: finished" in events.text
        replay = client.get(f"/api/scans/{scan_id}/events", headers={"Last-Event-ID": "1"})
        assert "scan_created" not in replay.text and "cancelled" in replay.text
        assert create(client, csrf).status_code == 201


def test_sse_delivers_terminal_event_written_during_send(tmp_path):
    app = create_app(tmp_path / "dashboard.sqlite3")
    endpoint = next(route.endpoint for route in app.routes if route.path == "/api/scans/{scan_id}/events")

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000)) as client:
        csrf = headers(client)
        scan_id = create(client, csrf).json()["id"]
        request = Request({"type": "http", "headers": []}, receive)
        response = client.portal.call(endpoint, UUID(scan_id), request, 0)
        stream = response.body_iterator
        assert "scan_created" in client.portal.call(anext, stream)
        assert client.post(f"/api/scans/{scan_id}/cancel", headers=csrf, json={}).status_code == 202
        assert "cancel_requested" in client.portal.call(anext, stream)
        assert '"type": "cancelled"' in client.portal.call(anext, stream)
        assert "event: finished" in client.portal.call(anext, stream)
        client.portal.call(stream.aclose)


@contextmanager
def local_target(*, followup=False, slow_api=False, mixed_views=False):
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send(self, body, mime, *, status=200, cookie=None):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            hits.append(("POST", self.path))
            self.send(b"{}", "application/json", cookie="session=fixture-private-cookie; Path=/")

        def do_GET(self):
            hits.append(("GET", self.path))
            if self.path == "/":
                extra = (b'<form action="/unapproved-form" method="post"><button>Submit</button></form>'
                         b'<a href="http://forbidden.invalid/fixture-private">External</a>') if mixed_views else b''
                self.send(b"""<a href="/next">Review</a><button type="button" aria-expanded="false"
                    onclick="this.setAttribute('aria-expanded','true'); fetch('/api/menu')">Menu</button>""" + extra, "text/html")
            elif self.path == "/next":
                links = b'''<a href="/profile">Profile</a><a href="/settings">Settings</a>
                    <button type="button" aria-expanded="false" onclick="this.setAttribute('aria-expanded','true');
                    fetch('/api/panel')">Read panel</button>''' if followup else b''
                self.send(links + b"""<script>fetch('/api/items');fetch('/mutation',{method:'POST'}).catch(()=>{})</script>""",
                          "text/html")
            elif self.path == "/profile":
                self.send(b"<script>fetch('/api/profile')</script>", "text/html")
            elif self.path in {"/api/items", "/api/profile", "/api/panel", "/api/menu"}:
                if slow_api:
                    sleep(1.3)
                signed_in = "fixture-private-cookie" in self.headers.get("Cookie", "")
                self.send(b'{"id":"fixture-private-object","password":"fixture-private-password"}',
                          "application/json", status=200 if signed_in else 401)
            else:
                self.send(b"{}", "application/json", status=404)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", hits
        finally:
            server.shutdown()
            thread.join()


def wait_state(client, path, states):
    deadline = monotonic() + 30
    while monotonic() < deadline:
        data = client.get(path).json()
        if data["status"] in states:
            return data
        sleep(0.05)
    raise AssertionError("scan did not reach expected state")


@pytest.mark.parametrize("mode", ["auto", "manual", "cancel", "resume", "skip", "timeout", "request_limit",
                                  "finish_race", "approval_cancel", "stale"])
def test_web_browser_uses_same_session_and_mock_analysis(tmp_path, mode):
    browsers = []
    auto = mode not in {"manual", "cancel"}
    followup = auto and mode != "auto"

    def factory(**kwargs):
        browser = DashboardBrowser(headless=True, max_requests=10 if mode == "request_limit" else 100, **kwargs)
        browsers.append(browser)
        return browser

    database = tmp_path / "dashboard.sqlite3"
    limits = CrawlLimits(total_timeout=3) if mode == "timeout" else CrawlLimits()
    with local_target(followup=followup, slow_api=mode == "auto") as (origin, hits):
        with TestClient(create_app(database, browser_factory=factory, crawl_limits=limits), base_url=ORIGIN,
                        client=("127.0.0.1", 50000)) as client:
            csrf = headers(client)
            scan_id = create(client, csrf, origin + "/").json()["id"]
            path = f"/api/scans/{scan_id}"
            assert client.post(path + "/browser", headers=csrf, json={}).status_code == 202
            assert wait_state(client, path, {"ready", "failed"})["status"] == "ready"
            assert client.post(path + "/browser", headers=csrf, json={}).status_code == 409
            assert client.post(path + "/start", headers=csrf, json={"mode": "auto"}).status_code == 409

            async def simulate_operator_login():
                page, = browsers[0].context.pages
                return await page.evaluate("async () => (await fetch('/session', {method:'POST'})).status")

            assert client.portal.call(simulate_operator_login) == 200
            if auto:
                candidate_response = client.post(path + "/candidates", headers=csrf, json={})
                assert candidate_response.status_code == 200
                review = candidate_response.json()
                assert client.post(path + "/approve-paths", headers=csrf,
                                   json={"review_id": review["review_id"], "numbers": [1, 2]}).status_code == 200
                assert client.post(path + "/approve-action", headers=csrf, json={
                    "review_id": review["review_id"], "number": 3, "condition": "expanded",
                }).status_code == 200
                assert client.post(path + "/start", headers=csrf, json={"mode": "auto"}).json()["mode"] == "auto"
                if followup:
                    live = wait_state(client, path, {"awaiting_approval", "failed"})
                    assert live["status"] == "awaiting_approval"
                    assert live["current_path"] == display_path("/next")
                    assert live["crawl_targets"] == live["crawl_completed"] == 3
                    assert live["traffic_count"] > 0
                    pending = client.get(path + "/candidates").json()
                    assert pending["review_id"] != review["review_id"]
                    decision = {"review_id": pending["review_id"]}
                    profile = next(candidate for candidate in pending["candidates"] if candidate["path"] == "/profile")
                    assert ("GET", "/profile") not in hits
                    assert client.post(path + "/resume", headers=csrf, json=decision).status_code == 409
                    assert client.post(path + "/skip", headers=csrf, json={"review_id": review["review_id"]}).status_code == 409
                    if mode in {"resume", "stale"}:
                        assert client.post(path + "/approve-paths", headers=csrf, json={
                            "review_id": review["review_id"], "numbers": [profile["number"]],
                        }).status_code == 409
                        assert client.post(path + "/approve-paths", headers=csrf, json={
                            "review_id": pending["review_id"], "numbers": [profile["number"]],
                        }).status_code == 200
                        if mode == "resume":
                            panel = next(item for item in pending["candidates"] if item["action_eligible"])
                            assert client.post(path + "/approve-action", headers=csrf, json={
                                **decision, "number": panel["number"], "condition": "expanded",
                            }).status_code == 200
                        else:
                            async def replace_link():
                                page, = browsers[0].context.pages
                                await page.locator('a[href="/profile"]').evaluate('(node) => node.replaceWith(node.cloneNode(true))')

                            client.portal.call(replace_link)
                        assert client.post(path + "/resume", headers=csrf, json=decision).status_code == 200
                        if mode == "stale":
                            assert wait_state(client, path, {"failed", "completed"})["failure_reason"] == "crawl_failed"
                            assert ("GET", "/profile") not in hits
                            assert "model_attempt" not in client.get(path + "/events").text
                            return
                    elif mode == "skip":
                        assert client.post(path + "/skip", headers=csrf, json=decision).status_code == 200
                    elif mode == "finish_race":
                        assert client.post(path + "/finish", headers=csrf, json={}).status_code == 202
                        assert client.post(path + "/finish", headers=csrf, json={}).status_code == 409
                        assert client.post(path + "/skip", headers=csrf, json=decision).status_code == 409
                    elif mode == "approval_cancel":
                        assert client.post(path + "/cancel", headers=csrf, json={}).status_code == 202
                        assert wait_state(client, path, {"cancelled", "failed"})["status"] == "cancelled"
                        assert "model_attempt" not in client.get(path + "/events").text
                        assert not browsers[0].context.pages
                        return
                    elif mode == "request_limit":
                        async def poll_visible_api():
                            page, = browsers[0].context.pages
                            await page.evaluate("""() => {
                                for (let i = 0; i < 10; i++) {
                                    fetch('/api/items').catch(() => {});
                                }
                            }""")

                        client.portal.call(poll_visible_api)
            else:
                assert client.post(path + "/start", headers=csrf, json={"mode": "manual"}).json()["status"] == "collecting"
                if mode == "cancel":
                    assert client.post(path + "/cancel", headers=csrf, json={}).status_code == 202
                    assert wait_state(client, path, {"cancelled", "failed"})["status"] == "cancelled"
                    assert "model_attempt" not in client.get(path + "/events").text
                    return

                async def operator_browse():
                    page, = browsers[0].context.pages
                    return await page.evaluate("async () => (await fetch('/api/items')).status")

                assert client.portal.call(operator_browse) == 200
                assert client.post(path + "/finish", headers=csrf, json={}).status_code == 202
            assert wait_state(client, path, {"completed", "failed"})["status"] == "completed"
            result = client.get(path + "/result").json()
            expected_reason = {"manual": "operator_finished", "finish_race": "operator_finished",
                               "timeout": "time_limit", "request_limit": "request_limit"}.get(mode, "completed")
            assert result["completion_reason"] == expected_reason
            assert result["partial"] is (mode in {"timeout", "request_limit", "finish_race"})
            assert result["finished_at"] >= result["created"]
            assert result["last_active_status"] == "saving"
            assert result["usage"]["model_calls"] == 1
            assert result["result"]["analysis"]["provider"] == "mock"
            assert any(row["status_codes"] == [200] and row["method"] == "GET"
                       for row in result["result"]["inventory"])
            assert "fixture-private" not in json.dumps(result)
            assert ("POST", "/mutation") not in hits
            assert ("GET", "/settings") not in hits
            assert (("GET", "/profile") in hits) is (mode == "resume")
            assert (("GET", "/api/profile") in hits) is (mode == "resume")
            assert (("GET", "/api/panel") in hits) is (mode == "resume")
            events = client.get(path + "/events").text
            assert all(kind in events for kind in ("discovery_completed", "model_attempt", "completed"))
            assert events.count('"type": "model_attempt"') == 1
            assert all(f'"type": "{kind}"' in events for kind in ("scan_progress", "discovering", "saving"))
            if followup:
                assert '"type": "awaiting_approval"' in events
            if auto:
                assert "request_blocked" in events
                assert result["blocked_requests"] >= 1
                assert 0 < result["crawl_completed"] <= result["crawl_targets"]
                assert result["current_path"] == ("/profile" if mode == "resume" else display_path("/next"))
                assert any(action["condition_matched"] for action in result["result"]["crawl"]["actions"])
            else:
                assert "crawl_targets" not in result and result["blocked_requests"] == 0
            assert "fixture-private" not in events
    with TestClient(create_app(database), base_url=ORIGIN, client=("127.0.0.1", 50000)) as restarted:
        assert restarted.get(path + "/result").json()["status"] == "completed"


@pytest.mark.parametrize("kind", ["default", "previously_approved", "stale_approval", "hash_view"])
def test_basic_scan_only_observes_current_view_and_runs_existing_approvals(tmp_path, kind):
    browsers = []

    def factory(**kwargs):
        browser = DashboardBrowser(headless=True, **kwargs)
        browsers.append(browser)
        return browser

    with local_target(followup=True, mixed_views=True) as (origin, hits):
        app = create_app(tmp_path / "dashboard.sqlite3", browser_factory=factory)
        with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000)) as client:
            csrf = headers(client)
            scan_id = create(client, csrf, origin + "/").json()["id"]
            path = f"/api/scans/{scan_id}"
            assert client.post(path + "/browser", headers=csrf, json={}).status_code == 202
            ready = wait_state(client, path, {"ready"})
            assert "started_at" not in ready

            async def simulate_manual_observation():
                page, = browsers[0].context.pages
                await page.evaluate("""async () => {
                    await fetch('/session', {method: 'POST'});
                    await (await fetch('/api/items')).text();
                }""")
                if kind == "hash_view":
                    await page.evaluate("() => { location.hash = 'fixture-private-view'; }")

            client.portal.call(simulate_manual_observation)
            if kind in {"previously_approved", "stale_approval"}:
                review = client.post(path + "/candidates", headers=csrf, json={}).json()
                approval = {"review_id": review["review_id"]}
                assert client.post(path + "/approve-paths", headers=csrf,
                                   json=approval | {"numbers": [2]}).status_code == 200
                assert client.post(path + "/approve-action", headers=csrf,
                                   json=approval | {"number": 3, "condition": "expanded"}).status_code == 200
                if kind == "stale_approval":
                    async def replace_link():
                        page, = browsers[0].context.pages
                        await page.locator('a[href="/next"]').evaluate('(node) => node.replaceWith(node.cloneNode(true))')

                    client.portal.call(replace_link)

            assert client.post(path + "/start", headers=csrf, json={}).json()["mode"] == "basic"
            assert wait_state(client, path, {"completed", "failed", "awaiting_approval"})["status"] == "completed"
            row = client.get(path + "/result").json()
            events = client.get(path + "/events").text
            assert row["created"] < row["started_at"] <= row["finished_at"]
            assert row["usage"]["model_calls"] == 1
            assert '"type": "navigation_summary"' in events
            assert '"type": "awaiting_approval"' not in events
            assert "fixture-private" not in events
            assert hits.count(("GET", "/")) == 1
            assert ("GET", "/profile") not in hits and ("POST", "/unapproved-form") not in hits
            assert (("GET", "/api/menu") in hits) == (("GET", "/next") in hits) == (kind == "previously_approved")
            outcome = row["navigation"]
            assert outcome["failed"] == 0 and outcome["unsupported"] >= 1
            if kind == "hash_view":
                assert row["partial"] and row["completion_reason"] == "unsupported_starting_view"
                assert outcome["succeeded"] == 0 and "crawl" not in row["result"]
            else:
                assert not row["partial"] and outcome["skipped"] >= 2
                assert outcome["succeeded"] == (3 if kind == "previously_approved" else 1)
                assert "path_approval_required" in events and "action_approval_required" in events
                assert "link_outside_supported_scope" in events and "forbidden.invalid" not in events
            if kind == "stale_approval":
                assert "expired_approval" in events


def test_browser_launch_failure_is_terminal_without_analysis(tmp_path):
    def factory(**_):
        raise RuntimeError("fixture-private-exception")

    app = create_app(tmp_path / "dashboard.sqlite3", browser_factory=factory)
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 50000)) as client:
        csrf = headers(client)
        scan_id = create(client, csrf).json()["id"]
        path = f"/api/scans/{scan_id}"
        assert client.post(path + "/browser", headers=csrf, json={}).status_code == 202
        failed = wait_state(client, path, {"failed"})
        assert failed["failure_reason"] == "browser_or_analysis_failed"
        assert failed["last_active_status"] == "opening" and failed["finished_at"] >= failed["created"]
        events = client.get(path + "/events").text
        assert "fixture-private" not in events and "model_attempt" not in events
        assert create(client, csrf).status_code == 201
