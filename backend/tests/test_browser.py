import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import pytest

from app.crawler.browser import BrowserSession
from app.discovery import discover
from app.guardrails.policy import HttpMethodPolicy
from app.guardrails.scope import TargetScope
from app.schemas.traffic import CollectionStatus


@pytest.fixture
def local_services():
    hits = []
    other_hits = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send(self, status, body=b"", **headers):
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key.replace("_", "-"), value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            hits.append(self.path)
            if self.path == "/":
                self.send(200, b"<title>Local fixture</title>", Content_Type="text/html")
            elif self.path == "/redirect":
                self.send(307, Location=other_origin + "/outside")
            elif self.path == "/relative":
                self.send(302, Location="/never-follow")
            else:
                self.send(200, b'{"access_token":"fixture-token"}', Content_Type="application/json",
                          Set_Cookie="fixture=secret; Path=/")

        def write_response(self):
            hits.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path == "/post-redirect":
                self.send(307, Location="/never-follow-post")
            else:
                self.send(200, json.dumps({"ok": True}).encode(), Content_Type="application/json")

        do_POST = do_PUT = do_PATCH = do_DELETE = write_response

    class OtherHandler(Handler):
        def do_GET(self):
            other_hits.append(self.path)
            self.send(200)

        def do_POST(self):
            other_hits.append(self.path)
            self.send(200)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as allowed, ThreadingHTTPServer(
        ("127.0.0.1", 0), OtherHandler,
    ) as other:
        origin = f"http://127.0.0.1:{allowed.server_port}"
        other_origin = f"http://127.0.0.1:{other.server_port}"
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (allowed, other)]
        for thread in threads:
            thread.start()
        try:
            yield origin, other_origin, hits, other_hits
        finally:
            for server in (allowed, other):
                server.shutdown()
            for thread in threads:
                thread.join()


def test_isolated_local_browser_collection_and_guardrails(local_services, caplog):
    origin, other, hits, other_hits = local_services
    caplog.set_level("INFO", logger="app.guardrails.audit")

    async def exercise():
        scope = TargetScope([origin])
        manual_actions = [(method, origin + "/" + method.lower()) for method in ("PUT", "PATCH", "DELETE")]
        session = BrowserSession(
            scan_id=uuid4(), scope=scope, method_policy=HttpMethodPolicy(manual_actions),
            max_requests=20, headless=True, manual_collection=True,
        )
        async with session:
            page = await session.open(origin + "/")
            assert await page.title() == "Local fixture"
            assert await page.evaluate("async () => (await fetch('/data?token=fixture-query')).status") == 200
            assert await page.evaluate("""() => new Promise(resolve => {
                const xhr = new XMLHttpRequest(); xhr.open('GET', '/xhr');
                xhr.onload = () => resolve(xhr.status); xhr.send();
            })""") == 200
            assert await page.evaluate("url => fetch(url).then(() => false, () => true)", other + "/outside")
            assert await page.evaluate("async () => (await fetch('/redirect')).status") == 307
            assert await page.evaluate("async () => (await fetch('/relative')).status") == 302
            assert "/never-follow" not in hits
            assert not other_hits

            post = """url => fetch(url, {method:'POST',
                headers:{'content-type':'application/json'}, body:'{"password":"fixture-password"}'})
                .then(r => r.status, () => 0)"""
            assert await page.evaluate(post, "/action") == 200
            assert await page.evaluate(post, "/action?token=fixture-query") == 200
            assert await page.evaluate(post, other + "/outside-post") == 0
            assert await page.evaluate(post, "https://outside.invalid/write") == 0
            assert not other_hits
            assert await page.evaluate(post, "/post-redirect") == 307
            assert "/never-follow-post" not in hits

            write = """([method, url]) => fetch(url, {method}).then(r => r.status, () => 0)"""
            for method, url in manual_actions:
                assert await page.evaluate(write, [method, url]) == 0
                assert session.arm_manual_action(method, url)
                assert await page.evaluate(write, [method, url + "?extra=1"]) == 0
                assert await page.evaluate(write, [method, url]) == 200
                assert await page.evaluate(write, [method, url]) == 0
                assert hits.count("/" + method.lower()) == 1

            assert await session.context.cookies()
            isolated = BrowserSession(
                scan_id=session.scan_id, scope=scope, method_policy=HttpMethodPolicy(), headless=True,
            )
            async with isolated:
                assert not await isolated.context.cookies()
                assert isolated.collector.session_id != session.collector.session_id
            session.stop()
            assert await page.evaluate("() => fetch('/after-stop').then(() => false, () => true)")
            assert await page.evaluate(post, "/post-after-stop") == 0
            assert "/after-stop" not in hits
            assert "/post-after-stop" not in hits

        rows = session.collector.records
        assert page.is_closed()
        assert {row.resource_type for row in rows} >= {"document", "xhr", "fetch"}
        fetch = next(row for row in rows if row.request_url.endswith("/data"))
        assert fetch.response_status_code == 200 and fetch.collection_status is CollectionStatus.COMPLETE
        assert fetch.response_headers["set-cookie"] == "[REDACTED]"
        assert fetch.response_body == {"access_token": "[REDACTED]"}
        posts = [row for row in rows if row.request_url == origin + "/action"]
        assert len(posts) == 2 and all(row.method == "POST" and row.response_status_code == 200 for row in posts)
        assert all(row.request_body == {"password": "[REDACTED]"} for row in posts)
        assert ("POST", "/action") in {(row.method, row.normalized_path) for row in discover(rows).endpoints}
        assert "fixture-" not in "".join(r.model_dump_json() for r in rows)

    asyncio.run(exercise())
    audit = [json.loads(record.getMessage()) for record in caplog.records if record.name == "app.guardrails.audit"]
    assert any(event["reason"] == "manual_collection_post_allowed" and event["decision"] == "allow" for event in audit)
    assert any(event["reason"] == "origin_not_registered" and event["decision"] == "deny" for event in audit)
    assert "fixture-" not in caplog.text


def test_automatic_browser_rejects_post_even_with_registered_action(local_services):
    origin, _, hits, _ = local_services

    async def exercise():
        session = BrowserSession(
            scan_id=uuid4(), scope=TargetScope([origin]), headless=True,
            method_policy=HttpMethodPolicy([("POST", origin + "/action")]),
        )
        async with session:
            page = await session.open(origin + "/")
            assert not session.arm_manual_action("POST", origin + "/action")
            assert await page.evaluate("() => fetch('/action', {method:'POST'}).then(() => false, () => true)")
            assert "/action" not in hits
            assert session.budget.snapshot().used_requests == 1

    asyncio.run(exercise())


def test_budget_blocks_actual_followup_connections(local_services):
    origin, _, hits, _ = local_services

    async def exercise():
        session = BrowserSession(
            scan_id=uuid4(), scope=TargetScope([origin]), method_policy=HttpMethodPolicy(),
            max_requests=1, headless=True, manual_collection=True,
        )
        async with session:
            page = await session.open(origin + "/")
            assert await page.evaluate("() => fetch('/over-budget').then(() => false, () => true)")
            assert await page.evaluate("() => fetch('/over-budget', {method:'POST'}).then(() => false, () => true)")
            assert "/over-budget" not in hits
            await page.close()
            await asyncio.wait_for(session.wait_closed(), 1)
        assert session.budget.snapshot().used_requests == 1

    asyncio.run(exercise())
