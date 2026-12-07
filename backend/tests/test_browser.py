import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import pytest

from app.crawler.browser import BrowserSession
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

        def do_POST(self):
            hits.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send(200, json.dumps({"ok": True}).encode(), Content_Type="application/json")

    class OtherHandler(Handler):
        def do_GET(self):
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


def test_isolated_local_browser_collection_and_guardrails(local_services):
    origin, other, hits, other_hits = local_services

    async def exercise():
        scope = TargetScope([origin])
        session = BrowserSession(
            scan_id=uuid4(), scope=scope, method_policy=HttpMethodPolicy([("POST", origin + "/action")]),
            max_requests=20, headless=True,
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

            request_action = """() => fetch('/action', {method:'POST',
                headers:{'content-type':'application/json'}, body:'{"password":"fixture-password"}'})
                .then(r => r.status, () => 0)"""
            assert await page.evaluate(request_action) == 0
            assert session.arm_manual_action("POST", origin + "/action")
            assert await page.evaluate(request_action) == 200
            assert await page.evaluate(request_action) == 0
            assert hits.count("/action") == 1

            assert await session.context.cookies()
            isolated = BrowserSession(
                scan_id=session.scan_id, scope=scope, method_policy=HttpMethodPolicy(), headless=True,
            )
            async with isolated:
                assert not await isolated.context.cookies()
                assert isolated.collector.session_id != session.collector.session_id
            session.stop()
            assert await page.evaluate("() => fetch('/after-stop').then(() => false, () => true)")
            assert "/after-stop" not in hits

        rows = session.collector.records
        assert page.is_closed()
        assert {row.resource_type for row in rows} >= {"document", "xhr", "fetch"}
        fetch = next(row for row in rows if row.request_url.endswith("/data"))
        assert fetch.response_status_code == 200 and fetch.collection_status is CollectionStatus.COMPLETE
        assert fetch.response_headers["set-cookie"] == "[REDACTED]"
        assert fetch.response_body == {"access_token": "[REDACTED]"}
        assert "fixture-" not in "".join(r.model_dump_json() for r in rows)

    asyncio.run(exercise())


def test_budget_blocks_actual_followup_connections(local_services):
    origin, _, hits, _ = local_services

    async def exercise():
        session = BrowserSession(
            scan_id=uuid4(), scope=TargetScope([origin]), method_policy=HttpMethodPolicy(),
            max_requests=1, headless=True,
        )
        async with session:
            page = await session.open(origin + "/")
            assert await page.evaluate("() => fetch('/over-budget').then(() => false, () => true)")
            assert "/over-budget" not in hits
            await page.close()
            await asyncio.wait_for(session.wait_closed(), 1)
        assert session.budget.snapshot().used_requests == 1

    asyncio.run(exercise())
