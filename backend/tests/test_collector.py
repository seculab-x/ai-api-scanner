import asyncio
import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from uuid import uuid4

from playwright.async_api import async_playwright

from app.crawler import collector as module
from app.crawler.collector import TrafficCollector
from app.guardrails.scope import TargetScope
from app.schemas.traffic import CollectionStatus

ORIGIN = "http://127.0.0.1:8001"


class FakeResponse:
    def __init__(self, body, mime="application/json", *, length=True):
        self.payload = body
        self.headers = {"content-type": mime, "set-cookie": "password=fixture-secret"}
        if length:
            self.headers["content-length"] = str(len(body))
        self.status = 201
        self.reads = 0

    async def all_headers(self):
        return self.headers

    async def body(self):
        self.reads += 1
        return self.payload


class FakeRequest:
    def __init__(self, reply):
        self.reply = reply
        self.frame = SimpleNamespace(page=SimpleNamespace(url=ORIGIN + "/home?token=fixture-secret"))
        self.url = ORIGIN + "/objects?api_key=fixture-secret#private"
        self.resource_type = "fetch"
        self.method = "GET"
        self.post_data_buffer = b'{"password":"fixture-secret","nested":[{"accessToken":"fixture-secret"}]}'

    async def all_headers(self):
        return {"authorization": "Bearer fixture-secret", "cookie": "id=fixture-secret",
                "x-custom": "fixture-secret", "content-type": "application/json"}

    async def response(self):
        return self.reply


def test_collection_and_export_only_keep_sanitized_data(tmp_path, monkeypatch):
    async def exercise():
        scope = TargetScope([ORIGIN])
        collector = TrafficCollector(scope, uuid4(), max_body_bytes=200)
        reply = FakeResponse(b'{"token":"fixture-secret","ordinary":"fixture-secret","ok":true}')
        request = FakeRequest(reply)
        collector.begin(request)
        await collector.finish(request)
        record, = collector.records
        assert record.request_url == ORIGIN + "/objects"
        assert record.page_url == ORIGIN + "/home"
        assert record.resource_type == "fetch"
        assert record.response_status_code == 201
        assert record.response_body == {"token": "[REDACTED]", "_field_1": "[REDACTED]", "_field_2": "[REDACTED]"}
        assert record.request_body["_field_1"] == [{"_field_0": "[REDACTED]"}]
        assert record.request_headers["authorization"] == "[REDACTED]"
        assert record.response_headers["set-cookie"] == "[REDACTED]"
        assert record.session_id == collector.session_id
        assert record.collection_status is CollectionStatus.COMPLETE
        monkeypatch.setattr(module, "EXPORT_DIRECTORY", tmp_path)
        raw = collector.export().read_text(encoding="utf-8")
        assert "fixture-secret" not in raw
        assert len(json.loads(raw)) == 1

    asyncio.run(exercise())


def test_binary_oversized_and_unknown_length_responses_are_not_read():
    async def exercise():
        collector = TrafficCollector(TargetScope([ORIGIN]), uuid4(), max_body_bytes=10)
        for response in (
            FakeResponse(b"binary", "image/png"),
            FakeResponse(b'{"data":"oversized"}'),
            FakeResponse(b"{}", length=False),
        ):
            request = FakeRequest(response)
            collector.begin(request)
            await collector.finish(request)
            assert response.reads == 0
        assert len(collector.records) == 3
        assert all(record.response_body is None for record in collector.records)

    asyncio.run(exercise())


def test_response_framing_and_buffer_mismatch_fail_closed():
    async def exercise():
        collector = TrafficCollector(TargetScope([ORIGIN]), uuid4(), max_body_bytes=30)
        cases = (
            ({"transfer-encoding": "chunked", "content-length": "2"}, "conflicting_framing", 0),
            ({"transfer-encoding": "gzip"}, "unsupported_transfer", 0),
            ({"content-length": "2, 2"}, "invalid_length", 0),
            ({"content-length": "3"}, "length_mismatch", 1),
        )
        for headers, reason, reads in cases:
            response = FakeResponse(b"{}", length=False)
            response.headers.update(headers)
            request = FakeRequest(response)
            collector.begin(request)
            await collector.finish(request)
            assert response.reads == reads
            assert collector.records[-1].response_body_metadata.availability == reason
            assert collector.records[-1].response_body is None

    asyncio.run(exercise())


def test_response_body_timeout_records_omission_even_if_pending_timer_fires_first():
    class StalledResponse(FakeResponse):
        async def body(self):
            await asyncio.sleep(60)

    async def exercise():
        collector = TrafficCollector(TargetScope([ORIGIN]), uuid4(), timeout=0.02)
        response = StalledResponse(b"{}")
        request = FakeRequest(response)
        collector.begin(request)
        await collector.observe_upstream(request, response)
        record, = collector.records
        assert record.response_body is None
        assert record.response_body_metadata.availability == "read_timed_out"

    asyncio.run(exercise())


def test_playwright_response_body_collection_over_loopback():
    body = b'{"id":17,"roles":["fixture-secret"],"password":"fixture-secret"}'
    payloads = {
        "/known": (body, True, None),
        "/close": (body, False, None),
        "/chunked": (body, False, "chunked"),
        "/large": (b'{"data":"' + b"x" * 200 + b'"}', True, None),
        "/compressed": (gzip.compress(body), True, "gzip"),
        "/invalid": (b'{"id":', True, None),
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_GET(self):
            payload, length, coding = payloads[self.path]
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            if length:
                self.send_header("Content-Length", str(len(payload)))
            if coding == "chunked":
                self.send_header("Transfer-Encoding", "chunked")
            if coding == "gzip":
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            if coding == "chunked":
                for chunk in (payload[:8], payload[8:]):
                    self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            else:
                self.wfile.write(payload)
            self.close_connection = True

    async def exercise(origin):
        collector = TrafficCollector(TargetScope([origin]), uuid4(), max_body_bytes=128)
        async with async_playwright() as playwright:
            client = await playwright.request.new_context()
            try:
                for path, reason in (
                    ("/known", "captured"), ("/close", "unknown_length"), ("/chunked", "chunked"),
                    ("/large", "size_limit"), ("/compressed", "compressed"), ("/invalid", "invalid_json"),
                ):
                    response = await client.get(origin + path)
                    try:
                        browser_response = FakeResponse(b"", length=False)
                        browser_response.headers = response.headers
                        browser_response.status = response.status
                        request = FakeRequest(browser_response)
                        request.url = origin + path
                        collector.begin(request)
                        await collector.observe_upstream(request, response)
                        await collector.finish(request)
                        record = collector.records[-1]
                        assert record.response_body_metadata.availability == reason
                        assert browser_response.reads == 0
                        if reason == "captured":
                            assert {field.meaning for field in record.response_body_metadata.fields} == {
                                "object_reference", "role",
                            }
                            assert "fixture-secret" not in record.model_dump_json()
                        else:
                            assert record.response_body is None
                    finally:
                        await response.dispose()
            finally:
                await client.dispose()

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            asyncio.run(exercise(f"http://127.0.0.1:{server.server_port}"))
        finally:
            server.shutdown()
            thread.join()


def test_budget_for_storage_and_lifecycle_status(monkeypatch):
    async def exercise():
        scope = TargetScope([ORIGIN])
        collector = TrafficCollector(scope, uuid4(), max_records=2, timeout=0.01)
        timed_out, failed, skipped = [FakeRequest(None) for _ in range(3)]
        for request in (timed_out, failed, skipped):
            collector.begin(request)
        collector.fail(failed)
        await asyncio.sleep(0.03)
        assert [r.collection_status for r in collector.records] == [
            CollectionStatus.FAILED, CollectionStatus.TIMED_OUT,
        ]
        assert collector.dropped == 1

        collector = TrafficCollector(scope, uuid4())
        collector.begin(FakeRequest(None))
        collector.close()
        assert collector.records[0].collection_status is CollectionStatus.INTERRUPTED

        monkeypatch.setattr(module, "MAX_STORAGE_BYTES", 1)
        collector = TrafficCollector(scope, uuid4())
        request = FakeRequest(FakeResponse(b"{}"))
        collector.begin(request)
        await collector.finish(request)
        assert not collector.records
        assert collector.dropped == 1

    asyncio.run(exercise())
