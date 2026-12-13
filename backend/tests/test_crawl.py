import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from time import sleep
from uuid import uuid4

import pytest
from pydantic import TypeAdapter

from app.crawler.browser import BrowserSession
from app.crawler.crawl import AuthenticatedCrawler
from app.discovery import discover
from app.guardrails.policy import HttpMethodPolicy
from app.guardrails.scope import TargetScope
from app.schemas.crawl import CrawlLimits, CrawlStatus, ScreenCondition
from app.schemas.traffic import TrafficRecord


@pytest.fixture
def crawl_site():
    requests = []
    foreign_requests = []
    slow_started = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send(self, body, *, status=200, content_type="text/html", cookie=None, location=None):
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            if location:
                self.send_header("Location", location)
            self.end_headers()
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def write(self):
            requests.append((self.command, self.path))
            if self.path == "/session" and self.command == "POST":
                self.send("{}", content_type="application/json", cookie="session=private-fixture-cookie; Path=/")
            else:
                self.send("{}", content_type="application/json")

        do_POST = do_PUT = do_PATCH = do_DELETE = write

        def do_GET(self):
            requests.append(("GET", self.path))
            if self.path == "/login":
                self.send("<title>Login</title>")
            elif self.path == "/home":
                self.send(f"""<a href="/app">App</a><a href="/app">Duplicate</a>
                    <a href="/unapproved">Unapproved</a><a href="{other}/other">Foreign</a>
                    <a href="/app?secret=private-query">Query</a><a href="/app#fragment">Fragment</a>
                    <a href="/download" download>Download</a>""")
            elif self.path in {"/app", "/app/history"}:
                if "session=private-fixture-cookie" not in self.headers.get("Cookie", ""):
                    self.send("sign in", status=401)
                    return
                self.send("""<main></main><script>
                    const href = location.pathname === '/app' ? '/app/history' : '/home';
                    const link = document.createElement('a');
                    link.href = href;
                    link.textContent = 'Next SPA view';
                    link.onclick = () => fetch('/clicked', {method:'POST'});
                    document.querySelector('main').append(link);
                    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
                        fetch('/write', {method}).catch(() => {});
                    }
                    fetch('/api/profile');
                    </script><iframe src="/unapproved-frame"></iframe>""")
            elif self.path == "/api/profile":
                self.send('{"id":"private-profile"}', content_type="application/json")
            elif self.path == "/deferred":
                self.send("""<main><button type="button" role="tab" aria-selected="false"
                    onclick="this.setAttribute('aria-selected','true');
                      setTimeout(() => {
                        fetch('/api/profile');
                        document.querySelector('main').insertAdjacentHTML(
                          'beforeend', '<a href=/deferred-next>Next</a>');
                      }, 100)">Details</button></main>""")
            elif self.path == "/deferred-next":
                self.send("<main>Next</main>")
            elif self.path == "/catalog":
                self.send('<main><a href="/catalog/item">View item</a></main>')
            elif self.path == "/catalog/item":
                self.send("""<main><a href="/catalog">Back to list</a><button type="button"
                    onclick="document.querySelector('dialog').showModal();
                        setTimeout(() => fetch('/api/profile'), 90)">Show item</button>
                    <dialog aria-label="Item details">Details</dialog>
                    <form action="/write" method="post"><input type="email" required pattern=".+"
                        name="fixture-private-field" value="fixture-private-value">
                        <select><option>fixture-private-option</option></select>
                        <input type="checkbox" required><input type="hidden" value="fixture-private-hidden">
                        <button type="submit">Send</button></form></main>""")
            elif self.path == "/duplicate-start":
                self.send('<a href="/duplicate-middle">Middle</a><a href="/duplicate-end">End</a>')
            elif self.path == "/duplicate-middle":
                self.send("""<button type="button"
                    onclick="history.pushState({}, '', '/duplicate-end'); fetch('/api/profile')">
                    Open results</button>""")
            elif self.path == "/duplicate-end":
                self.send("<main>Results</main>")
            elif self.path == "/slow-root":
                self.send('<main id="destination"><a href="/slow">Slow</a></main>')
            elif self.path == "/slow":
                slow_started.set()
                sleep(1)
                self.send("<title>Slow</title>")
            elif self.path == "/redirect-root":
                self.send('<a href="/redirect">Redirect</a>')
            elif self.path == "/no-ids":
                self.send("""<button type="button" role="tab" aria-label="Stock" aria-selected="false"
                    onclick="this.setAttribute('aria-selected', 'true'); fetch('/api/profile')">Inventory</button>""")
            elif self.path == "/redirect":
                self.send("", status=302, location="/unapproved")
            else:
                self.send("<title>Unexpected</title>")

    class ForeignHandler(Handler):
        def do_GET(self):
            foreign_requests.append(self.path)
            self.send("unexpected")

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, ThreadingHTTPServer(
        ("127.0.0.1", 0), ForeignHandler,
    ) as foreign:
        origin = f"http://127.0.0.1:{server.server_port}"
        other = f"http://127.0.0.1:{foreign.server_port}"
        threads = [threading.Thread(target=item.serve_forever, daemon=True) for item in (server, foreign)]
        for thread in threads:
            thread.start()
        try:
            yield origin, requests, foreign_requests, slow_started
        finally:
            for item in (server, foreign):
                item.shutdown()
            for thread in threads:
                thread.join()


def browser(origin, *, max_requests=100):
    return BrowserSession(
        scan_id=uuid4(), scope=TargetScope([origin]), method_policy=HttpMethodPolicy([("DELETE", origin + "/write")]),
        max_requests=max_requests, headless=True, manual_collection=True,
    )


def test_crawl_keeps_manual_login_and_collects_spa_api(crawl_site, caplog):
    origin, requests, foreign_requests, _ = crawl_site
    caplog.set_level("INFO", logger="app.guardrails.audit")

    async def run():
        session = browser(origin)
        async with session:
            page = await session.open(origin + "/login")
            assert await page.evaluate("async () => (await fetch('/session', {method:'POST'})).status") == 200
            await page.goto(origin + "/home")
            assert session.arm_manual_action("DELETE", origin + "/write")
            crawler = AuthenticatedCrawler(session, ("/home", "/app", "/app/history", "/download"), CrawlLimits())
            assert crawler.status().started_at is None
            crawler.start(page)
            assert not session.arm_manual_action("DELETE", origin + "/write")
            return await crawler.wait_result()

    result = asyncio.run(run())
    status = result.status
    assert status.end_reason == "completed"
    assert status.started_at < status.finished_at
    assert [visit.outcome for visit in status.visits] == ["succeeded"] * 3
    assert [visit.depth for visit in status.visits] == [0, 1, 2]
    assert status.visits[1].http_status == 200
    assert (status.visited_pages, status.discovered_links, status.duplicate_links, status.excluded_links) == (3, 9, 2, 5)
    assert requests.count(("GET", "/home")) == requests.count(("GET", "/app")) == 1
    assert requests.count(("GET", "/app/history")) == 1
    assert ("POST", "/session") in requests
    assert not foreign_requests
    assert not any(path in {"/clicked", "/write", "/unapproved", "/unapproved-frame", "/download"}
                   for _, path in requests)
    assert "automatic_write_blocked" in caplog.text
    assert "crawl_navigation_blocked" in caplog.text
    assert status.collected_requests == len(result.traffic)
    assert ("GET", "/api/profile") in {(item.method, item.normalized_path) for item in discover(result.traffic).endpoints}
    assert "private-" not in result.model_dump_json()
    assert "private-" not in caplog.text


def test_approved_spa_transition_observes_delayed_api_and_links(crawl_site):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/deferred")
            crawler = AuthenticatedCrawler(session, ("/deferred", "/deferred-next"), CrawlLimits())
            review = await crawler.discover_candidates(page)
            tab = next(item for item in review.candidates if item.action_eligible)
            crawler.approve_condition_action(page, review.review_id, tab.number, ScreenCondition.SELECTED)
            await crawler.start_reviewed(page)
            return await crawler.wait_result()

    result = asyncio.run(run())
    assert result.status.end_reason == "completed"
    assert requests.count(("GET", "/deferred-next")) == 1
    endpoints = discover(result.traffic).endpoints
    recorded = next(item for item in endpoints if item.normalized_path == "/api/profile")
    assert set(recorded.traffic_ids) <= set(result.status.actions[1].traffic_ids)


def test_spa_destination_is_not_reloaded_when_it_is_already_queued(crawl_site):
    origin, requests, _, _ = crawl_site

    async def run():
        paths = ("/duplicate-start", "/duplicate-middle", "/duplicate-end")
        async with browser(origin) as session:
            page = await session.open(origin + paths[0])
            crawler = AuthenticatedCrawler(session, paths, CrawlLimits())

            async def review_pending(review):
                if page.url != origin + paths[1]:
                    return False
                action = next(candidate for candidate in review.candidates if candidate.action_eligible)
                crawler.approve_condition_action(page, review.review_id, action.number, ScreenCondition.URL, paths[2])
                return True

            await crawler.start_reviewed(page, review_pending=review_pending)
            return await crawler.wait_result(), crawler.progress()

    result, progress = asyncio.run(run())
    assert result.status.end_reason == "completed"
    assert [action.action_type for action in result.status.actions] == ["url", "url", "element"]
    assert result.status.duplicate_links == 1
    assert progress.scheduled == progress.completed == 3
    assert requests.count(("GET", "/api/profile")) == 1
    assert ("GET", "/duplicate-end") not in requests


def test_approved_detail_dialog_and_return_link_preserve_form_boundary(crawl_site):
    origin, requests, _, _ = crawl_site
    metadata = []

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/catalog")
            crawler = AuthenticatedCrawler(session, ("/catalog", "/catalog/item"), CrawlLimits())

            async def review_pending(review):
                if page.url != origin + "/catalog/item":
                    return False
                metadata.extend(review.form_controls)
                action = next(c for c in review.candidates if c.label == "Show item")
                crawler.approve_condition_action(page, review.review_id, action.number,
                                                 ScreenCondition.DIALOG, "Item details")
                return True

            await crawler.start_reviewed(page, review_pending=review_pending)
            return await crawler.wait_result()

    result = asyncio.run(run())
    assert result.status.end_reason == "completed"
    assert result.status.duplicate_links >= 1
    assert requests.count(("GET", "/catalog")) == 1
    assert requests.count(("GET", "/api/profile")) == 1
    assert ("POST", "/write") not in requests
    assert [(c.kind, c.required, c.has_pattern) for c in metadata] == [
        ("email", True, True), ("select", False, False), ("checkbox", True, False),
    ]
    assert "fixture-private" not in repr(metadata)


def test_candidate_review_filters_and_requires_explicit_approval(crawl_site):
    origin, requests, foreign_requests, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/login")
            assert await page.evaluate("async () => (await fetch('/session', {method:'POST'})).status") == 200
            await page.goto(origin + "/home")
            initial_budget = session.budget.snapshot()
            crawler = AuthenticatedCrawler(session, (), CrawlLimits())
            review = await crawler.discover_candidates(page)
            assert [(row.number, row.path, row.label, row.current_page) for row in review.candidates
                    if row.approval_eligible] == [
                (1, "/home", "현재 페이지", True), (2, "/app", "App", False),
                (3, "/unapproved", "Unapproved", False),
            ]
            assert session.budget.snapshot() == initial_budget
            with pytest.raises(ValueError, match="approved crawl path"):
                crawler.start(page)
            with pytest.raises(ValueError, match="candidate numbers"):
                crawler.approve_candidates(page, review.review_id, (1, 99))
            with pytest.raises(ValueError, match="approved crawl path"):
                crawler.start(page)
            approved = crawler.approve_candidates(page, review.review_id, (1, 2, 2))
            assert tuple(item.path for item in approved) == ("/home", "/app")
            assert session.budget.snapshot() == initial_budget
            await crawler.start_reviewed(page)
            result = await crawler.wait_result()
            assert result.unapproved_candidates == crawler.unapproved_candidates()
            return result

    result = asyncio.run(run())
    assert result.status.end_reason == "completed"
    assert ("GET", "/app") in requests
    assert ("GET", "/app/history") not in requests
    assert ("GET", "/unapproved") not in requests
    assert not foreign_requests
    assert [visit.http_status for visit in result.status.visits] == [None, 200]
    assert [(item.path, item.first_seen_visit, item.previously_listed) for item in result.unapproved_candidates] == [
        ("/unapproved", 1, True), ("/app/history", 2, False),
    ]
    persisted = result.model_dump_json()
    assert "/app/history" not in persisted and "/unapproved" not in persisted
    assert "private-" not in persisted
    assert len(result.status.unapproved_discoveries) == 2


def test_comprehensive_review_is_observation_only_and_rechecks_identity(crawl_site):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/home")
            await page.set_content("""<a id="direct" href="/app">Direct</a>
                <button aria-label="Action" onclick="fetch('/write', {method:'POST'})"><span>Visible</span></button>
                <input type="button" value="Input"><details><summary>Submenu</summary></details>
                <div role="menuitem" tabindex="0" data-url="/app" aria-haspopup="true">Menu</div>
                <div style="cursor:pointer">Pointer <span>child</span></div>
                <a href="/app#tab">Hash</a><button hidden>Hidden</button><button disabled>Disabled</button>
                <iframe src="/slow-root"></iframe><div id="shadow"></div>""")
            await page.evaluate("""() => {
                document.querySelector('#shadow').attachShadow({mode:'open'}).innerHTML =
                    '<button role="tab">Shadow</button>';
            }""")
            crawler = AuthenticatedCrawler(session, (), CrawlLimits())
            review = await crawler.discover_candidates(page)
            rows = {row.label: row for row in review.candidates}
            assert rows["Visible"].accessible_name_hint == "Action"
            assert {"button", "onclick"} <= set(rows["Visible"].reasons)
            assert "cursor:pointer" in rows["Pointer child"].reasons
            assert rows["Menu"].navigation_type == "submenu"
            assert rows["Hash"].navigation_type == "hash_route"
            assert rows["Shadow"].context == "shadow_dom"
            assert rows["Slow"].context == "iframe"
            assert {"Hidden", "Disabled"}.isdisjoint(rows)
            assert all(not rows[name].approval_eligible for name in ("Visible", "Menu", "Hash", "Shadow", "Slow"))
            with pytest.raises(ValueError, match="observation-only"):
                crawler.approve_candidates(page, review.review_id, (1, rows["Visible"].number))
            crawler.approve_candidates(page, review.review_id, (1, rows["Direct"].number))
            await page.locator("#direct").evaluate("(element) => element.replaceWith(element.cloneNode(true))")
            with pytest.raises(ValueError, match="changed"):
                await crawler.start_reviewed(page)
            assert crawler.status().started_at is None

    asyncio.run(run())
    assert ("GET", "/app") not in requests and ("POST", "/write") not in requests


def test_candidate_review_rejects_stale_numbering_and_start_page(crawl_site):
    origin, _, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/home")
            crawler = AuthenticatedCrawler(session, (), CrawlLimits())
            first = await crawler.discover_candidates(page)
            crawler.approve_candidates(page, first.review_id, (1, 2))
            current = await crawler.discover_candidates(page)
            with pytest.raises(ValueError, match="stale"):
                crawler.approve_candidates(page, first.review_id, (1,))
            with pytest.raises(ValueError, match="approved crawl path"):
                crawler.start(page)
            crawler.approve_candidates(page, current.review_id, (1,))
            await page.goto(origin + "/slow-root")
            with pytest.raises(ValueError, match="stale"):
                crawler.approve_candidates(page, current.review_id, (1,))
            with pytest.raises(ValueError, match="different starting page"):
                crawler.start(page)

    asyncio.run(run())


@pytest.mark.parametrize("scenario", ["selected", "panel", "content", "duplicate", "replace", "polling"])
def test_navigation_without_dom_ids(crawl_site, scenario):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/home")
            button = ('<button type="button" role="tab" aria-label="Inventory" aria-selected="false" '
                      'onclick="fetch(\'/api/profile\'); fetch(\'/write\', {method:\'POST\'}).catch(() => {}); '
                      'setTimeout(() => { ACT }, 120)">Stock</button>')
            effect = "document.querySelector('main').append('Background update')"
            if scenario != "polling":
                effect = ("this.setAttribute('aria-selected', 'true'); "
                          "document.querySelector('[role=tabpanel]').hidden = false; "
                          "document.querySelector('main').append(document.createElement('p')); "
                          "document.querySelector('p').textContent = 'Inventory loaded'")
            button = button.replace("ACT", effect)
            await page.set_content("<main><div role=tablist>" + button * (2 if scenario == "duplicate" else 1)
                                   + '</div><section role=tabpanel aria-label="Inventory results" hidden>Results</section></main>')
            crawler = AuthenticatedCrawler(session, (), CrawlLimits(page_timeout=1.5))
            review = await crawler.discover_candidates(page)
            candidate = review.candidates[1]
            crawler.approve_candidates(page, review.review_id, (1,))
            if scenario == "duplicate":
                assert not candidate.action_eligible
                with pytest.raises(ValueError, match="unambiguous"):
                    crawler.approve_condition_action(page, review.review_id, 2, ScreenCondition.SELECTED)
                return
            assert candidate.identification == "role_name"
            kind, value = {
                "panel": (ScreenCondition.PANEL, "Inventory results"),
                "content": (ScreenCondition.CONTENT, "Inventory loaded"),
            }.get(scenario, (ScreenCondition.SELECTED, ""))
            crawler.approve_condition_action(page, review.review_id, 2, kind, value)
            if scenario == "replace":
                await page.get_by_role("tab", name="Inventory").evaluate("(node) => node.replaceWith(node.cloneNode(true))")
            if scenario == "polling":
                await page.evaluate("() => setInterval(() => fetch('/background'), 100)")
            await crawler.start_reviewed(page)
            return await crawler.wait_result()

    result = asyncio.run(run())
    if scenario == "duplicate":
        assert ("GET", "/api/profile") not in requests
        return
    action = result.status.actions[-1]
    if scenario in {"selected", "panel", "content"}:
        assert action.outcome == "succeeded" and action.condition_matched
        assert action.request_block_observed and not action.authentication_signal
        assert ("POST", "/write") not in requests
        traffic = {row.traffic_id: row for row in result.traffic}
        assert any(traffic[uid].request_url.endswith("/api/profile") for uid in action.traffic_ids)
        assert ("GET", "/api/profile") in {
            (row.method, row.normalized_path) for row in discover(result.traffic).endpoints
        }
    else:
        assert action.condition_matched is False
        if scenario == "replace":
            assert action.failure == "element_changed"
            assert ("GET", "/api/profile") not in requests
        else:
            assert action.outcome == "timed_out"
            assert ("GET", "/background") in requests


def test_approved_spa_actions_run_and_keep_request_guardrails(crawl_site):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/login")
            assert await page.evaluate("async () => (await fetch('/session', {method:'POST'})).status") == 200
            await page.goto(origin + "/home")
            await page.set_content("""<main id="start">Start</main>
                <section id="menu" hidden>Menu panel</section><section id="panel" hidden>Results panel</section>
                <button id="open" type="button" onclick="document.querySelector('#menu').hidden=false;
                    document.querySelector('#menu').insertAdjacentHTML('beforeend',
                    '<button id=newItem type=button>New item</button>')">Open menu</button>
                <button id="tab" type="button" role="tab" onclick="document.querySelector('#panel').hidden=false;
                    fetch('/api/profile'); fetch('/write', {method:'POST'}).catch(() => {})">Results</button>
                <button id="ignored" type="button" onclick="fetch('/ignored')">Ignored</button>""")
            crawler = AuthenticatedCrawler(session, (), CrawlLimits())
            review = await crawler.discover_candidates(page)
            by_label = {item.label: item for item in review.candidates}
            crawler.approve_candidates(page, review.review_id, (1,))
            menu = by_label["Open menu"].number
            crawler.approve_action(page, review.review_id, menu, "start", "menu")
            crawler.approve_action(page, review.review_id, menu, "start", "menu")
            crawler.approve_action(page, review.review_id, by_label["Results"].number, "menu", "panel")
            await crawler.start_reviewed(page)
            result = await crawler.wait_result()
            assert await page.locator("#panel").is_visible()
            assert page.url == origin + "/home"
            return result

    result = asyncio.run(run())
    assert [event.outcome for event in result.status.actions] == ["succeeded"] * 3
    assert result.status.actions[-1].source_state == result.status.actions[-2].resulting_state
    assert any(not item.previously_listed for item in result.status.unapproved_actions)
    captured = {row.traffic_id: row for row in result.traffic}
    assert any(captured[uid].request_url.endswith("/api/profile") for uid in result.status.actions[-1].traffic_ids)
    assert ("GET", "/api/profile") in {(item.method, item.normalized_path) for item in discover(result.traffic).endpoints}
    assert ("POST", "/write") not in requests and ("GET", "/ignored") not in requests


@pytest.mark.parametrize(("change", "reason"), [
    ("replace", "element_changed"),
    ("duplicate", "element_changed"),
    ("navigate", "unexpected_navigation"),
    ("timeout", "expectation_timeout"),
])
def test_element_actions_fail_closed(crawl_site, change, reason):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/home")
            script = "location.assign('/unapproved')" if change == "navigate" else "fetch('/activated')"
            await page.set_content(f'<main id="start">Start</main><section id="panel" hidden>Panel</section>'
                                   f'<button id="read" type="button" onclick="{script}">Read</button>')
            crawler = AuthenticatedCrawler(session, (), CrawlLimits(page_timeout=0.7))
            review = await crawler.discover_candidates(page)
            crawler.approve_candidates(page, review.review_id, (1,))
            crawler.approve_action(page, review.review_id, 2, "start", "panel")
            if change == "replace":
                await page.locator("#read").evaluate("(node) => node.replaceWith(node.cloneNode(true))")
            if change == "duplicate":
                await page.locator("#read").evaluate("(node) => node.after(node.cloneNode(true))")
            await crawler.start_reviewed(page)
            return await crawler.wait_result()

    result = asyncio.run(run())
    assert result.status.actions[-1].failure == reason
    assert ("GET", "/unapproved") not in requests
    if change in {"replace", "duplicate"}:
        assert ("GET", "/activated") not in requests


@pytest.mark.parametrize("mode", ["hash", "document", "stop"])
def test_action_explicit_destination_and_stop(crawl_site, mode):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/home")
            setups = {
                "hash": ("location.hash='panel'; document.querySelector('#panel').hidden=false", "/home#panel", "panel"),
                "document": ("location.assign('/slow-root')", "/slow-root", "destination"),
                "stop": ("fetch('/activated')", None, "panel"),
            }
            script, destination, marker = setups[mode]
            await page.set_content(f'<main id="start">Start</main><section id="panel" hidden>Panel</section>'
                                   f'<button id="read" type="button" onclick="{script}">Read</button>')
            crawler = AuthenticatedCrawler(session, ("/slow-root",) if mode == "document" else (), CrawlLimits())
            review = await crawler.discover_candidates(page)
            crawler.approve_candidates(page, review.review_id, (1,))
            crawler.approve_action(page, review.review_id, 2, "start", marker, destination)
            await crawler.start_reviewed(page)
            if mode == "stop":
                async with asyncio.timeout(5):
                    while ("GET", "/activated") not in requests:
                        await asyncio.sleep(0.02)
                crawler.stop()
            return await crawler.wait_result()

    result = asyncio.run(run())
    event = result.status.actions[-1]
    if mode == "stop":
        assert (result.status.end_reason, event.outcome, event.failure) == ("stopped", "interrupted", "interrupted")
    else:
        assert event.outcome == "succeeded" and event.resulting_state == event.expected_state
        if mode == "document":
            assert requests.count(("GET", "/slow-root")) == 1


@pytest.mark.parametrize(("limits", "max_requests", "reason"), [
    (CrawlLimits(max_depth=0), 100, "depth_limit"),
    (CrawlLimits(max_pages=1), 100, "page_limit"),
    (CrawlLimits(), 1, "request_limit"),
])
def test_crawl_limits_prevent_followup_navigation(crawl_site, limits, max_requests, reason):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin, max_requests=max_requests) as session:
            page = await session.open(origin + "/home")
            crawler = AuthenticatedCrawler(session, ("/home", "/app"), limits)
            crawler.start(page)
            return await crawler.wait_result()

    result = asyncio.run(run())
    assert result.status.end_reason == reason
    assert ("GET", "/app") not in requests


@pytest.mark.parametrize(("mode", "outcome", "reason"), [
    ("page_time", "timed_out", "completed"),
    ("overall_time", "interrupted", "time_limit"),
    ("stop", "interrupted", "stopped"),
])
def test_crawl_stop_and_timeout(crawl_site, mode, outcome, reason):
    origin, _, _, slow_started = crawl_site
    limits = CrawlLimits(page_timeout=0.4 if mode == "page_time" else 8,
                         total_timeout=0.6 if mode == "overall_time" else 60)

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/slow-root")
            crawler = AuthenticatedCrawler(session, ("/slow-root", "/slow"), limits)
            crawler.start(page)
            if mode == "stop":
                assert await asyncio.to_thread(slow_started.wait, 5)
                assert crawler.status().visits[-1].outcome == "in_progress"
                crawler.stop()
            result = await crawler.wait_result()
            assert session.budget.snapshot().stopped
            assert (await crawler.wait_result()).status == result.status
            return result

    result = asyncio.run(run())
    assert result.status.end_reason == reason
    assert result.status.visits[-1].outcome == outcome
    assert result.traffic


def test_crawl_requires_approved_seed_and_does_not_follow_redirect(crawl_site):
    origin, requests, _, _ = crawl_site

    async def run():
        async with browser(origin) as session:
            page = await session.open(origin + "/redirect-root")
            with pytest.raises(ValueError, match="approved crawl path"):
                AuthenticatedCrawler(session, ("/redirect",), CrawlLimits()).start(page)
            crawler = AuthenticatedCrawler(session, ("/redirect-root", "/redirect", "/unapproved"), CrawlLimits())
            crawler.start(page)
            with pytest.raises(RuntimeError, match="already started"):
                crawler.start(page)
            return await crawler.wait_result()

    result = asyncio.run(run())
    assert ("GET", "/unapproved") not in requests
    assert result.status.visits[-1].outcome == "failed"
    assert result.status.visits[-1].http_status == 302


@pytest.mark.parametrize("candidate_review", [False, True])
def test_cli_crawl_stop_and_export(crawl_site, tmp_path, monkeypatch, capsys, candidate_review):
    from app.crawler.__main__ import main

    origin, _, _, slow_started = crawl_site

    def send_commands(loop, commands):
        if candidate_review:
            loop.call_soon_threadsafe(commands.put_nowait, "candidates")
            loop.call_soon_threadsafe(commands.put_nowait, "approve 1 2")
        loop.call_soon_threadsafe(commands.put_nowait, "crawl")
        if slow_started.wait(5):
            loop.call_soon_threadsafe(commands.put_nowait, "stop")

    def headless_browser(**kwargs):
        return BrowserSession(headless=True, **kwargs)

    monkeypatch.setattr("app.crawler.__main__._read_controls", send_commands)
    monkeypatch.setattr("app.crawler.__main__.BrowserSession", headless_browser)
    monkeypatch.setattr("app.crawler.collector.EXPORT_DIRECTORY", tmp_path)
    paths = [] if candidate_review else ["--crawl-path", "/slow-root", "--crawl-path", "/slow"]
    monkeypatch.setattr("sys.argv", ["crawler", origin + "/slow-root", *paths, "--crawl-timeout", "8", "--export"])
    main()
    summary_file, = tmp_path.glob("*.crawl.json")
    status = CrawlStatus.model_validate_json(summary_file.read_bytes())
    assert status.end_reason == "stopped"
    assert status.visits[-1].outcome == "interrupted"
    records_file = summary_file.with_name(summary_file.name.replace(".crawl.json", ".json"))
    records = TypeAdapter(tuple[TrafficRecord, ...]).validate_json(records_file.read_bytes())
    assert len(records) == status.collected_requests
    assert all(record.scan_id == status.scan_id for record in records)
    stdout = capsys.readouterr().out
    if candidate_review:
        assert "/slow · Slow" in stdout and "후보 2개를 승인" in stdout
    assert any(json.loads(line)["end_reason"] == "stopped" for line in stdout.splitlines() if line.startswith("{"))


def test_cli_condition_approval_without_dom_ids(crawl_site, monkeypatch, capsys):
    from app.crawler.__main__ import main

    origin, requests, _, _ = crawl_site

    def send_commands(loop, commands):
        for command in ("candidates", "approve 1", "approve-condition 2 selected", "crawl"):
            loop.call_soon_threadsafe(commands.put_nowait, command)

    monkeypatch.setattr("app.crawler.__main__._read_controls", send_commands)
    monkeypatch.setattr("app.crawler.__main__.BrowserSession", lambda **kw: BrowserSession(headless=True, **kw))
    monkeypatch.setattr("sys.argv", ["crawler", origin + "/no-ids"])
    main()
    stdout = capsys.readouterr().out
    assert "role_name" in stdout
    summary, = [json.loads(line) for line in stdout.splitlines() if line.startswith("{")]
    assert summary["actions"][-1]["condition"] == "selected"
    assert summary["actions"][-1]["condition_matched"]
    assert ("GET", "/api/profile") in requests
