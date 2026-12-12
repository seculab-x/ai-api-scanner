"""Run an isolated browser for operator-driven local HTTP observation."""

import asyncio
from contextlib import AsyncExitStack, contextmanager
from time import monotonic
from uuid import UUID

from playwright.async_api import Error, Page, Request, Response, Route, TimeoutError as PlaywrightTimeout, async_playwright

from app.guardrails.audit import record_decision
from app.guardrails.budget import RequestBudget
from app.guardrails.policy import ExplorationMode, HttpMethodPolicy
from app.guardrails.scope import TargetScope
from app.schemas.security import Decision, PolicyResult, PolicyType, Reason
from app.schemas.traffic import CollectionStatus

from .collector import TrafficCollector

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class BrowserSession:
    def __init__(
        self, *, scan_id: UUID, scope: TargetScope, method_policy: HttpMethodPolicy,
        max_requests: int = 100, max_body_bytes: int = 4096, headless: bool = False,
        manual_collection: bool = False,
    ):
        if not 0 <= max_requests <= 500:
            raise ValueError("max_requests is out of range")
        self.scan_id = scan_id
        self.scope = scope
        self.method_policy = method_policy
        self.budget = RequestBudget(max_requests)
        self.collector = TrafficCollector(scope, scan_id, max_body_bytes=max_body_bytes)
        self.headless = headless
        self.manual_collection = manual_collection
        self._stack = AsyncExitStack()
        self._done = asyncio.Event()
        self._active = False
        self._armed: tuple[str, str, float] | None = None
        self._crawl_page: Page | None = None
        self._crawl_urls: frozenset[str] = frozenset()
        self._navigation_url: str | None = None
        self.blocked_navigations = 0
        self.blocked_requests = 0
        self._tasks: set[asyncio.Task] = set()
        self._slots = asyncio.Semaphore(4)
        self._pages: set[Page] = set()

    async def __aenter__(self):
        if self._active or self._done.is_set():
            raise RuntimeError("browser session can only be opened once")
        self._active = True
        try:
            # Chromium does not have a direct HTTP proxy route. Only guarded
            # intercepted requests are forwarded by Playwright's API transport.
            proxy = await asyncio.start_server(
                lambda _reader, writer: writer.close(), "127.0.0.1", 0,
            )
            self._stack.push_async_callback(proxy.wait_closed)
            self._stack.callback(proxy.close)
            port = proxy.sockets[0].getsockname()[1]
            playwright = await self._stack.enter_async_context(async_playwright())
            browser = await playwright.chromium.launch(
                headless=self.headless,
                chromium_sandbox=True,
                args=[
                    f"--proxy-server=http://127.0.0.1:{port}",
                    "--proxy-bypass-list=<-loopback>",
                    "--host-resolver-rules=MAP * ~NOTFOUND",
                    "--disable-quic", "--dns-prefetch-disable",
                    "--disable-background-networking",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                ],
            )
            self._stack.push_async_callback(browser.close)
            browser.on("disconnected", lambda _: self.stop())
            self.context = await browser.new_context(service_workers="block", accept_downloads=False)
            self._stack.push_async_callback(self.context.close)
            self.context.on("page", self._track_page)
            self.context.on("close", lambda _: self.stop())
            self.context.on("requestfinished", self._finish)
            self.context.on("requestfailed", self.collector.fail)
            await self.context.route_web_socket("**/*", lambda socket: socket.close())
            await self.context.route("**/*", self._route)
            return self
        except BaseException:
            await self.__aexit__(None, None, None)
            raise

    async def __aexit__(self, exc_type, exc, traceback):
        self.stop()
        try:
            pending = set(self._tasks)
            if pending:
                _, pending = await asyncio.wait(pending, timeout=1)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
        finally:
            self.collector.close()
            await self._stack.aclose()

    def _track_page(self, page: Page) -> None:
        self._pages.add(page)
        page.on("close", lambda _: self._page_closed(page))

    def _page_closed(self, page: Page) -> None:
        self._pages.discard(page)
        if not self._pages:
            self.stop()

    async def open(self, url: str) -> Page:
        if not self._active or self._done.is_set():
            raise RuntimeError("browser session is unavailable")
        if not self._allowed(self.scope.check_url(url)):
            raise ValueError("start URL is outside the approved scope")
        try:
            async with asyncio.timeout(15):
                page = await self.context.new_page()
                await page.goto(url, timeout=15000, wait_until="domcontentloaded")
        except (Error, TimeoutError):
            raise RuntimeError("could not open the start page") from None
        return page

    def arm_manual_action(self, method: str, url: str) -> bool:
        if (self._crawl_page is not None or method not in {"PUT", "PATCH", "DELETE"}
                or not self._active or self._done.is_set()
                or not self._allowed(self.scope.check_url(url))
                or not self._allowed(self.method_policy.check(method, mode=ExplorationMode.MANUAL, url=url))):
            return False
        self._armed = (method, url, monotonic() + 20)
        return True

    def can_enter_crawl(self, page: Page) -> bool:
        return self._active and not self._done.is_set() and page in self._pages and self._crawl_page is None

    def enter_crawl(self, page: Page, urls: frozenset[str]) -> None:
        if not self.can_enter_crawl(page):
            raise RuntimeError("browser session cannot start a crawl")
        self._armed = None
        self._crawl_urls = urls
        self._crawl_page = page

    def can_review_crawl(self, page: Page) -> bool:
        return (self._crawl_page is page and page in self._pages and not self._done.is_set()
                and self._navigation_url is None)

    def extend_crawl_scope(self, page: Page, urls: frozenset[str]) -> None:
        if not self.can_review_crawl(page):
            raise RuntimeError("browser session cannot continue the crawl")
        self._crawl_urls |= urls

    async def navigate_for_crawl(self, url: str) -> Response | None:
        with self.expect_crawl_document(url):
            return await self._crawl_page.goto(url, timeout=0, wait_until="load")

    @contextmanager
    def expect_crawl_document(self, url: str | None):
        if (self._crawl_page is None or self._done.is_set() or self._navigation_url is not None
                or (url is not None and url not in self._crawl_urls)):
            raise RuntimeError("crawl navigation is unavailable")
        self._navigation_url = url
        try:
            yield
        finally:
            self._navigation_url = None

    def stop(self) -> None:
        self.budget.stop()
        self._armed = None
        self._done.set()

    async def wait_closed(self) -> None:
        await self._done.wait()

    def _allowed(self, result: PolicyResult) -> bool:
        record_decision(self.scan_id, result)
        return result.decision is Decision.ALLOW

    def _mode_for(self, method: str, url: str) -> ExplorationMode:
        if self._crawl_page is not None:
            return ExplorationMode.AUTOMATIC
        if self.manual_collection and method == "POST":
            return ExplorationMode.MANUAL_COLLECTION
        armed = self._armed
        if armed and armed[:2] == (method, url) and armed[2] > monotonic():
            self._armed = None
            return ExplorationMode.MANUAL
        return ExplorationMode.AUTOMATIC

    def _finish(self, request) -> None:
        task = asyncio.create_task(self.collector.finish(request))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _route(self, route: Route) -> None:
        request = route.request
        async with self._slots:
            try:
                if not self._allowed(self.scope.check_url(request.url)):
                    self.blocked_requests += 1
                    if self._crawl_page is not None and request.is_navigation_request():
                        self.blocked_navigations += 1
                    await route.abort()
                    return
                mode = self._mode_for(request.method, request.url)
                if (not self._allowed(self.method_policy.check(request.method, mode=mode, url=request.url))
                        or not self._allow_navigation(request)
                        or not self._allowed(self.budget.try_reserve())):
                    self.blocked_requests += 1
                    await route.abort()
                    return
                self.collector.begin(request)
                await self._forward(route)
            except PlaywrightTimeout:
                self.collector.fail(request, CollectionStatus.TIMED_OUT)
                await self._abort(route)
            except Error:
                self.collector.fail(request)
                await self._abort(route)

    def _allow_navigation(self, request: Request) -> bool:
        if self._crawl_page is None or not request.is_navigation_request():
            return True
        if request.url == self._navigation_url:
            try:
                if request.frame == self._crawl_page.main_frame:
                    return True
            except Error:
                pass
        self.blocked_navigations += 1
        return self._allowed(PolicyResult(policy_type=PolicyType.SCOPE, reason=Reason.CRAWL_NAVIGATION_BLOCKED))

    async def _forward(self, route: Route) -> None:
        upstream = await route.fetch(max_redirects=0, max_retries=0, timeout=10000)
        try:
            headers = upstream.headers
            await self.collector.observe_upstream(route.request, upstream)
            location = headers.get("location")
            if upstream.status in REDIRECT_STATUSES and location is not None:
                self._allowed(self.scope.check_redirect(route.request.url, location))
                self._allowed(PolicyResult(policy_type=PolicyType.REDIRECT, reason=Reason.REDIRECT_FOLLOW_DISABLED))
                await route.fulfill(status=upstream.status, headers={"cache-control": "no-store"}, body=b"")
            else:
                await route.fulfill(response=upstream)
        finally:
            await upstream.dispose()

    @staticmethod
    async def _abort(route: Route) -> None:
        try:
            await route.abort()
        except Error:
            # The page or context may have closed before interception completed.
            pass
