"""Single-process dashboard lifecycle for the existing browser and analysis."""

import asyncio
from collections.abc import Callable
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from app.agent.budget import AgentBudget, AgentLimits
from app.agent.context import build_context
from app.agent.orchestrator import analyze
from app.agent.providers.base import AgentError
from app.agent.providers.mock import MockProvider
from app.crawler.browser import BrowserSession
from app.crawler.candidates import crawl_path
from app.crawler.crawl import AuthenticatedCrawler
from app.discovery import discover
from app.guardrails.policy import HttpMethodPolicy
from app.guardrails.scope import TargetScope, is_plain_path
from app.schemas.agent import ProviderKind
from app.schemas.crawl import CandidateReview, CrawlEndReason, CrawlLimits, PageOutcome
from app.schemas.security import Decision, Reason

from .web_store import ScanStore, utc_now
from .web_views import display_path, inventory_view


TERMINAL = {"completed", "failed", "cancelled", "interrupted"}


def checked_target(url: str) -> tuple[TargetScope, str]:
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    scope = TargetScope([origin])
    if scope.check_url(url).decision is not Decision.ALLOW or "?" in url or not is_plain_path(parts.path or "/"):
        raise ValueError("target_outside_scope")
    if parts.hostname == "127.0.0.1" and parts.port == 8000:
        raise ValueError("target_outside_scope")
    return scope, origin + display_path(parts.path or "/")


class WebBudget(AgentBudget):
    def __init__(self, notify):
        super().__init__(AgentLimits())
        self.notify = notify

    def record(self, event_type, **fields):
        super().record(event_type, **fields)
        event = self._events[-1].model_dump(mode="json", exclude_none=True)
        self.notify(event_type.value, event)


class DashboardBrowser(BrowserSession):
    def __init__(self, *, notify, **kwargs):
        super().__init__(**kwargs)
        self.notify = notify
        self._logged_denials = set()
        self.request_limit = asyncio.Event()

    def _allowed(self, result):
        allowed = super()._allowed(result)
        key = (result.policy_type, result.reason)
        if not allowed and key not in self._logged_denials:
            self._logged_denials.add(key)
            self.notify("request_blocked", {"reason": result.reason.value, "policy": result.policy_type.value})
        if result.reason is Reason.REQUEST_RESERVED:
            budget = self.budget.snapshot()
            if budget.used_requests >= budget.max_requests:
                self.request_limit.set()
        return allowed


class ScanRun:
    def __init__(self, store: ScanStore, target: str, provider: ProviderKind, browser_factory: Callable,
                 crawl_limits: CrawlLimits):
        self.scope, display = checked_target(target)
        self.id = uuid4()
        self.target = target
        self.provider = provider
        self.store = store
        self.factory = browser_factory
        self.crawl_limits = crawl_limits
        self.status = "created"
        self.summary = {"target": display, "provider": provider.value, "traffic_count": 0, "api_count": 0,
                        "proposal_count": 0, "accepted_count": 0, "held_count": 0, "excluded_count": 0,
                        "review_status": "operator_review_pending", "blocked_requests": 0}
        self.task: asyncio.Task | None = None
        self.browser = None
        self.page = None
        self.crawler = None
        self.budget = None
        self.review: CandidateReview | None = None
        self.approval_decision: asyncio.Future[bool] | None = None
        self.pending_approved = False
        self.auto_started = asyncio.Event()
        self.finish_requested = False
        self.capture_only_reason: str | None = None
        self.cancelled = False
        self.result = {}
        self.emit("scan_created")

    def emit(self, kind: str, details: dict | None = None):
        self.store.save(str(self.id), self.status, self.summary,
                        event={"type": kind, "status": self.status, "details": details or {}})

    def set_status(self, status: str, **details):
        if status in TERMINAL:
            self.summary.update(finished_at=utc_now(), last_active_status=self.status)
        self.status = status
        self.emit(status, details)

    def launch(self):
        self.set_status("opening")
        self.task = asyncio.create_task(self.drive())

    async def start(self, mode: str):
        started_at = self.summary.get("started_at") or utc_now()
        if mode == "basic":
            url, fragment, _ = self.page.url.partition("#")
            if (self.scope.check_url(url).decision is not Decision.ALLOW or not self.browser.can_enter_crawl(self.page)):
                raise ValueError("current page is outside the approved session")
            if fragment or "?" in url or not crawl_path(urlsplit(url).path or "/"):
                # Preserve existing observations without authorizing any document
                # navigation from a view the crawler cannot inspect.
                self.browser.enter_crawl(self.page, frozenset())
                self.capture_only_reason = "unsupported_starting_view"
            else:
                expired = await self.crawler.start_reviewed(self.page, review_pending=self.skip_additional_approval,
                                                            observe_current=True)
                if expired:
                    self.emit("navigation_skipped", {"reason": "expired_approval"})
        elif mode == "auto":
            await self.crawler.start_reviewed(self.page, review_pending=self.wait_for_approval)
        if mode != "manual":
            self.review = None
        self.summary.update(mode=mode, started_at=started_at)
        if self.capture_only_reason:
            self.set_status("finishing", reason=self.capture_only_reason, operator_login_acknowledged=True)
            self.browser.stop()
        elif mode != "manual":
            self.auto_started.set()
            self.set_status("crawling", operator_login_acknowledged=True)
        else:
            self.set_status("collecting", operator_login_acknowledged=True)

    async def skip_additional_approval(self, review: CandidateReview) -> bool:
        for reason, count in {
            "path_approval_required": sum(item.approval_eligible for item in review.candidates),
            "action_approval_required": sum(item.action_eligible for item in review.candidates),
        }.items():
            if count:
                self.emit("navigation_skipped", {"reason": reason, "count": count})
        return False

    async def wait_for_approval(self, review: CandidateReview) -> bool:
        decision = asyncio.get_running_loop().create_future()
        request_limit = asyncio.create_task(self.browser.request_limit.wait())
        self.review, self.approval_decision, self.pending_approved = review, decision, False
        self.summary["approval_review_id"] = str(review.review_id)
        self.refresh_progress()
        self.set_status("awaiting_approval", count=len(review.candidates))
        try:
            done, _ = await asyncio.wait((decision, request_limit), return_when=asyncio.FIRST_COMPLETED)
            return decision in done and not self.browser.request_limit.is_set() and decision.result()
        finally:
            request_limit.cancel()
            decision.cancel()
            await asyncio.gather(request_limit, return_exceptions=True)
            self.review, self.approval_decision = None, None
            self.summary.pop("approval_review_id", None)

    def resolve_approval(self, review_id: UUID, *, resume: bool) -> None:
        if (self.approval_decision is None or self.approval_decision.done() or self.review is None
                or self.review.review_id != review_id or self.browser.request_limit.is_set()):
            raise ValueError("approval is no longer pending")
        if resume and not self.pending_approved:
            raise ValueError("approve at least one candidate before resuming")
        self.status = "crawling"
        self.emit("approval_resolved", {"decision": "resume" if resume else "skip"})
        self.approval_decision.set_result(resume)

    def finish(self):
        self.finish_requested = True
        self.set_status("finishing", reason="operator_finished")
        self.stop()

    def stop(self, *, cancel: bool = False):
        if self.cancelled:
            return
        self.cancelled |= cancel
        if self.status == "created":
            self.set_status("cancelled")
            return
        if self.budget is not None:
            self.budget.stop()
            self.task.cancel()
            return
        if self.crawler is not None and self.auto_started.is_set():
            self.crawler.stop()
        if self.browser is not None and self.status != "opening":
            self.browser.stop()

    def refresh_progress(self):
        progress = self.crawler.progress() if self.auto_started.is_set() else None
        url = progress.current_url if progress else self.page.url if self.page else None
        path = display_path(urlsplit(url).path or "/") if url and self.scope.check_url(url).decision is Decision.ALLOW else None
        counters = {"traffic_count": self.browser.collector.record_count,
                    "blocked_requests": self.browser.blocked_requests, "current_path": path}
        if progress:
            counters.update(crawl_targets=progress.scheduled, crawl_completed=progress.completed)
        changed = {key: value for key, value in counters.items() if self.summary.get(key) != value}
        if changed:
            self.summary.update(changed)
            self.emit("scan_progress", changed)
        if progress and progress.draining and self.status in {"crawling", "awaiting_approval"}:
            self.set_status("finishing")

    async def track(self):
        while True:
            self.refresh_progress()
            await asyncio.sleep(0.35)

    async def collect(self):
        closed = asyncio.create_task(self.browser.wait_closed())
        auto = asyncio.create_task(self.auto_started.wait())
        ticker = asyncio.create_task(self.track())
        try:
            await asyncio.wait((closed, auto), return_when=asyncio.FIRST_COMPLETED)
            if self.auto_started.is_set():
                crawl_result = await self.crawler.wait_result()
                crawl = crawl_result.status
                self.result["crawl"] = crawl.model_dump(mode="json")
                self.summary["visited_pages"] = crawl.visited_pages
                skipped, unsupported = self.crawler.navigation_omissions()
                outcomes = [visit.outcome for visit in crawl.visits]
                self.record_navigation(skipped, unsupported, outcomes)
                self.emit("crawl_ended", {"reason": crawl.end_reason})
                # A timed out individual visit can leave a drained queue with no
                # scheduled work. Preserve that as a partial traversal.
                if crawl.end_reason is CrawlEndReason.COMPLETED and any(
                    visit.outcome is not PageOutcome.SUCCEEDED for visit in crawl.visits
                ):
                    return "incomplete_visits"
                return crawl.end_reason.value
            if self.cancelled or self.status == "ready":
                return "browser_closed"
            if self.status != "finishing":
                self.set_status("finishing", reason="browser_closed")
            timeout = (min(self.crawl_limits.total_timeout, self.browser.collector.timeout)
                       if self.capture_only_reason else 1)
            try:
                async with asyncio.timeout(timeout):
                    await self.browser.collector.wait_idle()
            except TimeoutError:
                pass
            if self.capture_only_reason:
                self.record_navigation({}, {self.capture_only_reason: 1}, [])
                return self.capture_only_reason
            return "operator_finished" if self.finish_requested else "browser_closed"
        finally:
            for task in (closed, auto, ticker):
                task.cancel()
            await asyncio.gather(closed, auto, ticker, return_exceptions=True)

    def record_navigation(self, skipped: dict[str, int], unsupported: dict[str, int], outcomes: list[PageOutcome]):
        self.summary["navigation"] = {
            "succeeded": outcomes.count(PageOutcome.SUCCEEDED),
            "failed": outcomes.count(PageOutcome.FAILED) + outcomes.count(PageOutcome.TIMED_OUT),
            "skipped": sum(skipped.values()), "unsupported": sum(unsupported.values()),
            "interrupted": outcomes.count(PageOutcome.INTERRUPTED),
        }
        self.emit("navigation_summary", self.summary["navigation"] | {"reasons": skipped | unsupported})

    async def drive(self):
        terminal = "failed"
        details = {"reason": "browser_or_analysis_failed"}
        try:
            if self.cancelled:
                terminal, details = "cancelled", {}
                return
            self.browser = self.factory(
                scan_id=self.id, scope=self.scope, method_policy=HttpMethodPolicy(), manual_collection=True,
                notify=self.emit,
            )
            reason = "browser_closed"
            async with self.browser:
                if not self.cancelled:
                    self.page = await self.browser.open(self.target)
                if self.cancelled:
                    self.browser.stop()
                else:
                    self.crawler = AuthenticatedCrawler(self.browser, (), self.crawl_limits)
                    self.set_status("ready", operator_login_required=True)
                    reason = await self.collect()
                    if not self.cancelled and self.status in {"crawling", "awaiting_approval"}:
                        self.set_status("finishing", reason=reason)
            self.refresh_progress()
            if self.cancelled:
                terminal, details = "cancelled", {}
            elif self.status == "ready":
                details = {"reason": "browser_closed_before_start"}
            elif reason == CrawlEndReason.FAILED:
                details = {"reason": "crawl_failed"}
            else:
                if reason == CrawlEndReason.STOPPED and self.finish_requested:
                    reason = "operator_finished"
                partial = (reason != CrawlEndReason.COMPLETED if self.summary["mode"] != "manual"
                           else reason != "operator_finished")
                self.summary.update(completion_reason=reason, partial=partial)
                details = {"reason": reason, "partial": partial}
                if not await self.analyze_records(self.browser.collector.records):
                    details["analysis_reason"] = "no_api_observations"
                self.set_status("saving")
                terminal = "completed"
        except asyncio.CancelledError:
            terminal, details = "cancelled", {}
        except AgentError as error:
            details = {"reason": error.reason.value}
        except Exception:
            details = {"reason": "browser_or_analysis_failed"}
        finally:
            if self.budget is not None:
                usage = self.budget.report(self.provider).model_dump(mode="json")
                self.summary["usage"] = usage
            if terminal == "failed":
                self.summary["failure_reason"] = details["reason"]
            self.summary.update(finished_at=utc_now(), last_active_status=self.status)
            self.status = terminal
            self.store.save(str(self.id), terminal, self.summary, result=self.result,
                            event={"type": terminal, "status": terminal, "details": details})

    async def analyze_records(self, traffic):
        self.set_status("discovering")
        inventory = discover(traffic)
        self.summary["api_count"] = len(inventory.endpoints)
        self.result["inventory"] = inventory_view(inventory, traffic)
        self.emit("discovery_completed", {"count": len(inventory.endpoints)})
        if not inventory.endpoints:
            return False
        self.set_status("analyzing")
        self.budget = WebBudget(self.emit)
        context = build_context(inventory, traffic=traffic, max_context_bytes=self.budget.limits.max_context_bytes)
        if self.provider is ProviderKind.OPENAI:
            from app.agent.providers.openai import OpenAIProvider

            provider = OpenAIProvider(timeout=self.budget.limits.model_timeout)
        else:
            provider = MockProvider()
        try:
            report = await analyze(context, provider, self.budget, independent=True)
        finally:
            if self.provider is ProviderKind.OPENAI:
                await provider.close()
        metrics = report.comparison.metrics
        self.summary.update(proposal_count=sum(row.proposed for row in metrics),
                            accepted_count=sum(row.accepted for row in metrics),
                            held_count=sum(row.held for row in metrics),
                            excluded_count=sum(row.excluded for row in metrics),
                            elapsed_ms=report.comparison.elapsed_ms)
        self.result["analysis"] = report.model_dump(mode="json", exclude={"activity"})
        return True
