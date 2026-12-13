"""Bounded link discovery in the operator's existing browser session."""

import asyncio
from collections import Counter, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from playwright.async_api import Error, Page

from app.schemas.crawl import (
    ActionFailure, CandidateReview, CrawlEndReason, CrawlLimits, CrawlResult, CrawlStatus, FormControlSummary, NavigationAction,
    NavigationActionType, NavigationCandidate, PageOutcome, PageVisit, ScreenCondition, UnapprovedCandidate,
    UnapprovedDiscovery,
)
from app.schemas.security import Decision

from .browser import BrowserSession
from .actions import ElementApproval, perform_element_action
from .candidates import (
    DOM_ID, MAX_APPROVED_PATHS, DomLink, ElementLocator, clean_label, crawl_path, identify_element,
    read_form_controls, read_links, read_review,
)


@dataclass(frozen=True)
class CrawlProgress:
    scheduled: int
    completed: int
    current_url: str | None
    draining: bool


class AuthenticatedCrawler:
    """One crawl bound to a single BrowserSession and its scan ID."""

    def __init__(self, session: BrowserSession, paths: tuple[str, ...], limits: CrawlLimits):
        if len(paths) > MAX_APPROVED_PATHS or any(not crawl_path(path) for path in paths):
            raise ValueError("use exact, plain crawl paths")
        self._session = session
        self._paths = frozenset(paths)
        self._limits = limits
        self._started: datetime | None = None
        self._finished: datetime | None = None
        self._reason: CrawlEndReason | None = None
        self._stop_requested = False
        self._visits: list[PageVisit] = []
        self._links = 0
        self._duplicates = 0
        self._excluded = 0
        self._depth_limited = 0
        self._task: asyncio.Task[CrawlResult] | None = None
        self._review: CandidateReview | None = None
        self._review_page: Page | None = None
        self._review_url: str | None = None
        self._approved: frozenset[str] = frozenset()
        self._review_identity: tuple[float, dict[int, list]] | None = None
        self._approved_numbers: tuple[int, ...] = ()
        self._unapproved: dict[str, UnapprovedCandidate] = {}
        self._over_limit = 0
        self._element_actions: dict[int, ElementApproval] = {}
        self._review_locators: dict[int, ElementLocator] = {}
        self._actions: list[NavigationAction] = []
        self._unapproved_actions: dict[tuple[float, int], UnapprovedDiscovery] = {}
        self._unapproved_action_details: list[NavigationCandidate] = []
        self._screen_states: set[tuple[str, str]] = set()
        self._state_salt = uuid4().bytes
        self._review_pending: Callable[[CandidateReview], Awaitable[bool]] | None = None
        self._reviewing = False
        self._offered_paths: set[str] = set()
        self._offered_elements: set[tuple[str, float, int]] = set()
        self._crawl_urls: frozenset[str] = frozenset()
        self._scheduled = 0
        self._current_url = None
        self._skipped_candidates: Counter[str] = Counter()
        self._unsupported_candidates: dict[tuple[float, int], str] = {}
        self._unreviewable_screens = 0
        self._filtered_links = 0

    def _page_origin(self, page: Page) -> tuple[str, str]:
        available = (self._session.can_review_crawl(page) if self._reviewing else
                     self._task is None and self._session.can_enter_crawl(page))
        if not available:
            raise RuntimeError("browser session is not available for navigation review")
        url = page.url
        if self._session.scope.check_url(url).decision is not Decision.ALLOW:
            raise ValueError("current page is outside the approved origin")
        parts = urlsplit(url)
        return url, f"{parts.scheme}://{parts.netloc}"

    async def discover_candidates(self, page: Page) -> CandidateReview:
        url, origin = self._page_origin(page)
        path = url[len(origin):]
        if not crawl_path(path):
            raise ValueError("the current page does not have a plain crawl path")
        deadline = asyncio.get_running_loop().time() + self._limits.page_timeout
        try:
            async with asyncio.timeout(self._limits.page_timeout):
                document_id, rows, truncated = await read_review(page, origin)
        except (Error, TimeoutError):
            raise RuntimeError("candidate discovery could not read the current page") from None
        if self._page_origin(page)[0] != url:
            raise ValueError("candidate discovery requires a stable HTML page")

        candidates = [NavigationCandidate(number=1, path=path, label="현재 페이지", current_page=True)]
        seen = {path}
        identities = {}
        locators = {}
        omitted = truncated
        for row in rows:
            href, label, name, reasons, kind, context, eligible, _, action_id, hints = row
            target = href[len(origin):].partition("#")[0] if href.startswith(origin + "/") else ""
            target = target if crawl_path(target) else None
            eligible = bool(eligible and target)
            if eligible and target in seen:
                continue
            if len(candidates) >= MAX_APPROVED_PATHS:
                omitted = True
                break
            if eligible:
                seen.add(target)
            number = len(candidates) + 1
            identities[number] = row
            locator = None
            if hints is not None and asyncio.get_running_loop().time() < deadline:
                try:
                    async with asyncio.timeout_at(deadline):
                        locator = await identify_element(page, row)
                except TimeoutError:
                    pass
            if locator:
                locators[number] = locator
            candidates.append(NavigationCandidate(
                number=number, path=target, label=clean_label(label), accessible_name_hint=clean_label(name),
                reasons=tuple(dict.fromkeys(reasons)), navigation_type=kind, context=context, approval_eligible=eligible,
                action_eligible=locator is not None,
                identification=locator.strategy if locator else None,
                conditions=tuple(ScreenCondition) if locator else (),
            ))
        form_controls = ()
        if asyncio.get_running_loop().time() < deadline:
            try:
                async with asyncio.timeout_at(deadline):
                    forms = await read_form_controls(page, origin)
                form_controls = tuple(FormControlSummary.model_validate(control) for control in forms[:60])
            except (Error, TimeoutError, ValueError):
                pass
        if self._page_origin(page)[0] != url:
            raise ValueError("candidate discovery requires a stable HTML page")
        self._review = CandidateReview(scan_id=self._session.scan_id, review_id=uuid4(), candidates=tuple(candidates),
                                       additional_paths_omitted=omitted, form_controls=form_controls)
        self._review_page = page
        self._review_url = url
        self._review_identity = (document_id, identities)
        self._review_locators = locators
        self._approved = frozenset()
        self._approved_numbers = ()
        self._element_actions.clear()
        return self._review

    def approve_action(self, page: Page, review_id: UUID, number: int, source_id: str, expected_id: str,
                       destination: str | None = None) -> None:
        url, origin = self._page_origin(page)
        if (self._review is None or review_id != self._review.review_id or page is not self._review_page
                or url != self._review_url or self._review_identity is None):
            raise ValueError("the candidate review is stale")
        stamp, identities = self._review_identity
        row = identities.get(number)
        if row is None or row[8] is None or not DOM_ID.fullmatch(source_id) or not DOM_ID.fullmatch(expected_id):
            raise ValueError("use an eligible candidate and simple, unique DOM marker IDs")
        if source_id == expected_id:
            raise ValueError("source and expected markers must be distinct")
        expected_url = self._action_destination(url, origin, destination)
        self._element_actions[number] = ElementApproval(stamp, row, origin, url, expected_url, source_id, expected_id)

    def _action_destination(self, url: str, origin: str, destination: str | None) -> str:
        if destination is None:
            return url
        path, separator, fragment = destination.partition("#")
        if (not crawl_path(path) or (separator and not DOM_ID.fullmatch(fragment))
                or (path != url[len(origin):] and path not in self._paths | self._approved
                    and origin + path not in self._crawl_urls)):
            raise ValueError("destination must be an exact approved same-origin path")
        return origin + destination

    def approve_condition_action(self, page: Page, review_id: UUID, number: int, condition: ScreenCondition,
                                 value: str = "") -> None:
        url, origin = self._page_origin(page)
        if (self._review is None or review_id != self._review.review_id or page is not self._review_page
                or url != self._review_url or self._review_identity is None):
            raise ValueError("the candidate review is stale")
        locator = self._review_locators.get(number)
        if locator is None or not isinstance(condition, ScreenCondition):
            raise ValueError("candidate has no unambiguous locator")
        expected_url = url
        if condition is ScreenCondition.URL:
            expected_url = self._action_destination(url, origin, value)
            if expected_url == url:
                raise ValueError("expected URL must differ from the source URL")
        elif condition in {ScreenCondition.HEADING, ScreenCondition.PANEL, ScreenCondition.DIALOG, ScreenCondition.CONTENT}:
            if not value or clean_label(value) != value:
                raise ValueError("use a bounded exact visible name or text")
        elif value:
            raise ValueError("this condition does not take a value")
        stamp, identities = self._review_identity
        self._element_actions[number] = ElementApproval(
            stamp, identities[number], origin, url, expected_url, locator=locator,
            condition=condition, expected_text="" if condition is ScreenCondition.URL else value,
        )

    def approve_candidates(self, page: Page, review_id: UUID, numbers: tuple[int, ...]) -> tuple[NavigationCandidate, ...]:
        url, origin = self._page_origin(page)
        review = self._review
        if review is None or review.review_id != review_id or self._review_page is not page or self._review_url != url:
            raise ValueError("the candidate review is stale")
        if not numbers or any(type(number) is not int or not 1 <= number <= len(review.candidates) for number in numbers):
            raise ValueError("approve valid candidate numbers")
        selected = tuple(review.candidates[number - 1] for number in dict.fromkeys(numbers))
        if any(not item.approval_eligible or item.path is None for item in selected):
            raise ValueError("observation-only candidates cannot be approved")
        paths = frozenset(item.path for item in selected)
        if len(self._crawl_urls | {origin + path for path in paths | self._paths}) > MAX_APPROVED_PATHS:
            raise ValueError("too many approved crawl paths")
        self._approved = paths
        self._approved_numbers = tuple(item.number for item in selected)
        return selected

    def start(self, page: Page) -> None:
        if self._element_actions or (self._approved and self._review_page is page and self._review_url == page.url):
            raise RuntimeError("candidate approvals require DOM revalidation")
        self._start(page)

    async def start_reviewed(
        self, page: Page, *, review_pending: Callable[[CandidateReview], Awaitable[bool]] | None = None,
        observe_current: bool = False,
    ) -> bool:
        expired = False
        try:
            await self._validate_approved_paths(page)
            if self._element_actions and (self._review_page is not page or self._review_url != page.url):
                raise ValueError("the approved actions belong to a different starting page")
        except (RuntimeError, ValueError):
            if not observe_current:
                raise
            self._approved = frozenset()
            self._approved_numbers = ()
            self._element_actions.clear()
            expired = True
        self._start(page, review_pending=review_pending, observe_current=observe_current)
        return expired

    async def _validate_approved_paths(self, page: Page) -> None:
        if self._approved:
            url, origin = self._page_origin(page)
            if self._review_page is not page or self._review_url != url or self._review_identity is None:
                raise ValueError("the approved candidates belong to a different starting page")
            identity = self._review_identity
            numbers = self._approved_numbers
            try:
                async with asyncio.timeout(self._limits.page_timeout):
                    document_id, rows, _ = await read_review(page, origin)
            except (Error, TimeoutError):
                raise RuntimeError("candidate revalidation could not read the current page") from None
            if (identity is not self._review_identity or numbers != self._approved_numbers
                    or self._page_origin(page)[0] != url or document_id != identity[0]
                    or any(identity[1][number] not in rows for number in numbers if number != 1)):
                self._approved = frozenset()
                self._approved_numbers = ()
                raise ValueError("the approved candidates changed; discover and approve again")

    def _start(self, page: Page, *, review_pending=None, observe_current: bool = False) -> None:
        if self._task is not None:
            raise RuntimeError("crawl already started")
        url, origin = self._page_origin(page)
        if (self._approved or self._element_actions) and (self._review_page is not page or self._review_url != url):
            raise ValueError("the approved candidates belong to a different starting page")
        urls = frozenset(origin + path for path in self._paths | self._approved)
        if url not in urls and not (observe_current and crawl_path(url[len(origin):])):
            raise ValueError("current page must have an approved crawl path")
        self._session.enter_crawl(page, urls)
        self._crawl_urls = urls
        self._review_pending = review_pending
        self._scheduled = 1 + len(self._element_actions)
        self._started = datetime.now(UTC)
        listed = frozenset()
        if self._review is not None and self._review_page is page and self._review_url == url:
            listed = frozenset(item.path for item in self._review.candidates)
        self._task = asyncio.create_task(self._run(page, url, origin, listed))

    def stop(self) -> None:
        if self._task is not None and not self._task.done() and self._finished is None:
            self._stop_requested = True
            self._session.stop()

    def status(self) -> CrawlStatus:
        return CrawlStatus(
            scan_id=self._session.scan_id, started_at=self._started, finished_at=self._finished,
            visited_pages=len(self._visits), discovered_links=self._links, duplicate_links=self._duplicates,
            excluded_links=self._excluded, depth_limited_links=self._depth_limited,
            collected_requests=self._session.collector.record_count,
            reserved_requests=self._session.budget.snapshot().used_requests, end_reason=self._reason,
            visits=tuple(self._visits),
            unapproved_discoveries=tuple(
                UnapprovedDiscovery(number=item.number, first_seen_visit=item.first_seen_visit,
                                    previously_listed=item.previously_listed)
                for item in self._unapproved.values()
            ),
            unapproved_links_over_limit=self._over_limit,
            actions=tuple(self._actions),
            unapproved_actions=tuple(self._unapproved_actions.values()),
        )

    def progress(self) -> CrawlProgress:
        return CrawlProgress(self._scheduled, sum(visit.outcome is PageOutcome.SUCCEEDED for visit in self._visits),
                             self._current_url, self._reason is not None and self._finished is None)

    def navigation_omissions(self) -> tuple[dict[str, int], dict[str, int]]:
        unsupported = Counter(self._unsupported_candidates.values())
        if self._unreviewable_screens:
            unsupported["screen_not_reviewable"] = self._unreviewable_screens
        if self._filtered_links:
            unsupported["link_outside_supported_scope"] = self._filtered_links
        return dict(self._skipped_candidates), dict(unsupported)

    def unapproved_candidates(self) -> tuple[UnapprovedCandidate, ...]:
        return tuple(self._unapproved.values())

    def unapproved_action_candidates(self) -> tuple[NavigationCandidate, ...]:
        return tuple(self._unapproved_action_details)

    async def wait_result(self) -> CrawlResult:
        if self._task is None:
            raise RuntimeError("crawl has not started")
        return await asyncio.shield(self._task)

    async def _run(self, page: Page, seed: str, origin: str, listed: frozenset[str]) -> CrawlResult:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._limits.total_timeout
        walk = asyncio.create_task(self._walk(page, seed, origin, listed))
        closing = asyncio.create_task(self._session.wait_closed())
        try:
            done, _ = await asyncio.wait(
                (walk, closing), timeout=max(0, deadline - loop.time()), return_when=asyncio.FIRST_COMPLETED,
            )
            if self._stop_requested:
                self._reason = CrawlEndReason.STOPPED
            elif closing in done:
                self._reason = CrawlEndReason.BROWSER_CLOSED
            elif walk in done:
                self._reason = walk.result()
            else:
                self._reason = CrawlEndReason.TIME_LIMIT
        except Exception:
            self._reason = CrawlEndReason.FAILED
        finally:
            self._session.stop()
            walk.cancel()
            closing.cancel()
            await asyncio.gather(walk, closing, return_exceptions=True)
        drain_until = loop.time() + 1
        if self._review_pending is not None:
            drain_until = min(deadline, loop.time() + self._session.collector.timeout)
            budget = self._session.budget.snapshot()
            if self._reason is CrawlEndReason.COMPLETED and budget.used_requests >= budget.max_requests:
                self._reason = CrawlEndReason.REQUEST_LIMIT
        try:
            async with asyncio.timeout_at(drain_until):
                await self._session.collector.wait_idle()
        except TimeoutError:
            self._session.collector.close()
            if self._review_pending is not None and self._reason is CrawlEndReason.COMPLETED:
                self._reason = CrawlEndReason.TIME_LIMIT
        self._finished = datetime.now(UTC)
        return CrawlResult(status=self.status(), traffic=self._session.collector.records,
                           unapproved_candidates=self.unapproved_candidates())

    def _record_unapproved(self, link: DomLink, listed: frozenset[str]) -> None:
        if link.path in self._unapproved:
            return
        if len(self._unapproved) >= MAX_APPROVED_PATHS:
            self._over_limit += 1
            return
        self._unapproved[link.path] = UnapprovedCandidate(
            number=len(self._unapproved) + 1, path=link.path, label=link.label,
            first_seen_visit=len(self._visits), previously_listed=link.path in listed,
        )

    async def _review_screen(
        self, page: Page, origin: str,
    ) -> tuple[tuple[DomLink, ...], tuple[tuple[int, ElementApproval], ...]]:
        """Offer actionable candidates from the live document before leaving it."""
        self._reviewing = True
        try:
            try:
                review = await self.discover_candidates(page)
            except (RuntimeError, ValueError):
                self._unreviewable_screens += 1
                return (), ()
            stamp, identities = self._review_identity
            choices = []
            for item in review.candidates:
                if item.current_page:
                    continue
                key = (stamp, identities[item.number][7])
                offered_key = (page.url, *key)
                if not item.approval_eligible and not item.action_eligible:
                    reason = "unsupported_document_context" if item.context != "document" else "unsupported_read_action"
                    self._unsupported_candidates[key] = reason
                path_eligible = (item.approval_eligible and origin + item.path not in self._crawl_urls
                                 and item.path not in self._offered_paths)
                action_eligible = (item.action_eligible and offered_key not in self._offered_elements
                                   and not item.approval_eligible)
                if path_eligible:
                    self._offered_paths.add(item.path)
                if action_eligible:
                    self._offered_elements.add(offered_key)
                if path_eligible or action_eligible:
                    choices.append(item.model_copy(update={"approval_eligible": path_eligible,
                                                           "action_eligible": action_eligible}))
            if not choices:
                return (), ()
            granted = await self._review_pending(review.model_copy(update={"candidates": tuple(choices)}))
            for item in choices:
                if item.approval_eligible and (not granted or item.path not in self._approved):
                    self._skipped_candidates["path_approval_required"] += 1
                if item.action_eligible and (not granted or item.number not in self._element_actions):
                    self._skipped_candidates["action_approval_required"] += 1
            if not granted:
                return (), ()
            await self._validate_approved_paths(page)
            new_urls = frozenset(origin + path for path in self._approved)
            self._session.extend_crawl_scope(page, new_urls)
            self._crawl_urls |= new_urls
            links = tuple(DomLink(item.path, item.label) for item in choices
                          if item.approval_eligible and item.path in self._approved)
            return links, tuple(self._element_actions.items())
        finally:
            self._reviewing = False

    async def _walk(self, page: Page, seed: str, origin: str, listed: frozenset[str]) -> CrawlEndReason:
        queue = deque([(seed, 0)])
        seen = {seed}
        reached_by_action = set()
        beyond_depth = set()
        initial_actions = tuple(self._element_actions.items())
        self._offered_elements.update((approval.source_url, approval.document_id, approval.row[7])
                                      for _, approval in initial_actions)
        while queue:
            url, depth = queue.popleft()
            if url in reached_by_action:
                self._duplicates += 1
                self._scheduled -= 1
                continue
            budget = self._session.budget.snapshot()
            if page.is_closed() or budget.stopped:
                return CrawlEndReason.BROWSER_CLOSED
            if self._visits and budget.used_requests >= budget.max_requests:
                return CrawlEndReason.REQUEST_LIMIT
            if len(self._visits) >= self._limits.max_pages:
                return CrawlEndReason.PAGE_LIMIT
            self._current_url = url
            links = await self._visit(page, url, depth, origin)
            batches = [(depth, links)]
            if self._visits[-1].outcome is PageOutcome.SUCCEEDED:
                current_depth = depth
                actions = deque(initial_actions if depth == 0 else ())
                while True:
                    if (self._review_pending is not None and current_depth < self._limits.max_depth
                            and len(self._visits) < self._limits.max_pages
                            and self._visits[-1].outcome is PageOutcome.SUCCEEDED):
                        budget = self._session.budget.snapshot()
                        if budget.stopped:
                            return CrawlEndReason.BROWSER_CLOSED
                        if budget.used_requests >= budget.max_requests:
                            return CrawlEndReason.REQUEST_LIMIT
                        approved_links, approved_actions = await self._review_screen(page, origin)
                        budget = self._session.budget.snapshot()
                        if budget.used_requests >= budget.max_requests:
                            return CrawlEndReason.REQUEST_LIMIT
                        observed_paths = {link.path for _, batch in batches for link in batch if link is not None}
                        extra_links = tuple(link for link in approved_links if link.path not in observed_paths)
                        if extra_links:
                            batches.append((current_depth, extra_links))
                        actions.extendleft(reversed(approved_actions))
                        self._scheduled += len(approved_actions)
                    if not actions:
                        break
                    number, approval = actions.popleft()
                    action_depth = current_depth + 1
                    if action_depth > self._limits.max_depth:
                        return CrawlEndReason.DEPTH_LIMIT
                    if len(self._visits) >= self._limits.max_pages:
                        return CrawlEndReason.PAGE_LIMIT
                    budget = self._session.budget.snapshot()
                    if budget.stopped:
                        return CrawlEndReason.BROWSER_CLOSED
                    if budget.used_requests >= budget.max_requests:
                        return CrawlEndReason.REQUEST_LIMIT
                    action_links = await self._visit_action(page, number, approval, action_depth)
                    self._current_url = page.url
                    batches.append((action_depth, action_links))
                    action = self._actions[-1]
                    if action.outcome is PageOutcome.SUCCEEDED:
                        current_depth = action_depth
                    if action.outcome is PageOutcome.SUCCEEDED and approval.expected_document is not None:
                        seen.add(approval.expected_document)
                        reached_by_action.add(approval.expected_document)
                    if action.failure in {ActionFailure.AUTHENTICATION_REQUIRED, ActionFailure.UNEXPECTED_NAVIGATION}:
                        return CrawlEndReason.FAILED
            for source_depth, batch in batches:
                self._enqueue(batch, origin, self._crawl_urls, listed, seen, beyond_depth, source_depth, queue)
        if page.is_closed():
            return CrawlEndReason.BROWSER_CLOSED
        budget = self._session.budget.snapshot()
        if budget.used_requests >= budget.max_requests:
            return CrawlEndReason.REQUEST_LIMIT
        return CrawlEndReason.DEPTH_LIMIT if beyond_depth else CrawlEndReason.COMPLETED

    def _enqueue(self, links, origin, urls, listed, seen, beyond_depth, depth, queue) -> None:
        for link in links:
            self._links += 1
            if link is None:
                self._excluded += 1
                self._filtered_links += 1
                continue
            target = origin + link.path
            if target in seen or target in beyond_depth:
                self._duplicates += 1
            elif target not in urls:
                self._excluded += 1
                self._record_unapproved(link, listed)
            elif depth >= self._limits.max_depth:
                beyond_depth.add(target)
                self._depth_limited += 1
            else:
                seen.add(target)
                queue.append((target, depth + 1))
                self._scheduled += 1

    def _state_id(self, url: str, marker: str) -> str:
        return sha256(self._state_salt + f"{url}\x00{marker}".encode()).hexdigest()[:24]

    async def _observe_transition(self) -> None:
        # A mounted view can schedule its first API request after the load or
        # screen condition. Keep this window inside the existing visit timeout.
        window = min(0.5, self._limits.page_timeout / 2)
        try:
            async with asyncio.timeout(window):
                await asyncio.sleep(window / 2)
                await self._session.collector.wait_idle()
        except TimeoutError:
            pass

    async def _visit_action(self, page: Page, number: int, approval: ElementApproval,
                            depth: int) -> tuple[DomLink | None, ...]:
        started = datetime.now(UTC)
        blocked_before = self._session.blocked_navigations
        rejected_before = self._session.blocked_requests
        source = (approval.source_url, approval.source_id)
        expected = (approval.expected_url, approval.expected_id if approval.condition is None else
                    f"{approval.condition}:{approval.expected_text or (approval.row[7] if approval.condition is not ScreenCondition.URL else '')}")
        action = NavigationAction(
            action_id=uuid4(), action_type=NavigationActionType.ELEMENT, candidate_id=number,
            document_id=approval.document_id, element_id=approval.row[7], depth=depth,
            source_state=self._state_id(*source), expected_state=self._state_id(*expected),
            condition=approval.condition, execution_order=len(self._actions) + 1,
        )
        visit = PageVisit(sequence=len(self._visits) + 1, depth=depth, outcome=PageOutcome.IN_PROGRESS)
        self._visits.append(visit)
        self._actions.append(action.model_copy(update={"outcome": PageOutcome.IN_PROGRESS}))
        outcome = PageOutcome.FAILED
        failure = None
        condition_matched = False
        links = ()
        try:
            async with asyncio.timeout(self._limits.page_timeout):
                if expected in self._screen_states:
                    failure = ActionFailure.SOURCE_CHANGED
                else:
                    failure = await perform_element_action(self._session, page, approval)
                if failure is None:
                    condition_matched = True
                    await self._observe_transition()
                    if page.url != approval.expected_url:
                        failure = ActionFailure.UNEXPECTED_NAVIGATION
                    else:
                        links = await read_links(page, approval.origin)
                        if links is None or page.url != approval.expected_url:
                            failure, links = ActionFailure.UNEXPECTED_NAVIGATION, ()
                        else:
                            await self._inspect_actions(page, approval.origin)
                            self._screen_states.update((source, expected))
                            outcome = PageOutcome.SUCCEEDED
        except TimeoutError:
            outcome, failure = PageOutcome.TIMED_OUT, ActionFailure.EXPECTATION_TIMEOUT
        except asyncio.CancelledError:
            outcome, failure = PageOutcome.INTERRUPTED, ActionFailure.INTERRUPTED
            raise
        except (Error, RuntimeError, ValueError):
            outcome, failure = PageOutcome.FAILED, ActionFailure.BROWSER_ERROR
        finally:
            traffic = tuple(row for row in self._session.collector.records if row.timestamp >= started)
            authentication_signal = any(row.response_status_code == 401 for row in traffic)
            request_block_observed = self._session.blocked_requests > rejected_before
            if outcome is not PageOutcome.INTERRUPTED and authentication_signal and approval.condition is None:
                outcome, failure, links = PageOutcome.FAILED, ActionFailure.AUTHENTICATION_REQUIRED, ()
            elif outcome is not PageOutcome.INTERRUPTED and self._session.blocked_navigations > blocked_before:
                outcome, failure, links = PageOutcome.FAILED, ActionFailure.UNEXPECTED_NAVIGATION, ()
            self._visits[-1] = visit.model_copy(update={"outcome": outcome})
            self._actions[-1] = action.model_copy(update={
                "outcome": outcome, "failure": failure, "traffic_ids": tuple(row.traffic_id for row in traffic),
                "resulting_state": action.expected_state if outcome is PageOutcome.SUCCEEDED else None,
                "condition_matched": condition_matched, "authentication_signal": authentication_signal,
                "request_block_observed": request_block_observed,
            })
        return links

    async def _inspect_actions(self, page: Page, origin: str) -> None:
        stamp, rows, _ = await read_review(page, origin)
        approved = {(item.document_id, item.row[7]) for item in self._element_actions.values()}
        listed = set()
        if self._review_identity is not None:
            previous_stamp, previous = self._review_identity
            listed = {(previous_stamp, row[7]) for row in previous.values()}
        for row in rows:
            key = (stamp, row[7])
            if row[6] or key in approved or key in self._unapproved_actions:
                continue
            if len(self._unapproved_actions) >= MAX_APPROVED_PATHS:
                break
            self._unapproved_actions[key] = UnapprovedDiscovery(
                number=len(self._unapproved_actions) + 1, first_seen_visit=len(self._visits),
                previously_listed=key in listed,
            )
            self._unapproved_action_details.append(NavigationCandidate(
                number=len(self._unapproved_actions), path=None, label=clean_label(row[1]),
                accessible_name_hint=clean_label(row[2]), reasons=tuple(row[3]), navigation_type=row[4],
                context=row[5], approval_eligible=False, action_eligible=row[8] is not None,
            ))

    async def _visit(self, page: Page, url: str, depth: int, origin: str) -> tuple[DomLink | None, ...]:
        started = datetime.now(UTC)
        action = NavigationAction(action_id=uuid4(), action_type=NavigationActionType.URL, depth=depth,
                                  expected_state=self._state_id(url, "document"))
        visit = PageVisit(sequence=len(self._visits) + 1, depth=depth, outcome=PageOutcome.IN_PROGRESS)
        self._visits.append(visit)
        self._actions.append(action.model_copy(update={"outcome": PageOutcome.IN_PROGRESS}))
        outcome = PageOutcome.FAILED
        failure = ActionFailure.UNEXPECTED_NAVIGATION
        http_status = None
        try:
            async with asyncio.timeout(self._limits.page_timeout):
                if depth:
                    response = await self._session.navigate_for_crawl(url)
                    if response is None:
                        return ()
                    http_status = response.status
                    if not 200 <= http_status < 300:
                        failure = (ActionFailure.AUTHENTICATION_REQUIRED if http_status == 401
                                   else ActionFailure.HTTP_FAILURE)
                        return ()
                await page.wait_for_load_state("load", timeout=0)
                await self._observe_transition()
                if page.url != url:
                    return ()
                links = await read_links(page, origin)
                if links is None or page.url != url:
                    return ()
                await self._inspect_actions(page, origin)
                outcome = PageOutcome.SUCCEEDED
                failure = None
                return links
        except TimeoutError:
            outcome = PageOutcome.TIMED_OUT
            failure = ActionFailure.EXPECTATION_TIMEOUT
            return ()
        except asyncio.CancelledError:
            outcome = PageOutcome.INTERRUPTED
            failure = ActionFailure.INTERRUPTED
            raise
        except (Error, RuntimeError, ValueError):
            failure = ActionFailure.BROWSER_ERROR
            return ()
        finally:
            self._visits[-1] = visit.model_copy(update={"outcome": outcome, "http_status": http_status})
            self._actions[-1] = action.model_copy(update={
                "outcome": outcome, "failure": failure,
                "resulting_state": action.expected_state if outcome is PageOutcome.SUCCEEDED else None,
                "traffic_ids": tuple(row.traffic_id for row in self._session.collector.records if row.timestamp >= started),
            })
