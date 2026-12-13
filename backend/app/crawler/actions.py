"""Execution of individually approved, same-document navigation actions."""

import asyncio
from dataclasses import dataclass

from playwright.async_api import Page

from app.schemas.crawl import ActionFailure, ScreenCondition

from .candidates import ElementLocator, read_review
from .browser import BrowserSession


@dataclass(frozen=True)
class ElementApproval:
    document_id: float
    row: list
    origin: str
    source_url: str
    expected_url: str
    source_id: str = ""
    expected_id: str = ""
    locator: ElementLocator | None = None
    condition: ScreenCondition | None = None
    expected_text: str = ""

    @property
    def expected_document(self) -> str | None:
        if self.expected_url != self.source_url and "#" not in self.expected_url:
            return self.expected_url
        return None


def marker(page: Page, element_id: str):
    return page.locator(f'[id="{element_id}"]')


async def matches_condition(page: Page, approval: ElementApproval) -> bool:
    condition = approval.condition
    if condition is ScreenCondition.URL:
        return page.url == approval.expected_url
    if condition in {ScreenCondition.SELECTED, ScreenCondition.CURRENT, ScreenCondition.EXPANDED}:
        element = approval.locator.resolve(page)
        if await element.count() != 1 or not await element.is_visible():
            return False
        value = await element.get_attribute(f"aria-{condition.value}", timeout=250)
        return value in {"true", "page", "step", "location", "date", "time"} if condition is ScreenCondition.CURRENT else value == "true"
    if condition is ScreenCondition.CONTENT:
        target = page.get_by_role("main").get_by_text(approval.expected_text, exact=True)
    elif condition in {ScreenCondition.HEADING, ScreenCondition.PANEL, ScreenCondition.DIALOG}:
        role = "tabpanel" if condition is ScreenCondition.PANEL else condition.value
        target = page.get_by_role(role, name=approval.expected_text, exact=True)
    else:
        target = marker(page, approval.expected_id)
    return await target.count() == 1 and await target.is_visible()


async def perform_element_action(session: BrowserSession, page: Page, approval: ElementApproval) -> ActionFailure | None:
    if page.url != approval.source_url or await matches_condition(page, approval):
        return ActionFailure.SOURCE_CHANGED
    if approval.source_id:
        source = marker(page, approval.source_id)
        if (await source.count() != 1 or not await source.is_visible()
                or await marker(page, approval.expected_id).count() > 1):
            return ActionFailure.SOURCE_CHANGED
    stamp, rows, _ = await read_review(page, approval.origin)
    element = approval.locator.resolve(page) if approval.locator else marker(page, approval.row[8])
    if stamp != approval.document_id or approval.row not in rows or await element.count() != 1:
        return ActionFailure.ELEMENT_CHANGED
    handle = await element.element_handle(timeout=500)
    if handle is None:
        return ActionFailure.ELEMENT_CHANGED
    try:
        matches = await handle.evaluate(
            """(node, id) => node.isConnected && node.ownerDocument === document
                && window[Symbol.for('local-navigation-review')]?.nodes.get(node) === id
                && !node.form && !node.isContentEditable && !node.closest('form, [inert], [aria-disabled=true]')
                && !node.matches(':disabled')""",
            approval.row[7],
        )
        if not matches or not await handle.is_visible() or not await handle.is_enabled():
            return ActionFailure.ELEMENT_CHANGED
        if page.url != approval.source_url:
            return ActionFailure.SOURCE_CHANGED
        with session.expect_crawl_document(approval.expected_document):
            await handle.click(no_wait_after=True, timeout=500)
            while True:
                if page.url not in {approval.source_url, approval.expected_url}:
                    return ActionFailure.UNEXPECTED_NAVIGATION
                if page.url == approval.expected_url and await matches_condition(page, approval):
                    if approval.expected_document is None and await page.evaluate("performance.timeOrigin") != approval.document_id:
                        return ActionFailure.UNEXPECTED_NAVIGATION
                    return None
                await asyncio.sleep(0.05)
    finally:
        await handle.dispose()
