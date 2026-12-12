"""Render the same local report as escaped HTML or offline Chromium PDF."""

from collections import Counter
from pathlib import Path
import asyncio

from jinja2 import Environment, FileSystemLoader, select_autoescape
from playwright.async_api import async_playwright

from .web_findings import Severity, Verdict


TEMPLATES = Environment(
    loader=FileSystemLoader(Path(__file__).with_name("templates")),
    autoescape=select_autoescape(("html",)),
)
VERDICT_LABELS = {
    "unreviewed": "미검토", "vulnerable": "취약", "healthy": "양호",
    "false_positive": "오탐", "deferred": "판단 보류",
}
CATEGORIES = {"MISSING_AUTHENTICATION": "Missing Authentication", "BOLA": "BOLA / IDOR", "BFLA": "BFLA"}
SOURCES = {"accepted": "채택", "held": "보류", "excluded": "제외"}
GUIDANCE = {
    "MISSING_AUTHENTICATION": "보호가 필요한 기능의 서버 인증 경계를 검토하세요.",
    "BOLA": "서버에서 요청 주체의 객체별 접근 권한을 확인하세요.",
    "BFLA": "기능별 허용 역할을 정의하고 서버에서 실행 권한을 확인하세요.",
}


def render_report(scan: dict, findings: list[dict]) -> str:
    result = scan.get("result") or {}
    decisions = Counter(item["review"]["verdict"] for item in findings)
    confirmed = Counter(item["review"]["severity"] for item in findings
                        if item["review"]["verdict"] == Verdict.VULNERABLE)
    return TEMPLATES.get_template("scan_report.html").render(
        scan=scan, inventory=result.get("inventory", []), findings=findings, decisions=decisions,
        confirmed=confirmed, severities=tuple(Severity), labels=VERDICT_LABELS, categories=CATEGORIES,
        sources=SOURCES, guidance=GUIDANCE, usage=(scan.get("usage") or {}).get("reported") or {},
        provider={"mock": "Mock", "openai": "OpenAI"}.get(scan.get("provider"), "기록 없음"),
    )


async def render_pdf(html: str) -> bytes:
    async with asyncio.timeout(25), async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True, chromium_sandbox=True, args=[
            "--disable-background-networking", "--disable-quic", "--no-pings",
            "--host-resolver-rules=MAP * ~NOTFOUND", "--proxy-server=http://127.0.0.1:0",
            "--proxy-bypass-list=<-loopback>",
        ])
        try:
            context = await browser.new_context(offline=True, java_script_enabled=False, service_workers="block")
            await context.route("**/*", lambda route: route.abort())
            await context.route_web_socket("**/*", lambda socket: socket.close())
            page = await context.new_page()
            await page.set_content(html, wait_until="load")
            return await page.pdf(prefer_css_page_size=True, print_background=True, display_header_footer=True,
                                  header_template="<span></span>",
                                  footer_template='<div style="font-size:9px;width:100%;text-align:right;padding-right:14mm">'
                                                  '<span class="pageNumber"></span> / <span class="totalPages"></span></div>')
        finally:
            await browser.close()
