"""Headed local-traffic collection without a web dashboard."""

import argparse
import asyncio
import logging
import threading
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from playwright.async_api import Error, Page

from app.guardrails.policy import HttpMethodPolicy
from app.guardrails.scope import TargetScope
from app.schemas.crawl import CrawlLimits, CrawlStatus, ScreenCondition
from app.schemas.security import Decision

from .browser import BrowserSession
from .collector import MAX_BODY_BYTES
from .crawl import AuthenticatedCrawler


def parse_action(value: str) -> tuple[str, str]:
    method, separator, url = value.partition("=")
    if not separator or not method or not url:
        raise argparse.ArgumentTypeError("METHOD=URL 형식이 필요합니다.")
    return method, url


def _read_controls(loop: asyncio.AbstractEventLoop, commands: asyncio.Queue) -> None:
    while not loop.is_closed():
        try:
            line = input().strip()
        except (EOFError, OSError):
            return
        try:
            loop.call_soon_threadsafe(commands.put_nowait, line)
        except RuntimeError:
            return


async def controls(session: BrowserSession, page: Page, actions: list[tuple[str, str]],
                   crawler: AuthenticatedCrawler) -> None:
    commands = asyncio.Queue()
    threading.Thread(
        target=_read_controls, args=(asyncio.get_running_loop(), commands), daemon=True,
    ).start()
    review = None
    while True:
        command = (await commands.get()).split()
        if command == ["stop"]:
            crawler.stop()
            session.stop()
            return
        if command == ["candidates"]:
            try:
                review = await crawler.discover_candidates(page)
            except (RuntimeError, ValueError):
                print("현재 탭에서 후보를 읽을 수 없습니다. 로그인 후 조회 페이지에서 다시 시도하세요.", flush=True)
            else:
                for candidate in review.candidates:
                    label = candidate.label or candidate.accessible_name_hint or "(이름 없음)"
                    suffix = ("" if candidate.approval_eligible else " · 동작 승인 가능"
                              if candidate.action_eligible else " · 관찰 전용")
                    details = f" · {candidate.navigation_type}/{candidate.context} · {', '.join(candidate.reasons)}"
                    print(f"{candidate.number:>3} · {candidate.path or '-'} · {label}{suffix}"
                          f"{details if candidate.reasons else ''}")
                    if candidate.identification:
                        print(f"      {candidate.identification} · 조건 {', '.join(candidate.conditions)}")
                if review.additional_paths_omitted:
                    print("후보 수 한도에 도달했습니다.")
                print("조회용으로 확인한 번호를 approve <번호 ...>로 승인하세요.", flush=True)
            continue
        if command and command[0] == "approve-condition":
            try:
                if review is None or len(command) < 3:
                    raise ValueError("invalid action approval")
                crawler.approve_condition_action(
                    page, review.review_id, int(command[1]), ScreenCondition(command[2]), " ".join(command[3:]),
                )
            except (RuntimeError, ValueError):
                print("사용법 · approve-condition <번호> <조건> [정확한 값]", flush=True)
            else:
                print("조회 동작과 기대 화면 조건을 승인했습니다.", flush=True)
            continue
        if command and command[0] == "approve-action":
            try:
                if review is None or len(command) not in (4, 5):
                    raise ValueError("invalid action approval")
                crawler.approve_action(page, review.review_id, int(command[1]), command[2], command[3],
                                       command[4] if len(command) == 5 else None)
            except (RuntimeError, ValueError):
                print("사용법 · approve-action <후보 번호> <출발 DOM ID> <기대 DOM ID> [승인 경로]", flush=True)
            else:
                print("조회 동작을 승인했습니다.", flush=True)
            continue
        if command == ["actions"]:
            for action in crawler.status().actions:
                print(f"{action.action_type} · 후보 {action.candidate_id or '-'} · "
                      f"{action.outcome or '-'} · {action.failure or '-'} · 조건 {action.condition or '-'} "
                      f"일치 {action.condition_matched} · 요청 차단 {action.request_block_observed} · "
                      f"인증 신호 {action.authentication_signal}", flush=True)
            continue
        if command and command[0] == "approve":
            try:
                if review is None:
                    raise ValueError("no candidate review")
                selected = crawler.approve_candidates(page, review.review_id, tuple(int(item) for item in command[1:]))
            except (RuntimeError, ValueError):
                print("승인할 수 없습니다. candidates로 현재 목록을 확인하고 유효한 번호를 입력하세요.", flush=True)
            else:
                print(f"후보 {len(selected)}개를 승인했습니다. crawl을 입력하면 탐색합니다.", flush=True)
            continue
        if command == ["unapproved"]:
            candidates = crawler.unapproved_candidates()
            for candidate in candidates:
                print(f"{candidate.number:>3} · {candidate.path} · {candidate.label or '(이름 없음)'}")
            for candidate in crawler.unapproved_action_candidates():
                print(f"미승인 동작 {candidate.number} · {candidate.navigation_type} · "
                      f"{candidate.label or candidate.accessible_name_hint or '(이름 없음)'}")
            print(f"기록된 미승인 후보 {len(candidates)}개", flush=True)
            continue
        if command == ["crawl"]:
            try:
                await crawler.start_reviewed(page)
            except (RuntimeError, ValueError):
                print("자동 탐색을 시작할 수 없습니다. 현재 페이지를 승인하거나 --crawl-path로 등록하세요.", flush=True)
            else:
                print("자동 탐색을 시작합니다. 중지하려면 stop을 입력하세요.", flush=True)
            continue
        if len(command) == 2 and command[0] == "allow":
            try:
                index = int(command[1])
            except ValueError:
                index = 0
            if 1 <= index <= len(actions) and session.arm_manual_action(*actions[index - 1]):
                print("20초 동안 지정 동작의 다음 요청 1회를 허용합니다.", flush=True)
                continue
        print("명령 · candidates, approve, approve-condition, approve-action, actions, crawl, unapproved, stop, allow",
              flush=True)


def _print_progress(status: CrawlStatus) -> None:
    print(f"자동 탐색 · 방문 {status.visited_pages} · 링크 {status.discovered_links} · "
          f"중복 {status.duplicate_links} · 정책 제외 {status.excluded_links} · "
          f"미승인 후보 {len(status.unapproved_discoveries)} · 요청 수집 {status.collected_requests}",
          flush=True)


async def _monitor(crawler: AuthenticatedCrawler) -> None:
    previous = None
    while True:
        status = crawler.status()
        if status.started_at is not None and status != previous:
            _print_progress(status)
            previous = status
        await asyncio.sleep(0.25)


async def run(args) -> None:
    # Validate the full URL before deriving its origin. User input never enters logs.
    parts = urlsplit(args.url)
    scope = TargetScope([f"{parts.scheme}://{parts.netloc}"])
    if scope.check_url(args.url).decision is Decision.DENY:
        raise ValueError("invalid start URL")
    if any(scope.check_url(url).decision is Decision.DENY for _, url in args.manual_action):
        raise ValueError("manual action is outside the approved origin")
    policy = HttpMethodPolicy(args.manual_action)
    session = BrowserSession(
        scan_id=args.scan_id, scope=scope, method_policy=policy,
        max_requests=args.max_requests, max_body_bytes=args.max_body_bytes,
        manual_collection=True,
    )
    limits = CrawlLimits(max_depth=args.crawl_depth, max_pages=args.crawl_pages, page_timeout=args.crawl_page_timeout,
                         total_timeout=args.crawl_timeout)
    crawler = AuthenticatedCrawler(session, tuple(args.crawl_path), limits)
    crawl_status = None
    try:
        async with session:
            page = await session.open(args.url)
            print("수동 탐색을 시작합니다. 종료하려면 창을 닫거나 stop을 입력하세요.", flush=True)
            print("이 탭에서 로그인한 뒤 candidates를 입력하면 조회 후보를 선택할 수 있습니다.", flush=True)
            if args.crawl_path:
                print("이 탭에서 로그인하고 승인된 조회 페이지를 연 뒤 crawl을 입력하세요.", flush=True)
            for index, (method, _) in enumerate(args.manual_action, 1):
                if method == "POST":
                    print(f"등록 동작 {index} (POST) · 수동 수집에서 자동 허용", flush=True)
                else:
                    print(f"등록 동작 {index} ({method}) · allow {index}", flush=True)
            task = asyncio.create_task(controls(session, page, args.manual_action, crawler))
            monitor = asyncio.create_task(_monitor(crawler))
            try:
                await session.wait_closed()
            except asyncio.CancelledError:
                crawler.stop()
                raise
            finally:
                task.cancel()
                monitor.cancel()
                await asyncio.gather(task, monitor, return_exceptions=True)
                if crawler.status().started_at is not None:
                    crawl_status = (await crawler.wait_result()).status
    finally:
        records = session.collector.records
        budget = session.budget.snapshot()
        print(f"요청 예약 {budget.used_requests}건 · 수집 {len(records)}건 · 저장 생략 {session.collector.dropped}건")
        for item in records:
            http_status = item.response_status_code or "-"
            print(f"{item.method:7} {item.resource_type:12} {http_status} {item.collection_status.value}")
        if crawl_status is not None:
            print(crawl_status.model_dump_json())
        if args.export and (records or crawl_status is not None):
            destination = session.collector.export()
            print(f"정제 결과 저장 · {destination}")
            if crawl_status is not None:
                crawl_path = destination.with_suffix(".crawl.json")
                with crawl_path.open("x", encoding="utf-8") as stream:
                    stream.write(crawl_status.model_dump_json(indent=2) + "\n")
                print(f"자동 탐색 기록 저장 · {crawl_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="명시적으로 허가된 로컬 서비스의 브라우저 요청 수집")
    parser.add_argument("url", help="허가된 시작 URL")
    parser.add_argument("--scan-id", type=UUID, default=uuid4(), help="점검 UUID")
    parser.add_argument("--max-requests", type=int, default=100, choices=range(1, 501), metavar="1..500")
    parser.add_argument("--max-body-bytes", type=int, default=4096, choices=range(MAX_BODY_BYTES + 1),
                        metavar=f"0..{MAX_BODY_BYTES}")
    parser.add_argument("--manual-action", type=parse_action, action="append", default=[], metavar="METHOD=URL")
    parser.add_argument("--crawl-path", action="append", default=[], metavar="/PATH", help="확인한 조회 페이지 경로")
    parser.add_argument("--crawl-depth", type=int, default=2, help="시작 페이지 기준 최대 링크 깊이")
    parser.add_argument("--crawl-pages", type=int, default=20, help="시작 페이지를 포함한 최대 방문 수")
    parser.add_argument("--crawl-page-timeout", type=float, default=8, help="페이지별 제한 시간(초)")
    parser.add_argument("--crawl-timeout", type=float, default=60, help="자동 탐색 전체 제한 시간(초)")
    parser.add_argument("--export", action="store_true", help="정제 JSON 저장")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return
    except (Error, OSError, RuntimeError, ValueError):
        parser.exit(1, "브라우저 시작 또는 수집에 실패했습니다. 로컬 URL, 설정과 Chromium 설치를 확인하세요.\n")


if __name__ == "__main__":
    main()
