"""Headed local-traffic collection without a web dashboard."""

import argparse
import asyncio
import logging
import threading
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from playwright.async_api import Error

from app.guardrails.policy import HttpMethodPolicy
from app.guardrails.scope import TargetScope
from app.schemas.security import Decision

from .browser import BrowserSession
from .collector import MAX_BODY_BYTES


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


async def controls(session: BrowserSession, actions: list[tuple[str, str]]) -> None:
    commands = asyncio.Queue()
    threading.Thread(
        target=_read_controls, args=(asyncio.get_running_loop(), commands), daemon=True,
    ).start()
    while True:
        command = (await commands.get()).split()
        if command == ["stop"]:
            session.stop()
            return
        if len(command) == 2 and command[0] == "allow":
            try:
                index = int(command[1])
            except ValueError:
                index = 0
            if 1 <= index <= len(actions) and session.arm_manual_action(*actions[index - 1]):
                print("20초 동안 지정 동작의 다음 요청 1회를 허용합니다.", flush=True)
                continue
        print("사용 가능한 명령은 stop 또는 allow <번호>입니다.", flush=True)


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
    )
    try:
        async with session:
            await session.open(args.url)
            print("수동 탐색을 시작합니다. 종료하려면 창을 닫거나 stop을 입력하세요.", flush=True)
            for index, (method, _) in enumerate(args.manual_action, 1):
                print(f"등록 동작 {index} ({method}) · allow {index}", flush=True)
            task = asyncio.create_task(controls(session, args.manual_action))
            try:
                await session.wait_closed()
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
    finally:
        records = session.collector.records
        budget = session.budget.snapshot()
        print(f"요청 예약 {budget.used_requests}건 · 수집 {len(records)}건 · 저장 생략 {session.collector.dropped}건")
        for item in records:
            status = item.response_status_code or "-"
            print(f"{item.method:7} {item.resource_type:12} {status} {item.collection_status.value}")
        if args.export and records:
            print(f"정제 결과 저장 · {session.collector.export()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="명시적으로 허가된 로컬 서비스의 브라우저 요청 수집")
    parser.add_argument("url", help="허가된 시작 URL")
    parser.add_argument("--scan-id", type=UUID, default=uuid4(), help="점검 UUID")
    parser.add_argument("--max-requests", type=int, default=100, choices=range(1, 501), metavar="1..500")
    parser.add_argument("--max-body-bytes", type=int, default=4096, choices=range(MAX_BODY_BYTES + 1),
                        metavar=f"0..{MAX_BODY_BYTES}")
    parser.add_argument("--manual-action", type=parse_action, action="append", default=[], metavar="METHOD=URL")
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
