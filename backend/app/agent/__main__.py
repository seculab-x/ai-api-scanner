"""Run the agent against local, sanitized exports."""

import argparse
import asyncio
from pathlib import Path
from uuid import UUID

from pydantic import TypeAdapter, ValidationError

from app.discovery import discover
from app.schemas.agent import ProviderKind
from app.schemas.discovery import DiscoveryResult
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import ExpectedAccessPolicy, ObservedEvidence, ValidationReport

from .budget import AgentBudget, AgentLimits
from .context import build_context
from .orchestrator import analyze
from .providers.base import AgentError
from .providers.mock import MockProvider

EXPORT_DIRECTORY = Path(__file__).resolve().parents[2] / "artifacts" / "agent"
MAX_INPUT_BYTES = 16 * 1024 * 1024


def _read(path: Path, adapter: TypeAdapter):
    with path.open("rb") as stream:
        value = stream.read(MAX_INPUT_BYTES + 1)
    if len(value) > MAX_INPUT_BYTES:
        raise AgentError("agent input file exceeds the size limit")
    return adapter.validate_json(value)


async def _run(args):
    limit_fields = {name: getattr(args, name) for name in AgentLimits.model_fields
                    if hasattr(args, name)}
    limits = AgentLimits.model_validate(limit_fields)
    traffic = _read(args.traffic, TypeAdapter(tuple[TrafficRecord, ...])) if args.traffic else ()
    inventory = _read(args.inventory, TypeAdapter(DiscoveryResult)) if args.inventory else discover(traffic)
    policies = _read(args.policies, TypeAdapter(tuple[ExpectedAccessPolicy, ...])) if args.policies else ()
    evidence = _read(args.evidence, TypeAdapter(tuple[ObservedEvidence, ...])) if args.evidence else ()
    validation = _read(args.validation, TypeAdapter(ValidationReport)) if args.validation else None
    context = build_context(
        inventory, scan_id=args.scan_id, traffic=traffic, policies=policies, evidence=evidence,
        validation=validation, max_context_bytes=limits.max_context_bytes,
    )
    budget = AgentBudget(limits)
    if args.provider == ProviderKind.MOCK:
        return await analyze(context, MockProvider(), budget)

    from .providers.openai import OpenAIProvider

    provider = OpenAIProvider(args.model, timeout=limits.model_timeout)
    try:
        return await analyze(context, provider, budget)
    finally:
        await provider.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="수집된 API 및 검증 결과의 읽기 전용 분석")
    parser.add_argument("--traffic", type=Path, help="정제 TrafficRecord JSON 배열")
    parser.add_argument("--inventory", type=Path, help="DiscoveryResult JSON")
    parser.add_argument("--policies", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--validation", type=Path)
    parser.add_argument("--scan-id", type=UUID)
    parser.add_argument("--provider", choices=list(ProviderKind), default=ProviderKind.MOCK)
    parser.add_argument("--model")
    parser.add_argument("--max-model-calls", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--max-tool-calls", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--max-loops", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--max-context-bytes", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--max-tool-result-bytes", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--max-output-tokens", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--total-token-budget", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--model-timeout", type=float, default=argparse.SUPPRESS)
    parser.add_argument("--max-retries", type=int, default=argparse.SUPPRESS)
    parser.add_argument("--input-price-per-million-usd", default=argparse.SUPPRESS)
    parser.add_argument("--output-price-per-million-usd", default=argparse.SUPPRESS)
    parser.add_argument("--export", action="store_true", help="Git 제외 경로에 정제 JSON 저장")
    args = parser.parse_args()
    if args.traffic is None and args.inventory is None:
        parser.error("--traffic 또는 --inventory가 필요합니다.")
    if args.provider == ProviderKind.MOCK and args.model is not None:
        parser.error("--model은 OpenAI 공급자에서만 사용할 수 있습니다.")

    try:
        report = asyncio.run(_run(args))
        if args.export:
            EXPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)
            path = EXPORT_DIRECTORY / f"{report.analysis_id}.json"
            with path.open("x", encoding="utf-8") as stream:
                stream.write(report.model_dump_json(indent=2) + "\n")
            print(f"정제 결과 저장 · {path}")
    except AgentError as error:
        parser.exit(1, f"분석 중단 · {error}\n")
    except (OSError, ValidationError, ValueError, ImportError):
        parser.exit(1, "입력 형식, 환경 설정 또는 의존성을 확인해 주세요.\n")
    except KeyboardInterrupt:
        parser.exit(130, "분석을 중지했습니다.\n")

    label = "Mock 시뮬레이션" if report.provider is ProviderKind.MOCK else "OpenAI 분석"
    print(f"{label} · 모델 {report.model_name} · 엔드포인트 {len(report.endpoints)}개")
    usage = report.usage
    print(f"모델 호출 {usage.model_calls}회 · 도구 호출 {usage.tool_calls}회 · 사용량 {usage.reported.total_tokens} 토큰")
    if usage.estimated_cost_usd is not None:
        print(f"설정 단가 기준 추정 비용 {usage.estimated_cost_usd} USD")
    for row in report.endpoints:
        states = ", ".join(item.status for item in row.existing_validation) or "-"
        print(f"{row.endpoint.method} {row.endpoint.normalized_path} · 가설 {len(row.hypotheses)}건 · 기존 판정 {states}")


if __name__ == "__main__":
    main()
