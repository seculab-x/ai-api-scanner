"""Run the agent against local, sanitized exports."""

import argparse
import asyncio
import sys
from pathlib import Path
from uuid import UUID

from pydantic import TypeAdapter, ValidationError

from app.discovery import discover
from app.schemas.agent import ActivityReason, FunctionFamily, ProviderKind
from app.schemas.independent import IndependentAnalysisResult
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


async def _run(args, budget: AgentBudget):
    traffic = _read(args.traffic, TypeAdapter(tuple[TrafficRecord, ...])) if args.traffic else ()
    inventory = _read(args.inventory, TypeAdapter(DiscoveryResult)) if args.inventory else discover(traffic)
    policies = _read(args.policies, TypeAdapter(tuple[ExpectedAccessPolicy, ...])) if args.policies else ()
    evidence = _read(args.evidence, TypeAdapter(tuple[ObservedEvidence, ...])) if args.evidence else ()
    validation = _read(args.validation, TypeAdapter(ValidationReport)) if args.validation else None
    labels = _read(args.function_labels, TypeAdapter(dict[str, FunctionFamily])) if args.function_labels else None
    context = build_context(
        inventory, scan_id=args.scan_id, traffic=traffic, policies=policies, evidence=evidence,
        validation=validation, function_labels=labels, max_context_bytes=budget.limits.max_context_bytes,
    )
    budget.scan_id = context.scan_id
    if args.provider == ProviderKind.MOCK:
        return await analyze(context, MockProvider(), budget, independent=args.independent)

    from .providers.openai import OpenAIProvider

    provider = OpenAIProvider(args.model, timeout=budget.limits.model_timeout)
    try:
        return await analyze(context, provider, budget, independent=args.independent)
    finally:
        await provider.close()


def _export(name: str, report) -> None:
    EXPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)
    path = EXPORT_DIRECTORY / name
    with path.open("x", encoding="utf-8") as stream:
        stream.write(report.model_dump_json(indent=2) + "\n")
    print(f"정제 결과 저장 · {path}")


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
    parser.add_argument("--independent", action="store_true", help="규칙 기준선과 독립 AI 제안을 비교")
    parser.add_argument("--function-labels", type=Path, help="엔드포인트 별칭별 승인 기능 분류 JSON")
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
    parser.add_argument("--activity", action="store_true", help="정제 실행 이벤트 JSON을 표준 오류로 출력")
    args = parser.parse_args()
    if args.traffic is None and args.inventory is None:
        parser.error("--traffic 또는 --inventory가 필요합니다.")
    if args.provider == ProviderKind.MOCK and args.model is not None:
        parser.error("--model은 OpenAI 공급자에서만 사용할 수 있습니다.")

    kind = ProviderKind(args.provider)
    budget = None
    report = None
    status = 0
    reason = ActivityReason.COMPLETED
    try:
        limit_fields = {name: getattr(args, name) for name in AgentLimits.model_fields if hasattr(args, name)}
        budget = AgentBudget(AgentLimits.model_validate(limit_fields))
        budget.scan_id = args.scan_id
        budget.start()
        report = asyncio.run(_run(args, budget))
    except AgentError as error:
        status, reason = 1, error.reason
    except (KeyboardInterrupt, asyncio.CancelledError):
        status, reason = 130, ActivityReason.CANCELLED
    except (OSError, ValidationError, ValueError, ImportError):
        status, reason = 1, ActivityReason.INVALID_CONFIGURATION_OR_INPUT
    except Exception:
        status, reason = 1, ActivityReason.INTERNAL_ERROR

    if budget is None:
        budget = AgentBudget(AgentLimits())
        budget.scan_id = args.scan_id
    budget.finish(reason)
    activity = budget.activity_log(kind)
    usage = activity.usage
    if args.activity:
        print(activity.model_dump_json(exclude_none=True), file=sys.stderr)
    if args.export:
        try:
            if status:
                _export(f"{activity.analysis_id}.activity.json", activity)
            else:
                _export(f"{activity.analysis_id}.json", report)
        except OSError:
            print("정제 결과 파일을 저장할 수 없습니다.", file=sys.stderr)
            status = status or 1
    counts = (f"모델 호출 {usage.model_calls}회 · 도구 요청 {usage.tool_requests}회 · "
              f"도구 실행 {usage.tool_executions}회 · 사용량 {usage.reported.total_tokens} 토큰")
    if report is None:
        parser.exit(status, f"분석 중단 · {activity.events[-1].reason} · {counts}\n")

    label = "Mock 시뮬레이션" if report.provider is ProviderKind.MOCK else "OpenAI 분석"
    print(f"{label} · 모델 {report.model_name} · 엔드포인트 {len(report.endpoints)}개")
    print(counts)
    if isinstance(report, IndependentAnalysisResult):
        for row in report.comparison.metrics:
            print(f"{row.category} · 규칙 {row.baseline} · 독립 제안 {row.proposed} · "
                  f"검증 채택 {row.accepted} · 보류 {row.held} · 제외 {row.excluded}")
    if usage.estimated_cost_usd is not None:
        print(f"설정 단가 기준 추정 비용 {usage.estimated_cost_usd} USD")
    else:
        print(f"비용 미산출 · {', '.join(usage.cost_unavailable_reasons)}")
    for row in report.endpoints:
        states = ", ".join(item.status for item in row.existing_validation) or "-"
        print(f"{row.endpoint.method} {row.endpoint.normalized_path} · 가설 {len(row.hypotheses)}건 · 기존 판정 {states}")
    if status:
        parser.exit(status)


if __name__ == "__main__":
    main()
