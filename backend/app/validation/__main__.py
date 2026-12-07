"""Load sanitized JSON inputs and print an offline case validation report."""

import argparse
from pathlib import Path
from uuid import uuid4

from pydantic import TypeAdapter, ValidationError

from app.schemas.discovery import DiscoveryResult
from app.schemas.traffic import TrafficRecord
from app.schemas.validation import ExpectedAccessPolicy, ObservedEvidence

from .engine import validate

EXPORT_DIRECTORY = Path(__file__).resolve().parents[2] / "artifacts" / "validation"
MAX_INPUT_BYTES = 16 * 1024 * 1024


def _read(path: Path, adapter: TypeAdapter):
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("input size exceeded")
    return adapter.validate_json(raw)


def _export(report) -> Path:
    EXPORT_DIRECTORY.mkdir(parents=True, exist_ok=True)
    destination = EXPORT_DIRECTORY / f"validation-{uuid4()}.json"
    with destination.open("x", encoding="utf-8") as stream:
        stream.write(report.model_dump_json(indent=2) + "\n")
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description="기대 정책과 운영자 관찰 증거를 오프라인으로 비교합니다.")
    parser.add_argument("inventory", type=Path)
    parser.add_argument("policies", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--traffic", type=Path, help="원 관찰과 개별 상태를 대조할 정제된 트래픽 JSON")
    parser.add_argument("--export", action="store_true", help="Git 제외 경로에 정제 JSON 저장")
    args = parser.parse_args()

    try:
        inventory = _read(args.inventory, TypeAdapter(DiscoveryResult))
        policies = _read(args.policies, TypeAdapter(list[ExpectedAccessPolicy]))
        evidence = _read(args.evidence, TypeAdapter(list[ObservedEvidence]))
        traffic = _read(args.traffic, TypeAdapter(list[TrafficRecord])) if args.traffic else None
        report = validate(inventory, policies, evidence, traffic=traffic)
        destination = _export(report) if args.export else None
    except (OSError, ValidationError, ValueError):
        parser.exit(1, "입력 형식 또는 파일 접근을 확인해 주세요.\n")

    print(f"전체 평가 사례 {report.total_cases}건")
    print(" · ".join(f"{key.value} {count}건" for key, count in report.status_counts.items()))
    for category, counts in report.category_counts.items():
        print(f"{category.value} " + " · ".join(f"{key.value} {count}건" for key, count in counts.items()))
    for item in report.findings:
        reasons = ", ".join(reason.value for reason in item.decision_reasons)
        missing = ", ".join(reason.value for reason in item.missing_evidence) or "-"
        sources = ", ".join(source.value for source in item.evidence_sources) or "-"
        print(f"{item.case_id} {item.category.value} {item.status.value} · 출처 {sources}")
        print(f"  판단 근거 {reasons} · 부족한 증거 {missing}")
    if destination is not None:
        print(f"정제 결과 저장 · {destination}")


if __name__ == "__main__":
    main()
