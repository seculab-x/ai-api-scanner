"""Read a collector export and print an offline API discovery report."""

import argparse
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from app.schemas.traffic import TrafficRecord

from .engine import discover

TRAFFIC_ARRAY = TypeAdapter(list[TrafficRecord])
MAX_INPUT_BYTES = 8 * 1024 * 1024


def main() -> None:
    parser = argparse.ArgumentParser(description="수집 JSON에서 API 엔드포인트를 발견합니다.")
    parser.add_argument("input", type=Path, metavar="TRAFFIC_JSON")
    parser.add_argument("--json", action="store_true", help="관찰 근거를 포함한 JSON 결과를 표준 출력에 표시")
    args = parser.parse_args()

    try:
        with args.input.open("rb") as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
    except OSError:
        parser.exit(1, "수집 파일을 읽을 수 없습니다.\n")
    if len(raw) > MAX_INPUT_BYTES:
        parser.exit(1, "수집 파일이 입력 상한을 초과했습니다.\n")
    try:
        records = TRAFFIC_ARRAY.validate_json(raw)
    except ValidationError:
        parser.exit(1, "입력은 유효한 TrafficRecord JSON 배열이어야 합니다.\n")

    result = discover(records)
    if args.json:
        print(result.model_dump_json(indent=2))
        return

    summary = result.summary
    print(f"HTTP 기록 {summary.total_records}건 · API 후보 {summary.api_candidates}건")
    print(f"HTML 문서 {summary.html_documents}건 · 정적 리소스 {summary.static_resources}건 · 미분류 {summary.unclassified}건")
    print(f"고유 API {summary.unique_endpoints}개 · 중복 API 후보 {summary.duplicates_removed}건")
    for endpoint in result.endpoints:
        print(f"{endpoint.method} {endpoint.origin}{endpoint.normalized_path} ({endpoint.observation_count}회)")


if __name__ == "__main__":
    main()
