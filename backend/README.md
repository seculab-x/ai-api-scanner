# Security Guardrails Foundation

Python 3.12와 기존 `ai-api-scanner` Conda 환경에서 실행한다. 런타임 정책 모델에 Pydantic을, 테스트에 pytest를 사용한다.

```powershell
conda activate ai-api-scanner
Set-Location backend
python -m pytest -q
```

## 호출 계약

1. 운영자가 허가한 Origin으로 `TargetScope(["http://127.0.0.1:8001"])`를 구성한다. 기본 구성은 빈 목록이다. 예시 Origin은 VulnBank에 해당하며 모듈에는 특정 서비스나 경로가 내장되지 않는다.
2. `check_url(url)`로 요청 URL을 검증한다. `check_redirect(source_url, location)`은 상대 경로도 해석하며 출발지와 목적지 모두를 검사한다. 다음 홉을 따라가기 전에 매번 적용한다. HTTP(S), 명시적으로 허용된 IPv4·IPv6 루프백 리터럴, 포트를 검증한다. 이름 기반 호스트와 URL 인증정보, 프래그먼트는 거부한다. 기본 포트는 스킴별로 정규화한다.
3. `HttpMethodPolicy.check(method, mode=..., url=...)`로 메서드를 검사한다. GET·HEAD·OPTIONS를 읽기 전용으로 분류하며 서버 구현의 부작용은 판별하지 않는다. 자동 탐색은 검토된 읽기 전용 경로로 제한해야 한다. 수동 상태 변경은 운영자 요청일 때만 `ExplorationMode.MANUAL`을 전달하고 `manual_actions`에 등록된 정확한 메서드·Origin·경로와 일치해야 한다. 쿼리가 있는 수동 상태 변경은 차단한다. 리다이렉트나 페이지 스크립트에 사용자 동작의 권한을 상속하지 않는다. 메서드 허용과 별도로 Origin 검증은 필수다.
4. 범위와 메서드를 통과한 요청은 점검별 `RequestBudget.try_reserve()`로 전송 직전 슬롯을 예약한다. `stop()`은 이후 예약을 거부하고 `snapshot()`은 사용량·상한·중지 상태를 제공한다. 예약은 한 프로세스 안에서 원자적이며 실패한 전송도 예약으로 계산한다.
5. `record_decision(scan_id, result)`는 서버가 발급한 UUID와 구조화된 판정을 받아 고정 필드만 INFO JSON 로그로 기록한다. 호스트 애플리케이션이 로깅 출력 및 저장을 설정한다. 각 판정의 `decision`과 `reason`을 검사하고 거부 시 요청을 진행하지 않는다.

## 마스킹 범위

`mask_headers(headers)`는 문자열 헤더 매핑의 인증 관련 값을 이름의 대소문자와 무관하게 제거한다. `mask_json(value)`는 디코딩된 JSON 객체·배열에 있는 알려진 비밀 키를 재귀적으로 처리한다. 두 함수는 원본을 보존한다. 저장 또는 외부 전달 전에 호출하고 후속 데이터는 별도 허용 목록으로 제한한다.

자유 텍스트, URL의 쿼리 및 경로, 폼, 멀티파트, 바이너리, 비표준 이름, 일반 필드에 포함된 개인정보 및 비밀 값은 자동 탐지 범위 밖이다. 해석할 수 없는 본문 또는 헤더 원본은 전달 대상에서 제외하고 URL은 용도에 맞게 쿼리 제거 및 경로 정제를 별도로 적용해야 한다. 감사 기록은 URL, 헤더, 본문을 받지 않는다.

## 브라우저 통합 경계

이 모듈은 URL 문자열과 정책 입력만 평가한다. 실제 연결 주소, DNS, 프록시, 브라우저 세션 및 송신 차단은 미통합 상태다. 후속 통합에서 시작 URL, 하위 리소스, 백그라운드 요청 및 리다이렉트 각 홉을 연결 전에 검사하고 실제 연결 계층으로 로컬 송신 제한을 강제해야 한다. 브라우저가 사용하는 URL과 정책 입력을 일치시키고 실제 소켓 주소를 확인할 수 없는 경우 요청을 차단해야 한다.

중지 전에 예약한 작업의 취소, 수동 동작의 신뢰할 수 있는 출처 및 별도 횟수 제한, 자동 읽기 전용 경로의 승인, 수집 단계 마스킹과 감사 로그 저장은 후속 연결 지점이다. 이 단계의 단위 테스트는 네트워크를 사용하지 않는다.

## Playwright 수동 탐색 및 트래픽 수집 (TASK-005)

위의 Guardrails Foundation 설명은 독립 정책 모듈에 해당한다. 브라우저 연동 테스트는 격리된 Chromium과 로컬 테스트 서버를 사용한다.

```powershell
conda activate ai-api-scanner
Set-Location backend
python -m pip install -r requirements.txt
python -m playwright install chromium
python -m pytest -q
```

[VulnBank 실행 방법](../labs/vulnbank/README.md)에 따라 별도 터미널에서 서버를 시작한다. 백엔드 터미널에서 승인된 로컬 Origin의 로그인 페이지로 들어간다.

```powershell
python -m app.crawler http://127.0.0.1:8001/login --max-requests 100 --max-body-bytes 4096 --manual-action POST=http://127.0.0.1:8001/api/session --manual-action DELETE=http://127.0.0.1:8001/api/session --export
```

`--scan-id`에 점검 UUID를 제공할 수 있다. 생략하면 새 UUID를 발급한다. `--max-body-bytes 0`은 양쪽 본문 수집을 끈다. 결과 JSON은 `--export`를 지정한 경우에만 Git에서 제외된 `backend/artifacts/traffic/`에 저장한다. 터미널에는 메서드, 리소스 유형, 응답 코드, 수집 상태와 건수를 표시한다.

터미널에서 `allow 1`을 입력한 뒤 20초 이내에 브라우저에서 직접 로그인한다. 로그아웃은 `allow 2`를 입력한 뒤 직접 실행한다. 승인된 메서드·URL과 일치하는 첫 요청만 예외를 소모한다. 브라우저 탭에서 스캐너에 비밀번호를 별도로 등록하는 단계는 없다. 창을 모두 닫거나 `stop` 또는 Ctrl+C로 종료한다. 새 프로세스와 임시 Browser Context를 사용하며 쿠키 및 저장 상태는 내보내지 않는다.

### 수집 스키마

`TrafficRecord`는 트래픽·점검·내부 세션 UUID, UTC 시작 시각, 정제된 페이지 및 요청 URL, HTTP 메서드, Resource Type, 정제된 요청·응답 헤더와 본문, 상태 코드, 미디어 유형, 경과 시간(ms), 수집 상태를 보관한다. 요청 객체를 기준으로 응답을 연결하고 완료, 수집 실패, 시간 초과, 중단을 구분한다.

모든 쿼리 및 프래그먼트를 제거하고, 경로에서 일부 자격 증명 표시 및 불투명 구간을 마스킹한다. 헤더는 일치하는 민감 헤더의 마스킹 표지, 기본 Content-Type 및 숫자 Content-Length만 남긴다. 지원하는 JSON 본문은 구조와 마스킹 표지만 남긴다. 알려진 키 이름만 유지하고 다른 키는 위치 표시로 대체한다. 일반 필드의 값도 제거한다. 정제하기 어려운 폼, HTML, 자유 텍스트, 바이너리, 압축 응답과 길이를 확인할 수 없는 응답 본문은 생략한다. 비밀값을 임의의 URL 경로 세그먼트에 넣는 서비스는 지원하지 않는다.

점검당 요청 예약은 최대 500건이다. 수집한 레코드의 직렬화된 저장량은 4 MiB, 레코드 수는 500건으로 제한한다. 각 본문의 입력 한도는 최대 64 KiB다. 이 상한은 저장 레코드에 적용된다. Playwright가 전달을 위해 임시로 버퍼링하는 네트워크 응답과 브라우저 프로세스의 메모리는 별도다. 응답 크기를 통제할 수 있는 합성 데이터 실습 서비스에서 사용한다.

### 정책 적용과 제한

컨텍스트 라우팅으로 최초 페이지, 하위 리소스 및 새 탭의 HTTP 요청을 검사한다. Origin·메서드 정책과 점검 예산을 통과한 브라우저 요청만 Playwright 전송 계층을 통해 1회 전달한다. 리다이렉트 응답의 목적지는 검사하고 감사하지만 브라우저에 Location을 전달하지 않는다. 동일 Origin의 HTTP 리다이렉트도 자동으로 따라가지 않는다. Playwright 컨텍스트 라우팅이 리다이렉트의 첫 URL에만 적용되므로 채택한 제한이다. [Playwright 라우팅 문서](https://playwright.dev/docs/api/class-browsercontext#browser-context-route)

서비스 워커와 컨텍스트 WebSocket 라우팅에서의 연결을 차단한다. Chromium에는 외부에 접속하지 않고 연결을 닫는 로컬 프록시, DNS 제한, QUIC·백그라운드 네트워크 제한을 설정한다. 이 설정은 OS 송신 필터와 패킷 수준 격리를 대체하지 않는다. DNS·프록시·브라우저 우회 경로 전체를 검증하지 않았으므로, OS나 VM에서 비루프백 송신을 차단할 수 있는 통제된 환경과 승인된 로컬 서비스만 사용한다. Playwright 네트워크 디버그 로깅은 켜지 않는다.

수동 예외는 터미널에서 1회 승인된다. 페이지가 보낸 일치 요청과 실제 사람의 클릭 사이의 인과관계까지 증명하지는 못한다. 점검 중지는 신규 예약을 막고 CLI가 컨텍스트를 닫는다. 이미 서버로 전달된 요청을 되돌릴 수 없다. Chromium이 프로필 종료 시 쿠키를 폐기하는 동작과 별개로 서버 자체의 세션 만료는 실습 서비스 정책을 따른다.

Windows에서 TASK-005 수동 탐색 테스트 중 asyncio의 `I/O operation on closed pipe` 오류가 한 차례 보고됐다. 발생 조건과 원인은 확인되지 않았다.

사용자 보고에 따르면 Ctrl+C로 종료할 때 발생했을 가능성이 있다.

## API Discovery (TASK-006)

저장소 루트에서 아래 명령을 실행한다. 기존 Playwright 수집 JSON을 입력으로 사용하며, 로컬 파일을 읽고 결과를 표준 출력에 표시한다.

```powershell
conda activate ai-api-scanner
Set-Location backend
python -m app.discovery artifacts/traffic/21c1355b-8b56-406d-a0d8-74a918374d31-a15b20b7-eb6a-4c38-8e26-442173d2143b.json
python -m pytest -q tests/test_discovery.py
```

`--json`을 추가하면 분류 사유와 관찰 ID가 포함된 `DiscoveryResult`가 출력된다. Python에서는 `from app.discovery import discover`로 `TrafficRecord`를 전달한다.

- JSON 미디어 유형의 완료된 HTTP 응답은 API 후보이며 Fetch/XHR 관찰은 별도 사유 코드로 기록한다. 정적 리소스 유형과 HTML 문서는 별도 분류하고 증거가 부족한 관찰은 미분류로 남긴다.
- 같은 점검에서 정규화한 Origin·HTTP 메서드·경로가 같은 후보를 묶는다. 숫자 및 UUID 경로 세그먼트는 형식에 따라 치환한다. 쿼리와 프래그먼트는 엔드포인트의 식별에 사용하지 않는다. 각 묶음에 관찰 경로와 트래픽 ID를 보존한다.
- 경로 형식만으로 동적 세그먼트를 추정하므로 실제로 고정된 숫자 경로를 합칠 수 있다. JSON 증거가 없는 API, 관찰하지 않은 엔드포인트 및 요청 쿼리로 구분되는 동작은 결과에 충분히 반영되지 않을 수 있다.
- 실제 캡처 통합 테스트는 Git에서 제외된 파일이 있는 환경에서 실행된다. 파일이 없는 환경에서는 해당 테스트를 건너뛰고 합성 입력 기반 테스트를 실행한다.

## Security Validation Engine (TASK-007)

정제된 Discovery 결과와 운영자가 작성한 정책·증거 배열을 오프라인에서 평가한다. 정책 및 증거 파일은 UTF-8 JSON이다. CLI 입력 상한은 파일당 16 MiB다. 백엔드 디렉터리에서 실행한다.

```powershell
conda activate ai-api-scanner
python -m app.validation artifacts/inventory.json artifacts/policies.json artifacts/evidence.json --traffic artifacts/traffic/capture.json --export
python -m pytest -q -p no:cacheprovider --basetemp="$env:TEMP/api-scanner-test-$([guid]::NewGuid())"
```

Inventory는 `python -m app.discovery <capture.json> --json`의 출력이다. `--traffic`에는 해당 inventory를 생성한 정제 트래픽 파일을 지정한다. 원본이 주어지면 개별 트래픽의 점검·Origin·메서드·정규화 경로·수집 상태·응답 코드와 세션 ID가 제공된 경우 해당 세션을 대조한다. 원본 없이 평가할 때는 inventory에서 해당 엔드포인트에 관찰된 HTTP 상태 코드가 하나여야 하고, 증거에는 매칭 가능한 내부 주체 UUID가 있어야 한다. `--export`를 지정하는 경우 결과는 Git에서 제외된 `backend/artifacts/validation/`에 생성된다.

다음은 합성 인증 정책 객체의 예다. `policies.json`은 이 구조를 가진 객체 배열이다. `endpoint`의 네 값은 해당 inventory 엔드포인트에서 복사한다.

```json
{
  "policy_id": "00000000-0000-4000-8000-000000000001",
  "case_id": "00000000-0000-4000-8000-000000000002",
  "endpoint": {
    "scan_id": "00000000-0000-4000-8000-000000000003",
    "origin": "http://127.0.0.1:8080",
    "method": "GET",
    "normalized_path": "/resources/{int}"
  },
  "category": "MISSING_AUTHENTICATION",
  "authentication_requirement": "REQUIRED",
  "allowed_roles": [],
  "ownership_requirement": "NOT_REQUIRED",
  "expected_access": "DENY",
  "source": "SYNTHETIC_FIXTURE"
}
```

같은 사례의 `evidence.json`에는 다음과 같은 객체를 넣는다. `traffic_id`는 해당 엔드포인트에서 참조하는 실제 관찰 ID를 사용한다. 예시는 합성 접근 거부다. 설명은 입력 시 일괄 마스킹하며 내부 식별자는 토큰이나 쿠키가 아닌 불투명 UUID를 사용한다.

```json
{
  "evidence_id": "00000000-0000-4000-8000-000000000004",
  "case_id": "00000000-0000-4000-8000-000000000002",
  "endpoint": {
    "scan_id": "00000000-0000-4000-8000-000000000003",
    "origin": "http://127.0.0.1:8080",
    "method": "GET",
    "normalized_path": "/resources/{int}"
  },
  "category": "MISSING_AUTHENTICATION",
  "traffic_id": "00000000-0000-4000-8000-000000000005",
  "subject_id": "00000000-0000-4000-8000-000000000006",
  "authentication": "UNAUTHENTICATED",
  "http_status": 401,
  "observed_access": "DENY",
  "access_proof": "ACCESS_DENIAL_VERIFIED",
  "source": "SYNTHETIC_FIXTURE",
  "completeness": "COMPLETE"
}
```

- Missing Authentication은 확인된 인증 상태와 명시적 인증 요구를 비교한다. BOLA는 인증된 주체, 불투명 객체 ID, 확인된 소유 관계가 필요하다. BFLA는 인증된 주체와 확인된 역할, 명시적 역할 허용 목록이 필요하다.
- 같은 정책 사례에는 하나의 `case_id`를 사용한다. `IDOR`와 `BOLA/IDOR` 입력은 `BOLA`로 정규화하며 동일 사례를 한 번 집계한다. 서로 다른 사례 ID가 같은 객체 평가인지 자동 추정하지 않는다.
- 운영자가 보호 기능·데이터 접근 또는 접근 거부를 확인하고 `access_proof`를 지정해야 한다. 상태 코드는 그 관찰과의 일관성 검사에 사용한다. API에서 반환된 404를 권한 거부로 판정하려면 거부 의미를 확인한 증거가 필요하다. 상충하거나 불완전한 사례는 `INCONCLUSIVE`다. `PASS` 범위는 해당 사례에 한정되며 심각도는 미확정 상태다.
- 실제 운영자 관찰은 `OPERATOR_OBSERVATION`으로 표시하고 합성 fixture와 한 사례에 혼합하지 않는다. 판정 근거와 누락 항목은 고정 코드로 출력한다. 정제된 inventory 경로와 불투명 ID만 결과 참조에 사용한다.
- TASK-008은 `from app.validation import validate`로 구조화된 정책 및 증거를 평가하고 반환된 `ValidationReport`를 읽기 전용으로 조회한다. 워크플로 상태와 접점은 백엔드가 관리한다. 실제 관찰 기반 `VULNERABLE`은 Confirmed, `PASS`는 해당 사례의 Not Detected, `INCONCLUSIVE`는 Inconclusive와 연결한다. `POLICY_MISMATCH`는 허용 기대와 거부 관찰이 불일치한 별도 사례로 유지한다. 합성 판정은 검증 fixture 결과로 표시한다.

## AI Agent (TASK-008)

Agent는 정제된 트래픽 또는 Inventory에서 단일 점검의 문맥을 만들고, 기존 정책·증거·검증 결과를 읽기 전용으로 분석한다. 백엔드 디렉터리에서 실행한다.

```powershell
conda activate ai-api-scanner
python -m pip install -r requirements.txt
$capture = 'artifacts/traffic/21c1355b-8b56-406d-a0d8-74a918374d31-a15b20b7-eb6a-4c38-8e26-442173d2143b.json'
python -X utf8 -m app.agent --traffic $capture --provider mock
```

`--inventory`로 DiscoveryResult JSON을 제공할 수 있다. `--policies`, `--evidence`, `--validation`에는 TASK-007 입력과 보고서를 전달한다. 둘 이상의 점검이 있는 Inventory에는 `--scan-id`가 필요하다. `--export`를 사용하면 결과가 Git에서 제외된 `artifacts/agent/`에 저장된다. Mock은 기본 공급자이며 출력된 모델 사용량은 합성 수치다.

실제 모델 사용 시 현재 계정에서 Responses API의 Function Calling과 Structured Outputs를 함께 지원하는 모델 ID를 선택한다. 이 모드에서는 정제된 문맥이 OpenAI API로 전송된다. API Key는 서버 프로세스의 환경에 공급한다. PowerShell에서는 다음 방식으로 키를 화면과 명령 기록에 노출하지 않고 입력할 수 있다.

```powershell
$agentKey = Read-Host 'OpenAI API Key' -AsSecureString
$env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new('', $agentKey).Password
$env:OPENAI_MODEL = Read-Host 'OpenAI model ID'
python -X utf8 -m app.agent --provider openai --traffic $capture
Remove-Item Env:OPENAI_API_KEY
```

OpenAI 공급자는 `--model` 또는 `OPENAI_MODEL`을 사용한다. SDK의 `responses.create`로 strict `text.format`과 승인된 함수 스키마를 보내며 `store=False`로 이전 출력과 도구 결과를 다시 전달한다. 요청 목적지는 `https://api.openai.com/v1`로 고정하며 환경 프록시와 리다이렉트를 사용하지 않는다. 키와 모델 설정은 명시 호출 전에 검사한다. [Function Calling](https://developers.openai.com/api/docs/guides/function-calling) · [Structured Outputs](https://developers.openai.com/api/docs/guides/structured-outputs)

### 데이터와 실행 경계

- `build_context()`는 Origin·경로·트래픽 참조로 관찰을 연결한다. 모델에는 일반적인 경로 조각과 구조화된 메타데이터만 보낸다. 임의 경로 세그먼트, URL 쿼리, HTTP 헤더, 세션·주체 ID, 본문 키와 값 및 자유 서술은 제외한다. 본문은 최상위 자료형만 전달한다. 정책·관찰·검증의 출처는 명시하고, 증거와 finding ID는 점검 내부 별칭으로 치환한다.
- `analyze(context, provider, budget)`는 `list_discovered_endpoints`, `get_endpoint_context`, `get_observed_evidence`, `get_validation_findings`만 호출한다. Pydantic 스키마, 점검 ID, 엔드포인트 별칭 및 반환 바이트 제한을 검사하고 결과를 도구 호출 ID에 대응시킨다. 기존 판정은 API 가설과 다른 필드에 백엔드가 복사한다. 출력 별칭은 해당 엔드포인트의 기존 참조로만 변환한다.
- `AnalysisResult`에는 분석·점검 ID, 공급자·모델명·시각·사용량, 엔드포인트별 기능·인증·인가 추정, 가설과 근거 코드, 기존 검증 참조, 부족한 증거와 우선순위, 개선안과 한계가 포함된다. 범용 경로 힌트가 달라지는 엔드포인트는 원 Inventory의 트래픽 ID로 연결할 수 있다. 우선순위는 검증 심각도와 독립적이다.
- `AgentBudget.stop()`은 이후 모델·도구 작업을 막는다. 진행 중 요청은 지정한 타임아웃 또는 호출 작업 취소의 영향을 받으며, 공급자가 이미 처리한 사용량은 되돌릴 수 없다. CLI는 `--max-model-calls`, `--max-tool-calls`, `--max-loops`, `--max-context-bytes`, `--max-tool-result-bytes`, `--max-output-tokens`, `--total-token-budget`, `--model-timeout`, `--max-retries`를 지원한다. SDK 자체 재시도는 끄고 429 응답만 제한적으로 재시도한다.
- 입력 토큰 예약은 요청 JSON 바이트에 고정 여유분을 더한 추정치다. 호출 전 예상 입력과 최대 출력을 예약하고, 공급자 usage를 받으면 실제 수치로 정산한다. usage가 없는 호출은 예약량을 유지한다. 추정치와 실제 토큰 차이로 한 번의 호출에서 전체 한도를 초과할 수 있으며, 그 경우 결과를 중단한다. 단가 두 종류를 `--input-price-per-million-usd`와 `--output-price-per-million-usd`로 모두 설정하고 모든 OpenAI 호출에 usage가 있을 때만 USD 추정액을 계산한다. 토큰 종류별 할인이나 과금 조정은 단순 추정액에 반영되지 않는다.
- 프롬프트는 수집 데이터를 지시와 분리하지만 모델의 의미 해석은 오판할 수 있다. 도구·출력 스키마·참조 검증이 실행 범위를 제한하며 모델은 임의 서술, 새 증거 및 판정 상태를 결과에 넣을 수 없다. 검증 결과의 진위는 TASK-007 입력의 출처 확인에 의존한다.
