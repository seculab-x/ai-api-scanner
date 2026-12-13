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
3. `HttpMethodPolicy.check(method, mode=..., url=...)`로 메서드를 검사한다. GET·HEAD·OPTIONS를 읽기 전용으로 분류하며 서버 구현의 부작용은 판별하지 않는다. 자동 탐색은 검토된 읽기 전용 경로로 제한한다. 운영자가 시작한 수동 수집의 POST에는 `ExplorationMode.MANUAL_COLLECTION`을 적용한다. PUT·PATCH·DELETE는 `ExplorationMode.MANUAL`과 명시적인 1회 승인 및 등록한 메서드·Origin·경로의 정확한 일치가 필요하며, 쿼리가 있는 요청은 이 예외에 해당하지 않는다. 브라우저는 메서드 평가 전에 Origin을 검증한다.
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
python -m app.crawler http://127.0.0.1:8001/login --max-requests 100 --max-body-bytes 4096 --manual-action DELETE=http://127.0.0.1:8001/api/session --export
```

`--scan-id`에 점검 UUID를 제공할 수 있다. 생략하면 새 UUID를 발급한다. `--max-body-bytes 0`은 양쪽 본문 수집을 끈다. 결과 JSON은 `--export`를 지정한 경우에만 Git에서 제외된 `backend/artifacts/traffic/`에 저장한다. 터미널에는 메서드, 리소스 유형, 응답 코드, 수집 상태와 건수를 표시한다.

CLI를 실행하면 지정한 로컬 Origin에서 수동 수집이 시작된다. 로그인은 브라우저에서 바로 수행할 수 있다. POST에 개별 `allow` 명령이나 경로 등록이 필요 없다. 예시의 DELETE 로그아웃은 터미널에서 `allow 1`을 입력한 뒤 20초 이내에 실행한다. 승인된 메서드·URL과 일치하는 첫 요청이 예외를 소모한다. 기존 명령에 등록된 POST는 호환성을 위해 받아들이며 별도 승인을 요구하지 않는다. 창을 모두 닫거나 `stop` 또는 Ctrl+C로 종료한다. 새 프로세스와 임시 Browser Context를 사용하며 쿠키 및 저장 상태는 내보내지 않는다.

### 수집 스키마

`TrafficRecord`는 트래픽·점검·내부 세션 UUID, UTC 시작 시각, 정제된 페이지 및 요청 URL, HTTP 메서드, Resource Type, 정제된 요청·응답 헤더와 본문, 상태 코드, 미디어 유형, 경과 시간(ms), 수집 상태를 보관한다. 요청 객체를 기준으로 응답을 연결하고 완료, 수집 실패, 시간 초과, 중단을 구분한다.

모든 쿼리 및 프래그먼트를 제거하고, 경로에서 일부 자격 증명 표시 및 불투명 구간을 마스킹한다. 헤더는 일치하는 민감 헤더의 마스킹 표지, 기본 Content-Type 및 숫자 Content-Length만 남긴다. 지원하는 JSON 본문은 구조와 마스킹 표지만 남긴다. 알려진 키 이름만 유지하고 다른 키는 위치 표시로 대체한다. 일반 필드의 값도 제거한다. 정제하기 어려운 폼, HTML, 자유 텍스트, 바이너리, 압축 응답과 길이를 확인할 수 없는 응답 본문은 생략한다. 비밀값을 임의의 URL 경로 세그먼트에 넣는 서비스는 지원하지 않는다.

점검당 요청 예약은 최대 500건이다. 수집한 레코드의 직렬화된 저장량은 4 MiB, 레코드 수는 500건으로 제한한다. 각 본문의 입력 한도는 최대 64 KiB다. 이 상한은 저장 레코드에 적용된다. Playwright가 전달을 위해 임시로 버퍼링하는 네트워크 응답과 브라우저 프로세스의 메모리는 별도다. 응답 크기를 통제할 수 있는 합성 데이터 실습 서비스에서 사용한다.

### 정책 적용과 제한

컨텍스트 라우팅으로 최초 페이지, 하위 리소스 및 새 탭의 HTTP 요청을 검사한다. Origin·메서드 정책과 점검 예산을 통과한 브라우저 요청만 Playwright 전송 계층을 통해 1회 전달한다. 리다이렉트 응답의 목적지는 검사하고 감사하지만 브라우저에 Location을 전달하지 않는다. 동일 Origin의 HTTP 리다이렉트도 자동으로 따라가지 않는다. Playwright 컨텍스트 라우팅이 리다이렉트의 첫 URL에만 적용되므로 채택한 제한이다. [Playwright 라우팅 문서](https://playwright.dev/docs/api/class-browsercontext#browser-context-route)

서비스 워커와 컨텍스트 WebSocket 라우팅에서의 연결을 차단한다. Chromium에는 외부에 접속하지 않고 연결을 닫는 로컬 프록시, DNS 제한, QUIC·백그라운드 네트워크 제한을 설정한다. 이 설정은 OS 송신 필터와 패킷 수준 격리를 대체하지 않는다. DNS·프록시·브라우저 우회 경로 전체를 검증하지 않았으므로, OS나 VM에서 비루프백 송신을 차단할 수 있는 통제된 환경과 승인된 로컬 서비스만 사용한다. Playwright 네트워크 디버그 로깅은 켜지 않는다.

수동 수집에서는 승인된 로컬 Origin으로 향하는 POST가 허용된다. 페이지 JavaScript의 백그라운드 요청과 폼 제출도 허용될 수 있으며, 클릭 여부나 작업 의도를 판별하지 않는다. POST가 로컬 실습 데이터나 서버 상태를 바꿀 수 있으므로 변경을 허용한 실습 환경에서만 실행한다. 각 POST는 Origin 검사와 요청 예산을 거치며, POST 허용을 포함한 정책 판정은 정제된 감사 로그에 기록한다. PUT·PATCH·DELETE의 터미널 1회 승인은 요청의 클릭 인과관계를 입증하지 않는다. 점검 중지는 신규 예약을 막고 CLI가 컨텍스트를 닫는다. 이미 서버에 전달된 요청은 되돌릴 수 없으며 서버 세션 만료는 실습 서비스 정책을 따른다.

Windows에서 TASK-005 수동 탐색 테스트 중 asyncio의 `I/O operation on closed pipe` 오류가 한 차례 보고됐다. 발생 조건과 원인은 확인되지 않았다.

사용자 보고에 따르면 Ctrl+C로 종료할 때 발생했을 가능성이 있다.

### 로그인 후 자동 탐색 (TASK-005-FIX-002)

백엔드 디렉터리에서 다음과 같이 실행한다. 예시 경로를 대상 실습 환경에서 운영자가 확인한 조회 페이지로 바꾼다.

```powershell
python -X utf8 -m app.crawler http://127.0.0.1:8080/login --crawl-path /home --crawl-path /catalog --crawl-path /profile --crawl-depth 2 --crawl-pages 20 --crawl-page-timeout 8 --crawl-timeout 60 --max-requests 100 --export
```

1. 처음 열린 탭에서 직접 로그인하고, `--crawl-path`로 승인한 시작 페이지를 연다.
2. 터미널에 `crawl`을 입력한다. 기존 탭과 브라우저 컨텍스트의 세션을 유지하고, 자동 탐색으로 전환한다. 탐색을 시작하지 않으면 수동 수집을 계속할 수 있다.
3. 자동 탐색이 끝나거나 `stop`을 입력하면 탐색과 수집을 종료한다. `--export` 사용 시 기존 `TrafficRecord` 배열과 같은 이름의 `.crawl.json` 진행·종료 요약을 저장한다. Discovery에는 기존 트래픽 배열 파일을 사용한다.

- 조회 페이지는 정확한 경로 단위로 승인한다. 클릭이나 폼 제출 없이 현재 문서의 일반 앵커 링크를 넓이 우선 순서로 처리한다. 시작 페이지는 다시 요청하지 않으며 방문 수와 깊이의 기준에 포함된다. 중복 링크를 건너뛰고, 페이지당 최대 500개의 DOM 링크를 확인한다. 쿼리·프래그먼트·다운로드·별도 탭 링크는 제외한다.
- 직접 링크 탐색은 주소로 열 수 있는 승인된 HTML 경로를 방문한다. 메인 문서의 SPA 메뉴·버튼·탭 및 제한된 해시 전환은 아래의 별도 동작 승인과 기대 화면 조건으로 처리한다. 그 범위를 벗어나는 화면은 수동 수집으로 보완한다. HTTP 메서드만으로 서버의 부작용을 판별할 수 없으며, 승인 Origin의 읽기 메서드 하위 요청도 기존 예산을 소비한다.
- 자동 단계에 진입하면 컨텍스트의 POST·PUT·PATCH·DELETE를 차단하고 수동 1회 승인을 해제한다. 자동 탐색은 세션당 한 번이며 종료 후 새 요청 예약을 닫는다. 전환 전에 서버에 전달한 요청은 취소할 수 없다.
- `AuthenticatedCrawler.start(page)`, `stop()`, `status()`, `await wait_result()`는 CLI와 독립적이다. 같은 이벤트 루프에서 살아 있는 `BrowserSession`과 로그인 탭을 전달한다. `CrawlResult.traffic`을 `discover()`에 넘기면 동일한 `scan_id`로 인벤토리와 이후 읽기 전용 AI 분석을 연결할 수 있다. 요약에는 URL, DOM 본문, 자격 증명 또는 예외 원문을 담지 않는다.
- crAPI에 적용할 때는 승인된 로컬 프런트엔드 Origin을 지정하고, 직접 확인한 조회용 UI 경로를 등록한다. 별도 Origin의 백엔드 API는 기본 차단되므로 단일 승인 Origin에서 UI/API가 제공되는 로컬 구성이 필요하다. 경로를 직접 열 수 없는 화면은 수동 수집을 이용한다.

### DOM 탐색 후보 조회와 승인 (TASK-005-FIX-003)

경로를 미리 입력하지 않아도 된다. 예를 들어 백엔드 디렉터리에서 다음과 같이 시작한다.

```powershell
python -X utf8 -m app.crawler http://127.0.0.1:8080/login --export
```

1. 현재 탭에서 직접 로그인하고 조회 시작 페이지를 연다.
2. 터미널에 `candidates`를 입력한다. 현재 페이지는 1번으로 표시되며, 현재 DOM의 동일 Origin 링크는 경로별로 중복 제거해 표시 이름과 함께 보여준다.
3. 조회용으로 확인한 번호를 `approve 1 2 4`처럼 한 번에 지정하고 `crawl`을 입력한다. 현재 페이지도 승인해야 한다. 이미 `--crawl-path`로 등록한 정확한 경로는 별도 번호 승인 없이 사용한다.
4. 실행 중 `unapproved`로 미승인 후보의 경로와 표시 이름을 확인할 수 있다. 새로 발견한 미승인 후보는 방문 대기열에 넣지 않는다. `stop`은 탐색과 수집을 종료한다.

`approve`는 현재 후보 목록에 대한 선택을 교체한다. `candidates`를 다시 실행하면 목록과 번호가 갱신되고 이전 후보 승인이 해제된다. 시작 탭이나 주소가 바뀌면 승인 목록을 다시 만든다. 후보 목록은 최대 200개이며, 한 번의 DOM 조사에서 최대 500개 링크를 검사한다.

`AuthenticatedCrawler.discover_candidates(page)`는 목록과 `review_id`를 반환하고, `approve_candidates(page, review_id, numbers)`는 같은 탭과 시작 주소의 유효한 번호만 받는다. `unapproved_candidates()`로 실행 중 발견된 미승인 경로와 이름을 조회할 수 있다. 표시 이름은 신뢰할 수 없는 페이지 텍스트이므로 대시보드는 텍스트로 렌더링한다. `.crawl.json`에는 미승인 후보 번호, 처음 관찰한 방문 번호, 초기 목록 포함 여부만 남긴다. 경로와 이름은 대화형 검토를 위해 실행 메모리에 보관하며 기존 트래픽 배열과 AI 문맥에는 추가하지 않는다.

후보 검토는 표시 이름, 접근성 이름 힌트, 발견 근거, 탐색 유형, 문서 위치와 승인 가능 여부를 반환한다. 접근성 이름은 `aria-labelledby`, `aria-label`, 대체 텍스트와 표시 텍스트를 바탕으로 추정한다. 브라우저의 전체 접근성 이름 계산을 재현하지 않는다. 한 요소의 발견 조건은 하나의 후보에 합치며, 같은 주소의 중첩 링크와 상호작용 요소 안의 보조 포커스·포인터 후보를 줄인다.

| 탐색 유형 | 후보 검토 및 실행 범위 |
|---|---|
| 일반 링크 및 SPA 경로 | 메인 문서의 동일 Origin 직접 주소 앵커는 경로로 승인할 수 있다. 클릭 동작 승인은 아래 절의 별도 계약을 따른다. |
| 이미지 맵 및 해시 라우팅 | `area[href]`는 관찰 전용이다. 일부 메인 문서 해시 앵커는 별도의 동작 승인을 지원하며 후보 목록은 프래그먼트 값을 표시하지 않는다. |
| 버튼·ARIA 역할·서브메뉴 | 버튼, 버튼 입력, summary, 대상 ARIA 역할, 팝업·확장·클릭·탭 속성과 포인터 스타일을 관찰한다. 고유 요소와 기대 화면이 명시된 일부 후보는 동작으로 승인할 수 있다. |
| 데이터 속성 | `data-href`와 `data-url`은 후보 근거로만 사용한다. |
| Dynamic DOM·Lazy Loading | 조회 시점에 렌더링된 DOM을 읽는다. 스크롤하거나 지연 콘텐츠 로드를 강제하지 않는다. 렌더링 후 `candidates`를 다시 실행할 수 있다. |
| Shadow DOM·iframe | 열린 Shadow DOM과 접근 가능한 동일 Origin iframe은 관찰 전용이다. 닫힌 Shadow DOM, 외부 Origin 및 접근 불가 프레임은 조사할 수 없다. |

종합 DOM 조사는 최대 4,000개 요소, 깊이 64, 브라우저 측 조사 시간 350ms 및 기존 페이지 타임아웃을 적용한다. `start_reviewed(page)`는 시작 직전에 문서와 선택된 직접 링크를 다시 확인한다. 사전 경로만 사용하는 호출자는 기존 `start(page)`를 계속 쓸 수 있다. 링크 큐는 기존 직접 링크 정책을 그대로 적용한다.

### 운영자가 승인한 SPA 동작 (TASK-005-FIX-005)

1. 로그인한 시작 탭에서 `candidates`를 실행한다. 시작 페이지가 `--crawl-path`에 없으면 `approve 1`로 승인한다.
2. `approve-action 3 start-panel detail-panel`처럼 동작 가능으로 표시된 후보 번호, 현재 보이는 출발 요소의 DOM ID, 전환 후 나타나야 할 요소의 DOM ID를 지정한다. 두 ID는 서로 달라야 하고, 기대 요소는 실행 전에 보이지 않아야 한다. 운영자는 이 동작이 조회용임을 확인한다.
3. 클라이언트 라우팅 또는 문서 이동의 기대 주소를 지정하려면 끝에 `/approved-view`를 붙인다. 출발 주소와 다른 경로는 먼저 직접 링크 승인이나 `--crawl-path`로 등록한다. 제한된 프래그먼트 예시는 `/approved-view#detail`이다. 프래그먼트가 있는 문서 이동은 허용하지 않는다.
4. `crawl`을 입력한다. `actions`는 실행 상태 및 실패 코드를, `unapproved`는 실행 중 추가로 발견한 후보를 표시한다. `stop`은 기존 요청 예약과 탐색을 중단한다. `--export`로 저장하는 요약에는 동작별 화면 식별자, 결과 및 트래픽 ID가 포함되며 기존 Discovery용 트래픽 배열은 그대로 유지된다.

메인 문서의 고유 ID를 가진 제한된 버튼, summary, 역할 기반 요소와 해시 앵커를 지원한다. 폼 내부 또는 폼에 연결된 요소, 편집 가능한 요소, 프레임·Shadow DOM 요소, 목적을 정할 수 없는 요소는 실행 대상에서 제외한다. 승인한 목록은 순서대로 한 번씩 실행하고, 각 클릭 직전에 문서·요소 동일성 및 가시성·활성 상태를 확인한다. 새 후보의 이름은 실행 중 조회할 수 있으며 추가 실행 승인은 다음 탐색에서 한다.

Python 호출자는 `approve_action(page, review_id, number, source_id, expected_id, destination=None)`과 `await start_reviewed(page)`를 사용한다. 요청 참조는 동작 타임윈도에 수집을 완료한 기록이므로 백그라운드 요청을 포함하거나 지연 응답을 놓칠 수 있다. 401은 인증이 필요한 응답의 신호이며 세션 만료를 확정하지 않는다. 임의 클릭, 자동 스크롤, 폼 제출과 브라우저 상태 자동 복구는 지원하지 않는다.

### DOM ID 없는 조회 동작과 화면 조건 (TASK-005-FIX-006)

로그인한 브라우저에서 `candidates`를 실행하면 후보 번호, 식별 근거와 선택할 수 있는 조건을 확인할 수 있다. 조회 목적을 확인한 뒤 아래처럼 번호와 기대 조건을 승인한다. 시작 페이지는 `approve 1` 또는 기존 `--crawl-path`로 승인한다.

```text
candidates
approve 1
approve-condition 3 selected
crawl
actions
```

| 조건 | 예시와 판정 |
|---|---|
| `selected`, `current`, `expanded` | 클릭한 요소의 `aria-selected`, `aria-current`, `aria-expanded`가 각각 선택·현재·확장 상태로 바뀌어야 한다. |
| `heading`, `panel` | `approve-condition 3 panel Inventory results`처럼 기대하는 제목이나 탭 패널의 정확한 접근성 이름을 입력한다. |
| `dialog` | 기대하는 대화상자의 정확한 접근성 이름을 입력한다. 현재 문서에서 이름이 일치하는 대화상자 하나가 새로 표시되어야 한다. |
| `content` | `main` 영역에서 지정한 정확한 텍스트가 새로 표시되어야 한다. |
| `url` | 기대하는 정확한 승인 경로 또는 제한된 해시 전환을 지정한다. 경로와 네트워크 정책은 기존 승인 규칙을 따른다. |

운영자는 선택자를 입력하지 않는다. 엔진은 Role과 이름, Test ID, 제한된 속성과 표시 텍스트, 기존 DOM ID를 이용해 검토한 동일 노드의 유일 매칭을 확인한다. 실행 직전에 저장된 방식으로만 다시 확인한다. 승인 전부터 참인 기대 조건, 중복·교체 요소, 기대 조건을 확인할 수 없는 동작은 자동 실행에 사용하지 않는다. 기존 `approve-action`과 `--crawl-path`는 계속 사용할 수 있다.

Python과 대시보드는 `approve_condition_action(page, review_id, number, condition, value)`를 사용한다. 결과에는 실행 순번·탐색 깊이, 기대 조건 일치, 시간대 내 요청 차단과 인증 신호가 별도 필드로 기록된다. 백그라운드 요청과 무관한 DOM 변화는 성공 판정 조건이 아니다. 하위 프레임·Shadow DOM의 요소 실행은 지원하지 않는다. 추가 후보 승인은 웹 자동 점검에서 제공한다. 기대 화면이 불명확하면 수동 수집을 사용한다.

승인된 문서 이동과 SPA 전환 후에는 기존 페이지 한도 안에서 짧게 지연 요청을 관찰한 뒤 DOM을 읽는다. SPA로 먼저 도달한 큐의 URL은 중복 방문하지 않는다. 전문가 모드의 폼 구조는 필드 종류, 필수 여부, 형식 제약의 유무만 보여준다.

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

## 웹 대시보드 (TASK-009)

Windows PowerShell에서 저장소 루트를 기준으로 실행한다. Node.js 22 LTS 이상과 Python 3.12를 사용한다.

```powershell
conda activate ai-api-scanner
Set-Location frontend
npm.cmd ci
npm.cmd run build
Set-Location ../backend
python -m pip install -r requirements.txt
python -m playwright install chromium
python -X utf8 -m app.web
```

대시보드는 `http://127.0.0.1:8000`에서 제공한다. FastAPI가 빌드 결과도 제공하므로 별도 Vite 서버가 필요 없다. Windows에서 Playwright 자식 프로세스를 실행할 수 있도록 문서화된 진입점을 사용한다. 데이터베이스는 Git에서 제외된 `backend/data/dashboard.sqlite3`다.

1. 별도 터미널에서 [VulnBank](../labs/vulnbank/README.md)를 실행한다.
2. **새 점검**에서 `http://127.0.0.1:8001/login`을 입력하고 로컬 대상 점검을 승인한 뒤 **브라우저 실행**을 누른다. 서버가 대상 범위를 검사한다. 기본 공급자는 Mock이다.
3. 열린 브라우저에서 실습 계정으로 직접 로그인하고 점검할 화면을 연 다음 **점검 시작**을 누른다. 기본 점검은 현재 화면을 새로 열지 않고 조사하며, 유효한 사전 승인 경로와 동작만 추가 실행한다. 새 후보에 별도 승인이 필요하거나 실행 방법을 확인할 수 없으면 생략 사유를 남기고 계속 진행한다.
4. 허용된 탐색과 수집이 끝나면 API Discovery, 독립 분석, 결과 저장이 자동으로 이어진다. 대시보드에서 탐색 성공·실패·생략·미지원 수를 확인하고 **활동 기록**에서 사유를 조회한다. **API 인벤토리**, **AI 분석**, **점검 이력**에서 상세 결과를 확인한다. 기본 Mock 공급자는 독립 제안을 반환하지 않는다.
5. **고급 점검 옵션**에서 전문가 모드로 후보, 조회 경로, SPA 기대 화면을 검토하고 개별 승인할 수 있다. 전문가 모드는 추가 후보에서 승인 대기·재개·건너뛰기를 제공한다. 같은 메뉴의 **수동 수집 시작**을 선택하면 운영자가 직접 탐색하고 **수집 종료 및 분석**으로 마무리한다.

자동 점검의 기본 60초에는 승인 대기와 진행 중 수집 마무리가 포함된다. 최대 100개 요청에는 브라우저 실행 및 로그인 이후 같은 컨텍스트에서 예약된 요청이 포함된다. 시간이나 요청 한도에 도달하면 수집된 범위로 분석을 진행하고 `partial` 및 `completion_reason`을 저장한다. 수동 수집에서는 기존 요청 제한을 적용하고 운영자가 종료 시점을 정한다. 추가 승인과 건너뛰기는 각각 `POST /api/scans/{id}/resume`, `/skip`에 현재 `review_id`로 요청한다.

점검 진행 영역은 **점검 시작**부터 측정한 경과 시간, 현재 작업, 진행 바를 표시한다. 수집과 분석처럼 전체 작업량을 모르는 단계에는 수치 없는 진행 표시를 사용한다. 저장된 정상 결과는 100%이며 부분 완료, 실패, 취소는 별도 상태로 표시한다. 정제 경로, 수집 건수, 차단 건수 등은 SSE 활동 기록에서 확인한다. 다른 메뉴를 조회하는 동안에도 활성 점검과 SSE 연결 상태를 상단에서 볼 수 있다.

API 인벤토리와 AI 분석 상세는 같은 Endpoint ID와 로컬 표시 경로를 사용한다. 로컬 표시는 관찰된 경로에서 검토된 기능 용어를 보존하고, 객체 값이 올 수 있는 위치와 의미를 확인할 수 없는 구간을 마스킹한다. 점검자는 인벤토리 상세에서 정해진 운영자 라벨을 선택할 수 있다. 라벨은 현재 브라우저에 점검별로 저장되며 AI 분석의 입력이나 판정에 사용되지 않는다. 이전 SQLite 결과는 저장 당시의 표시 경로로 조회된다.

인벤토리의 관찰 상세는 Fetch·XHR 등 요청 유형을 표시한다. 서로 다른 Endpoint의 경로가 같은 값으로 마스킹되면 안내를 표시하고 각 Endpoint ID를 유지한다.

기본 모드에서 현재 화면 주소에 쿼리나 프래그먼트가 있어 기존 탐색 엔진으로 조사할 수 없으면 수동 로그인과 탐색 중 이미 수집된 관찰로 결과를 구성하고 미지원·부분 완료를 표시한다. `POST /api/scans/{id}/start`의 기본 모드는 `basic`이며, 전문가 점검은 기존 `auto`, 수동 수집은 `manual`을 사용한다.

상태 변경은 같은 Origin과 CSRF 헤더가 필요하다. 브라우저 실행 및 모델 공급은 기존 모듈에 위임한다. OpenAI 공급자에는 서버 환경에서 `OPENAI_API_KEY`와 `OPENAI_MODEL`을 설정해야 하며 호출에는 과금이 발생할 수 있다.

### 점검 결과와 보고서 (TASK-010)

**점검 이력**에서 완료한 점검을 선택하고 **점검 결과 관리**에서 규칙 기반 후보 및 서버 검증 결과를 조회한다. 취약 또는 양호 판정에는 기대 정책, 검증 근거와 관련 관찰 항목이 필요하다. 위험도는 취약 판정에 부여하며 AI 검토 우선순위와 별도로 표시한다. 개인정보와 인증정보는 근거에 넣지 않는다. **보고서**에서는 HTML 또는 PDF를 미리 보거나 다운로드할 수 있다. Windows PDF는 설치된 맑은 고딕과 Playwright Chromium을 사용한다. 예시 보고서는 Git 제외 경로인 `backend/artifacts/task010/`에 저장한다.

| 메서드 및 경로 | 기능 |
|---|---|
| `GET /api/scans/{scan_id}/findings` | 점검별 후보와 최신 판정 조회 |
| `POST /api/scans/{scan_id}/findings/{endpoint_ref}/{category}` | 최종 판정 등록 또는 수정 |
| `GET /api/scans/{scan_id}/findings/{endpoint_ref}/{category}/history` | 판정 변경 이력 조회 |
| `GET /api/scans/{scan_id}/report?format=html\|pdf&download=true` | 보고서 다운로드. `download` 생략 시 미리보기 |

## AI Agent (TASK-008)

Agent는 정제된 트래픽 또는 Inventory에서 단일 점검의 문맥을 만들고, 기존 정책·증거·검증 결과를 읽기 전용으로 분석한다. 백엔드 디렉터리에서 실행한다.

```powershell
conda activate ai-api-scanner
python -m pip install -r requirements.txt
$capture = 'artifacts/traffic/21c1355b-8b56-406d-a0d8-74a918374d31-a15b20b7-eb6a-4c38-8e26-442173d2143b.json'
python -X utf8 -m app.agent --traffic $capture --provider mock --activity
```

`--inventory`로 DiscoveryResult JSON을 제공할 수 있다. `--policies`, `--evidence`, `--validation`에는 TASK-007 입력과 보고서를 전달한다. 둘 이상의 점검이 있는 Inventory에는 `--scan-id`가 필요하다. Mock은 기본 공급자이며 출력된 모델 사용량은 합성 수치다.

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

- `build_context()`는 Origin·경로·트래픽 참조로 관찰을 연결한다. 모델에는 범용 경로 힌트와 기능 유형 후보, 요청 수와 연결된 레코드 수, 상태 코드, 본문 자료형, 고정 코드로 표현한 헤더 존재와 객체 참조 후보 위치를 보낸다. 연결된 레코드가 일부이거나 없으면 응답 수는 `null`이다. 브라우저 수집 결과에 쿼리가 제거된 경우 쿼리 신호는 관찰할 수 없다. 헤더 값, 객체 값, 원문, 역할 및 주체 식별자는 전달하지 않는다. 정책·관찰·검증은 출처를 구분하고 증거와 finding ID는 점검 내부 별칭으로 치환한다.
- `analyze(context, provider, budget)`는 `list_discovered_endpoints`, `get_endpoint_context`, `get_observed_evidence`, `get_validation_findings`만 호출한다. 모델은 초기 입력을 사용하고 상세 증거·판정이 필요할 때 해당 항목을 조회한다. 반복 호출 ID는 거부한다. 새 ID로 같은 조회를 요청하면 스키마와 범위를 검증한 뒤 같은 실행에서 이미 크기 검사를 통과한 결과를 재사용한다. 재사용도 도구 호출 한도를 소비한다. 기존 판정은 백엔드가 그대로 복사하며, 출력 별칭은 같은 엔드포인트와 분류에 속하는 참조로 제한한다.
- `AnalysisResult`에는 분석·점검 ID, 공급자·모델명·시각·사용량, 엔드포인트별 기능·인증·인가 추정, 가설과 근거 코드, 기존 검증 참조, 부족한 증거와 우선순위, 개선안과 한계가 포함된다. 범용 경로 힌트가 달라지는 엔드포인트는 원 Inventory의 트래픽 ID로 연결할 수 있다. 우선순위는 검증 심각도와 독립적이다.
- 공개 인증 진입점으로 확인한 경우 해당 정책 레코드에 `"public_authentication_entrypoint": true`를 지정한다. 인증 요구와 공개 표시가 충돌하면 `conflicting`으로 표시한다. 정책이 미확인이어도 기능 문맥과 인증 관찰이 함께 뒷받침하면 Missing Authentication을 검토한다. BOLA/IDOR는 요청 객체 참조와 사용자별 응답 범위, 소유권 정책·증거를 고려한다. BFLA는 허용 역할 정책이 있거나 관리 기능 문맥을 인증·역할 관찰이 뒷받침할 때 검토한다. 정책 미확인 자체나 단일 헤더·상태는 접근 정책 또는 성공을 입증하지 않는다.
- 본문 구조에서 알려진 객체·사용자·소유권·역할 필드의 존재를 고정 코드로 투영한다. 본문 키와 값은 모델 입력에 추가하지 않는다. 영숫자 혼합 경로 구간은 다른 문맥이 뒷받침할 때만 약한 객체 참조 신호로 사용하며 Discovery의 정규화 규칙은 그대로 유지한다.
- 서버는 `review_basis`를 모델에 제공하고 근거가 있는 범주의 검토 후보를 유지한다. 모델이 해당 범주를 생략하면 서버가 기본 우선순위로 보완한다. 모델이 근거 없는 범주를 제안해도 결과 후보로 채택하지 않는다. 엔드포인트마다 `category_reviews`에 채택 여부와 이유를 남기고, 가설에는 불확실성·부족한 증거·확인할 보안 요구사항을 표시한다. 기존 검증 판정은 별도로 보존한다.
- `AgentBudget.stop()`은 이후 모델·도구 작업을 막는다. 진행 중 요청은 지정한 타임아웃 또는 호출 작업 취소의 영향을 받으며, 공급자가 이미 처리한 사용량은 되돌릴 수 없다. CLI는 `--max-model-calls`, `--max-tool-calls`, `--max-loops`, `--max-context-bytes`, `--max-tool-result-bytes`, `--max-output-tokens`, `--total-token-budget`, `--model-timeout`, `--max-retries`를 지원한다. SDK 자체 재시도는 끄고 429 응답만 제한적으로 재시도한다.
- 입력 토큰 예약은 요청 JSON 바이트에 고정 여유분을 더한 추정치다. 호출 전 예상 입력과 최대 출력을 예약하고, 공급자 usage를 받으면 실제 수치로 정산한다. usage가 없는 호출은 예약량을 유지한다. 추정치와 실제 토큰 차이로 한 번의 호출에서 전체 한도를 초과할 수 있으며, 그 경우 결과를 중단한다. 단가 두 종류를 `--input-price-per-million-usd`와 `--output-price-per-million-usd`로 모두 설정하고 모든 OpenAI 호출에 usage가 있을 때만 USD 추정액을 계산한다. 토큰 종류별 할인이나 과금 조정은 단순 추정액에 반영되지 않는다.
- 프롬프트는 수집 데이터를 지시와 분리하지만 모델의 의미 해석은 오판할 수 있다. 도구·출력 스키마·참조 검증이 실행 범위를 제한하며 모델은 임의 서술, 새 증거 및 판정 상태를 결과에 넣을 수 없다. 검증 결과의 진위는 TASK-007 입력의 출처 확인에 의존한다.

### 실행 이벤트와 비용 제한

독립 분석은 `--independent`로 실행한다. 규칙 후보는 모델에 보내지 않으며, 규칙 기준선·모델 제출·검증 후 채택을 `comparison`에 구분해 기록한다. 기본 실행과 기존 결과 스키마는 유지한다. 독립 결과는 `IndependentAnalysisResult`로 읽으며, `endpoints[].hypotheses`에는 검증을 통과한 독립 후보만 담긴다. 모델의 원문 응답과 내부 추론은 저장하지 않는다. 제안은 관찰 번호와 고정 범주·근거·반대 신호·위험·권고 코드로 구성한다.

`--function-labels`에는 `{"ep1":"resource_read"}`처럼 해당 인벤토리의 별칭과 운영자가 확인한 기능 분류를 제공할 수 있다. 모델은 정제된 경로 힌트와 경로 매개변수의 위치·형태를 받으며 실제 경로 값이나 인벤토리 트래픽 UUID는 받지 않는다. 관찰 번호와 트래픽 ID의 연결은 로컬 결과에 기록된다.

새 수집분에는 제한된 JSON 타입 및 필드 의미, 본문 존재 확인 여부, 미수집 사유가 추가된다. 압축 본문, 크기 제한 초과 본문, 길이가 확인되지 않는 응답의 수집 정책은 유지한다. 기존 캡처의 누락 메타데이터는 미상으로 표시하며, 저장된 객체·배열 형태만 기존 구조 신호로 활용한다. 기본 Mock은 독립 제안을 생성하지 않으며 스크립트형 Mock으로 제안·보류·제외 검증을 수행한다.

#### 응답 본문 수집 범위

Playwright의 `APIResponse.body()`와 `Response.body()`는 전체 버퍼를 반환하며 읽기 전에 최대 바이트 수를 지정할 수 없다. Collector는 유효한 길이가 선언된 비압축 JSON만 본문 추출 대상으로 삼는다. 본문을 읽은 뒤 수신 바이트의 크기와 선언 길이를 확인하며, 통과한 JSON만 마스킹하고 구조를 추출한다.

- 길이가 없는 응답은 `unknown_length`, chunked 응답은 `chunked`로 기록한다. 두 경우 모두 본문을 읽지 않으므로 존재 여부는 미상일 수 있다.
- 길이 형식 오류, 전송 프레이밍 충돌, 지원하지 않는 전송 인코딩, 크기 초과, 수신 길이 불일치, 비정상 JSON, 읽기 오류 및 타임아웃을 각각 구분한다. 헤더 값이나 비정상 본문 원문은 새 메타데이터에 남기지 않는다. HEAD 및 본문 없는 상태는 `empty`로 기록한다.
- 수집 크기 한도는 Collector가 추출·저장하는 데이터에 적용된다. 기존 `route.fetch()`와 브라우저가 응답 전송 과정에서 사용하는 버퍼에는 이 한도가 적용되지 않는다. 길이 없는 응답을 수집하려면 재요청 없이 원래 응답에서 일정량만 복사하고, 누적 바이트·시간 한도를 전송 단계에서 강제하는 스트리밍 경계가 필요하다. Playwright 본문 조회 후 크기를 검사하는 방식으로는 이 보장을 제공할 수 없다.

- `--activity`는 성공·실패·취소의 `AgentActivityLog`를 표준 오류에 JSON 한 줄로 출력한다. `--export`의 성공 결과에는 `activity`가 포함되며, 실패·취소 시에는 Git에서 제외된 `artifacts/agent/<analysis-id>.activity.json`에 로그를 저장한다. Python 호출자는 실패나 취소를 처리한 뒤 해당 실행의 `budget.activity_log(provider.kind)`를 조회할 수 있다. 실행별로 새 `AgentBudget`을 사용한다.
- 이벤트에는 순번, UTC 시각, 유형, 루프 번호, 모델 시도 또는 도구 요청 번호, 허용된 도구 이름, 결과·사유 코드와 누적 토큰이 포함된다. 모델 시도에는 직렬화 요청 크기와 예약량, 모델 결과에는 응답 시간과 공급자 usage를 기록한다. `tool_requests`는 모델에서 받은 요청 수, `tool_calls`는 예산에 반영한 요청 수, `tool_executions`는 게이트웨이가 결과를 실제로 조회한 수다. 미등록 도구는 이름 없이 기록한다. 원문, 인자, 호출 ID, 키, 내부 reasoning 및 예외 메시지는 이벤트에 포함하지 않는다.
- 비용 미산출 사유는 `cost_unavailable_reasons`에서 확인한다. [보안 설계](../docs/SECURITY.md)는 가격·과금 usage 미확인 시 후속 호출 차단과 USD 비용 한도를 요구한다. 현재 Agent는 토큰 예산과 호출 한도를 강제하고, 설정 단가로 비용을 계산한다. 가격·usage 미확인에 따른 별도 호출 차단 및 USD 상한은 미구현이다.
