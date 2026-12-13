# 시스템 아키텍처

## 현재 구현된 백엔드 MVP

Python 3.12 모듈은 CLI와 FastAPI에서 호출한다. Playwright 수집기는 승인된 로컬 브라우저 세션에서 정제된 트래픽을 만들며 Discovery는 이를 엔드포인트 인벤토리로 묶는다. 로컬 JSON은 CLI 수집·인벤토리·분석·증거 판정 사이의 교환 형식이다. Pydantic으로 입력, 도구 인자와 결과를 검증하며 pytest로 회귀 검증한다.

- **Rule-based Baseline**은 정제 관찰·운영자 정책·연결 증거에서 검토 후보를 만든다.
- **Independent AI Analysis**는 대시보드와 CLI의 `--independent` 실행에서 정제 관찰을 사용한다. 규칙 후보는 모델 입력에서 제외한다. 공급자 인터페이스는 Mock과 OpenAI Responses API를 지원한다.
- **Server-side Validation**은 제안의 범주·참조·관찰 근거·명시 정책 모순을 검사한다. 규칙 기준선, 독립 제안과 채택·보류·제외를 구분해 저장한다. ToolGateway는 조회만 제공한다.
- **Human-in-the-loop**에서 점검자가 조회 동작을 승인하고, 정책과 관찰 증거를 검토해 실제 취약점 확인을 수행한다. 독립 후보 채택 여부와 기존 Evidence-based Validation 판정을 별도로 보존한다.

## TASK-009 통합 계층

FastAPI가 빌드된 React 대시보드와 API를 같은 루프백 Origin에서 제공한다. 점검당 기존 Playwright 컨텍스트 하나를 유지하고, CLI와 같은 후보 승인·탐색·Discovery·독립 분석 모듈을 호출한다. 명시적으로 로그인 완료를 확인한 뒤 수동 수집 또는 승인 탐색으로 전환한다. 단일 프로세스에서 활성 점검 하나를 관리한다.

웹 기본 점검은 운영자가 열어 둔 화면을 읽고 유효한 사전 승인만 실행한다. 현재 화면을 조사하는 권한은 새 문서를 열 권한과 분리된다. 추가 승인 후보는 기본 모드에서 사유를 기록하고 생략한다. 전문가 모드는 후보 승인 대기·재개·건너뛰기를 지원하며 결정은 활성 검토 ID에 귀속된다. 기존 크롤러가 승인된 작업과 수집을 마치면 같은 실행 주체가 브라우저를 닫고 Discovery와 독립 분석을 한 번 실행한다. 자동 모드의 요청 정책과 누적 요청·페이지·깊이·시간 한도는 승인 대기 중에도 적용된다. 정상·부분 완료 및 탐색 결과는 종료 사유와 함께 저장한다.

SQLite와 SQLAlchemy는 정제된 점검 요약·인벤토리·분석 결과와 순서가 있는 활동 이벤트를 저장한다. SSE는 저장된 이벤트를 전송하고 재연결 시 이벤트 번호부터 재개한다. 서비스 재시작은 중단된 실행을 표시한다. 브라우저 컨텍스트와 API 키는 저장 대상에서 제외한다.

Discovery 결과에서 로컬 인벤토리와 Agent 입력을 각각 생성한다. 로컬 인벤토리는 관찰된 경로의 기능 용어를 표시하고 불명확한 구간과 객체 값은 마스킹한다. 대시보드의 인벤토리와 AI 상세는 Endpoint ID로 이 표시 경로를 공유한다. 브라우저에 저장하는 운영자 라벨은 화면에서만 사용한다. Agent의 컨텍스트 빌더는 기존 허용 어휘와 구조화된 관찰 신호를 적용하며, 대시보드 경로나 라벨을 입력으로 받지 않는다.

문서 로드 또는 승인된 SPA 화면 일치 뒤 탐색 엔진은 기존 방문 제한 안에서 짧게 지연 요청을 관찰하고 DOM을 다시 읽는다. SPA 동작으로 먼저 도달한 대기 URL은 다시 열지 않는다. 대화상자는 접근성 이름이 일치하는 단일 표시 요소로 확인한다. 후보 응답의 폼 메타데이터는 입력 종류와 필수·패턴 존재 여부를 제공한다. 로컬 인벤토리에는 Fetch·XHR 유형과 정제 경로 충돌 표시를 추가하며, 동일 표시 경로의 Endpoint도 기존 ID로 구분한다.

## 목표 통합 아키텍처

아래 그림과 모듈 계약은 통합 목표다. 웹 대시보드는 AI 후보를 조회하고 점검자가 입력한 판정과 관찰 참조를 별도 테이블에 저장한다. 별도 웹 증거 업로드와 자동 검증은 MVP 구현 범위 밖이다.

```mermaid
flowchart LR
    Operator["운영자"] --> UI["Web Dashboard"]
    UI --> Scan["Scan Manager / FastAPI"]
    Scan --> Browser["Browser Crawling Engine"]
    Browser --> Guard["Security Guardrails"]
    Browser --> Session["Session Manager"]
    Guard --> Lab["허가된 로컬 실습 서비스"]
    Browser --> Collector["HTTP Traffic Collector"]
    Collector --> Discovery["API Discovery Engine"]
    Discovery --> Surface["Attack Surface Analyzer"]
    Surface --> Agent["AI Security Agent"]
    Agent --> Provider["AI Provider"]
    Provider --> OpenAI["OpenAI Responses API"]
    Provider --> Cost["Token and Cost Tracker"]
    Agent --> Gateway["Tool Gateway"]
    Gateway --> Guard
    Gateway --> DB["Database Manager / SQLite"]
    Scan --> Verify["Vulnerability Verification Engine"]
    Verify --> Evidence["Evidence Validator"]
    Evidence --> DB
    Collector --> DB
    Discovery --> DB
    Cost --> DB
    Scan --> Report["Report Generator"]
    Report --> DB
    Scan -->|SSE| UI
```

## 모듈 계약

| 모듈 | 책임 | 입력 | 출력 | 직접 의존 관계 |
|---|---|---|---|---|
| Scan Manager | 상태, 작업 순서, 취소, 이벤트 관리 | 운영자 설정, 증거, 중지 요청 | 점검 ID, 상태, SSE 이벤트 | 저장소, 통제, 탐색, 분석, 검증, 보고 |
| Browser Crawling Engine | 수동 탐색 및 제한된 자동 탐색 | 점검 범위, 탐색 모드, 세션 참조 | 허용된 요청·응답 이벤트 | Playwright, Guardrails, Session Manager, Collector |
| HTTP Traffic Collector | 트래픽 선별, 제한, 마스킹 | 브라우저 이벤트 | 관찰 기록 | Guardrails, Database Manager |
| API Discovery Engine | API 후보 식별과 중복 제거 | 마스킹된 관찰 기록 | 엔드포인트 및 관찰 참조 | Database Manager |
| Attack Surface Analyzer | 기능·인증·역할 문맥 요약 | 엔드포인트, 관찰, 정책 메타데이터 | 공격 표면, 불확실성 | Database Manager |
| AI Security Agent | 가설, 검토 계획, 결과 설명과 개선안 작성 | 공격 표면, 조회 결과 | 구조화된 분석 텍스트 | AI Provider, Tool Gateway |
| AI Provider | 모델 요청과 응답 스키마 검증 | 마스킹된 문맥, 호출 한도 | 구조화 응답, 사용량 | OpenAI Responses API, HTTPX, Pydantic, Tracker |
| Tool Gateway | 점검 범위 및 함수 인자 검증 | 도구명, 인자, 점검 문맥 | 제한된 조회 결과 또는 거부 | Guardrails, Pydantic, Database Manager |
| Session Manager | 운영자 브라우저 세션을 점검 및 역할별로 격리 | 점검·역할 참조 | 격리된 브라우저 컨텍스트 | Playwright, Guardrails |
| Vulnerability Verification Engine | 등록된 증거와 기대 정책의 대조를 조정 | 정책, 운영자 관찰, finding 키 | 판정 기록 | Evidence Validator, Database Manager |
| Evidence Validator | 증거 출처, 비교 가능성, 정책 충족 여부 판정 | 정책과 마스킹된 관찰 증거 | 결과, 근거 및 누락 사유 | Pydantic |
| Security Guardrails | 범위, 예산, 취소, 마스킹 정책 집행 | 요청 문맥, 정책 설정 | 허용·거부, 감사 사유, 정제 데이터 | 정책 설정, Database Manager |
| Database Manager | 레코드와 트랜잭션 관리 | 도메인 레코드 및 조회 조건 | 지속 저장 결과, 조회 결과 | SQLite, SQLAlchemy |
| Report Generator | 증거와 AI 설명을 구분한 보고서 생성 | 점검 ID, 관찰, 판정, 비용 | HTML 보고서 | Database Manager, Jinja2 |
| Token and Cost Tracker | 예약량, 사용량, 추정 비용 집계 | 모델, 가격 기준, 공급자 usage | 잔여 예산 및 사용 기록 | Database Manager |
| Web Dashboard | 점검 제어 및 진행·결과 표시 | 사용자 입력, REST/SSE 응답 | 조작 요청, 결과 화면 | FastAPI, SSE |

## 실행 및 데이터 흐름

```mermaid
sequenceDiagram
    actor O as 운영자
    participant S as Scan Manager
    participant B as 브라우저 및 수집
    participant D as 발견 및 표면 분석
    participant A as AI Agent
    participant T as Tool Gateway
    participant V as 증거 판정
    O->>S: 허가 범위 등록 및 수집 시작
    S->>B: 범위가 적용된 탐색 시작
    B->>D: 마스킹된 관찰
    D->>A: 엔드포인트와 문맥
    A->>T: 점검 기록 조회 요청
    T-->>A: 검증된 인자에 대한 정제 결과
    A-->>S: 가설과 검토할 증거
    O->>S: 기대 정책과 관찰 증거 제출
    S->>V: 정책 및 증거 판정 요청
    V-->>S: 판정과 근거
    S-->>O: SSE 진행 및 저장된 결과 조회
```

선택한 점검에 연결된 엔드포인트는 HTTP 메서드와 정규화 경로로 식별한다. 동적 구간의 정규화가 불명확하면 원 관찰 참조를 보존한다. 정책은 엔드포인트, 역할, 허용 의미, 출처를 기록한다. finding 키는 점검·엔드포인트·검증 분류·정책 사례를 조합한다. AI 분석과 관찰 증거는 별개 레코드로 저장한다.

점검자 판정의 키는 점검 ID, Endpoint ID, 검토 유형이다. SQLite의 `reviewer_findings`는 최신 판정을, `reviewer_finding_events`는 리비전별 변경 전후 값·사유·시각을 보존한다. 판정과 이력은 한 트랜잭션에서 기록하며 동일한 이전 리비전을 두 번 저장할 수 없다. 이전 점검은 기존 SQLite 테이블에서 계속 조회된다. 보고서는 저장된 점검과 판정의 사본을 Jinja2로 렌더링하고 같은 HTML을 네트워크가 차단된 Chromium으로 인쇄한다.

기대 정책, 증거 요약, 의견, 변경 사유는 저장 전에 마스킹한다. 조회와 보고서에 사용하는 판정 및 이력의 사본에도 같은 정제를 적용한다. 확정 취약점 통계는 점검자가 취약으로 판정한 항목만 집계한다.

## AI와 판정 권한 목표

Agent는 API 기능과 역할 관계를 해석하고, 가설과 정책 검토 순서, 필요한 증거 종류, 결과 해석 및 개선안을 구조화한다. 함수 호출은 엔드포인트 요약, 정책 메타데이터, 증거 상태 조회에 사용한다. Python은 실제 통신과 세션, 호출 검증, 기대 권한 확인, 정상 관찰과 제출 증거 비교, 판정 상태를 관리한다.

| 상태 | 조건 |
|---|---|
| Hypothesis | 검토할 가설 등록 |
| Testing | 운영자가 제출한 정책·관찰 증거 검토 중 |
| Confirmed | 출처와 비교 가능성이 확인된 증거로 기대 권한 위반을 입증 |
| Inconclusive | 정책 미확인, 누락·상충 증거, 비교 불가 또는 중단 |
| Not Detected | 충분한 증거로 평가한 사례에서 권한 위반을 관찰하지 못함 |

운영자가 증거를 추가하면 동일한 finding을 Testing으로 재검토하고 이전 판정 이력을 보존한다. Confirmed에는 정책 참조, 비교 근거, 마스킹된 증거 참조가 필요하다. Not Detected는 평가한 사례 범위에 한정한다.
