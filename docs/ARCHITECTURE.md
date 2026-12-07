# 시스템 아키텍처

React, Vite, Tailwind CSS 대시보드와 Python 3.12 FastAPI 백엔드를 사용한다. 백엔드는 단일 프로세스 Modular Monolith로 설계한다. Playwright가 브라우저 수집을 담당하고 HTTPX는 OpenAI 통신에 사용한다. OpenAI Responses API를 자체 Agent와 공급자 인터페이스로 연결하며 MVP 공급자는 OpenAI다. Pydantic은 API 및 도구 스키마를 검증하고, SQLite와 SQLAlchemy는 저장을, Jinja2는 보고서 생성을, SSE는 진행 이벤트 전달을 담당한다. 테스트에는 pytest를 사용한다. LangChain, LangGraph, Redis, Celery, Kubernetes는 도입하지 않는다.

현재 `backend/`, `frontend/`, `labs/`, `evaluation/`, `screenshots/`는 초기 디렉터리 상태다. 서버 모듈은 backend, 대시보드는 frontend, VulnBank는 labs, 평가 자료는 evaluation에 배치한다.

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

FastAPI는 점검 생성·조회·중지, 증거 제출, 보고서 조회 API를 제공한다. 단일 점검 작업을 프로세스 내에서 관리한다. 레코드와 이벤트를 함께 기록한 뒤 SSE에서 순번을 제공하고, 재연결 시 마지막 순번 이후를 읽는다. 서버 재시작 시 활성 작업을 중단 상태로 정리하고 미완료 판정을 Inconclusive로 기록한다.

## AI와 판정 권한

Agent는 API 기능과 역할 관계를 해석하고, 가설과 정책 검토 순서, 필요한 증거 종류, 결과 해석 및 개선안을 구조화한다. 함수 호출은 엔드포인트 요약, 정책 메타데이터, 증거 상태 조회에 사용한다. Python은 실제 통신과 세션, 호출 검증, 기대 권한 확인, 정상 관찰과 제출 증거 비교, 판정 상태를 관리한다.

| 상태 | 조건 |
|---|---|
| Hypothesis | 검토할 가설 등록 |
| Testing | 운영자가 제출한 정책·관찰 증거 검토 중 |
| Confirmed | 출처와 비교 가능성이 확인된 증거로 기대 권한 위반을 입증 |
| Inconclusive | 정책 미확인, 누락·상충 증거, 비교 불가 또는 중단 |
| Not Detected | 충분한 증거로 평가한 사례에서 권한 위반을 관찰하지 못함 |

운영자가 증거를 추가하면 동일한 finding을 Testing으로 재검토하고 이전 판정 이력을 보존한다. Confirmed에는 정책 참조, 비교 근거, 마스킹된 증거 참조가 필요하다. Not Detected는 평가한 사례 범위에 한정한다.
