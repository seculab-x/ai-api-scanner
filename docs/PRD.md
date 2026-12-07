# AI API Scanner 제품 요구사항

**Repository** `seculab-x/ai-api-scanner`
**Description** AI-powered Web & API Security Scanner
**환경** Windows, VS Code, Conda, Python 3.12
**목표일** MVP 2026-12-10 · 최종 포트폴리오 2026-12-13

## 사용자 흐름과 인수 조건

| 영역 | 요구사항 및 인수 조건 |
|---|---|
| 브라우저 탐색 (Browser-based Crawling) | 운영자가 허가된 로컬 URL을 등록하고 수동 탐색 또는 횟수·깊이·시간이 제한된 자동 탐색을 선택한다. 자동 탐색은 승인된 읽기 전용 페이지 수집으로 제한한다. |
| HTTP 트래픽 수집 (HTTP Traffic Collection) | 허용된 브라우저 요청·응답에서 마스킹된 메타데이터를 저장한다. 중지 후 새 활동을 수락하지 않는다. |
| API 발견 및 정규화 (API Discovery and Normalization) | 관찰된 트래픽에서 메서드와 경로 패턴으로 엔드포인트를 식별하고 원본 관찰과 연결한다. OpenAPI 입력 없이 실행할 수 있다. |
| 공격 표면 분석 (Attack Surface Analysis) | 엔드포인트별 관찰 기능, 인증 상태, 역할 문맥과 미확인 항목을 표시한다. |
| AI 보안 평가 (AI Security Assessment) | AI가 기능과 권한 문맥을 분석하고 가설, 검토할 정책, 필요한 증거 및 개선안을 구조화한다. |
| 함수 호출 (Function Calling) | 정책을 통과한 호출로 현재 점검의 마스킹된 기록과 증거 상태를 조회한다. |
| 인증·인가 평가 (Authentication and Authorization Testing) | 운영자가 제공한 관찰 증거를 로컬 실습 서비스의 기대 권한 정책에 대조한다. |
| 증거 기반 판정 (Evidence-based Verification) | Python 판정 결과를 증거 및 정책 참조와 함께 기록한다. 불충분한 사례는 Inconclusive로 남긴다. |
| 보안 통제 (Security Guardrails) | 로컬 범위, 요청 정책, 중지, 마스킹, 감사 및 예산을 코드에서 강제한다. |
| 대시보드 및 보고서 | 탐색 진행, 발견 API, 판정 및 근거, 사용량을 웹에서 확인한다. 마스킹된 HTML 보고서를 생성한다. |
| 토큰 및 비용 추적 (Token and Cost Tracking) | 점검별 사용량, 추정 비용, 비용 한도와 가격 기준을 표시한다. |

## 평가 분류

- Missing Authentication은 인증 요구사항 위반으로 분류한다.
- BOLA와 IDOR는 객체 수준 인가 모듈과 동일한 finding 키를 사용한다. IDOR 용어는 보조 라벨로 남길 수 있으며 집계는 한 건으로 한다.
- BFLA는 함수 수준 인가 모듈에서 평가한다.
- 제외 범위는 BOPLA, Excessive Data Exposure, Mass Assignment, Business Logic Vulnerabilities, Workflow and State Transition Testing, SQL Injection, XSS, SSRF 취약점 탐지다. 스캐너 자체의 SSRF 방지는 필수다.

## 실습 환경

VulnBank는 자체 제작 예정인 FastAPI 로컬 금융 서비스다. Alice와 Bob은 일반 사용자이고 Admin은 관리자다. 로그인, 프로필, 계좌, 거래 내역, 관리자 조회 기능을 포함한다. 취약·안전 변형을 같은 업무 기능에 대해 준비하고 합성 데이터만 사용한다.

OWASP crAPI는 MVP 완료 후 독립 로컬 환경에서 최종 검증에 사용한다. 핵심 개발 기능 및 제품 내 전용 탐지 규칙에서 제외한다.

[아키텍처](ARCHITECTURE.md) · [보안](SECURITY.md) · [평가](EVALUATION.md) · [일정](ROADMAP.md)
