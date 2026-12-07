# Development guidelines

- Use a modular architecture with clear responsibilities for each component.
- Use Python 3.12 for Python development.
- Keep designs simple and avoid unnecessary abstractions or infrastructure.
- Limit security assessments to explicitly authorized local test environments.
- Protect API keys and other sensitive information. Keep secrets out of source control, logs, and shared artifacts.
- Mark a feature complete only after it has been implemented.
- Distinguish AI-generated analysis from evidence observed during verification.
- Confirm a vulnerability only when sufficient verification evidence supports the finding.

## MVP 개발 범위 (MVP Scope)

- Modular Monolith와 Python 3.12를 사용한다. AI Provider 인터페이스를 분리하고 MVP는 OpenAI Responses API를 사용한다.
- 브라우저 수동 및 제한된 자동 탐색, 트래픽 수집, API 발견 및 정규화, 공격 표면 분석, AI 가설 및 증거 검토, 함수 호출, 증거 기반 판정, 대시보드, 보고서, 토큰·비용 추적을 설계 범위로 삼는다. OpenAPI는 선택 입력이다.
- Missing Authentication, BOLA/IDOR, BFLA만 평가한다. BOLA와 IDOR는 하나의 객체 수준 인가 검증 모듈과 집계 기준을 공유한다.
- BOPLA, Excessive Data Exposure, Mass Assignment, Business Logic Vulnerabilities, Workflow and State Transition Testing, SQL Injection, XSS, SSRF 탐지는 제외한다.
- VulnBank는 합성 데이터를 사용하는 로컬 개발 실습 환경이다. OWASP crAPI는 MVP 이후 독립 로컬 최종 검증에 사용한다. 제품에 crAPI 전용 탐지 로직을 추가하지 않는다.

## 보안 및 판정 (Security and Findings)

- Python에서 기본 차단 Allowlist, 스캐너 SSRF 방지, DNS·리다이렉트·브라우저 범위 제한, 상태 변경 차단, 취소와 호출·비용 한도를 강제한다. 대상과 OpenAI 송신 정책을 분리한다.
- Tool Gateway는 Pydantic 스키마, 점검 범위 및 조회 권한을 검증한다. AI에 임의 HTTP·OS 명령, 판정 변경 또는 테스트 트래픽 제어 권한을 부여하지 않는다.
- 외부 응답과 AI 출력은 신뢰하지 않는 데이터로 취급한다. 토큰과 개인정보를 마스킹하고 API Key는 서버에서 관리한다. 비밀을 제외한 감사 로그를 유지한다.
- 판정은 Hypothesis, Testing, Confirmed, Inconclusive, Not Detected를 사용한다. 기대 권한을 확인할 수 없거나 증거가 부족하면 Inconclusive로 기록한다. 평가 정답은 AI에서 격리한다.
- 세부 계약은 [PRD](docs/PRD.md), [Architecture](docs/ARCHITECTURE.md), [Security](docs/SECURITY.md), [Roadmap](docs/ROADMAP.md), [Evaluation](docs/EVALUATION.md)을 따른다.
