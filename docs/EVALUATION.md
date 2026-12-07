# 성능 평가 계획

## 실험 구성

VulnBank의 취약·안전 변형을 사용해 발견과 판정을 평가한다. MVP 이후 OWASP crAPI를 독립 로컬 최종 검증에 사용하고 결과는 환경별로 기록한다. 실습 환경 버전, 시드 데이터, 역할, 시작 URL, 탐색 모드와 운영자 입력, 동일한 마스킹 관찰·정책·증거, 요청·시간 한도를 고정한다. 사용한 모델, 프롬프트 버전 및 비용 가격 기준을 실행별로 기록한다.

규칙 기반 (Rule-based) 기준선은 관찰과 정책 메타데이터로 후보를 선정한다. AI 보조 (AI-assisted)는 같은 입력으로 가설과 정책 검토 문맥을 제공한다. 두 방식은 동일한 사례 집합, 증거 판정 규칙과 분류 기준으로 비교한다. 평가 대상인 규칙 기반 기준선은 제품의 별도 MVP 기능으로 취급하지 않는다.

정답 (Ground Truth)은 `evaluation/`의 평가 전용 영역에 두고 런타임, Tool Gateway 조회, 모델 프롬프트에서 격리한다. API 정답은 범위 내 관찰 가능한 메서드·정규화 경로 집합으로, 판정 정답은 엔드포인트·검증 분류·정책 사례별 양성 또는 음성으로 기록한다. BOLA/IDOR는 동일 사례로 집계한다. 평가 시작 전에 사례 목록과 정답 버전을 고정한다.

## 측정 정의

| 지표 | 정의 |
|---|---|
| API Discovery Rate | 발견 집합과 정답 엔드포인트 집합의 교집합 수 ÷ 정답 엔드포인트 수. 미매칭 발견 수를 별도 보고 |
| True Positive (TP) | 정답 양성이고 Confirmed |
| False Positive (FP) | 정답 음성이고 Confirmed |
| True Negative (TN) | 정답 음성이고 Not Detected |
| False Negative (FN) | 정답 양성이고 Not Detected |
| Precision | TP ÷ (TP + FP) |
| Recall | TP ÷ (TP + FN) |
| F1 Score | 2 × Precision × Recall ÷ (Precision + Recall) |
| False Positive Rate | FP ÷ (FP + TN) |
| Scan Duration | 점검 시작부터 종료 상태 저장까지의 시간. 운영자 대기 시간 별도 기록 |
| Token Usage | 공급자가 보고한 입력·출력 토큰과 합계. 누락 usage 별도 기록 |
| API Cost | 실행별 모델·토큰 유형 기준 단가로 계산한 비용 추정액. 기준일과 통화 기록 |
| Repeatability | 같은 조건의 반복 실행에서 엔드포인트 집합과 사례별 판정 일치율 및 시간·비용 변동 |

혼동 행렬은 판정 가능한 사례에 한정한다. Inconclusive, 미발견, 미평가 사례는 정답 분류별로 별도 집계하고, 전체 사례 대비 판정률과 전체 양성 대비 Confirmed 비율을 함께 제시한다. 중단된 실행은 사유를 기록한다. 분모가 0인 지표는 계산 불가로 표시한다. 동일 조건에서 각 방식을 최소 3회 반복하는 것을 평가 계획으로 삼으며 측정값은 실행 후에만 기록한다.
