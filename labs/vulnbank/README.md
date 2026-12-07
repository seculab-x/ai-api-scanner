# VulnBank

VulnBank는 가상의 계좌와 거래를 제공하는 로컬 보안 실습 서비스다. 한국어 브라우저 UI가 같은 서버의 REST API를 호출한다. 시간은 한국 시간(KST), 금액은 원화(KRW)로 표시한다.

## 설치 및 실행

Windows PowerShell에서 저장소 루트를 기준으로 실행한다. 기존 Conda 환경 `ai-api-scanner`와 Python 3.12를 사용한다.

```powershell
conda activate ai-api-scanner
Set-Location labs/vulnbank
python -m pip install -r requirements.txt
python -m app.main
```

FastAPI는 웹/API 제공에, Uvicorn은 실행에, pytest와 HTTPX는 테스트에 사용한다. 서버 주소는 [http://127.0.0.1:8001](http://127.0.0.1:8001)이다. 애플리케이션 실행에는 외부 서비스 연결과 데이터베이스 서버가 필요하지 않다.

## 테스트 계정

| 아이디 | 공개 실습용 비밀번호 | 표시 이름 | 역할 |
|---|---|---|---|
| alice | `vulnbank-alice-demo` | 주보안 | 일반 사용자 |
| bob | `vulnbank-bob-demo` | 김철수 | 일반 사용자 |
| admin | `vulnbank-admin-demo` | 관리자 | 관리자 |

별도 브라우저 프로필 또는 별도 브라우저에서 두 계정에 동시에 로그인할 수 있다. 같은 브라우저 프로필의 탭은 세션 쿠키를 공유한다.

## API 및 기대 권한

| 메서드 | 경로 | 역할 및 권한 |
|---|---|---|
| POST | `/api/session` | 공개 로그인. 아이디와 비밀번호를 검증한 후 세션 쿠키 발급 |
| DELETE | `/api/session` | 현재 세션 폐기 및 쿠키 삭제. 세션 없이 반복 호출할 수 있음 |
| GET | `/api/profile` | 로그인 사용자의 본인 프로필 |
| GET | `/api/accounts` | 로그인 사용자의 본인 계좌 목록 |
| GET | `/api/accounts/{account_id}` | 본인 소유 계좌 상세 |
| GET | `/api/transactions` | 본인 거래 내역. 선택적인 `account_id` 필터도 본인 계좌로 제한 |
| GET | `/api/admin/users` | 관리자 전용 사용자 목록과 사용자별 계좌 수 |
| GET | `/api/admin/stats` | 관리자 전용 전체 사용자·계좌·거래 수 및 잔액 합계 |

비로그인 사용자는 로그인 화면과 공개 정적 자산에 접근할 수 있다. 보호 API는 미인증 상태에 401을, 일반 사용자의 관리자 접근에 403을 반환한다. 객체 존재 여부 노출을 줄이기 위해 없는 계좌와 타인 계좌 조회는 모두 404를 반환한다. 관리자 역할은 관리자 전용 조회에만 추가 권한을 부여한다. 관리자의 개인 계좌 목록은 비어 있다. API는 성공 시 `{"data": ...}`, 실패 시 `{"error": {"message": "..."}}` 형식을 사용한다. 세션 변경 요청에는 `X-VulnBank-Action: session` 헤더를 붙이며, Origin이 제공되면 서버와 일치해야 한다.

## 인증 및 구성

JWT 대신 서버 세션을 선택했다. 서버가 30분 만료와 즉시 로그아웃을 제어하며 클라이언트에는 무작위 세션 ID만 전달한다. 서버는 세션 ID의 해시를 인메모리로 보관한다. 쿠키는 HttpOnly 및 SameSite=Strict를 사용한다. 로컬 HTTP에서 실행하므로 Secure 플래그는 사용하지 않는다. 공개 실습 비밀번호는 scrypt 검증값으로 관리한다. 서비스 재시작 시 모든 세션이 만료된다.

| 경로 | 역할 |
|---|---|
| `app/main.py` | FastAPI 라우팅, 접근 제어, 응답 및 로컬 서버 시작 |
| `app/auth.py` | 비밀번호 검증, 세션 생성·만료·폐기 |
| `app/data.py` | 반복 가능한 합성 계좌 및 거래 |
| `templates/` | 한국어 로그인과 대시보드 HTML |
| `static/` | 로컬 CSS 및 Vanilla JavaScript |
| `tests/` | 인증, 세션 및 서버 접근 정책 테스트 |

```powershell
python -m pytest -q
```

이 구현은 안전한 권한 기준선이다. 평가 정답 및 추가 시나리오는 제품 코드와 독립된 저장소 루트의 `evaluation/` 영역에서 관리한다. 서버 상태는 단일 프로세스에 한정되며 송금, 결제, 환불, 회원가입, MFA, 비밀번호 재설정 기능은 제공하지 않는다.
