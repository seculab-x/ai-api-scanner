from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .auth import COOKIE_NAME, SESSION_SECONDS, Sessions, authenticate, current_user, require_user
from .data import ACCOUNTS, TRANSACTIONS, USERS, accounts_for

ROOT = Path(__file__).resolve().parents[1]


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=1, max_length=128)


def require_admin(user=Depends(require_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "관리자 권한이 필요합니다.")
    return user


def require_local_action(request: Request):
    origin = request.headers.get("origin")
    if request.headers.get("x-vulnbank-action") != "session" or (
        origin is not None and origin != str(request.base_url).rstrip("/")
    ):
        raise HTTPException(403, "허용되지 않은 요청입니다.")


def owned_account(account_id, user):
    account = ACCOUNTS.get(account_id)
    if account is None or account["owner_id"] != user["id"]:
        raise HTTPException(404, "계좌를 찾을 수 없습니다.")
    return {**account, "owner_name": user["name"]}


def create_app():
    app = FastAPI(title="VulnBank", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.sessions = Sessions()
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

    @app.middleware("http")
    async def response_headers(request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request, error):
        detail = {404: "페이지를 찾을 수 없습니다.", 405: "지원하지 않는 요청 방식입니다."}
        message = error.detail if isinstance(error, HTTPException) else detail.get(error.status_code, "요청을 처리할 수 없습니다.")
        return JSONResponse({"error": {"message": message}}, status_code=error.status_code, headers=error.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        return JSONResponse({"error": {"message": "입력값을 확인해 주세요."}}, status_code=422)

    @app.post("/api/session", dependencies=[Depends(require_local_action)])
    async def login(payload: Login, request: Request, response: Response):
        user = await run_in_threadpool(authenticate, payload.username, payload.password)
        if user is None:
            raise HTTPException(401, "아이디 또는 비밀번호가 올바르지 않습니다.")
        app.state.sessions.revoke(request.cookies.get(COOKIE_NAME))
        token = app.state.sessions.create(user["id"])
        response.set_cookie(COOKIE_NAME, token, max_age=SESSION_SECONDS, httponly=True, samesite="strict")
        return {"data": user}

    @app.delete("/api/session", dependencies=[Depends(require_local_action)])
    async def logout(request: Request, response: Response):
        app.state.sessions.revoke(request.cookies.get(COOKIE_NAME))
        response.delete_cookie(COOKIE_NAME, httponly=True, samesite="strict")
        return {"data": None}

    @app.get("/api/profile")
    def profile(user=Depends(require_user)):
        return {"data": user}

    @app.get("/api/accounts")
    def accounts(user=Depends(require_user)):
        return {"data": accounts_for(user["id"])}

    @app.get("/api/accounts/{account_id}")
    def account(account_id: str, user=Depends(require_user)):
        return {"data": owned_account(account_id, user)}

    @app.get("/api/transactions")
    def transactions(account_id: str | None = None, user=Depends(require_user)):
        if account_id is not None:
            allowed = {owned_account(account_id, user)["id"]}
        else:
            allowed = {account["id"] for account in accounts_for(user["id"])}
        rows = [row for row in TRANSACTIONS if row["account_id"] in allowed]
        return {"data": sorted(rows, key=lambda row: row["at"], reverse=True)}

    @app.get("/api/admin/users", dependencies=[Depends(require_admin)])
    def admin_users():
        users = [
            {**user, "account_count": len(accounts_for(user["id"]))}
            for user in USERS.values()
        ]
        return {"data": users}

    @app.get("/api/admin/stats", dependencies=[Depends(require_admin)])
    def admin_stats():
        return {"data": {
            "user_count": len(USERS),
            "account_count": len(ACCOUNTS),
            "transaction_count": len(TRANSACTIONS),
            "total_balance": sum(account["balance"] for account in ACCOUNTS.values()),
        }}

    @app.get("/login")
    async def login_page(request: Request):
        if current_user(request):
            return RedirectResponse("/")
        return FileResponse(ROOT / "templates" / "login.html")

    @app.get("/")
    @app.get("/profile")
    @app.get("/accounts")
    @app.get("/accounts/{account_id}")
    @app.get("/transactions")
    @app.get("/admin")
    async def dashboard(request: Request):
        user = current_user(request)
        if user is None:
            return RedirectResponse("/login")
        if request.url.path == "/admin" and user["role"] != "admin":
            return FileResponse(ROOT / "templates" / "dashboard.html", status_code=403)
        return FileResponse(ROOT / "templates" / "dashboard.html")

    return app


app = create_app()

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001, access_log=False)
