"""Password verification and process-local, expiring sessions."""

from hashlib import scrypt, sha256
from hmac import compare_digest
from secrets import token_urlsafe
from time import monotonic

from fastapi import HTTPException, Request

from .data import USERS

COOKIE_NAME = "vulnbank_session"
SESSION_SECONDS = 1800


def password_hash(password, salt):
    return scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)


# Public credentials exclusively for synthetic local accounts.
PASSWORDS = {
    user: password_hash(f"vulnbank-{user}-demo", user.encode("ascii"))
    for user in USERS
}


def authenticate(user_id, password):
    salt = user_id if user_id in USERS else "alice"
    matches = compare_digest(password_hash(password, salt.encode("ascii")), PASSWORDS[salt])
    return USERS.get(user_id) if matches else None


def session_key(token):
    return sha256(token.encode("utf-8")).digest()


class Sessions:
    def __init__(self):
        self.entries = {}

    def create(self, user_id):
        now = monotonic()
        self.entries = {key: entry for key, entry in self.entries.items() if entry[1] > now}
        token = token_urlsafe(32)
        self.entries[session_key(token)] = (user_id, now + SESSION_SECONDS)
        return token

    def revoke(self, token):
        if token:
            self.entries.pop(session_key(token), None)

    def user(self, token):
        if token:
            key = session_key(token)
            entry = self.entries.get(key)
            if entry:
                user_id, expires = entry
                if expires > monotonic():
                    return USERS[user_id]
                self.entries.pop(key, None)
        return None


def current_user(request: Request):
    return request.app.state.sessions.user(request.cookies.get(COOKIE_NAME))


async def require_user(request: Request):
    user = current_user(request)
    if user is None:
        raise HTTPException(401, "로그인이 필요합니다. 세션이 만료된 경우 다시 로그인해 주세요.")
    return user
