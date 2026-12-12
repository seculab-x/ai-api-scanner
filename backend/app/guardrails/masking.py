"""Redact known credential fields in header mappings and decoded JSON."""

import re
from collections.abc import Mapping
from typing import Any

REDACTED = "[REDACTED]"
HEADER_NAMES = frozenset({"authorization", "proxyauthorization", "cookie", "setcookie"})
CREDENTIAL_NAMES = frozenset({
    "password", "passwd", "pwd", "token", "accesstoken", "refreshtoken", "idtoken",
    "sessionid", "sessiontoken", "apikey", "clientsecret", "xapikey", "xauthtoken",
    "xaccesstoken", "xrefreshtoken", "xsessionid",
})
SEPARATORS = re.compile(r"[\s_.-]+")


def is_sensitive_key(name: str) -> bool:
    key = SEPARATORS.sub("", name.casefold())
    return key in HEADER_NAMES or key in CREDENTIAL_NAMES


def mask_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {name: REDACTED if is_sensitive_key(name) else value for name, value in headers.items()}


def mask_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            name: REDACTED if is_sensitive_key(name) else mask_json(item)
            for name, item in value.items()
        }
    if isinstance(value, list):
        return [mask_json(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError("expected decoded JSON data")
