"""HTTP method decisions with operator-only, exact manual exceptions."""

import re
from collections.abc import Iterable
from enum import StrEnum

from app.schemas.security import PolicyResult, PolicyType, Reason

from .scope import InvalidTarget, _parse_target

READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ACTION_PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")


class ExplorationMode(StrEnum):
    AUTOMATIC = "automatic"
    MANUAL = "manual"


def _action_endpoint(url: str):
    origin, parts = _parse_target(url)
    path = parts.path or "/"
    if "?" in url or ACTION_PATH.fullmatch(path) is None or {".", ".."}.intersection(path.split("/")):
        raise InvalidTarget(Reason.INVALID_URL)
    return origin, path


class HttpMethodPolicy:
    def __init__(self, manual_actions: Iterable[tuple[str, str]] = ()):
        allowed = set()
        for method, url in manual_actions:
            if method not in STATE_CHANGING_METHODS:
                raise ValueError("manual actions must use a supported state-changing method")
            allowed.add((method, _action_endpoint(url)))
        self._manual_actions = frozenset(allowed)

    def check(
        self, method: str, *, mode: ExplorationMode = ExplorationMode.AUTOMATIC, url: str = ""
    ) -> PolicyResult:
        if method in READ_ONLY_METHODS:
            reason = Reason.READ_ONLY_METHOD
        elif method not in STATE_CHANGING_METHODS:
            reason = Reason.UNSUPPORTED_METHOD
        elif mode is not ExplorationMode.MANUAL:
            reason = Reason.AUTOMATIC_WRITE_BLOCKED
        else:
            try:
                key = (method, _action_endpoint(url))
            except InvalidTarget as error:
                reason = error.reason
            else:
                reason = (Reason.MANUAL_ACTION_ALLOWED if key in self._manual_actions
                          else Reason.MANUAL_ACTION_NOT_REGISTERED)
        return PolicyResult(policy_type=PolicyType.METHOD, reason=reason)
