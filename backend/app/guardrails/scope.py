"""Offline allowlist checks for literal HTTP(S) loopback origins."""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import SplitResult, urljoin, urlsplit

from app.schemas.security import Decision, PolicyResult, PolicyType, Reason

DEFAULT_PORTS = {"http": 80, "https": 443}
AUTHORITY = re.compile(r"(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::(?P<port>[0-9]{1,5}))?")
DNS_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.?")
INVALID_URL_CHAR = re.compile(r"[\x00-\x20\x7f-\x9f\\#]|\s|%(?![0-9A-Fa-f]{2})")
PLAIN_PATH = re.compile(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]*")


def is_plain_path(path: str) -> bool:
    return PLAIN_PATH.fullmatch(path) is not None and not {".", ".."}.intersection(path.split("/"))


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str
    port: int


class InvalidTarget(ValueError):
    def __init__(self, reason: Reason):
        super().__init__(reason.value)
        self.reason = reason


def _split(value: str) -> SplitResult:
    if not isinstance(value, str) or not value or INVALID_URL_CHAR.search(value):
        raise InvalidTarget(Reason.INVALID_URL)
    try:
        return urlsplit(value)
    except ValueError:
        raise InvalidTarget(Reason.INVALID_URL) from None


def _parse_target(url: str) -> tuple[Origin, SplitResult]:
    parts = _split(url)
    if not parts.scheme:
        raise InvalidTarget(Reason.INVALID_URL)
    if parts.scheme not in DEFAULT_PORTS:
        raise InvalidTarget(Reason.UNSUPPORTED_SCHEME)
    authority = AUTHORITY.fullmatch(parts.netloc)
    if authority is None:
        raise InvalidTarget(Reason.INVALID_URL)
    host = authority["host"]
    if not host.startswith("[") and DNS_NAME.fullmatch(host) is None:
        raise InvalidTarget(Reason.INVALID_URL)
    port_text = authority["port"]
    port = int(port_text) if port_text is not None else DEFAULT_PORTS[parts.scheme]
    if not 1 <= port <= 65535:
        raise InvalidTarget(Reason.INVALID_URL)
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        raise InvalidTarget(Reason.NON_LOOPBACK_HOST) from None
    if not address.is_loopback:
        raise InvalidTarget(Reason.NON_LOOPBACK_HOST)
    return Origin(parts.scheme, str(address), port), parts


class TargetScope:
    def __init__(self, allowed_origins: Iterable[str] = ()):
        origins = set()
        for url in allowed_origins:
            origin, parts = _parse_target(url)
            if parts.path not in ("", "/") or "?" in url:
                raise InvalidTarget(Reason.INVALID_URL)
            origins.add(origin)
        self._origins = frozenset(origins)

    def check_url(self, url: str) -> PolicyResult:
        try:
            origin, _ = _parse_target(url)
        except InvalidTarget as error:
            return PolicyResult(policy_type=PolicyType.SCOPE, reason=error.reason)
        reason = Reason.ORIGIN_ALLOWED if origin in self._origins else Reason.ORIGIN_NOT_REGISTERED
        return PolicyResult(policy_type=PolicyType.SCOPE, reason=reason)

    def check_redirect(self, source_url: str, location: str) -> PolicyResult:
        source = self.check_url(source_url)
        if source.decision is Decision.DENY:
            return PolicyResult(policy_type=PolicyType.REDIRECT, reason=source.reason)
        try:
            reference = _split(location)
            if location.startswith("///") or (
                (reference.scheme or location.startswith("//")) and not reference.netloc
            ):
                reason = (Reason.UNSUPPORTED_SCHEME
                          if reference.scheme and reference.scheme not in DEFAULT_PORTS
                          else Reason.INVALID_URL)
                raise InvalidTarget(reason)
            target = urljoin(source_url, location)
        except InvalidTarget as error:
            return PolicyResult(policy_type=PolicyType.REDIRECT, reason=error.reason)
        return PolicyResult(policy_type=PolicyType.REDIRECT, reason=self.check_url(target).reason)
