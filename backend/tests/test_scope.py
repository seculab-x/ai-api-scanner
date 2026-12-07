import pytest

from app.guardrails.scope import TargetScope
from app.schemas.security import Decision, PolicyType, Reason

LOCAL = "http://127.0.0.1:8001"


def test_origin_is_default_deny_and_requires_exact_port_scheme_and_address():
    assert TargetScope().check_url(LOCAL).reason is Reason.ORIGIN_NOT_REGISTERED
    scope = TargetScope([LOCAL])
    assert scope.check_url(LOCAL + "/accounts?q=example").decision is Decision.ALLOW
    for url in ("https://127.0.0.1:8001/", "http://127.0.0.1:8002", "http://127.0.0.2:8001"):
        assert scope.check_url(url).reason is Reason.ORIGIN_NOT_REGISTERED
    for url in ("http://example.invalid", "http://localhost:8001", "http://192.0.2.1"):
        assert scope.check_url(url).reason is Reason.NON_LOOPBACK_HOST


def test_origin_canonicalizes_default_ports_and_ipv6():
    scope = TargetScope(["HTTP://127.0.0.1:80/", "https://[::1]"])
    assert scope.check_url("http://127.0.0.1/path").decision is Decision.ALLOW
    assert scope.check_url("https://[0:0:0:0:0:0:0:1]:443/path").decision is Decision.ALLOW


@pytest.mark.parametrize("url", [
    "/path", "http:/127.0.0.1", "http://", "http://127.0.0.1:",
    "http://127.0.0.1:0", "http://127.0.0.1:65536",
    "http://user:password@127.0.0.1:8001", r"http://127.0.0.1:8001\@example.invalid",
    "http://127.0.0.1:\t8001", " http://127.0.0.1:8001", "http://[::1",
    "http://127.0.0.1/%xx", "http://127.0.0.1/#section", "http://%31%32%37.0.0.1",
])
def test_malformed_or_ambiguous_urls_are_denied(url):
    assert TargetScope([LOCAL]).check_url(url).reason is Reason.INVALID_URL


@pytest.mark.parametrize("url", ["file:///test", "ftp://127.0.0.1", "ws://127.0.0.1:8001"])
def test_unsupported_schemes_are_denied(url):
    assert TargetScope([LOCAL]).check_url(url).reason is Reason.UNSUPPORTED_SCHEME


@pytest.mark.parametrize("url", [
    "http://example.invalid", "http://127.0.0.1:8001/api",
    "http://127.0.0.1:8001/?", "http://127.1:8001", "http://2130706433:8001",
])
def test_invalid_allowlist_configuration_is_rejected(url):
    with pytest.raises(ValueError):
        TargetScope([url])


@pytest.mark.parametrize(("location", "reason"), [
    ("../profile", Reason.ORIGIN_ALLOWED),
    ("?p=1", Reason.ORIGIN_ALLOWED),
    ("//127.0.0.1:8001/profile", Reason.ORIGIN_ALLOWED),
    ("//127.0.0.1:8002/profile", Reason.ORIGIN_NOT_REGISTERED),
    ("https://127.0.0.1:8001/profile", Reason.ORIGIN_NOT_REGISTERED),
    ("//example.invalid/profile", Reason.NON_LOOPBACK_HOST),
    ("///example.invalid/profile", Reason.INVALID_URL),
    ("http:profile", Reason.INVALID_URL),
    ("file:///profile", Reason.UNSUPPORTED_SCHEME),
    ("", Reason.INVALID_URL),
])
def test_redirect_is_checked_at_each_hop(location, reason):
    result = TargetScope([LOCAL]).check_redirect(LOCAL + "/ui/home", location)
    assert result.policy_type is PolicyType.REDIRECT
    assert result.reason is reason


def test_redirect_must_start_at_an_allowed_origin():
    assert TargetScope([LOCAL]).check_redirect("http://127.0.0.1:8002", LOCAL).reason is Reason.ORIGIN_NOT_REGISTERED
