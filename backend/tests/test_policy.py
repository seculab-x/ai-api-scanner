import pytest

from app.guardrails.policy import ExplorationMode, HttpMethodPolicy
from app.schemas.security import Decision, Reason

ACTION = "http://127.0.0.1:8001/session"


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_read_only_methods(method):
    assert HttpMethodPolicy().check(method).reason is Reason.READ_ONLY_METHOD


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_automatic_mode_blocks_writes_even_with_manual_rule(method):
    policy = HttpMethodPolicy([(method, ACTION)])
    assert policy.check(method, url=ACTION).reason is Reason.AUTOMATIC_WRITE_BLOCKED


def test_manual_rules_match_exact_method_origin_and_path():
    policy = HttpMethodPolicy([("POST", ACTION)])
    assert policy.check("POST", mode=ExplorationMode.MANUAL, url=ACTION).decision is Decision.ALLOW
    for method, url in (
        ("DELETE", ACTION),
        ("POST", ACTION + "/other"),
        ("POST", ACTION.replace("8001", "8002")),
    ):
        assert policy.check(method, mode=ExplorationMode.MANUAL, url=url).reason is Reason.MANUAL_ACTION_NOT_REGISTERED
    assert policy.check("POST", mode=ExplorationMode.MANUAL, url=ACTION + "?").reason is Reason.INVALID_URL
    assert HttpMethodPolicy().check("POST", mode=ExplorationMode.MANUAL, url=ACTION).decision is Decision.DENY
    assert policy.check("POST", mode="manual", url=ACTION).decision is Decision.DENY


@pytest.mark.parametrize("method", ["TRACE", "CONNECT", "get", " GET", "CUSTOM"])
def test_unsupported_methods_are_denied(method):
    assert HttpMethodPolicy().check(method).reason is Reason.UNSUPPORTED_METHOD


@pytest.mark.parametrize("url", [ACTION + "?x=1", ACTION + "/..", ACTION + "/%2e", ACTION + "//next"])
def test_manual_rule_config_rejects_ambiguous_path_or_queries(url):
    with pytest.raises(ValueError):
        HttpMethodPolicy([("POST", url)])
