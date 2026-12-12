import json

import pytest

from app.guardrails.masking import REDACTED
from app.guardrails.reviewer_text import sanitize_reviewer_text


MARKER = "fixture-private-value"


@pytest.mark.parametrize(
    "template",
    [
        "검토 기록\nPASSWORD = '{}'",
        "검토 기록\nAuthorization: Bearer {}",
        "검토 기록\nCookie: session={}; mode=local",
        "검토 기록\nSet-Cookie: session={}\n\tHttpOnly",
        "검토 기록\nApi Key:\n  {}",
        r'검토 기록\nPassword: "first line\n{}"',
        "검토 기록\nPassword: \"first line\n{}",
        "검토 기록\nReFrEsH _ ToKeN : {}",
        r"검토 기록\n'Client\x20Secret'\t=\t'{}'",
        r'검토 기록\n\"pa\u0073sword\"\u003a\"{}\"',
        '검토 기록\n{{"accessToken":"{}"\n,"status":',
        "검토 기록\n{{'password': '{}', 'status': 200}}",
        r'검토 기록\n{{\"password\":\"{}\"}}',
        "검토 기록\n전화번호: {}",
    ],
    ids=["password", "authorization", "cookie", "set-cookie", "multiline", "quoted-multiline",
         "unclosed-quote", "label-variants",
         "escaped-label", "escaped-delimiter", "malformed", "single-quotes", "escaped-json", "korean-label"],
)
def test_sanitize_labeled_credentials(template):
    result = sanitize_reviewer_text(template.format(MARKER))
    if MARKER in result:
        pytest.fail("synthetic value survived sanitization", pytrace=False)
    assert result.startswith("검토 기록")
    assert REDACTED in result
    assert sanitize_reviewer_text(result) == result


def test_nested_json_preserves_non_sensitive_structure():
    nested = json.dumps({"Client Secret": MARKER, "view": "confirmed"})
    original = json.dumps({"StaTus": 200, "users": [
        {"ACCESS_TOKEN": MARKER, "Set-Cookie": [MARKER], "passWord": {"value": MARKER},
         "Email Address": MARKER, "details": nested},
        {"response": [False, None, "검토 완료"]},
    ]})
    result = sanitize_reviewer_text(original)
    if MARKER in result:
        pytest.fail("synthetic value survived nested JSON sanitization", pytrace=False)
    parsed = json.loads(result)
    assert parsed["StaTus"] == 200
    assert parsed["users"][0]["Set-Cookie"] == REDACTED
    assert json.loads(parsed["users"][0]["details"]) == {"Client Secret": REDACTED, "view": "confirmed"}
    assert parsed["users"][1]["response"] == [False, None, "검토 완료"]
    assert sanitize_reviewer_text(result) == result


def test_authorization_value_cannot_restore_json_block():
    result = sanitize_reviewer_text('Authorization: {"opaque": "' + MARKER + '"}\n검토 완료')
    if MARKER in result:
        pytest.fail("labeled JSON value survived sanitization", pytrace=False)
    assert result == REDACTED + "\n검토 완료"


def test_preserve_ordinary_reviewer_notes():
    note = "쿠키 정책을 검토했습니다. 관찰 [확인] 및 /api/items/{id} 참조."
    assert sanitize_reviewer_text(note) == note
