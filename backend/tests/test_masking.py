import pytest

from app.guardrails.masking import REDACTED, mask_headers, mask_json


def test_headers_are_case_insensitive_and_original_is_unchanged():
    original = {
        "AuThOrIzAtIoN": "Bearer fixture",
        "cooKIE": "test=fixture",
        "SET-cookie": "test=fixture",
        "X-API-KEY": "fixture",
        "Content-Type": "application/json",
    }
    assert mask_headers(original) == {
        "AuThOrIzAtIoN": REDACTED,
        "cooKIE": REDACTED,
        "SET-cookie": REDACTED,
        "X-API-KEY": REDACTED,
        "Content-Type": "application/json",
    }
    assert original["cooKIE"] == "test=fixture"


def test_nested_json_is_masked_without_sharing_mutable_data():
    original = {
        "password": "fixture",
        "session": [{"AccessToken": "fixture", "refresh_token": "fixture",
                     "session-id": "fixture", "apiKey": {"value": "fixture"}}],
        "count": 1,
        "payload": {"ok": True, "missing": None},
    }
    masked = mask_json(original)
    assert masked == {
        "password": REDACTED,
        "session": [{"AccessToken": REDACTED, "refresh_token": REDACTED,
                     "session-id": REDACTED, "apiKey": REDACTED}],
        "count": 1,
        "payload": {"ok": True, "missing": None},
    }
    masked["payload"]["ok"] = False
    assert original["payload"]["ok"] is True
    assert original["session"][0]["AccessToken"] == "fixture"


def test_unsupported_input_is_rejected():
    with pytest.raises(TypeError, match="decoded JSON"):
        mask_json(b"not decoded")
