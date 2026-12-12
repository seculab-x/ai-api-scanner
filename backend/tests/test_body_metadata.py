from app.crawler.collector import _body_omission, _safe_body


def test_safe_body_metadata_preserves_types_without_values_or_arbitrary_keys():
    body, metadata = _safe_body(
        b'{"PRIVATE-FIELD":"PRIVATE-VALUE","id":1,"role":true,"owner":null,"user":"PRIVATE-USER",'
        b'"permissions":["PRIVATE-ROLE"]}', 1000,
    )
    assert metadata.present and metadata.availability == "captured" and metadata.kind == "object"
    assert {field.kind for field in metadata.fields} == {"number", "boolean", "null", "string", "array"}
    assert "PRIVATE" not in metadata.model_dump_json() and "PRIVATE" not in str(body)
    assert _safe_body(b"null", 100)[1].kind == "null"
    assert _safe_body(b"[]", 100)[1].kind == "array"


def test_body_omission_preserves_limits_and_distinguishes_unknown_presence():
    headers = {"content-type": "application/json"}
    unknown = _body_omission(headers, "identity", 4096, require_length=True)
    compressed = _body_omission(headers | {"content-length": "10"}, "gzip", 4096, require_length=True)
    oversized = _body_omission(headers | {"content-length": "5000"}, "identity", 4096, require_length=True)
    assert unknown.present is None and unknown.availability == "unknown_length"
    assert compressed.present and compressed.availability == "compressed"
    assert oversized.present and oversized.availability == "size_limit"
