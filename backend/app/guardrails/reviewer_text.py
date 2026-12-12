"""Sanitize operator notes before storage or legacy projection."""

import json
import re
import unicodedata

from .masking import CREDENTIAL_NAMES, HEADER_NAMES, REDACTED, SEPARATORS, is_sensitive_key


REVIEW_PRIVATE_NAMES = frozenset({
    "secret", "email", "emailaddress", "phone", "phonenumber", "address", "name",
    "fullname", "dateofbirth", "socialsecuritynumber", "ssn", "cardnumber", "cvv",
    "비밀번호", "암호", "토큰", "쿠키", "이메일", "연락처", "전화번호", "주소", "이름",
    "성명", "생년월일", "주민등록번호", "카드번호",
})
LABELS = "|".join(
    r"[ \t_.-]*".join(map(re.escape, name))
    for name in sorted(HEADER_NAMES | CREDENTIAL_NAMES | REVIEW_PRIVATE_NAMES, key=lambda value: (-len(value), value))
)
ASSIGNMENT = re.compile(
    rf"""(?<![\w.-])["']?(?:{LABELS})["']?[ \t]*[:=]\s*"""
    r"""(?:"[^"]*(?:"|\Z)|'[^']*(?:'|\Z))?[^\n]*(?:\n[ \t]+[^\n]*)*""",
    re.ASCII | re.IGNORECASE,
)
# Recognize data containers without treating URL templates or ordinary bracketed notes as JSON.
JSON_START = re.compile(r"""\{(?=\s*(?:["'\\}]|[\w ._-]+\s*[:=]))|\[(?=\s*(?:[{"'\[\\\]]|-?[0-9]|true\b|false\b|null\b))""")
ESCAPE = re.compile(r"""\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([nrt"'\\/:=]))""")
BLOCK = re.compile(r"\ue000([0-9]+)\ue001")
DECODER = json.JSONDecoder()

SENSITIVE_TEXT = re.compile(
    r"""(?ix)
    -----BEGIN[^\r\n]*PRIVATE\s+KEY-----.*?(?:-----END[^\r\n]*PRIVATE\s+KEY-----|\Z)
    |\b(?:bearer|basic)\s+[a-z0-9_./+=-]{8,}
    |\b(?:sk-[\w-]{12,}|gh[pousr]_[\w]{12,}|github_pat_[\w]{12,}|(?:AKIA|ASIA)[A-Z\d]{16})
    |\beyJ[\w-]+\.[\w-]+\.[\w-]+
    |[\w.+%-]+@[\w.-]+\.[a-z]{2,}
    |(?<!\d)(?:\+?82[ -]?)?0?1[016789][ .-]?\d{3,4}[ .-]?\d{4}(?!\d)
    |(?<!\d)\d{6}[ -]?[1-8]\d{6}(?!\d)
    |(?<!\d)(?:\d[ -]?){13,19}(?!\d)
    |\b(?:https?|file)://[^\s<>"'\ue000\ue001]+
    |(?<![\w-])(?=[\w-]*[0-9])(?=[\w-]*[a-z])[\w-]{24,}
    """, re.ASCII | re.DOTALL,
)


def _normalize(value: str) -> str:
    value = unicodedata.normalize("NFKC", value.replace("\r\n", "\n").replace("\r", "\n"))
    return "".join(ch for ch in value if ch in "\n\t" or unicodedata.category(ch)[0] != "C")


def _decode_escapes(value: str) -> str:
    def decode(match: re.Match[str]) -> str:
        hex_value = match[1] or match[2]
        return chr(int(hex_value, 16)) if hex_value else {"n": "\n", "r": "\n", "t": "\t"}.get(match[3], match[3])

    for _ in range(3):
        decoded = ESCAPE.sub(decode, value)
        if decoded == value:
            return _normalize(value)
        value = decoded
    # An unresolved encoding layer does not have a reliable field boundary.
    return REDACTED if ESCAPE.search(value) else _normalize(value)


def _clean_json(value, depth: int):
    if depth >= 24:
        return REDACTED
    if isinstance(value, dict):
        cleaned = {}
        for name, child in value.items():
            key = _decode_escapes(name)
            private = is_sensitive_key(key) or SEPARATORS.sub("", key.casefold()) in REVIEW_PRIVATE_NAMES
            clean_key = SENSITIVE_TEXT.sub(REDACTED, ASSIGNMENT.sub(REDACTED, key))
            cleaned[clean_key] = REDACTED if private else _clean_json(child, depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_clean_json(item, depth + 1) for item in value]
    if isinstance(value, str):
        return _sanitize(value, depth + 1)
    if type(value) is int and SENSITIVE_TEXT.search(str(value)):
        return REDACTED
    return value


def _isolate_json(value: str, blocks: list[str], depth: int) -> str:
    parts = []
    pos = 0
    while match := JSON_START.search(value, pos):
        parts.append(value[pos:match.start()])
        try:
            parsed, end = DECODER.raw_decode(value, match.start())
        except (ValueError, RecursionError):
            # The end of malformed structured input is ambiguous, including across lines.
            parts.append(REDACTED)
            return "".join(parts)
        parts.append(f"\ue000{len(blocks)}\ue001")
        blocks.append(json.dumps(_clean_json(parsed, depth), ensure_ascii=False))
        pos = end
    parts.append(value[pos:])
    return "".join(parts)


def _sanitize(value: str, depth: int) -> str:
    if depth >= 24:
        return REDACTED
    blocks: list[str] = []
    isolated = _isolate_json(_normalize(value), blocks, depth)
    # Decode prose outside the JSON containers without changing trusted placeholders.
    parts = BLOCK.split(isolated)
    decoded = "".join(
        f"\ue000{part}\ue001" if index % 2 else _decode_escapes(part)
        for index, part in enumerate(parts)
    )
    isolated = _isolate_json(decoded, blocks, depth)
    cleaned = SENSITIVE_TEXT.sub(REDACTED, ASSIGNMENT.sub(REDACTED, isolated))
    return BLOCK.sub(lambda match: blocks[int(match[1])], cleaned).strip()


def sanitize_reviewer_text(value: str) -> str:
    return _sanitize(value, 0)
