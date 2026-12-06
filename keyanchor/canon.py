"""Canonical statement bytes and content addresses.

Statements use only strings, integers, objects and arrays. For that subset, sorted keys and compact
separators give the RFC 8785 (JCS) form; floats, booleans and null are rejected so the subset holds.
"""
from __future__ import annotations

import hashlib
import json

MAX_INT = 2**53 - 1


class CanonError(ValueError):
    pass


def _check(value: object, depth: int = 0) -> None:
    if depth > 8:
        raise CanonError("statement nested too deeply")
    if isinstance(value, bool) or value is None or isinstance(value, float):
        raise CanonError(f"unsupported JSON value: {value!r}")
    if isinstance(value, int):
        if abs(value) > MAX_INT:
            raise CanonError("integer outside ±(2^53-1)")
    elif isinstance(value, str):
        pass
    elif isinstance(value, list):
        for item in value:
            _check(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key.isascii():
                raise CanonError(f"member names must be ASCII strings: {key!r}")
            _check(item, depth + 1)
    else:
        raise CanonError(f"unsupported type: {type(value).__name__}")


def canonical(statement: dict) -> bytes:
    if not isinstance(statement, dict):
        raise CanonError("statement must be a JSON object")
    _check(statement)
    try:
        return json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogate from a "\ud800" escape
        raise CanonError("string is not valid Unicode") from exc


def content_address(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def parse_canonical(raw: bytes) -> dict:
    """Parse statement bytes; reject anything that is not byte-identical to its canonical form."""
    try:
        statement = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CanonError(f"not JSON: {exc}") from exc
    if canonical(statement) != raw:
        raise CanonError("statement bytes are not canonical")
    return statement
