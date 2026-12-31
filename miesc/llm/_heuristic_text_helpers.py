"""Shared text-safety and small Solidity-text helpers for the reasoning provider adapter.

Extracted from ``reasoning_provider_adapter`` without behaviour change; the adapter
re-imports every name so existing imports keep working.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, Mapping, Optional

_MAX_METADATA_TEXT_CHARS = 500
_MAX_RESPONSE_METADATA_KEYS = 20


def _safe_metadata_text(value: Any) -> str:
    return _safe_text(value, limit=_MAX_METADATA_TEXT_CHARS) or ""


def _safe_text(value: Any, *, limit: int) -> Optional[str]:
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8", errors="replace")
        except Exception:
            return None
    if not isinstance(value, str):
        return None
    try:
        text = value.strip()
    except (AttributeError, TypeError, ValueError, RuntimeError, RecursionError):
        return None
    if not text or any(ord(ch) < 32 or ord(ch) == 127 or ch in "\u2028\u2029" for ch in text):
        return None
    return text[:limit]


def _safe_metadata_mapping(value: Any) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    result: Dict[str, Any] = {}
    try:
        items = value.items()
    except (AttributeError, TypeError, ValueError, RuntimeError, RecursionError):
        return {}
    for raw_key, raw_value in items:
        key = _safe_metadata_text(raw_key)
        if not key:
            continue
        result[key] = _safe_metadata_value(raw_value)
        if len(result) >= _MAX_RESPONSE_METADATA_KEYS:
            break
    return result


def _safe_metadata_value(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    text = _safe_metadata_text(value)
    if text:
        return text
    return f"<{type(value).__name__}>"


def _first_declared_function(source_code: str) -> str:
    match = re.search(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", source_code)
    return match.group(1) if match else ""


def _split_call_arguments(arguments_text: str) -> list[str]:
    args: list[str] = []
    current: list[str] = []
    depth = 0
    for char in arguments_text:
        if char == "," and depth == 0:
            arg = "".join(current).strip()
            if arg:
                args.append(arg)
            current = []
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}" and depth > 0:
            depth -= 1
        current.append(char)
    arg = "".join(current).strip()
    if arg:
        args.append(arg)
    return args[:10]


def _dedupe_text(values: list[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        if value and value not in result:
            result.append(value)
    return result[:10]


def _has_any(source_lower: str, tokens: tuple[str, ...]) -> bool:
    return any(token.lower() in source_lower for token in tokens)
