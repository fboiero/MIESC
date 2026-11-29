"""Sanitisation and bounding helpers shared by the agentic contract types.

Extracted from ``miesc.llm.agentic_contracts``; names are re-exported there.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Mapping, Optional

MAX_AGENT_SOURCE_CHARS = 120_000
MAX_AGENT_PROMPT_CHARS = 140_000
MAX_AGENT_ITEMS = 100
MAX_AGENT_TEXT_CHARS = 4_000
MAX_AGENT_LABEL_CHARS = 120
MAX_AGENT_METADATA_KEYS = 50


def _bounded_source(source_code: Any, max_chars: int) -> str:
    text = _safe_text(source_code, max(max_chars, 0), allow_multiline=True)
    return text or ""


def _safe_label(value: Any) -> Optional[str]:
    text = _safe_text(value, MAX_AGENT_LABEL_CHARS, allow_multiline=True)
    if not text:
        return None
    normalized = re.sub(r"[^A-Za-z0-9_.:-]+", "_", text).strip("_")
    return normalized[:MAX_AGENT_LABEL_CHARS] or None


def _safe_text(value: Any, limit: int, *, allow_multiline: bool = False) -> Optional[str]:
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if not isinstance(value, str):
        return None
    text = value if allow_multiline else value.strip()
    if not text:
        return None
    for char in text:
        ordinal = ord(char)
        if ordinal == 127 or ordinal in {0x2028, 0x2029}:
            return None
        if ordinal < 32 and (not allow_multiline or char not in "\n\r\t"):
            return None
    return text[: max(limit, 0)]


def _safe_text_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    result: List[str] = []
    for item in value[:MAX_AGENT_ITEMS]:
        text = _safe_text(item, MAX_AGENT_TEXT_CHARS)
        if text:
            result.append(text)
    return result


def _json_safe_mapping(value: Any) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    safe: Dict[str, Any] = {}
    for key, item in value.items():
        if len(safe) >= MAX_AGENT_METADATA_KEYS:
            break
        safe_key = _safe_label(key)
        if safe_key:
            safe[safe_key] = _json_safe_value(item)
    return safe


def _json_safe_list(value: Any, *, max_items: int = MAX_AGENT_ITEMS) -> List[Any]:
    if not isinstance(value, list):
        return []
    return [_json_safe_value(item) for item in value[:max_items]]


def _json_safe_value(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _safe_text(value, MAX_AGENT_TEXT_CHARS, allow_multiline=True)
    if isinstance(value, Mapping):
        return _json_safe_mapping(value)
    if isinstance(value, list):
        return _json_safe_list(value)
    return f"<{type(value).__name__}>"


def _bounded_confidence(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)) and math.isfinite(float(value)):
        return max(0.0, min(float(value), 1.0))
    if isinstance(value, str):
        try:
            parsed = float(value.strip())
        except ValueError:
            return 0.0
        return max(0.0, min(parsed, 1.0))
    return 0.0


def _bounded_positive_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return max(0, min(value, default))
    return default


def _bounded_nonnegative_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return max(0, min(value, default))
    return default


def _derive_invariant_id(statement: str) -> str:
    words = re.findall(r"[A-Za-z0-9]+", statement.lower())[:6]
    return "_".join(words)[:MAX_AGENT_LABEL_CHARS] or "invariant"
