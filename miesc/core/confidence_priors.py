"""Versioned, data-fitted confidence priors (loaded from package data).

The table ``miesc/data/confidence/priors.json`` is produced by
``benchmarks/fit_confidence_priors.py`` from TP/FP outcomes on SmartBugs-curated.
It overrides the hand-set ``TOOL_WEIGHTS`` only for tools/detectors it covers;
everything else keeps the hand-set prior. A missing or malformed file silently
falls back to the hand-set priors.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

PRIORS_PACKAGE = "miesc.data.confidence"
PRIORS_FILENAME = "priors.json"


def normalize_tool(tool: str) -> str:
    return (tool or "").strip().lower().replace("-", "_")


def detector_key(tool: str, check: str) -> str:
    return f"{normalize_tool(tool)}::{(check or '').strip().lower()}"


@lru_cache(maxsize=1)
def load_fitted_priors() -> Dict[str, Any]:
    """Return the fitted table (``{}`` if unavailable). Cached."""
    try:
        text = resources.files(PRIORS_PACKAGE).joinpath(PRIORS_FILENAME).read_text("utf-8")
        data = json.loads(text)
        if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
            raise ValueError("unexpected priors schema")
        return data
    except Exception as e:  # pragma: no cover - defensive
        logger.debug("Fitted confidence priors unavailable: %s", e)
        return {}


def fitted_prior(tool: str, check: str = "") -> Optional[float]:
    """Fitted prior for ``tool`` (per-detector if ``check`` is covered), else None."""
    data = load_fitted_priors()
    if not data:
        return None
    detectors = data.get("detectors") or {}
    if check:
        v = detectors.get(detector_key(tool, check))
        if isinstance(v, (int, float)):
            return float(v)
    v = data["tools"].get(normalize_tool(tool))
    return float(v) if isinstance(v, (int, float)) else None


def detector_priors(tool: Optional[str] = None) -> Dict[str, float]:
    """All fitted per-detector priors (``tool::check`` -> prior), optionally for one tool."""
    detectors = load_fitted_priors().get("detectors") or {}
    prefix = f"{normalize_tool(tool)}::" if tool else ""
    return {
        k: float(v)
        for k, v in sorted(detectors.items())
        if k.startswith(prefix) and isinstance(v, (int, float))
    }
