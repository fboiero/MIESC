"""Import-compat tests for helpers extracted from miesc.llm.agentic_contracts."""

import pytest

from miesc.llm import _agentic_sanitize as sanitize
from miesc.llm import agentic_contracts as contracts

NAMES = [
    "MAX_AGENT_ITEMS",
    "MAX_AGENT_LABEL_CHARS",
    "MAX_AGENT_METADATA_KEYS",
    "MAX_AGENT_PROMPT_CHARS",
    "MAX_AGENT_SOURCE_CHARS",
    "MAX_AGENT_TEXT_CHARS",
    "_bounded_confidence",
    "_bounded_nonnegative_int",
    "_bounded_positive_int",
    "_bounded_source",
    "_derive_invariant_id",
    "_json_safe_list",
    "_json_safe_mapping",
    "_json_safe_value",
    "_safe_label",
    "_safe_text",
    "_safe_text_list",
]


@pytest.mark.parametrize("name", NAMES)
def test_reexported_name_is_same_object(name):
    assert getattr(contracts, name) is getattr(sanitize, name)


def test_safe_text_rejects_control_chars():
    assert contracts._safe_text("a\x00b", 10) is None
    assert contracts._safe_text("  hi ", 10) == "hi"


def test_safe_label_normalizes():
    assert contracts._safe_label("a b/c") == "a_b_c"


def test_bounded_confidence_clamps():
    assert contracts._bounded_confidence(5) == 1.0
    assert contracts._bounded_confidence(True) == 0.0
    assert contracts._bounded_confidence("0.5") == 0.5


def test_derive_invariant_id():
    assert contracts._derive_invariant_id("Total supply must hold") == "total_supply_must_hold"
    assert contracts._derive_invariant_id("!!!") == "invariant"
