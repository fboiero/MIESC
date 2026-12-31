"""Guard-aware Cairo patterns, cross-tool merge and incomplete-analysis reporting.

No binary needed.

License: AGPL-3.0
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from miesc.adapters.cairo_adapter import CairoAnalyzer
from miesc.adapters.caracal_adapter import CaracalAdapter
from miesc.cli.commands.scan import _cairo_corroborate, _cairo_merge

# The package re-exports the click commands under the module names.
scan_module = importlib.import_module("miesc.cli.commands.scan")
tools_module = importlib.import_module("miesc.cli.commands.tools")

REPO = Path(__file__).resolve().parent.parent
NEGATIVES = REPO / "benchmarks" / "datasets" / "cairo-curated" / "negatives" / "clean"


def types(source: str) -> set[str]:
    return {f["type"] for f in CairoAnalyzer().analyze_source(source)["findings"]}


def handler(body: str, sender: str = "from_address") -> str:
    return f"#[l1_handler]\nfn h(ref self: ContractState, {sender}: felt252, x: u128) {{ {body} }}"


@pytest.mark.parametrize(
    "body",
    [
        "assert(from_address == self.bridge.read(), 'bad');",
        'assert!(self.bridge.read() == from_address, "bad");',
        'if from_address != self.bridge.read() { panic!("bad"); }',
    ],
)
def test_validated_l1_handler_is_silent(body: str) -> None:
    assert "l1_l2_message" not in types(handler(body))


@pytest.mark.parametrize(
    "body",
    [
        "self.total.write(x);",
        "// assert(from_address == self.bridge.read(), 'bad');\nself.total.write(x);",
        "assert(x == 1, 'from_address == bridge');",
        "if from_address == self.bridge.read() { self.seen.write(true); } self.total.write(x);",
    ],
)
def test_unvalidated_l1_handler_fires(body: str) -> None:
    assert "l1_l2_message" in types(handler(body))


def test_second_handler_unvalidated_fires() -> None:
    good = handler("assert(from_address == self.bridge.read(), 'bad');")
    assert "l1_l2_message" in types(good + "\n" + handler("self.total.write(x);"))


def test_handler_sender_can_have_any_name() -> None:
    assert "l1_l2_message" not in types(handler("assert(src == self.b.read(), 'bad');", "src"))


UPGRADE = "fn upgrade(ref self: ContractState, c: ClassHash) {{ {} }}"


@pytest.mark.parametrize(
    "body",
    [
        "assert(get_caller_address() == self.owner.read(), 'no'); replace_class_syscall(c);",
        "let who = get_caller_address(); assert(who == self.owner.read(), 'no');"
        " replace_class_syscall(c);",
        "self.ownable.assert_only_owner(); replace_class_syscall(c);",
    ],
)
def test_guarded_upgrade_is_silent(body: str) -> None:
    assert "proxy_upgrade" not in types(UPGRADE.format(body))


@pytest.mark.parametrize(
    "body",
    [
        "replace_class_syscall(c);",
        "replace_class_syscall(c); assert(get_caller_address() == self.owner.read(), 'no');",
        "let who = get_caller_address(); self.last.write(who); replace_class_syscall(c);",
    ],
)
def test_unguarded_upgrade_fires(body: str) -> None:
    assert "proxy_upgrade" in types(UPGRADE.format(body))


def test_empty_local_guard_does_not_count() -> None:
    source = UPGRADE.format("assert_only_owner(); replace_class_syscall(c);")
    assert "proxy_upgrade" in types(source + "\nfn assert_only_owner() { }")


def test_integer_arithmetic_is_silent_and_felt_fires() -> None:
    fn = "fn f(a: {0}, b: {0}) -> {0} {{ let c = a + b; c }}"
    assert "felt_overflow" not in types(fn.format("u128"))
    assert "felt_overflow" in types(fn.format("felt252"))


def test_unknown_operand_type_stays_reported() -> None:
    assert "felt_overflow" in types("fn f() { let c = g() ; let d = c + e; }")


@pytest.mark.parametrize(
    "name,absent",
    [
        ("validated_l1_deposit", "l1_l2_message"),
        ("fixed_vault_upgrade", "proxy_upgrade"),
        ("fixed_vault_upgrade", "caller_spoofing"),
        ("clean_span_count", "felt_overflow"),
        ("clean_span_sum", "felt_overflow"),
    ],
)
def test_curated_negatives(name: str, absent: str) -> None:
    assert absent not in types((NEGATIVES / f"{name}.cairo").read_text())


def _f(tool: str, ftype: str, sev: str, line: int, file: str = "a.cairo") -> dict:
    return {
        "tool": tool,
        "type": ftype,
        "severity": sev,
        "confidence": 0.4,
        "location": {"file": file, "line": line, "function": "f"},
    }


def test_merge_keeps_one_finding_and_highest_severity() -> None:
    results = [
        {
            "findings": [
                _f("caracal", "felt252-unsafe-arithmetic", "Medium", 50),
                _f("caracal", "felt252-unsafe-arithmetic", "Medium", 11),
                _f("cairo", "felt_overflow", "High", 10, "/abs/a.cairo"),
            ]
        }
    ]
    assert _cairo_corroborate(results) == 3
    assert _cairo_merge(results) == 1
    far, near = results[0]["findings"]
    assert "merged_findings" not in far
    assert near["severity"] == "High"
    assert near["confidence"] == 0.55
    assert near["merged_findings"][0]["location"]["line"] == 10


def test_pair_already_folded_by_the_engine_is_still_boosted() -> None:
    finding = _f("caracal", "unprotected-replace-class", "High", 5)
    finding["confirming_tools"] = ["caracal", "cairo"]
    assert _cairo_corroborate([{"findings": [finding]}]) == 1
    assert finding["cross_tool_corroborated"] == ["cairo", "caracal"]
    assert finding["confidence"] == 0.55


def test_unrelated_issues_of_one_category_do_not_corroborate() -> None:
    results = [
        {
            "findings": [
                _f("caracal", "unchecked-zero-owner", "Medium", 5),
                _f("cairo", "caller_spoofing", "Medium", 9),
            ]
        }
    ]
    assert _cairo_corroborate(results) == 0
    assert _cairo_merge(results) == 0
    assert len(results[0]["findings"]) == 2


@pytest.fixture
def fake_tools(monkeypatch: pytest.MonkeyPatch):
    """Caracal fails on bad.cairo and succeeds elsewhere; nothing finds anything."""

    def run(tool: str, target: str, *_: object, **__: object) -> dict:
        if tool == "caracal" and "bad" in target:
            return {"tool": tool, "status": "error", "error": "exit code 2", "findings": []}
        return {"tool": tool, "status": "success", "findings": []}

    monkeypatch.setattr(scan_module, "run_tool", run)


def _scan(*args: str):
    return CliRunner().invoke(scan_module.scan, list(args), catch_exceptions=False)


def test_incomplete_scan_is_never_clean(tmp_path: Path, fake_tools: None) -> None:
    target = tmp_path / "bad.cairo"
    target.write_text("x")
    out = tmp_path / "r.json"
    result = _scan(str(target), "-q", "-o", str(out))
    assert result.exit_code == 0
    assert "did not analyze" in result.output
    assert "No issues found" not in result.output
    assert "incomplete" in json.loads(out.read_text())
    assert _scan(str(target), "-q", "--ci").exit_code == 2


def test_warning_names_the_project_when_scanning_the_current_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "my_project"
    project.mkdir()
    (project / "Scarb.toml").write_text("[package]\n")
    monkeypatch.chdir(project)
    monkeypatch.setattr(
        scan_module,
        "run_tool",
        lambda tool, *_: {"tool": tool, "status": "error", "error": "exit code 2", "findings": []},
    )
    assert "my_project" in _scan(".").output


def test_partial_failure_in_directory_is_reported(tmp_path: Path, fake_tools: None) -> None:
    (tmp_path / "ok.cairo").write_text("x")
    (tmp_path / "bad.cairo").write_text("x")
    result = _scan(str(tmp_path), "--ci")
    assert "1 of 2" in result.output.replace("\n", " ")
    assert result.exit_code == 2


def test_complete_scan_passes_ci(tmp_path: Path, fake_tools: None) -> None:
    (tmp_path / "ok.cairo").write_text("x")
    result = _scan(str(tmp_path / "ok.cairo"), "--ci")
    assert result.exit_code == 0
    assert "No issues found" in result.output


def test_install_requires_rust(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_module.shutil, "which", lambda _: None)
    result = CliRunner().invoke(tools_module.tools, ["install", "caracal"])
    assert result.exit_code == 1
    assert "Rust" in result.output


def _raw(detector: str) -> dict:
    return {"detector": detector, "impact": "High", "confidence": "Medium", "message": "m"}


def test_controlled_upgrade_explains_itself_but_stays_high() -> None:
    adapter = CaracalAdapter()
    (alone,) = adapter.normalize_findings([_raw("controlled-replace-class")])
    assert alone["severity"] == "High"
    assert alone["recommendation"] == adapter.GUARDED_UPGRADE_REC

    both = adapter.normalize_findings(
        [_raw("controlled-replace-class"), _raw("unprotected-replace-class")]
    )
    assert all(f["recommendation"] != adapter.GUARDED_UPGRADE_REC for f in both)
